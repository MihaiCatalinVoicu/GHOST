#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "pir.hpp"
#include "pir_client.hpp"
#include "pir_server.hpp"
using namespace std;
using namespace seal;
using Clock = chrono::steady_clock;
static constexpr uint64_t ITEM = 1024, ROUNDS = 2, CLIENTS = 4, SLOTS = 1;
struct Entry {
  string label;
  uint64_t row;
  uint32_t round, sender, receiver, slot;
  vector<uint8_t> envelope;
};
struct Metrics {
  long long setup_us = 0, query_us = 0, deserialize_us = 0, server_us = 0,
            decode_us = 0;
  uint64_t query_bytes = 0, reply_bytes = 0, queries = 0;
};
static vector<uint8_t> hmac32(const string &key, const string &msg) {
  unsigned int n = 0;
  vector<uint8_t> out(32);
  HMAC(EVP_sha256(), key.data(), (int)key.size(),
       (const unsigned char *)msg.data(), msg.size(), out.data(), &n);
  out.resize(n);
  return out;
}
static string hex(const vector<uint8_t> &v) {
  ostringstream o;
  o << setfill('0') << hex;
  for (auto b : v) o << setw(2) << (int)b;
  return o.str();
}
static vector<uint8_t> key_for(uint32_t a, uint32_t b) {
  return hmac32("fixed-round-master",
                "pair|" + to_string(a) + "|" + to_string(b));
}
static string label_for(uint32_t r, uint32_t a, uint32_t b, uint32_t s) {
  return hex(hmac32("pair-secret|" + to_string(a) + "|" + to_string(b),
                    "round|" + to_string(r) + "|direction|" + to_string(a) +
                        ">" + to_string(b) + "|slot|" + to_string(s)));
}
static vector<uint8_t> envelope(const vector<uint8_t> &key, const string &label,
                                const string &text, bool real) {
  vector<uint8_t> p(ITEM - 32, 0);
  p[0] = 'G';
  p[1] = 'H';
  p[2] = 'R';
  p[3] = '1';
  p[4] = real ? 1 : 0;
  uint32_t n = (uint32_t)text.size();
  memcpy(p.data() + 8, &n, 4);
  memcpy(p.data() + 12, text.data(), min<size_t>(text.size(), p.size() - 12));
  vector<uint8_t> out(ITEM);
  unsigned char *nonce = out.data() + 4, *tag = out.data() + 16,
                *ct = out.data() + 32;
  for (int i = 0; i < 12; i++)
    nonce[i] = (unsigned char)(i * 31 + label[i % label.size()]);
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  int l = 0, total = 0;
  EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
  EVP_EncryptInit_ex(c, nullptr, nullptr, key.data(), nonce);
  EVP_EncryptUpdate(c, nullptr, &l, (unsigned char *)label.data(),
                    label.size());
  EVP_EncryptUpdate(c, ct, &l, p.data(), p.size());
  total = l;
  EVP_EncryptFinal_ex(c, ct + total, &l);
  total += l;
  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
  EVP_CIPHER_CTX_free(c);
  if (total != (int)p.size()) throw runtime_error("ciphertext length");
  return out;
}
static void shuffle_catalogue(vector<Entry> &v) {
  for (size_t i = v.size(); i > 1; --i) {
    uint32_t x = 0;
    if (RAND_bytes((unsigned char *)&x, sizeof(x)) != 1)
      throw runtime_error("RAND_bytes failed");
    swap(v[i - 1], v[x % i]);
  }
}
static bool open_env(const vector<uint8_t> &key, const string &label,
                     const vector<uint8_t> &env, string &text, bool &real) {
  if (env.size() != ITEM) return false;
  vector<uint8_t> p(ITEM - 32);
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  int l = 0, total = 0, ok = 0;
  EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
  EVP_DecryptInit_ex(c, nullptr, nullptr, key.data(), env.data() + 4);
  EVP_DecryptUpdate(c, nullptr, &l, (unsigned char *)label.data(),
                    label.size());
  EVP_DecryptUpdate(c, p.data(), &l, env.data() + 32, p.size());
  total = l;
  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(env.data() + 16));
  ok = EVP_DecryptFinal_ex(c, p.data() + total, &l);
  EVP_CIPHER_CTX_free(c);
  if (ok <= 0 || p.size() < 16 || p[0] != 'G' || p[1] != 'H' || p[2] != 'R' ||
      p[3] != '1')
    return false;
  real = p[4] != 0;
  uint32_t n = 0;
  memcpy(&n, p.data() + 8, 4);
  if (n > p.size() - 12) return false;
  text.assign((char *)p.data() + 12, n);
  return true;
}
static Entry make_entry(uint32_t r, uint32_t a, uint32_t b, uint32_t s,
                        bool real, const string &msg, uint64_t row) {
  string lab = label_for(r, a, b, s);
  auto k = key_for(a, b);
  return {lab, row, r, a, b, s, envelope(k, lab, msg, real)};
}
int main(int argc, char **argv) {
  EncryptionParameters ep(scheme_type::bfv);
  PirParams pp;
  gen_encryption_params(4096, 20, ep);
  gen_pir_params(24, ITEM, 2, ep, pp, true, true, true);
  vector<unique_ptr<PIRClient>> clients;
  PIRServer server(ep, pp);
  for (uint32_t i = 0; i < CLIENTS; i++) {
    clients.push_back(make_unique<PIRClient>(ep, pp));
    server.set_galois_key(i, clients.back()->generate_galois_keys());
  }
  vector<Entry> catalogue;
  uint64_t row = 0;
  for (uint32_t r = 0; r < ROUNDS; r++)
    for (uint32_t a = 0; a < CLIENTS; a++)
      for (uint32_t b = 0; b < CLIENTS; b++)
        if (a != b)
          catalogue.push_back(make_entry(r, a, b, 0, false, "", row++));
  map<string, uint64_t> row_by_label;
  for (auto &e : catalogue) row_by_label[e.label] = e.row;
  cout << "catalogue_labels=" << catalogue.size() << " rows=" << row
       << " item_bytes=" << ITEM
       << " fixed_reads_per_client=" << (ROUNDS * (CLIENTS - 1)) << "\n";
  auto run = [&](const string &name, const map<string, string> &messages) {
    shuffle_catalogue(catalogue);
    row_by_label.clear();
    for (uint64_t i = 0; i < catalogue.size(); ++i) {
      catalogue[i].row = i;
      row_by_label[catalogue[i].label] = i;
    }
    PIRServer scenario_server(ep, pp);
    vector<unique_ptr<PIRClient>> scenario_clients;
    for (uint32_t i = 0; i < CLIENTS; i++) {
      scenario_clients.push_back(make_unique<PIRClient>(ep, pp));
      scenario_server.set_galois_key(
          i, scenario_clients.back()->generate_galois_keys());
    }
    vector<uint8_t> db(row * ITEM);
    for (auto &e : catalogue) {
      auto it = messages.find(e.label);
      bool real = it != messages.end();
      e.envelope = envelope(key_for(e.sender, e.receiver), e.label,
                            real ? it->second : "", real);
      copy(e.envelope.begin(), e.envelope.end(), db.begin() + e.row * ITEM);
    }
    ostringstream sealpir_log;
    auto *old_buf = cout.rdbuf(sealpir_log.rdbuf());
    auto t0 = Clock::now();
    auto raw = make_unique<uint8_t[]>(db.size());
    copy(db.begin(), db.end(), raw.get());
    scenario_server.set_database(move(raw), row, ITEM);
    scenario_server.preprocess_database();
    auto t1 = Clock::now();
    Metrics m;
    m.setup_us = chrono::duration_cast<chrono::microseconds>(t1 - t0).count();
    uint64_t opened = 0, idle = 0;
    bool all = true;
    for (uint32_t c = 0; c < CLIENTS; c++)
      for (uint32_t r = 0; r < ROUNDS; r++)
        for (uint32_t sender = 0; sender < CLIENTS; sender++)
          if (sender != c) {
            string lab = label_for(r, sender, c, 0);
            uint64_t idx = row_by_label[lab];
            uint64_t fi = scenario_clients[c]->get_fv_index(idx),
                     off = scenario_clients[c]->get_fv_offset(idx);
            stringstream qs, rs;
            auto q0 = Clock::now();
            int qb = scenario_clients[c]->generate_serialized_query(fi, qs);
            auto q1 = Clock::now();
            auto d0 = Clock::now();
            PirQuery q = scenario_server.deserialize_query(qs);
            auto d1 = Clock::now();
            auto s0 = Clock::now();
            PirReply rep = scenario_server.generate_reply(q, c);
            auto s1 = Clock::now();
            int rb = scenario_server.serialize_reply(rep, rs);
            auto x0 = Clock::now();
            auto got = scenario_clients[c]->decode_reply(rep, off);
            auto x1 = Clock::now();
            m.query_us +=
                chrono::duration_cast<chrono::microseconds>(q1 - q0).count();
            m.deserialize_us +=
                chrono::duration_cast<chrono::microseconds>(d1 - d0).count();
            m.server_us +=
                chrono::duration_cast<chrono::microseconds>(s1 - s0).count();
            m.decode_us +=
                chrono::duration_cast<chrono::microseconds>(x1 - x0).count();
            m.query_bytes += qb;
            m.reply_bytes += rb;
            m.queries++;
            string txt;
            bool real = false;
            bool ok = open_env(key_for(sender, c), lab, got, txt, real);
            auto expect = messages.find(lab);
            bool expected_real = expect != messages.end();
            if (!ok || real != expected_real ||
                (real && txt != expect->second) || (!real && !txt.empty()))
              all = false;
            if (real)
              opened++;
            else
              idle++;
          }
    // tamper one known real or create a synthetic real envelope if scenario has
    // no message
    string tamper_lab = catalogue.front().label;
    for (auto &p : messages) {
      tamper_lab = p.first;
      break;
    }
    auto te = catalogue[row_by_label[tamper_lab]].envelope;
    te[40] ^= 1;
    string bad;
    bool badreal = false;
    bool rejected =
        !open_env(key_for(catalogue[row_by_label[tamper_lab]].sender,
                          catalogue[row_by_label[tamper_lab]].receiver),
                  tamper_lab, te, bad, badreal);
    cout.rdbuf(old_buf);
    cout << "scenario=" << name << " all_expected=" << (all ? "true" : "false")
         << " opened=" << opened << " idle=" << idle
         << " tamper_rejected=" << (rejected ? "true" : "false")
         << " queries=" << m.queries << " query_bytes=" << m.query_bytes
         << " reply_bytes=" << m.reply_bytes << " setup_us=" << m.setup_us
         << " query_us=" << m.query_us << " deserialize_us=" << m.deserialize_us
         << " server_us=" << m.server_us << " decode_us=" << m.decode_us
         << " total_us="
         << (m.setup_us + m.query_us + m.deserialize_us + m.server_us +
             m.decode_us)
         << "\n";
    if (!all || !rejected) return 2;
    return 0;
  };
  map<string, string> s1, s2, s3;
  for (auto &e : catalogue) {
    if (e.round == 0 && e.sender == 0 && e.receiver == 1)
      s1[e.label] = "A->B round 0";
    if (e.round == 0 && e.sender == 2 && e.receiver == 3)
      s1[e.label] = "C->D round 0";
    if (e.round == 1 && e.sender == 1 && e.receiver == 0)
      s1[e.label] = "B->A round 1";
    if (e.round == 1 && e.sender == 3 && e.receiver == 2)
      s1[e.label] = "D->C round 1";
    if (e.round == 0 && e.sender == 0 && e.receiver == 1)
      s2[e.label] = "A->B only";
    if (e.round == 0 && e.sender == 0 && e.receiver == 2)
      s3[e.label] = "A->C round 0";
    if (e.round == 0 && e.sender == 1 && e.receiver == 3)
      s3[e.label] = "B->D round 0";
    if (e.round == 1 && e.sender == 2 && e.receiver == 0)
      s3[e.label] = "C->A round 1";
    if (e.round == 1 && e.sender == 3 && e.receiver == 1)
      s3[e.label] = "D->B round 1";
  }
  const string scenario = argc == 2 ? argv[1] : "";
  if (argc > 2 || (argc == 2 && scenario != "idle" && scenario != "ac")) {
    cerr << "Usage: fixed_round_prototype [idle|ac]\n";
    return 2;
  }
  const int result = scenario == "idle" ? run("one-idle", s2)
                     : scenario == "ac" ? run("pair-permutation-ac", s3)
                                        : run("pair-permutation", s1);
  cout.flush();
  _Exit(result);
}
