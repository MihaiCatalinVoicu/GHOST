#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <sstream>
#include <vector>

#include "pir.hpp"
#include "pir_client.hpp"
#include "pir_server.hpp"
using namespace std;
using namespace seal;
using Clock = chrono::steady_clock;
struct Result {
  uint64_t rows, index;
  bool equal;
  int query_bytes, reply_bytes;
  long long query_us, deserialize_us, server_us, decode_us;
};
static Result run_one(uint64_t rows, uint64_t item_size,
                      uint64_t element_index) {
  const uint32_t N = 4096, logt = 20, d = 2;
  EncryptionParameters ep(scheme_type::bfv);
  PirParams pp;
  gen_encryption_params(N, logt, ep);
  verify_encryption_params(ep);
  gen_pir_params(rows, item_size, d, ep, pp, true, true, true);
  PIRClient client(ep, pp);
  auto g = client.generate_galois_keys();
  PIRServer server(ep, pp);
  server.set_galois_key(0, g);
  auto db = make_unique<uint8_t[]>(rows * item_size);
  for (uint64_t i = 0; i < rows; ++i)
    for (uint64_t j = 0; j < item_size; ++j)
      db[i * item_size + j] =
          static_cast<uint8_t>((i * 131 + j * 17 + 29) & 0xff);
  vector<uint8_t> expected(item_size);
  copy_n(db.get() + element_index * item_size, item_size, expected.begin());
  server.set_database(move(db), rows, item_size);
  server.preprocess_database();
  uint64_t fi = client.get_fv_index(element_index),
           off = client.get_fv_offset(element_index);
  stringstream qs, rs;
  auto t0 = Clock::now();
  int qb = client.generate_serialized_query(fi, qs);
  auto t1 = Clock::now();
  auto t2 = Clock::now();
  PirQuery q = server.deserialize_query(qs);
  auto t3 = Clock::now();
  auto t4 = Clock::now();
  PirReply rep = server.generate_reply(q, 0);
  auto t5 = Clock::now();
  int rb = server.serialize_reply(rep, rs);
  auto t6 = Clock::now();
  vector<uint8_t> got = client.decode_reply(rep, off);
  auto t7 = Clock::now();
  return {rows,
          element_index,
          got == expected,
          qb,
          rb,
          chrono::duration_cast<chrono::microseconds>(t1 - t0).count(),
          chrono::duration_cast<chrono::microseconds>(t3 - t2).count(),
          chrono::duration_cast<chrono::microseconds>(t5 - t4).count(),
          chrono::duration_cast<chrono::microseconds>(t7 - t6).count()};
}
int main() {
  const uint64_t item_size = 1024;
  for (uint64_t rows : {2048ULL, 8192ULL})
    for (uint64_t idx : {rows / 3, rows - 7}) {
      auto r = run_one(rows, item_size, idx);
      cout << "rows=" << r.rows << " index=" << r.index
           << " equal=" << (r.equal ? "true" : "false")
           << " query_bytes=" << r.query_bytes
           << " reply_bytes=" << r.reply_bytes << " query_us=" << r.query_us
           << " deserialize_us=" << r.deserialize_us
           << " server_us=" << r.server_us << " decode_us=" << r.decode_us
           << " total_us="
           << (r.query_us + r.deserialize_us + r.server_us + r.decode_us)
           << "\n";
      if (!r.equal) return 2;
    }
  return 0;
}
