# Pung – probă de reproducere izolată

**Data:** 6 decembrie 2026  
**Scop:** verificarea reproductibilității implementării Pung originale cu date sintetice și separarea rezultatului PIR de o eventuală integrare Ghost.

## Rezultat executiv

Implementarea originală a fost clonată într-un checkout separat și verificată la commiturile documentate. Nu există încă un benchmark Pung care să poată fi declarat reprodus. Compilarea cu toolchain-ul modern din `ghost-runner` se oprește în dependența istorică `capnp 0.7.5`, la eroarea de împrumut Rust `E0502`. Toolchain-ul cerut de lucrare, `nightly-2019-02-01` (`rustc 1.34.0-nightly`), a fost instalat, însă checkoutul nu are un `Cargo.lock` compatibil cu Cargo-ul vechi și registry-ul istoric nu este disponibil local. Rularea `--frozen` se oprește explicit la lipsa pachetului `abomonation` din cache.

Aceasta este o limită de reproducere a artefactului istoric. Nu este o dovadă că protocolul Pung este greșit sau că oferă automat garanțiile lui într-o aplicație nouă.

## Proveniență verificată

Checkoutul de lucru este `D:/gh-stage-261205/pung-research`, izolat de `D:/Forum`, de profilurile Ghost și de telefoane. Au fost verificate următoarele revizii:

| Componentă | Revizie |
|---|---|
| Pung | `18135a65a2ece093413bed48cc0e5454681f69c0` |
| XPIR | `8df2031275bbf854097ec2f76c218d58e9fd5206` |
| Cap’n Proto | `df67f26862c011c6efb31a28fb0d2a2ca1b94ac8` |

Mediul este WSL2 `ghost-runner`, x86_64, cu Docker 29.8.1, Cargo/Rust modern 1.98.1/1.98.1 și CMake 3.28.3. Nu au fost folosite chei, baze, profile, APK-uri sau date Ghost.

## Comenzi și rezultate

Clonarea și submodulele au trecut, iar cele trei revizii de mai sus corespund exact. Comanda modernă:

```text
cargo build --release
```

se oprește în `capnp 0.7.5` cu:

```text
error[E0502]: cannot borrow `*reff` as immutable because it is also borrowed as mutable
capnp-0.7.5/src/private/layout.rs:643
```

După instalarea toolchain-ului cerut:

```text
rustup toolchain install nightly-2019-02-01 --component rustc,cargo,rust-std
```

Cargo-ul vechi nu poate rula offline cu dependențele disponibile. Varianta înghețată produce:

```text
failed to load source for a dependency on `abomonation`
Unable to update registry https://github.com/rust-lang/crates.io-index
```

Nu s-au modificat sursele Pung ca să ocolească eroarea și nu s-a folosit niciun fallback GET.

## Ce trebuie făcut pentru o probă completă

1. Se construiește un container reproductibil cu toolchain-ul 2019, snapshot-ul crates.io și Boost/GMP/MPFR fixate. Containerul trebuie să ruleze doar pe loopback și să primească date sintetice.
2. Se rulează benchmarkurile originale `cargo bench -- --test --nocapture bench_pir` pentru plicuri de 288 B și 1 KiB și colecțiile definite de lucrare.
3. Se rulează serverul și doi clienți cu arborele `Tree`, `-t t`, fără optimizarea Hybrid4. Se verifică octeții recuperați, rundele, retry-urile și oprirea fără mesaj util.
4. Se adaugă un caz explicit de participant inactiv cu dummy send. Demo-ul original trimite mesaj util în fiecare rundă și nu probează singur forma necesară pentru o cohortă cu utilizatori inactivi.
5. Se măsoară separat query, answer, decode, setup server, CPU, RAM și traficul. Rezultatele se păstrează împreună cu reviziile și configurația.

## Limita de interpretare

PIR este doar mecanismul de citire privată. Un benchmark PIR nu demonstrează Pung. Pentru garanția Pung trebuie aceeași schemă de runde pentru cohortă, plicuri de dimensiune fixă, depuneri și citiri indistinguibile, gestionarea participanților fără mesaje, retry-uri și absențe, precum și lipsa oricărui GET exact ca fallback. Serverul poate refuza sau întârzia răspunsul. Un endpoint compromis, o cohortă mică sau traficul lateral separat pot reduce protecția.

## Probă PIR modernă, separată de Pung

Pentru a obține o măsurătoare executabilă fără a modifica Ghost, a fost construit SealPIR-ul oficial la commitul `cf55f10be7bffba4e78d5ba32764284ac828d6cd`, cu Microsoft SEAL 4.0.0 la commitul `a0fc0b732f44fa5242593ab488c8b2b3076a5f76`. Checkouturile și buildurile sunt în filesystemul WSL al distro-ului `ghost-runner`, sub `/mnt/d/gh-stage-261205/pung-research` (calea Windows corespunzătoare pentru artefactul livrat rămâne `D:/gh-stage-261205/pung-research`); nu au fost montate surse, credențiale sau profile Ghost.

Configurația probei: BFV, `N=4096`, `logt=20`, `d=2`, symmetric query, batching și recursive modulus switching activate, elemente sintetice deterministe de 1.024 B. Pentru fiecare cardinalitate au fost cerute două poziții distincte (`rows/3` și `rows-7`); rezultatul este comparat byte-cu-byte cu rândul original. `query_bytes` și `reply_bytes` sunt dimensiunile returnate de serializatoarele SealPIR, deci traficul măsurat este query + reply, fără transport/TLS/metadata.

| Rânduri | Indici testați | Egalitate plaintext | Query | Reply | Timp query / deserializare / server / decode | Total pipeline |
|---:|---|---|---:|---:|---:|---:|
| 2.048 | 682, 2.041 | 2/2 `true` | 131.460 B | 262.596 B | 1.204/440/46.357/780 µs; 927/310/48.718/631 µs | 48.781 / 50.586 µs |
| 8.192 | 2.730, 8.185 | 2/2 `true` | 131.460 B | 262.596 B | 1.105/293/123.404/582 µs; 990/293/131.206/626 µs | 125.384 / 133.115 µs |

Comenzile principale au fost:

```text
cmake -S SealPIR -B sealpir-build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=seal-prefix -DSEAL_DIR=seal-prefix
cmake --build sealpir-build --parallel 4
ctest --test-dir sealpir-build --output-on-failure
SealPIR/bin/pung_benchmark
```

Rezultat de build/test: `6/6` teste SealPIR trecute; benchmarkul a ieșit cu cod `0`, iar toate cele patru selecții au fost `equal=true`. Benchmarkul este un primitiv PIR (citire privată), nu o implementare Pung: nu verifică runde de cohortă, plicuri fixe, dummy traffic, participanți inactivi, retry/absențe, unlinkability end-to-end sau politica de a nu avea fallback GET. În consecință, cifrele nu susțin încă nicio afirmație de confidențialitate Pung și nu justifică integrarea în Ghost.

Concluzia actualizată pentru Ghost este: **artefactul Pung istoric rămâne nereprodus, dar există acum o bază PIR modernă executabilă și măsurată**. Următoarea decizie tehnică necesită fie containerizarea completă a buildului istoric, fie un design Pung nou, revizuit criptografic, cu benchmark pe telefon și protocol complet înainte de orice promisiune comercială sau integrare în Ghost.

## Prototip sintetic fixed-round peste SealPIR

Ca probă de protocol, în același workspace WSL izolat a fost adăugat `fixed_round_prototype.cpp`. Nu este cod Ghost și nu pretinde să reproducă implementarea Pung originală.

Parametrii fixați sunt: patru clienți sintetici (`A..D`), două runde, toate cele 12 direcții posibile, un slot per direcție și rundă, deci 24 de etichete publice în catalog și 24 de rânduri de câte 1.024 B. Fiecare client face exact șase citiri SealPIR (trei expeditori × două runde), indiferent dacă există mesaj. Toate rândurile sunt depuse, inclusiv dummy envelopes. Eticheta este HMAC-SHA256 derivată din secretul perechii și din `round|direction|slot`; envelopele sunt AES-256-GCM prin OpenSSL 3.0.13, cu eticheta ca AAD. Nu există fallback GET.

Scenariile executate separat, cu cod de ieșire `0`. Înaintea fiecărei rulări, ordinea label→row este permutată independent cu `RAND_bytes` din OpenSSL; ordinea de iterare sender/receiver nu mai este ordinea fizică a catalogului.

| Scenariu | Plaintext-uri deschise | Idle/dummy deschise | Citiri | Query | Reply | Setup / query / deserialize / server / decode | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| `pair-permutation` — A→B și C→D în runda 0, B→A și D→C în runda 1 | 4 | 20 | 24 | 3.155.040 B | 6.302.304 B | 665 / 22.447 / 7.241 / 73.608 / 13.419 µs | 117.380 µs |
| `one-idle` — un singur A→B, restul dummy | 1 | 23 | 24 | 3.155.040 B | 6.302.304 B | 680 / 22.613 / 8.172 / 76.287 / 16.660 µs | 124.412 µs |
| `pair-permutation-ac` — A→C și B→D în runda 0, C→A și D→B în runda 1 | 4 | 20 | 24 | 3.155.040 B | 6.302.304 B | 771 / 22.724 / 7.420 / 72.319 / 13.127 µs | 116.361 µs |

În toate cele trei cazuri, mesajele reale s-au deschis cu textul așteptat byte-cu-byte, iar dummy-urile nu au produs mesaj. Autentificarea GCM a respins modificarea unui octet (`tamper_rejected=true`). Executabilul propagă codul de retur al verificării. O comandă cu un scenariu necunoscut a fost respinsă cu codul `2`.

Comanda executată după build:

```text
/mnt/d/gh-stage-261205/pung-research/SealPIR/bin/fixed_round_prototype
/mnt/d/gh-stage-261205/pung-research/SealPIR/bin/fixed_round_prototype idle
/mnt/d/gh-stage-261205/pung-research/SealPIR/bin/fixed_round_prototype ac
```

Aceasta este doar o probă de shape observabil, integritate și cost pentru o schemă fixed-round. Catalogul public are 24 de etichete, iar fiecare client trebuie să păstreze mapa etichetă→slot; costul și sincronizarea catalogului nu sunt ascunse în cifrele de mai sus. Permutarea cu volum egal (`pair-permutation` vs `pair-permutation-ac`) verifică doar că aceeași cantitate de lucru și aceleași dimensiuni pot fi executate pentru două potriviri diferite; nu dovedește că un observator real nu poate corela etichete, timing sau stare laterală. În plus, benchmarkul folosește un singur proces de test pentru clienți și server, iar logurile debug upstream SealPIR sunt capturate și suprimate din ieșirea de măsurare; nu reprezintă un audit al unui server separat. Nu există dovadă de unlinkability împotriva unui server care corelează mai multe runde, nu există acoperire pentru outage/retry/cohortă dinamică și nu există demonstrație formală că toate fluxurile laterale sunt indistinguibile. În special, acest prototip nu trebuie prezentat ca „Pung implementat” sau ca garanție comercială pentru Ghost.
