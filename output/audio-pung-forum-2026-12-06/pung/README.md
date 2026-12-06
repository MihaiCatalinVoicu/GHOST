# Proba Pung/PIR pentru mesaje sintetice Ghost

[Raport](rezultat.md) · [Rezultate la rerulare](verification.txt)

Sursele experimentului sunt `benchmark.cpp` și `fixed_round_prototype.cpp`. Au fost compilate cu SealPIR `cf55f10be7bffba4e78d5ba32764284ac828d6cd`, Microsoft SEAL `a0fc0b732f44fa5242593ab488c8b2b3076a5f76` și OpenSSL 3.0.13. Pentru reproducere, cele două surse se adaugă în `SealPIR/src/`, iar `CMakeLists.patch` se aplică peste acel commit SealPIR. Binarele folosesc numai mesaje sintetice și rulează local. Nu conțin date Ghost.

Comenzile pentru verificarea celor trei scenarii sunt `fixed_round_prototype`, `fixed_round_prototype idle` și `fixed_round_prototype ac`.
