# Confirmarea introducerii QR pe două telefoane de laborator

Pe 5 decembrie 2026, S23 Ultra a scanat cu camera Ghost invitația redusă afișată de Note20 Ultra. Cele 253 de caractere citite au coincis integral cu invitația afișată. S23 a trimis cererea prin staging, iar Note20 a primit-o și a acceptat-o din aplicație. Pe S23 exista apoi un contact și o introducere în starea `confirmed`, fără operație de trimitere a confirmării. Pe Note20 introducerea era încă `accepting`.

Actualizarea instalată peste același profil S23 a pus în coadă confirmarea deja salvată. Note20 a primit al doilea plic și a trecut în starea `accepted`. Lista Conversations de pe fiecare Samsung afișa contactul. Acest schimb a folosit internetul și releele de staging.

Corecția se aplică în trecerile deja programate ale actorului DM. Recuperează plicul salvat după o repornire, păstrează identificatorul operației și verifică starea outbox-ului. Finalizarea pe baza unui rezultat de replicare cere operația și namespace-ul confirmării. Eșecurile nu finalizează schimbul. Numărul mare de rezultate terminale nerevendicate și politica de retry după eșec definitiv rămân de calificat pentru producție.

Au trecut 48 de teste din 12 suite pentru introduceri, cu biblioteca criptografică nativă de gazdă. Zero teste omise sau eșuate. APK-ul obișnuit de laborator cu remedierea a fost verificat prin SHA-256 pe ambele dispozitive: `FCBCDE08C82C60E3BBB3C404E7FD73EFCCF7F3CEA2621C5A675DF8FC969A7941`. Buildul este limitat la laborator. Cele două profiluri existente au rămas pe dispozitive. În acest checkpoint testul de mesagerie offline este încă deschis.

Sursa integrată se află în checkoutul de lucru D:/Forum. Deoarece implementarea inițială ADR-68/69 include fișiere încă neversionate în acel checkout, branch-ul de probe păstrează numai diferența față de fișierele existente înaintea remedierii. Aplicarea inversă a patch-ului a fost verificată pe sursa integrată.

[Diferența de cod și teste](confirmare-introducere.patch)
