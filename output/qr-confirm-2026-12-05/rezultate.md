# Confirmarea introducerii QR pe două telefoane de laborator

Pe 5 decembrie 2026, S23 Ultra a scanat cu camera Ghost invitația redusă afișată de Note20 Ultra. Cele 253 de caractere citite au coincis integral cu invitația afișată. S23 a trimis cererea prin staging, iar Note20 a primit-o și a acceptat-o din aplicație. Pe S23 exista apoi un contact și o introducere în starea `confirmed`, fără operație de trimitere a confirmării. Pe Note20 introducerea era încă `accepting`.

Actualizarea instalată peste același profil S23 a pus în coadă confirmarea deja salvată. Note20 a primit al doilea plic și a trecut în starea `accepted`. Lista Conversations de pe fiecare Samsung afișa contactul. Acest schimb a folosit internetul și releele de staging.

Corecția se aplică în trecerile deja programate ale actorului DM. Recuperează plicul salvat după o repornire, păstrează identificatorul operației și verifică starea outbox-ului. Finalizarea pe baza unui rezultat de replicare cere operația și namespace-ul confirmării. Eșecurile nu finalizează schimbul. Numărul mare de rezultate terminale nerevendicate și politica de retry după eșec definitiv rămân de calificat pentru producție.

Au trecut 48 de teste din 12 suite pentru introduceri, cu biblioteca criptografică nativă de gazdă. Zero teste omise sau eșuate. APK-ul obișnuit de laborator cu remedierea a fost verificat prin SHA-256 pe ambele dispozitive: `FCBCDE08C82C60E3BBB3C404E7FD73EFCCF7F3CEA2621C5A675DF8FC969A7941`. Buildul este limitat la laborator. Cele două profiluri existente au rămas pe dispozitive.

Sursa integrată se află în checkoutul de lucru D:/Forum. Deoarece implementarea inițială ADR-68/69 include fișiere încă neversionate în acel checkout, branch-ul de probe păstrează numai diferența față de fișierele existente înaintea remedierii. Aplicarea inversă a patch-ului a fost verificată pe sursa integrată.

[Diferența de cod și teste](confirmare-introducere.patch)

## Mesaj offline primit în conversație

După activarea primei sesiuni criptate, un mesaj de pregătire trimis online de S23 a apărut pe Note20. Fiecare telefon a scanat optic codul de siguranță afișat de celălalt și a confirmat „Verification succeeded”. Din „Nearby & local calls” am selectat contactul verificat, modul „Local only” și am schimbat prin cameră codurile pentru asocierea dispozitivelor și permisiunile reciproce de comunicare.

Am activat modul avion pe ambele Samsung, am păstrat Wi-Fi pentru Wi-Fi Aware și am oprit temporar reconectarea la rețeaua Wi-Fi salvată. Android arăta pe fiecare „Active default network: none”. Nu exista nicio redirecționare ADB reverse. Cablurile USB au servit pentru comenzi de interfață și observare. Același APK de laborator cu remedierea rula pe ambele dispozitive.

Am introdus exclusiv în câmpul de compunere de pe Note20 textul de test `GhostLab-offline-185619` și am apăsat „Send”. Textul a apărut local în starea „queued”. Prima legătură mesh revenise în starea „Off”. După repornirea sesiunii locale din aplicație pe cele două dispozitive, ambele au afișat „Status: Connected”. La prima verificare, lista de mesaje a S23 nu afișa încă textul. După trecerea Ghost în fundal și revenirea în aplicație pe S23, textul exact apărea o singură dată ca mesaj în conversație. Am verificat încă o dată același mesaj și lipsa rețelei implicite pe ambele telefoane înainte să refac accesul la internet.

Pe aceste instalări, prima apăsare a butonului de pornire nu a afișat solicitarea Android pentru permisiunile necesare. Am acordat manual în setările Android acces la dispozitivele din apropiere și la locație în timpul utilizării. Nu a fost necesară permisiunea microfonului. În `MeshAppRoute`, cererea folosește un context localizat care nu este activitatea. Fluxul cere și permisiunea pentru locație precisă fără perechea aproximativă recomandată de Android. Afișarea automată a dialogului, stabilitatea sesiunii în repaus și actualizarea conversației în timp real rămân de remediat sau de verificat separat. Proba de față confirmă livrarea directă, în două telefoane de laborator care au fost introduse și verificate înainte de izolare.

Am restabilit rețelele salvate inițial, reconectarea automată și orientarea automată pe ambele telefoane. Nu au fost folosite date de client sau XMR mainnet.
