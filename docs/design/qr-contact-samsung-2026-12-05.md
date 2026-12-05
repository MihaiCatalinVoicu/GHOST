# Scanare QR și mesagerie pe cele două Samsung de laborator

5 decembrie 2026. Pe Galaxy Note20 Ultra (SM-N986B) și Galaxy S23 Ultra (SM-S918B) am instalat aceeași variantă de laborator, prin actualizare cu păstrarea profilurilor. Pe fiecare telefon, SHA-256 al APK-ului instalat corespunde fișierului construit din sursele de lucru.

`org.ghost.app.meshuipilot` · SHA-256 `a423551d9913bcfa2718198b20ffbaf04b2901857e60b9a1687f032d08e3b027`

## Ce am observat pe telefoane

| Probă | Rezultat |
| --- | --- |
| Permisiune la prima scanare | Android a cerut permisiunea la apăsarea „Scan QR code”. Refuzul a lăsat câmpul pentru lipire disponibil. Acordarea din dialogul Android a deschis camera. |
| Citire optică în Ghost | Note20 a citit cu camera din spate QR-ul afișat pe S23 Ultra. Câmpul din „Add a contact” a conținut exact cele 253 de caractere din vectorul public `ghost/protocol/test-vectors/intro_ticket.txt`. Camera s-a închis după decodare. Vectorul nu a fost trimis drept cerere de contact. |
| Trecere în fundal | Camera a dispărut din lista clienților activi Android pe ambele modele. La revenirea pe Note20 câmpul anterior era gol. La o a doua introducere, alegerea „On the phone of the person, in front of me” a revenit la „I do not know”. |
| Generarea invitației proprii | „Create reduced ticket” a afișat mesajul de indisponibilitate. Ambele profiluri Genesis și-au finalizat verificarea cuvintelor. Marcajele temporare de laborator au localizat oprirea înaintea emiterii tichetului într-un context DM neactivat. |
| Contacte verificate reciproc și mesaj offline | Proba s-a oprit înainte de schimbul invitațiilor. Nu s-au format contactele și nu s-a încercat trimiterea unui mesaj offline din conversație. |

## De ce nu a putut începe conversația

Pe ambele profiluri, numărătorile locale au arătat 0 rânduri în `dm_self`, 0 în `ent_token`, 0 în `ent_purchase`, 3 în `relay_key_registration` și 0 în `relay_register_capability`. Pe S23 Ultra am observat explicit `OwnBundleActivation` întorcând `SYNC_PENDING` la verificarea listărilor. Numărul înregistrărilor locale nu dovedește răspunsul releelor. Diagnosticul a folosit un APK separat, cu marcaje de ramură și numărători agregate. APK-ul final instalat pe ambele telefoane nu include această instrumentare.

Activarea necesită finalizarea listărilor pentru pachetul propriu de chei de la fiecare releu selectat. Codul de entitlement folosește un token eligibil pentru a obține capabilitatea cerută. Crearea identității Genesis nu finanțează acest pas. Pentru reluare, cele două identități au nevoie de drepturi emise pe staging, de releele înscrise în director și de o sesiune online care ajunge la capătul listărilor. Disponibilitatea serviciilor după activarea accesului rămâne de verificat.

După activare, emitem invitația în Ghost, scanăm și acceptăm cererea, verificăm numărul de siguranță și schimbăm autorizările mesh necesare. Apoi izolăm ambele telefoane de internet cu radioul local disponibil și verificăm același text în conversația destinatarului.

## Verificarea modificărilor

- Construirea APK-ului de laborator și cele trei teste JVM dedicate scannerului au trecut. Pentru rularea lor am izolat sursa `QrScannerTest` în Gradle. Compilarea întregii colecții de teste UI este blocată de utilizări preexistente ale `launch(CoroutineStart.UNDISPATCHED)` în alte teste.
- Capturile din emulator arată poziția acțiunii de scanare înainte și după modificare. Randarea folosește date sintetice și, pentru imaginea de după, un callback de cameră inert. Confirmarea optică și permisiunea provin din proba fizică descrisă mai sus.
- Modificările sunt aplicate în sursele active din `D:/Forum`. Fișierele aveau și modificări locale anterioare. Patch-ul păstrează diferența față de conținutul local de la începutul intervenției. Ramura de evidență nu este un checkout autonom al întregii aplicații de laborator.

[Patch-ul surselor](../../output/qr-contact-2026-12-05/camera-contact.patch) · [Înainte](../../output/qr-contact-2026-12-05/contact-add-baseline.png) · [După](../../output/qr-contact-2026-12-05/contact-add-after.png)
