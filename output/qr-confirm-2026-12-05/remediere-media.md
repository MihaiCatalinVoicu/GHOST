# Ghost pe Note20 și S23 Ultra — foto și video

5 decembrie 2026. SM-N986B a trimis și SM-S918B a primit, cu aceleași profiluri de staging și contactul verificat reciproc. Am schimbat optic două granturi directe pentru inbox, pachetul de chei și media. Mostrele sintetice au fost plasate prin USB doar pe Note20. Selecția s-a făcut cu butonul normal de atașare din conversație.

## Modificări

- Selectorul Android păstrează o singură cerere în memorie cât fereastra este acoperită. Ghost curăță conținutul la ascunderea ferestrei. Blocarea sesiunii, părăsirea conversației și rezultatele vechi invalidează cererea.
- Serviciul izolat transmite lungimea și dimensiunile bitmapului și livrează octeți RGBA. Vizualizatorul decodează în afara firului interfeței, mapează canalele explicit și șterge bitmapul la închidere. Playerul folosește dimensiunea nativă de 262.128 octeți de text clar pe bloc, format din patru fragmente cu un singur tag.
- Releele emit confirmări validate de depunere. Clientul promovează acele confirmări numai pentru media cu drept local de depunere, repară confirmările deja persistate și păstrează cvorumul existent. Atașamentul primește descriptor după admiterea fragmentelor. Reasamblarea și verificarea rulează după consumarea descriptorului în aceeași trecere, dacă timpul de procesare permite.
- Mesh direct include fragmentul criptat numai pentru obiectul activ al contactului verificat și numai în grantul care autorizează media. Destinatarul confirmă după stocare, sub grantul și sesiunea autentificată. Acea confirmare finalizează fragmentul pentru atașament fără să producă o confirmare falsă de la un releu. Un rezultat întârziat de la releu eliberează operația fără să suprascrie un fragment deja finalizat.
- Grantul mesh limitează tranzitul și confirmările. În prima sesiune telefonul destinatar a folosit greșit expirarea grantului pentru atașamentul primit și l-a șters la începutul orei următoare. În varianta finală, pentru inboxul direct și media proprie, clientul aplică după admitere o limită locală de păstrare calculată în ore, cu temporizatorul autentificat al conversației aplicat de fluxul DM. Bundle, forwarding și gateway își păstrează termenul de transport. Am urmărit doar calea directă în probele media.

## Proba online prin releele de staging

Cu internet activ, fără sesiune mesh pornită după reinstalarea APK-ului, am trimis două fișiere noi din conversație. Ambele obiecte au ieșit de pe Note20 în starea UPLOADED și au ajuns pe S23 în starea VERIFIED. La 20:05, am citit integral conținutul pe S23 și am comparat SHA-256 cu Note20. În Ghost pe S23, fotografia s-a afișat, iar playerul a afișat primul cadru și a ajuns la final.

| Fișier după procesarea Ghost | Octeți | SHA-256 identic pe Note20 și S23 |
| --- | ---: | --- |
| JPEG | 6672 | 79c990d409cca7b2c2b006205e0a9234e659826fd2b6ced9e7f64a735efd48e9 |
| MP4 | 645680 | ed36af896a313f6a850634eeab5b78a1e5016bb7ffee165981a48a0f7ec32018 |

## Proba mesh fără internet

În prima probă, la 19:49, ambele Samsung au afișat „Connected” în „Local only”. Pe fiecare, Android arăta modul avion activ, Wi-Fi activ pentru Wi-Fi Aware și „Active default network: none”. Nu exista redirecționare ADB reverse. S23 a primit și a verificat ambele obiecte. Când APK-ul a inclus și corecțiile vizualizatorului, am afișat fotografia și am redat clipul până la final pe ambele telefoane în aceeași fereastră offline. Hashurile cititorului Ghost, după re-encodare și decriptare, au coincis.

| Fișier după procesarea Ghost | Octeți | SHA-256 identic pe Note20 și S23 |
| --- | ---: | --- |
| JPEG | 106297 | 1ac8dd78f59d0ff4e7493e952e9646f56e7d23a0790e9de978c0bdba7e977d3c |
| MP4 | 975478 | 07d0c732795bce8cef6d81669f537abe253726fc342f83d5a465bcef4be9de3e |


În proba finală, după corecția termenului, am ales două mostre noi la 20:08. Sesiunea a fost „Connected” pe ambele telefoane. Note20 a trimis 34 de componente de 64 KiB, iar S23 a înregistrat 34 de componente în transportul local. La 20:09:59 S23 avea ambele obiecte în starea VERIFIED și cititorul Ghost a returnat aceiași octeți ca pe Note20. Ambele telefoane au rămas în modul avion cu Wi-Fi Aware și fără rețea implicită. APK-ul de observare pentru această probă avea SHA-256 f808d8d2a310690e63a25885edff0460a220fb45088c85d8fd0c1e7ea75e6f2d.

| Fișier după procesarea Ghost | Octeți | SHA-256 identic pe Note20 și S23 |
| --- | ---: | --- |
| JPEG | 111392 | 9614b7e55aeff27e966ddc0a7ef95e6077fbf489c879594aefbc3fd28f1f0647 |
| MP4 | 644624 | 97efa7c34ffefd9e13e8503c71047d95b551c538fc29a3634279a8416d26e32d |

Am oprit și redeschis Ghost pe ambele dispozitive în aceeași fereastră offline. La 20:10–20:11, am recitit ambele fișiere integral și am obținut din nou valorile din tabel. Fotografia s-a afișat pe ambele ecrane, iar playerul a afișat primul cadru și a ajuns la final pe fiecare telefon. La verificarea imediat următoare, rețeaua implicită lipsea în continuare. Proba de păstrare a durat până după repornirea aplicației. Nu am așteptat expirarea efectivă a temporizatorului de șapte zile.

Protecția Android pentru capturi a mascat conținutul Ghost în imaginile înainte și după. Pentru afișare am verificat obiectul de accesibilitate al imaginii, rezultatul decodării și evenimentele reale de prim cadru și final de redare.

## Teste și integrare

61 de teste țintite au trecut, zero eșuate și zero omise. Sunt incluse 23 de teste din motorul de mesagerie, 20 din sync, 13 din media și 5 din aplicație. Testele JVM din aplicație au rulat cu JDK 21, Robolectric API 35 și un set de surse de test limitat la suitele vizate. Compilarea suitei întregi a aplicației are erori din alte teste în checkoutul de lucru.

Sursa integrată este în D:/Forum. Ramura de evidență publică raportul și diferența față de fișierele existente înaintea remedierii, inclusiv fișierele mesh de laborator care erau deja în checkout și încă neversionate. Aplicarea inversă a patchului a fost verificată pe sursa integrată. Probele acoperă cele două Samsung din laborator.

Am reinstalat APK-ul obișnuit de laborator cu SHA-256 d97d9d6817fb7511d1f69bacf416de72deec86cf10c6ec6ddaaf55a6ae793219 pe ambele Samsung și am verificat fișierul instalat. Am restabilit rețelele salvate și reconectarea automată. Am eliminat din Downloads doar cele șase copii ale mostrelor după verificarea hashurilor. Profilurile și atașamentele create de aplicație au rămas pe telefoane.

[Patch-ul remedierilor](remediere-media.patch)
