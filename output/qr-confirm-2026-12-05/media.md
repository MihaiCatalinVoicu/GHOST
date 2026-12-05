# Probă foto și video pe Note20 și S23 Ultra

5 decembrie 2026. Expeditor SM-N986B, destinatar SM-S918B. Aceleași două profiluri de staging cu verificarea QR reciprocă din [proba de text](rezultate.md). Rezultatul offline este **0 din 2 atașamente primite**.

## Fișiere și integritate

Fișiere de laborator plasate exclusiv pe Note20. Fotografia este un JPEG ales aleator din mostrele proiectului, iar clipul este MP4-ul de calibrare. SHA-256 înaintea testului a coincis între laptop și fișierul de intrare de pe Note20.

| Fișier | Octeți sursă | SHA-256 sursă | Octeți după procesarea Ghost | SHA-256 citit din Ghost pe Note20 |
| --- | ---: | --- | ---: | --- |
| JPEG | 125865 | 52956be7c2d9e41481067e51cf61ce1084c940da253eb25501928c9ab8c43544 | 130476 | 5b24aeb330f9c785254f4a40e3694c3d8e7bd227ea427ba84594aac5d124b521 |
| MP4 | 6133 | 4a3c42459dd5a6d5bb36153ff4ad463d2647a3d3ae47f7b492192abf5d074647 | 32899 | 5de9840fd2e8f3c981a4f92712e5aafc76979b1192010f63f02487cf3e302819 |

Testul de integritate între telefoane cere aceeași lungime și același SHA-256 la citirea integrală a obiectului Ghost pe fiecare dispozitiv. Re-encodarea poate modifica ambele valori față de fișierul ales din galerie.

## Selecție din conversație

Pe ambele telefoane, modul avion era activ, Wi-Fi era pornit pentru Wi-Fi Aware, Android raporta absența rețelei implicite și lista de redirecționări ADB reverse era goală. În conversația de pe Note20 am apăsat butonul de atașare și am selectat pe rând fiecare fișier în selectorul Android. Ghost a revenit în conversație. Android a înregistrat pentru fiecare alegere oprirea activității Ghost la apariția selectorului și returnarea rezultatului la ora 19:12. Niciun obiect media nu a apărut în conversație pe vreun telefon. Observatorul de laborator nu a înregistrat o pregătire pentru niciuna dintre aceste selecții.

În sursa testată, MainActivity.onStop apelează ContentLock.lockContent. ConversationRoute golește starea și avansează generația ecranului. Callbackul selectorului acceptă URI-ul doar pentru generația în care l-a lansat. Ordinea evenimentelor de pe Note20 corespunde acestei pierderi a rezultatului.

## Control separat al motorului și al transportului

Pentru a izola transportul am folosit în aceeași conversație un APK diagnostic temporar. Pe Note20 un buton de laborator a predat motorului normal, pentru contactul verificat, copiile celor două fișiere de test din spațiul privat al aplicației. Nu a trecut prin selector în acest control. Nu am furnizat fișiere, fragmente, hashuri de referință sau conținut de test destinatarului prin USB. Nu am schimbat motorul media, criptografia sau transportul. APK-ul folosit pentru acest control avea SHA-256 a2d0667e1bebd11c4c9fd31ef52ec58f40cc2dc0777cef8541cd1b744d08d933, verificat pe ambele telefoane.

La 19:15:44 fotografia a ajuns în starea committed, iar la 19:15:52 clipul a ajuns în aceeași stare. La 19:16:05 Note20 deținea 16/16 fragmente pentru fiecare obiect în starea UPLOADING. Am citit integral fiecare obiect prin cititorul Ghost și am calculat valorile din tabel. La 19:17 am observat „Status: Connected” simultan pe ambele dispozitive în modul „Local only”. După redeschiderea conversației, la 19:17:30 și 19:17:38, S23 raporta zero obiecte media. În această probă nu a existat conținut pe S23 care să poată fi deschis, redat sau comparat.

MessagingRuntime.localPending selectează operațiile pentru inbox și pentru pachetele de chei ale contactului. MediaFeeder pune fragmentele într-un namespace media separat. MediaSteps păstrează și anunțul atașamentului în așteptare până la confirmarea încărcării fragmentelor. Livrarea media offline necesită un flux local pentru aceste fragmente și o confirmare locală autentică de primire care să permită finalizarea, cu reluare după întrerupere.

## Control prin releele de staging după restabilirea internetului

La 19:18–19:19 am restabilit rețelele salvate și reconectarea automată. Au urmat sincronizarea obișnuită și citiri de diagnostic ale stărilor locale. La 19:21 pe Note20 erau 34 de confirmări de depunere și 68 de livrări în așteptare. La 19:24 apăreau 102 confirmări de depunere pentru cele 34 de componente. Pe S23 numărul de componente criptate descărcate a crescut până la 34. Obiectele de pe Note20 au rămas în starea UPLOADING. Conversația de pe S23 avea zero obiecte media.

Am calculat independent SHA-256 pe fiecare telefon pentru fiecare fișier criptat din directorul privat de media Ghost. Ambele directoare aveau exact 34 de fișiere cu 34 de hashuri distincte. Compararea listelor sortate a găsit zero diferențe. SHA-256 al listei ordonate de hashuri, în hexazecimale minuscule ASCII cu LF după fiecare intrare, a fost identic pe ambele dispozitive: e47c5a4271e20ddc237724e8798aea016fa171f50abf8c95ec00aa004cd126cd. Acest rezultat dovedește integritatea componentelor criptate transferate online. Lipsa obiectelor deschise pe S23 împiedică verificarea fotografiei și clipului după decriptare la destinatar.

În versiunea testată, OutboxStore.recordReceipt promovează imediat o confirmare validată în starea verified doar pentru Consumer.DM. Încărcările media folosesc un namespace cu credențial de depunere, fără drept de verificare prin CHECK. CapabilityStore.forChecking cere un drept separat pentru o astfel de verificare, iar trimiterea descriptorului așteaptă MEDIA-READY. Această combinație explică starea observată cu toate cele 102 depuneri confirmate. Pentru corecție trebuie stabilită o regulă de confirmare media care respectă drepturile existente, urmată de o nouă probă de deschidere și comparare pe S23.

## Verificare în APK-ul obișnuit de laborator

Am reinstalat APK-ul inițial de laborator peste versiunea diagnostică, am verificat pe ambele telefoane SHA-256 fcbcde08c82c60e3bbb3c404e7fd73efccf7f3cea2621c5a675df8fc969a7941 și am redeschis conversațiile. Note20 afișa două comenzi „Open media”, iar S23 zero. Pe Note20, pentru clip, playerul s-a deschis și apăsarea „Play” a schimbat controlul în „Pause”. Proba confirmă răspunsul playerului, fără măsurarea cadrelor efectiv afișate. Pentru JPEG, vizualizatorul de pe Note20 a afișat „Media is unavailable or not fully downloaded” împreună cu „Close media”, deși cititorul Ghost reușise să citească integral cei 130476 de octeți. Cauza refuzului de afișare pentru această imagine rămâne de diagnosticat.

Am îndepărtat de pe Note20 copiile temporare ale mostrelor după verificarea hashurilor. Am păstrat profilurile, conversațiile și cele două obiecte create de Ghost. Am verificat pe fiecare telefon modul avion oprit, rețeaua implicită activă, rețeaua Wi-Fi salvată inițial și reconectarea automată activată.
