# ADR-82 — Evaluarea Pung pentru mesaje text asincrone

**Stare la 5 decembrie 2026.** Experiment propus pentru E3/E9, pornit ca pistă de lucru în paralel cu pilotul mesh. Nu există rezultat Pung măsurat pe Ghost sau decizie de activare publică.

## Ce ar primi Mihai și Ana

Ținta este ca serviciul să poată livra un mesaj fără să poată asocia depunerea lui Mihai cu citirea Anei, inclusiv când toate serverele își combină observațiile. În Pung, cei doi derivă dintr-un secret comun o etichetă pentru mesaj. Mihai depune criptograma sub acea etichetă. Ana execută o citire privată (PIR), astfel încât serverul să îi poată calcula răspunsul fără să afle ce element a cerut. Clienții participanți trimit și citesc după regulile rundei și atunci când nu au mesaje utile. Citirile private singure ar lăsa vizibile pornirile și opririle conversației. [Angel și Setty, OSDI 2016, §§2–4 și 7–8](https://files.usenix.org/s3fs-public/cdn/osdi16-angel.pdf)

Participarea la serviciu rămâne observabilă. Telefonul compromis, conținutul dezvăluit de destinatar și blocarea livrării de către server sunt limite distincte. Un grup mic cu prezență schimbătoare restrânge mulțimea interlocutorilor plauzibili. Un pachet media, un ACK, o notificare push ori un fallback trimis separat poate divulga tocmai legătura ascunsă de citirea privată.

## Integrarea de evaluat

Se începe cu text DM între contacte deja verificate, plicuri cu dimensiune fixă și date sintetice. Se documentează separat inițializarea secretelor, etichete și limite per rundă, retenție, duplicate, confirmări și revenire după absență. Laboratorul izolează traficul de celelalte căi Ghost. O citire GET obișnuită după PIR ar expune selecția. Nu se presupune că o replică onestă este necesară pentru confidențialitate în modelul Pung. Se verifică explicit ce ipoteze introduce biblioteca PIR aleasă.

Utilizatorii aleg modul înaintea conversației. Compromiterea silențioasă a două relee nu produce un semnal fiabil de activare. La indisponibilitate, mesajul rămâne în așteptare și interfața explică întârzierea. O trecere voluntară la alt mod cere o alegere informată. Mesh-ul local, apelurile live și browsingul au alte metadate și alte cerințe de latență.

## Experiment și decizia de continuare

| Pas | Experiment reproductibil | Rezultat cerut |
|---|---|---|
| 1 | Se fixează versiunea lucrării, implementarea PIR, parametrii de securitate, cheile, dimensiunea plicului și regulile pentru server ostil, clienți inactivi și runde pierdute. | Model și revizie criptografică înainte de folosirea cu date reale. |
| 2 | Se execută două scenarii cu aceiași clienți online și aceeași sarcină totală, cu perechi de interlocutori permutate. Se combină urmele tuturor operatorilor. Se introduce ca martor o citire directă observabilă. | Martorul trebuie detectat. Se raportează diferențele, eșantionul și incertitudinea. Rezultatul empiric singur nu demonstrează proprietatea criptografică. |
| 3 | Pe aceleași două telefoane se alternează Ghost de bază și prototipul, cu același semnal, același volum util și ecran stins. Se testează Wi-Fi, date mobile, Doze, lipsa unui client și recuperarea ulterioară. | Baterie suplimentară în puncte procentuale/24 h, MB/zi inclusiv în repaus, treziri/oră, livrare p50/p95, runde pierdute și timp de recuperare. |
| 4 | Serverul primește cohorte sintetice crescătoare, de exemplu 100, 1.000 și 10.000 participanți simultan, inclusiv participanți fără mesaje. | CPU-secunde/rundă, RAM maximă, intrare/ieșire, depășirea duratei rundei și cost lunar per utilizator activ la configurația și tarifele raportate. |
| 5 | Înaintea măsurării, proprietarul fixează bugetele acceptabile pe profil, preț și marjă. Se compară cu aceleași măsurători ale transportului actual și se publică local rezultatele negative. | Continuare numai dacă bugetele, ipotezele și review-ul permit beneficiul promis. Dacă verificarea sau costul eșuează, rămâne modul de cercetare. |

Trei telefoane sunt suficiente pentru compatibilitate și consum. Pentru întrebarea „în ce mulțime se ascunde Ana?” este necesară și cohorta simulată, iar caracterul reprezentativ al populației reale rămâne de evaluat.
