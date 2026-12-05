# Ce mai are de făcut Ghost până la pilot și producție

**Revizie din 5 decembrie 2026.** Recomandarea este să ducem livrarea offline de text până la o probă autonomă de echipă și să evaluăm Pung în paralel, cât timp decizia asupra prețului și a promisiunii de confidențialitate este încă deschisă. Dacă oferta plătită promite protecția grafului chiar când operatorii colaborează, lansarea acelei oferte depinde și de admiterea Pung sau a unei soluții cu dovezi echivalente.

Acest document actualizează ordinea practică din [Master Plan](../GHOST_Master_Plan_v2.1_OPTIMIZAT.md) și [roadmapul de producție](../GHOST_Roadmap_v2.2.md). Pachetele B/H/M/C și cele 68 de felii E0–E10 din planul de implementare din 22 noiembrie își păstrează criteriile. Stadiul produsului rămâne developer preview. Dovezile din [STATUS](../STATUS.md) și din [ledgerul B0](../B0_LEDGER_v2.2.md) se aplică versiunilor identificate acolo.

## Punctul de plecare

| Întrebare | Ce știm la această revizie |
|---|---|
| Ajunge un mesaj fără internet? | Două Samsung au schimbat mesaje în ambele sensuri. Cu trei Samsung și Wi‑Fi Aware, B a preluat criptograma, a păstrat-o după un reboot complet și a livrat-o o singură dată în rularea observată. C nu se putea conecta direct la A. B a verificat confirmarea semnată de C. [Raportul cu cele două probe de persistență](https://github.com/MihaiCatalinVoicu/GHOST/blob/72a146e4/docs/design/mesh-trei-telefoane-2026-12-05.md) |
| Poate repeta o echipă proba, singură? | Proba folosește un APK Gate, profiluri sintetice și pregătire prin USB. Onboardingul din UI, reluarea fără instrumentare și distanța radio în teren au nevoie de probe proprii. |
| Se poate îngheța candidatul de pilot? | Pachetul de laborator include patch-uri. Au trecut 34/34 teste mesh-store. Jurnalul local `D:\ghmesh-251205-grant-coexist-final-tests.log` consemnează 10 eșecuri din 408 teste storage, inclusiv migrare, reziduuri, triggere și rekey. Cauzele și impactul asupra candidatului trebuie stabilite pe arborele integrat. |
| Ce putem promite despre metadate? | E2EE, transportul Tor, replicarea pe relee și livrarea mesh au proprietăți diferite. Lipsește o demonstrație Ghost că operatorii care colaborează nu pot corela depunerea cu ridicarea. Pung intră acum în evaluare. |
| Ce susține prețul de 99 USD? | Avem un scenariu offline demonstrabil. Prețul, licențierea per echipă sau per persoană, costul Pung și disponibilitatea echipelor de a cumpăra sunt ipoteze deschise. |

## Succesiunea de execuție

| Ordine și dependență | Lucru concret | Când putem trece mai departe |
|---|---|---|
| 1 · E0/E1, B0/B1 | Responsabilul de integrare reconciliază patch-urile de laborator cu schema și codul candidatului. Inventariază cele 10 eșecuri, compară cu baza anterioară și explică fiecare remediere. | Checkout reproductibil, versiuni de migrare atribuite, instalare curată și upgrade cu date vechi, suita storage trecută și mesaj vechi lizibil după migrare. |
| 2 · E8, M0–M3, după 1 | Leagă verificarea QR, acceptul, permisiunile per operație și stările de livrare în aplicația folosită de echipă. Verifică expirat/revocat, destinație greșită, lipsă Aware, coadă plină și pierderea confirmării. | Două telefoane se verifică și schimbă text în ambele sensuri din UI, fără internet sau pregătirea contactelor prin USB. La retragerea permisiunii, următoarea sesiune e refuzată. |
| 3 · E8, M3/M6, după 2 | În fereastra rezervată pentru S26 se face verificarea prin UI pe trei Samsung. A și C se izolează succesiv, B repornește complet, apoi C revine. Se repetă cu ACK pierdut, încercare duplicată și reconectarea lui A. | Hash obiect, boot ID schimbat, conținutul corect în C o singură dată, dovadă de livrare validă și eliminare corespunzătoare pe B. Se consemnează ce vede A. Distanța fizică cu toate radiourile pornite are probă distinctă. |
| 4 · E3/E9, în paralel cu 1–3 | Se definește exact ce învață unu, doi sau trei operatori. Se construiește separat prototipul Pung text, cu scenarii sintetice și praguri convenite înainte de benchmark. | Raport comparabil pe telefon și server, urme cu observatorii reuniți, limitări și decizie scrisă de continuare/oprire. Rezultatul condiționează includerea în oferta care promite această proprietate. |
| 5 · E1–E5/E8, înaintea pilotului cu persoane externe | Îngheață funcțiile active și modelele acceptate. Verifică DM/restore/expiry, blocarea aplicației, permisiunile, lipsa ieșirilor neașteptate în rețea, update-ul semnat și limitele afișate. Fă review independent pe suprafața oferită și remediază constatările blocante. | APK identificabil, listă de funcții active, limite în UI, rezultate negative și instrucțiuni de recuperare. Mai întâi repetiție internă, apoi autorizarea etapei externe conform B4/B5. |
| 6 · E10, B5/B6 | Echipele care întâlnesc problema offline instalează, verifică și livrează fără ajutorul dezvoltatorului. Oferă o unitate de preț explicită și consemnează dacă ar cumpăra produsul. | Rezultate de utilizare și cerere documentate separat. Se pot elimina funcții din ofertă sau ajusta prețul înainte de extindere. |
| 7 · E5/E6/E10, B3/B4/B7 | Închide auditul și retestul pe candidatul final, operațiunile releelor independente, distribuția, reproducibilitatea, reacția la incident și condițiile legale/comerciale pentru fluxurile efectiv activate. | Decizie de lansare pe hash-ul exact, semnare, rollout gradual și mecanism de retragere verificat. Pentru fiecare modul suplimentar se aplică propria admitere. |

## Restul master planului, pe domenii

| Domeniu | Ce există deja în evidențe | Ce rămâne de închis |
|---|---|---|
| E0/E1 · Baza | Ledger, model de amenințări, probe native/JVM și probe fizice punctuale. | Reconciliere pe un singur candidat, testele storage, matrice OEM/API/ABI, restore/rollback și inventarul incidentelor sau porților deschise. |
| E2 · Protecția telefonului | Lock strict, reguli locale Security Center și probe fizice pe un subset de dispozitive. | Pe candidat, lock în fiecare punct critic, fundal și prima deblocare după boot, verificarea reziduurilor în WAL, cache, clipboard și notificări. |
| E3 · Identitate și transport online | Separare DEPOSIT/READ, ticket de introducere și probe locale de migrare. | Închiderea rotației cardurilor, migrare mixtă, cover, temporizare, fan-out media și restore. Verificarea cvorumului în avarie și independenței reale a operatorilor. |
| E4 · Forum și profiluri | Topicuri, vizualizare Forum/Chat și probe locale pentru distribuția de profil și avatar. | Guvernanță, join confirmat de sponsor, Remove/partiție, abuz și raportare locală. Se decide ce intră în SKU-ul pilot și se verifică parcursurile active. |
| E5 · APK și distribuție | Există muncă R8/JNI și porți de distribuție. | H0–H2 pe APK-ul exact, compatibilitate JNI, strip/mapping controlat, SBOM, reproductibilitate, semnare, upgrade și recuperare. Decompilarea rămâne posibilă. Beneficiul verificabil este creșterea costului analizei și lipsa secretelor de serviciu din APK. |
| E6 · XMR | Există issuer, mecanism de credit și probe locale pentru cereri de plată. | Separarea temporală a plății de mesaj, verificări regtest/stagenet, decizii distincte pentru acces, transfer și referral. Wallet integrat, reorg și restore cer propriile probe. |
| E7 · Raportări și operare | ADR-76–79 descriu raportarea voluntară și agregatele. | Cerere explicită, preview, scrubbing, retenție, acces pe roluri și absența identificatorilor în dashboard. Metricile opționale cer justificare separată. |
| E8 · Mesh, note vocale, apel | Text direct și retransmisie pe trei dispozitive în laborator. Există design și muncă distinctă pentru audio. | D5 INVENTORY rămâne sub decizie. Gateway, zero egress în OFF, Doze, cote și recuperare au probe proprii. Pentru M4 se verifică înregistrare locală, criptare, expirare și redare. Pentru C0/M5, autentificare E2EE, media exclusiv locală, refuzul peerului neverificat, pierderea legăturii și închiderea microfonului. Admitere pe modul la M7. |
| E9 · Cercetare | Există planuri pentru AI local și alte extensii. | Pung primește prima comparație relevantă pentru protecția grafului. AI, browsing, OS, mixnet web și apeluri de grup se redeschid când au o proprietate distinctă, măsurabilă și cerere demonstrată. |
| E10 · Lansare | Există planul etapizat, gates și istoric de build. | Audit independent, remediere și retest, alpha, beta, operatori și costuri reale, gestionarea incidentelor, decizie publică privind limitele fiecărui mod. |

## Telefoanele de laborator

| Disponibilitate | Probe planificate |
|---|---|
| SM-N986B + SM-S918B, disponibile regulat | Wi‑Fi Aware direct, onboarding, acord/refuz, reconectare, duplicate și consum. Pentru bateria în utilizare reală se deconectează alimentarea. |
| Xiaomi M2003J15SC, disponibil regulat | Compatibilitate Android 11, fallback vizibil când Aware lipsește, permisiuni, DM online, Doze și revenire după lock. Se inventariază separat Aware și Direct. Prezența unui feature Android nu dovedește existența unui adaptor Ghost funcțional. |
| SM-S948B (S26 personal), numai la cerere | Se grupează într-o sesiune probele care cer simultan trei dispozitive Aware. Se folosesc identități de test și se restabilesc setările de rețea. Planul nu presupune conectarea permanentă la laptop. |

## Decizii de consultat

- [ADR-80 · Custodie mesh offline](../adr/ADR-80-mesh-offline-custodie.md)
- [ADR-81 · Relee independente și corelare](../adr/ADR-81-relee-independente-si-corelare.md)
- [ADR-82 · Experimentul Pung](../adr/ADR-82-pung-mesagerie-asincrona.md)
- [ADR-83 · Produs, preț și plăți](../adr/ADR-83-pilot-produs-si-plati.md)
- [ADR-84 · Browsing, OS și limitele produsului](../adr/ADR-84-limita-produs-browsing-si-os.md)
