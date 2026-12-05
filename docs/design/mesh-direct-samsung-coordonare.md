# Mesh direct pe două Samsunguri

## Lucru în curs la 5 decembrie 2026

Această sesiune preia repararea și testul fizic al conexiunii Wi-Fi Aware directe. Checkoutul comun `D:\Forum` conține deja implementare în curs. Codul și buildul pentru test se pregătesc într-un worktree separat la `D:\ghmesh-251205`. Rezultatele și coordonarea se consemnează aici.

- Fișierul de transport preluat este `ghost/android/transport-local/src/main/kotlin/org/ghost/transport/local/WifiAwareAdapter.kt`. Modificările adiacente se vor enumera aici înainte de integrare.
- Inițializarea mesageriei de laborator și compilarea identității se verifică în același worktree. Fișierele comune din aceste module rămân sub coordonarea sesiunii care le implementează.
- Cele două Samsunguri conectate prin USB sunt folosite pentru această probă. Orice sesiune care instalează APK-uri sau schimbă rețeaua pe ele trebuie să se coordoneze înainte de a face asta concomitent.
- Proba cerută este o conversație în ambele sensuri între două contacte verificate, cu Wi-Fi pornit și fără o rută către internet. Telefonul al treilea intră după această probă.

Rezultatul de referință arată descoperire radio pe ambele dispozitive și o eroare Android la deschiderea conexiunii. [Raportul probei inițiale](../../output/mesh-direct-two-samsung-2026-12-05.txt)

## Progres în worktree-ul de test

Branch `codex/mesh-direct-samsung`, bază `a658f92d`, cu un snapshot separat al surselor necomise din `ghost/`. Copiile fișierelor preluate înainte de editare sunt la `D:\ghmesh-251205-baseline`. Pentru integrare se preia doar diferența față de aceste copii, după compararea cu sursa comună.

- Transportul folosește un singur rol Android per telefon, aliniat cu rolul din sesiunea locală. Publicatorul declară portul TCP și abonatul deschide calea Wi-Fi Aware. Identificatorul de discovery și parola legăturii sunt derivate sincron înainte de ștergerea valorii temporare primite de la controller.
- Codul funcțional editat în worktree este în `WifiAwareAdapter.kt` și `LocalMeshService.kt`. Proba bidirecțională este în `GateInstrumentation.kt`. Testul țintit verifică rolurile și eliberarea resurselor din adaptor.
- Compilarea copiei a necesitat corecții locale în `MeshHelloWire.kt`, `MeshLinkSession.kt`, `MeshStore.kt`, `AndroidKeystoreWrapper.kt`, `RekeyCoordinator.kt`, `RekeyOperationRunner.kt`, `MainActivity.kt`, `AppNav.kt`, `StrictLockGate.kt` și `WipeController.kt`. `AppDatabase.kt` refuză rekey în acest APK temporar, deoarece snapshotul nu include `RekeyDatabaseKeySelector`. Aceste fișiere sunt în lucru în proiectul comun și nu se integrează odată cu transportul.
- `:app:assembleGate` și `:transport-local:testDebugUnitTest --tests "*WifiAwareAdapterSourceTest"` au trecut în copia de test. Suita completă `transport-local` a semnalat separat `HandshakeAdmissionTest` și `LocalEndpointTest`. Convorbirea offline pe dispozitive este încă în lucru.

## Testele pe dispozitive

- APK-ul separat folosește ID-ul `org.ghost.app.meshgate`, cu bibliotecă nativă ARM64 construită din snapshot. Instalările curente GHOST și `org.ghost.app.gate` păstrează ID-urile și datele proprii.
- Pe ambele Samsunguri, Android a refuzat operația de sincronizare a directorului de secrete cu `EISDIR`. În worktree, sincronizarea a fost mutată pe un descriptor de director deschis prin `android.system.Os`, păstrând `fsync` și propagarea erorilor. După schimbare, ambele identități de test s-au creat. Testele JVM din modulul `identity` se opresc la compilarea testelor de rekey aflate în lucru.
- Activarea DM a rămas în `SYNC_PENDING` pe ambele după încălzirea sesiunii online de laborator. Adăugarea reciprocă a contactelor a returnat `NOT_ACTIVATED`. Calea normală de activare cere listări complete de la releele selectate înainte să permită contactele și mesajele. Lipsește o pereche verificată de contacte pentru proba finală.
- Diferențele față de snapshotul comun sunt disponibile în [directorul cu patch-uri](../../output/mesh-direct-samsung-2026-12-05/). Verificarea `git apply --check` a trecut pentru cele trei patch-uri. Aceste fișiere sunt pentru coordonarea integrării.

## Conexiune fizică confirmată

APK-ul de laborator cu SHA-256 `69BDE0A6F504737B3A359857C2292E73ED719144ED22BD7811E1C2CD838759D2` a deschis calea Wi-Fi Aware și conexiunea TCP între SM-N986B și SM-S918B. Ambele aveau Wi-Fi activ în mod avion și `Active default network: none` înainte și după probă. Rezultatele aplicației au fost `dataPath=AVAILABLE`, `tcp=CONNECTED` pe inițiator și `tcp=ACCEPTED` pe publicator. Această probă folosește un identificator radio sintetic și verifică transportul până la TCP. [Rezultatul instrumentării](../../output/mesh-direct-samsung-2026-12-05/proba-tcp-fara-internet.txt)

Remedierea include cererea de rețea locală din manifestul modulului de transport, zona IPv6 a interfeței Wi-Fi Aware și permisiunea de trafic local pe Android 17. Manifestul versiunii release a fost verificat separat. Testele țintite pentru roluri, controller și HELLO au trecut cu 9 teste și zero eșecuri.

## Blocajul inițial al activării conversației

După 180 de secunde de pregătire online în același proces, ambele dispozitive au raportat Tor `READY` și DM `SYNC_PENDING`. Instrumentarea listării a observat o respingere `NEEDS_CAPABILITY` pe SM-S918B. Codul sincronizării mapează `unauthorized` pe această categorie. Cele trei identități onion publice ale releelor staging corespund directorului inclus în APK.

Ordinea din sursă explică blocajul pe profiluri noi. `OwnBundleActivation.activate` instalează local credențialul FETCH în slotul READ și cere câte o listare completă de la fiecare releu înainte să creeze `dm_self`. Releul cere înregistrarea prealabilă a verificatorului FETCH. `OwnerSteps.regrows` se oprește pentru profilurile fără `dm_self`. În plus, fereastra de citire este înregistrată cu `CapabilitySource.LOCAL`, categorie pe care planificatorul de entitlement nu o răscumpără. Pe ambele profiluri am citit aceleași valori după rulare: `dm_self=0`, `prekeys.listening=1`, `fetch.registrations=0`. Verificarea rangului pachetului de chei și autorizarea pe releu trebuie păstrate când se repară ordinea. Această intervenție se coordonează cu implementarea DM și entitlement în curs.

Modificările pentru transport, permisiuni și probe sunt în `wifi-aware.patch`. Pentru integrarea lui `AppNav.kt`, patch-ul exportă doar linia care cere permisiunea Android 17. Remedierea sincronizării directorului este în `sincronizare-director-android.patch`. Variantele de compilare temporară pentru rekey și codul de diagnostic al listării sunt în afara acestor patch-uri.

După activare, formarea perechii verificate și schimbul granturilor, comanda `mesh-text-session` verifică mesajul și replica în baza locală de mesaje a fiecărui telefon. Comenzile de laborator și scripturile de izolare se rulează doar pe cele două profiluri de test.

## Continuarea activării DM

În worktree-ul separat, sesiunea mesh preia strict ordinea de inițializare a citirii pachetului propriu. Fișierele vizate sunt `OwnBundleActivation.kt`, `OwnerSteps.kt`, `MessagingRuntime.kt` și testul țintit de runtime. Corecția trebuie să pregătească înregistrarea FETCH pentru propriul namespace prin mecanismul REDEEM existent înainte să aștepte listări. Listările tuturor releelor și calculul rangului rămân condiții pentru activare. Orice profil folosit la probă se creează în APK-ul separat, fără date de plată ale utilizatorului.

Corecția de activare este în [activare-dm-fetch.patch](../../output/mesh-direct-samsung-2026-12-05/activare-dm-fetch.patch). `MessagingRuntimeTest` a trecut cu 24 de teste, fără eșecuri sau teste omise. Regresia adăugată confirmă înregistrările FETCH și cererea de drept de scriere prin REDEEM înainte de publicare. Profilurile sintetice pentru proba fizică au folosit o pregătire offline cu răspunsuri goale de laborator pentru listare și schimbul pachetelor prekey criptografice prin USB. Pregătirea nu califică înregistrarea la releele de staging.

Acceptarea granturilor a eșuat inițial pe ambele dispozitive cu semnăturile, identitățile și scope-urile valide. `MeshGatewayAdapter` deschidea o tranzacție SQLite înaintea operațiilor de stocare care își deschid propriile tranzacții. Intervenția preia și `MeshGatewayAdapter.kt`, `MeshDeviceBook.kt` și `MeshStore.kt` în worktree-ul separat. Salvarea dispozitivului verificat și a grantului intră acum în aceeași tranzacție, sub lock-ul de scriere al store-ului. După schimbare, ambele runde de schimb și acceptare a granturilor au trecut pe cele două Samsunguri.

## Conversație offline confirmată pe cele două telefoane

După corecția granturilor, schimbul de mesaje a trecut o dată, iar o repetare a eșuat la deschiderea sesiunii. Inițiatorul poate primi notificarea Wi-Fi Aware înainte să fie pregătit portul TCP la celălalt capăt. Candidatul reîncearcă o conexiune refuzată în limita termenului existent, pe aceeași rețea, către același endpoint și doar cât timp sesiunea este curentă.

APK-ul final de laborator are SHA-256 `14ED2B49C60333D16C2481BF76D02F1C7D89A9172936C9947FDF16A566EF8B81`. A trecut trei conversații consecutive cu texte noi. Pentru fiecare rundă, ambele Samsunguri au raportat sesiune `CONNECTED`, un singur mesaj primit și propriul mesaj ajuns în `SENT` după confirmarea mesh. Ambele au folosit Wi-Fi activ în mod avion, fără rețea implicită. Textul și replica au trecut prin GHOST după pregătirea profilurilor sintetice. [Raportul probei bidirecționale](../../output/mesh-direct-samsung-2026-12-05/proba-dm-bidirectionala.txt)

Testul pentru tranzacția de pairing verifică și rollbackul când scrierea grantului eșuează. Suita completă `MeshStoreTest` are și două eșecuri reproduse pe snapshotul anterior intervenției, `grantEpochsAreDirectionalPersistentAndFailClosedOnRollback` și `legacyDuplicateHighWaterIsRefusedUntilANextGrantIsUnique`. Proba de dispozitive califică doar conversația directă cu două telefoane și cu profilurile de laborator.

## Integrare coordonată

Checkoutul comun păstrează sursa sesiunii existente. Branch-ul separat păstrează nota și probele împreună cu diferențele pentru integrare. Aplicarea patch-urilor se verifică împotriva snapshotului de referință. Ordinea este `compilare-mesh.patch`, `wifi-aware.patch`, `tcp-reincercare-locala.patch`, `pairing-grant-atomic.patch`, `activare-dm-fetch.patch`. Patch-ul pentru sincronizarea durabilă a directorului este separat. APK-ul folosit la test a avut ID dedicat și pregătire sintetică. Pașii din fixture, setările APK-ului separat și diagnosticele de laborator nu trebuie preluate ca funcții de producție.
