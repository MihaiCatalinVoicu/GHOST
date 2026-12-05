# Integrarea mesh și proba prin interfață pe două Samsung

5 decembrie 2026. Checkout de integrare `D:\Forum`, bază Git `a658f92d`, cu modificări locale anterioare. Corecțiile sunt aplicate în sursa de lucru. [Diferența integrată](../../output/mesh-integrare-2026-12-05/integrare.patch) pornește de la fișierele existente în acest checkout la începutul sesiunii. Pentru reproducere, captura conține identificatorii Git compleți înainte și după fiecare modificare. Aplicarea pe o copie a preimaginilor și comparația rezultatului cu sursa integrată au trecut pentru toate cele 53 de fișiere. Ramura cu raportul publică diferența verificată și păstrează separat munca locală anterioară.

## Transport și stocare

Sunt integrate transportul Wi‑Fi Aware pe rolurile negociate, reîncercarea TCP locală, sincronizarea directorului de secrete pe Android, pregătirea autorizării FETCH, acceptarea atomică a dispozitivului și a grantului și coexistența granturilor din schema 33. Se păstrează pragul anti-replay per direcție și autorizațiile distincte pentru conectare, retransmitere și gateway. Migrarea din 32 este verificată pe granturi active, revocate, expirate, duplicate și rezervări. Nicio comandă Gate de creare a contactelor sau livrare a mesajului nu intră în această diferență.

Cele zece eșecuri inițiale atingeau inventarul coloanelor de timp și al reziduurilor, verificarea citirilor obiectelor expirabile, condițiile triggerelor și ale migrațiilor, protecția împotriva `REPLACE` și validarea numelor de înregistrări rekey. Testele compară forma SQL așteptată pentru diferențele introduse ulterior și păstrează controalele negative. Migrarea istorică 30 și condițiile ei pentru schimbarea cheii au rămas la forma anterioară. Numele de tip cale sunt refuzate înaintea citirii, scrierii și ștergerii.

## Probe automate

| Modul și probă | Teste executate | Eșecuri | Erori | Omise |
|---|---:|---:|---:|---:|
| storage | 408 | 0 | 0 | 0 |
| mesh-store | 34 | 0 | 0 | 0 |
| transport-local | 46 | 0 | 0 | 0 |
| app | 19 | 0 | 0 | 0 |
| identity | 120 | 0 | 0 | 0 |
| messaging | 24 | 0 | 0 | 0 |

Suitele `storage` și `mesh-store` au fost rulate integral cu `--rerun-tasks` în checkoutul de integrare. La `messaging` s-a rulat `MessagingRuntimeTest` cu biblioteca JNI de host. Cele 19 probe din `:app` acoperă admisia la baza de date, sincronizarea și controlul PIN-ului. Pentru aceste trei clase s-a folosit un set de surse de test restrâns, deoarece compilarea setului istoric complet de teste `:app` are și erori în alte fișiere. Buildul APK a folosit sursele normale ale aplicației și o identitate Android separată, `org.ghost.app.meshuipilot`.

## Ce s-a văzut pe telefoane

SM‑N986B și SM‑S918B au fost detectate prin USB și au raportat Wi‑Fi Aware. ADB a instalat aplicația și a acționat controalele obișnuite de pe ecran. Au fost create două identități sintetice prin opțiunea de bootstrap din interfața de laborator. Pe ambele telefoane s-a ajuns la ecranul cuvintelor de recuperare. S26 și Xiaomi nu au fost folosite.

Rularea a identificat două blocaje de pornire pe instalare nouă. Accesul pentru clipboard selecta cheia bazei înaintea alegerii politicii, iar evenimentul de intrare în prim-plan construia stiva de sincronizare prea devreme. În plus, înregistrarea observatorului pentru ciclul de viață ajungea pe firul de lucru al configurării. Candidatul amână accesul până la admiterea politicii și înregistrează observatorul pe firul principal. Pe SM‑S918B, Android Keystore a raportat `INVALID_OPERATION_HANDLE` la setarea PIN-ului. HMAC pornește acum o operație nouă la fiecare calcul cu aceeași cheie. Ambele telefoane au trecut ulterior de setarea PIN-ului.

**Verdictul pentru QR și mesaj.** Pachetul instalat pe fiecare telefon nu declară `android.permission.CAMERA` în lista de permisiuni furnizată de Android. Verificarea manifestului APK-ului final cu `aapt dump permissions` confirmă aceeași lipsă. Scanerul verifică permisiunea înainte să deschidă camera. Interfața „Add contact” primește un ticket `ghost://intro/` prin introducere de text. Pe ecranul „Mesh”, scanerul acceptă un payload `ghost://mesh/` și cere deja un contact verificat. În această sesiune nu s-a putut efectua o scanare optică și nu a fost trimis sau primit un mesaj nou pe acest traseu. Radiourile telefoanelor nu au fost schimbate pentru o probă de livrare care nu putea începe.

Pentru a repeta proba, aplicația trebuie să poată cere camera la apăsarea „Scanează”, să trimită ticketul citit prin fluxul normal de introducere și să finalizeze verificarea contactului. Abia apoi se schimbă autorizațiile mesh în ambele sensuri, se verifică absența unei rute de internet și se compară textul trimis din conversația lui A cu cel primit de B. Dacă se dorește inclusiv primul contact fără internet, acesta necesită un flux local explicit pentru materialul de inițializare DM. [Probele anterioare de transport și reboot](https://github.com/MihaiCatalinVoicu/GHOST/blob/72a146e4/docs/design/mesh-trei-telefoane-2026-12-05.md)

## Identificarea artefactelor

- SHA-256 al APK-ului folosit la configurarea fizică pe ambele telefoane: `C360D3FFCD24D33B760AAE9B3A09C05D560EF64ABE31DE5437400589B9B1E9B7`.
- SHA-256 al APK-ului ARM64 final reconstruit cu biblioteca nativă din checkout: `31581DAF9C7B45EC3709E4DBE4BF4695A4CD9827FE2AFEFE9C4C09A628A003D5`. Acest artefact a fost verificat prin build și inspecția manifestului. Observațiile de onboarding de mai sus aparțin primului APK.
- SHA-256 al diferenței de integrare: `FC27433FF4C1DC3C96B6D5435AFAD513A99BDE089F2537D6B4588DA9159D2B59`.
