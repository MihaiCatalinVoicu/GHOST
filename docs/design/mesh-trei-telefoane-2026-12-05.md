# Probă GHOST cu trei telefoane

## Coordonare

Pregătirea rulează din copia de laborator `D:\ghmesh-251205`, pe branch-ul `codex/mesh-direct-samsung`, pornind de la checkpointul `22f275a6`. Sesiunea preia instrumentarea Gate și un script nou pentru probă. Codul comun din `D:\Forum` este folosit pentru coordonare.

## Dovada cerută

1. A și C își verifică identitățile și pregătesc sesiunea DM. A–B și B–C autorizează legăturile locale și granturile de retransmisie, cu destinația limitată la C. C verifică dispozitivul lui A din QR pentru a putea autentifica mesajul retransmis.
2. Cu toate telefoanele fără rută către internet și cu radioul Wi-Fi al lui C oprit, A trimite un text nou către C. B îl preia de la A. Citim din stocarea persistentă a lui B înregistrarea aceluiași obiect criptat.
3. Oprim sesiunea și radioul Wi-Fi al lui A. Repornim doar procesul de test de pe B pentru a verifica persistența. Pornim Wi-Fi pe C și deschidem legătura B–C.
4. C vede textul exact o singură dată în conversația cu A. B înregistrează confirmarea semnată de C pentru același obiect și scoate copia din coada de transport. Gruparea după ID-ul obiectului împiedică confundarea mesajului nou cu traficul de pregătire.

USB este folosit la instalare, pregătirea identităților sintetice și controlul probei. Mesajul măsurat este produs de motorul DM de pe A și trece prin Wi-Fi Aware. Confirmarea finală este verificată pe B, deoarece A lipsește din a doua etapă.

Proba folosește două întâlniri radio succesive. Izolarea lui A de C rezultă din oprirea radioului lui C în prima etapă și al lui A în a doua. O probă de distanță, cu toate radiourile pornite, necesită măsurarea separată a razei în locul ales pentru test.

## Executare și stare

- [Scriptul Windows](../../ghost/scripts/device/mesh-three-phone.ps1) face doar inventarul ADB dacă este apelat fără `-Run`. Rularea completă cere trei dispozitive USB distincte și autorizate, Wi-Fi Aware, Android API 29 sau mai nou și ARM64 pentru biblioteca nativă din acest APK. Toate telefoanele pornesc în mod avion, cu Wi-Fi activ și fără rețea implicită. Scriptul comută radiourile lui A și C și le restaurează la ieșire. Proba se oprește dacă se detectează o rețea implicită.
- APK-ul compilat este `D:\ghmesh-251205-triplet.apk`, cu ID separat `org.ghost.app.meshtriplet` și SHA-256 `C78B80CCCD89528DA6DBE1C5AD40F681B017078E75B83485464B212D70B1CF31`. Instrumentarea sa este în copia de laborator, în `GateInstrumentation.kt` și `MeshForwardProbe.kt`. Profilurile sunt sintetice și pregătirea poate folosi pachete publice de chei transferate prin USB.
- [Patch-ul de laborator](../../output/mesh-direct-samsung-2026-12-05/pregatire-trei-telefoane.patch) se aplică peste copia de lucru care a produs APK-ul celor două Samsunguri. El conține diferențele pentru instrumentare și ID-ul dedicat.
- A este SM-N986B, B este SM-S918B și C este SM-S948B. Toate trei au confirmat Wi-Fi Aware și ARM64. Pe A și B a trecut și autotestul nativ pentru reîncapsularea obiectului și păstrarea dovezii de origine.

Pentru operator, cu serialele ADB ale celor trei telefoane:

```powershell
& 'D:\Forum\ghost\scripts\device\mesh-three-phone.ps1' -Run -A 'SERIAL-A' -B 'SERIAL-B' -C 'SERIAL-C' -Apk 'D:\ghmesh-251205-triplet.apk'
```

## Prima rulare fizică

Toate trei telefoanele au fost în mod avion, fără rețea implicită. C avea radioul Wi-Fi oprit când A a creat mesajul nou `ghost forward f37d9f6fe8d94c79`. Scriptul a înregistrat obiectul și amprenta criptogramei pe A.

La pornirea sesiunii A–B, instrumentarea de pe A a returnat `unavailable:current directional mesh grants required`. Proba s-a oprit înainte de stabilirea legăturii. Preluarea pe B, persistența după repornire, livrarea la C și confirmarea semnată rămân de verificat.

`MeshDeviceBook.rendezvous` are nevoie de granturi `communicate` active în ambele sensuri. `MeshStore.grantBetween` și `MeshStore.forwardGrantsBetween` validează fiecare tip față de același ultim epoch al perechii direcționale. Când scriptul emite un grant `forward`, grantul anterior `communicate` din aceeași direcție iese din uz. Traseul are nevoie de ambele autorizații, cu verificările de semnătură, expirare și revocare active.

Rularea confirmă și corecția din script pentru propagarea căii ADB și a numelui instrumentării în joburile PowerShell.

## Confirmare fizică după corecție

Schema 33 păstrează o autorizație curentă pentru fiecare operație și același prag global anti-replay pentru fiecare direcție. Migrarea nu reactivează granturile înlocuite. Scriptul pregătește granturile de conectare în ambele direcții înainte de emiterea celor de retransmitere. [Patch-ul aplicat în copia de laborator](../../output/mesh-direct-samsung-2026-12-05/autorizatii-mesh-coexistenta.patch)

Toate cele trei Samsung au pornit proba în mod avion, cu Wi-Fi activ și fără rețea implicită. Mesajul măsurat a fost `ghost forward d8c20c05b4d74957`.

1. **A → B.** Wi-Fi era oprit pe C. B a preluat obiectul și l-a păstrat în coada persistentă. După oprirea și repornirea procesului Ghost pe B, amprenta criptogramei din coadă era aceeași cu cea calculată pe A.
2. **B → C.** Wi-Fi era oprit pe A. C a primit mesajul exact o dată în conversația cu A. B a verificat confirmarea semnată de C și a eliminat obiectul confirmat din coadă. Criptograma înregistrată pe C avea aceeași amprentă.

APK-ul Gate verificat are SHA-256 `4086F6B04B9ECFC13BF67B17A21B5B94418F7F50CD6339E1D43155146EE9C28F`. Cele 34 de teste JVM din modulul `mesh-store` au trecut.

## Confirmare după rebootul complet al lui B

Proba din 5 decembrie 2026 a folosit același APK Gate și opțiunea `-Run -RebootRelay`. Cu C fără Wi-Fi, B (SM-S918B) a preluat mesajul nou `ghost forward 621bd30356d94e34` și a scris criptograma în coadă.

Scriptul a oprit radiourile Wi-Fi de pe A și B și a repornit B prin USB. ID-ul Linux de boot s-a schimbat de la `a699f38b-d816-4f2f-96a4-98d079bdf751` la `59c05a44-edbd-475e-abf7-d9138f9eb3a8`. După ce Android a terminat pornirea, B era în mod avion, fără rețea implicită și cu Wi-Fi încă oprit. B păstra criptograma în coadă, cu aceeași amprentă ca pe A.

Cu A fără Wi-Fi, B i-a livrat mesajul lui C prin Wi-Fi Aware. C l-a înregistrat o singură dată în conversația cu A. B a verificat confirmarea semnată de C și a eliminat copia confirmată din coadă. La ieșire, scriptul a verificat izolarea radio înainte de restaurarea setărilor inițiale de rețea.
