# GHOST – probă offline cu fotografie și clip prin trei telefoane

**Rezultat la 6 decembrie 2026.** Fotografia și clipul au parcurs A → B → C prin Wi-Fi Aware. Au ajuns la C după o repornire completă a lui B și s-au deschis cu SHA-256 identic cu cel citit integral pe A. Sursa a fost checkoutul `a658f92d709fd0e3cbad8e866bb255f80f7dee87` cu modificările locale de dezvoltare, în varianta de laborator `org.ghost.app.meshtriplet` arm64. SHA-256 APK `7fef5bd10d43774ea5e598a5c5840d329daafd7bf5a00140a777436d96239928`.

| Rol | Dispozitiv | Android API | Verificare |
| --- | --- | --- | --- |
| A | Note20 Ultra (`SM-N986B`) | 33 | A pregătit atașamentele prin `Messaging.sendMedia`. Wi-Fi a fost oprit înainte de rebootul lui B și a rămas oprit până după livrarea și redarea pe C. |
| B | S23 Ultra (`SM-S918B`) | 37 | A preluat 36 de obiecte criptate. A redeschis baza de date după reboot cu radioul încă oprit și a păstrat exact obiectele și conținutul verificat înainte de reboot. |
| C | S26 Ultra (`SM-S948B`) | 37 | Wi-Fi a fost oprit pe durata A → B. După conectarea cu B, ambele atașamente au ajuns în starea `VERIFIED`. Vizualizatorul securizat Ghost a afișat fotografia, a redat primul cadru al clipului și a terminat redarea. |

Înainte și în timpul probei, modul avion și lipsa unei rețele implicite au fost verificate pe toate cele trei dispozitive. Controlul a verificat și absența asocierii la un punct de acces și a tunelurilor ADB reverse. Radio Wi-Fi Aware a fost disponibil doar pe segmentul activ. USB a fost folosit pentru instalare, orchestrare și copierea fișierelor sintetice numai pe A. Contactele și granturile au fost pregătite prin API-urile aplicației cu identități de test și prin payloaduri QR transmise de orchestrator.

Din cele 36 de obiecte din coada lui B, 34 erau fragmente sau manifeste, iar 2 descriptori DM. SHA-256 pentru lista ordonată `ID:SHA-256-ciphertext` a rămas `a32c891a6992577f2d141c64111d5008000cf359922de46b9e6f850c98973eaa`. Android a schimbat `boot_id` din `59c05a44-edbd-475e-abf7-d9138f9eb3a8` în `a6d25bd5-4e3f-43d9-aa19-673f90a345ac`, a raportat `sys.boot_completed=1` și a redeschis stocarea utilizatorului. După confirmările de livrare semnate de C, coada de custodie de pe B nu mai conținea obiectele probei.

| Atașament | Octeți verificați pe A și C | SHA-256 identic pe A și C |
| --- | ---: | --- |
| Fotografie | 111.392 | `9614b7e55aeff27e966ddc0a7ef95e6077fbf489c879594aefbc3fd28f1f0647` |
| Clip | 644.624 | `97efa7c34ffefd9e13e8503c71047d95b551c538fc29a3634279a8416d26e32d` |

Hashurile acoperă reprezentarea canonică pe care Ghost a pregătit-o pentru transport după procesarea fișierelor-sursă. Pe C, proba a citit integral `MediaHandle` și a deschis vizualizatorul Ghost într-o activitate izolată de laborator pentru a măsura afișarea și redarea completă.

Implementarea păstrează confirmarea de preluare emisă de B și confirmarea de livrare emisă de C ca evenimente distincte. A pregătește descriptorul când același B a confirmat fiecare componentă cu grantul activ. B păstrează și retransmite ciphertext. C acceptă numai în modul local, cu contactul de origine verificat, scopurile semnate exacte și grantul valid. Abonamentul, serverele de staging și releele online au rămas în afara traseului. Funcția verificată acoperă fotografie și clip obișnuite, în cota de 16 MiB pe grant folosită de laborator. Android și transportul local își păstrează limitele de autorizare și expirare.

Au trecut **47 de teste focalizate** fără eșecuri sau teste sărite, dintre care 11 din `MediaStepsTest` și 36 din `MeshStoreTest`. Au trecut `:app:assembleDebug` și `:app:assembleGate`. Versiunea cu modificările de custodie rămâne în sursele de laborator. Pentru pilot rămân proba pe APK-ul de release în conversația normală, probele de întrerupere/reluare, verificarea pe alte modele și confirmarea finală înapoi la A după plecarea din raza radio.

După test, toate cele trei telefoane au revenit la conexiunile Wi-Fi și la setările de reconectare inițiale. Cele două fișiere-sursă sintetice au fost îndepărtate de pe A după verificarea hashurilor. Patch-ul focalizat are SHA-256 `79d9bea0ea54da94219d3b43e5ffb2470878e28331ac0f0912bb4c35b789523f` și a fost verificat prin aplicare pe preimaginea reconstruită și aplicare inversă pe sursele testate.
