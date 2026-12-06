# Probă de forum pe două Samsung

Rulare la 6 decembrie 2026, pe staging prin Tor. Note20 Ultra a operat canalul de laborator, iar S23 Ultra a jucat rolul membrului revocat și reinvitat.

| Pas | Rezultat observat |
|---|---|
| Creare și admitere | Canalul de probă a fost creat din aplicația Note20. S23 a trimis cererea folosind linkul emis de owner. După commit și Welcome, ambele aplicații au raportat câte doi membri activi. |
| Topic și răspuns | Topicul a fost creat pe Note20 și a apărut pe S23. Răspunsul de pe S23 a apărut sub topic pe Note20, indentat și cu citatul către părinte. |
| Remove și rotație | Ownerul a cerut excluderea din ecranul de administrare. Note20 a rămas cu un membru și S23 a trecut la `removed`. Generația 1 a intrat în vigoare la ora 19:00, conform regulii normale de rotație. |
| Control înainte de reinvitare | Note20 a confirmat la relee trimiterea marcajului în generația 1. S23 a ajuns la `READY` după sincronizare și a păstrat topicul și răspunsul vechi, fără să vadă marcajul nou. Rezultat înregistrat la ora locală 19:04:01. |
| Control după reinvitare | O invitație nouă a readus ambele aplicații la doi membri activi. La 19:16:57, S23 a afișat în conversația din aplicație marcajul trimis după revenire. Marcajul publicat în perioada excluderii a rămas absent. |

APK-ul de laborator verificat pe ambele dispozitive a avut SHA-256 `ebc10b7995902b7b2e4971077bf79266eb51d6b410ca5348dcef336da3220aa0`. Pentru acest canal au fost scurtate în laborator așteptarea programării admiterii și fereastra de arbitraj. Protecțiile MLS, releele de staging și trecerea naturală la generația 1 au participat la probă.

Aceasta este o verificare de acces din aplicație pe două dispozitive, cu o rotație de generație. Testul T38 din simularea MLS acoperă separat deschiderea cu secretele reținute de participanții revocați. Buildul Android folosit aici face parte din varianta de laborator din 5 decembrie. Versiunea cu paginare și formular de comparație a amprentei a fost verificată separat pe emulator.
