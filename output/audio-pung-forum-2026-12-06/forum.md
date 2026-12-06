# Forum GHOST — inventarul îmbunătățirilor rămase

**Bază inspectată.** `a658f92d709fd0e3cbad8e866bb255f80f7dee87`, cu arbore de lucru modificat. Codul și testele din arbore arată o bază MLS considerabilă. Documentația consemnează mai multe extensii nevalidate. Niciun element din acest inventar nu reprezintă admitere pentru release.

## Ce există în cod și are dovezi locale istorice

- Forumul folosește canale MLS cu creare, invitație, acceptare, postări, răspunsuri, reacții, rejoin, remove, rotație de generație, pseudonim per canal și reveal opt-in. Sursele principale sunt `ghost/android/messaging/.../channel/`, `ghost/android/ui/.../channel/` și adaptoarele aplicației.
- Ownerul poate promova sau retrage moderatori și poate redenumi canalul. Documentația DR-07 indică 21 teste de messaging, 7 de adaptor, 15 de UI și 2 de instrumentare API 35 pentru acest subset, toate verzi la momentul probei istorice. Asta nu certifică arborele curent, fiindcă există modificări locale în aceste zone.
- Protecția de scriere la canal suspect de split, partiție sau stare stale este prezentă în sursă. Blochează postările, topicurile, reacțiile, retry-ul, invitațiile și reveal-ul, iar Leave/Rejoin rămân posibile pentru recuperare.

## Îmbunătățirile aflate în arbore, fără verdict de compilare/rulare

- Salvarea locală de bookmark-uri și urmărirea threadurilor, filtrul „Doar urmărite”, citatele și comportamentul separat al expirării relay față de ștergerea locală. Sunt descrise în secțiunea de preferințe din [Faza 10](../../docs/design/faza10-forum.md).
- Composer mai sigur. Draftul se păstrează la refuz, scrierile duplicate sunt serializate, iar o trimitere confirmată local golește draftul.
- Lifecycle după hide/lock. Rutele canalului și listei se curăță, resping rezultate întârziate și fac o singură reîncărcare la revenirea în aplicație.
- Create, invite și accept gestionează rezultate întârziate, anulare, parole și zeroizarea indicilor de cuvinte după ieșirea din ecran.

Acestea sunt îmbunătățiri reale ale produsului, însă documentația lor spune explicit că probele JVM, Compose și device sunt scrise sau parțial scrise, fără verdict actual. Prima acțiune este compilarea și rularea selecției de teste aferente, urmată de corectarea oricărui eșec înainte de a le trata ca funcții livrabile.

## Verificarea curentă din 6 decembrie

`ChannelLocalPreferenceTest` a trecut în arborele curent, cu 3 teste, 0 failures, 0 errors și 0 skipped. Acoperă persistarea locală și idempotentă pentru bookmark şi urmărirea threadurilor prin fațada reală.

`ForumIndexTest` a trecut cu **12 teste, 0 eșecuri, 0 erori, 0 sărite**. Am compilat sursele UI curente și am selectat exclusiv acest fișier de test într-un overlay Gradle local. Acoperă ordinea arborelui, orfani, cicluri, duplicate, colapsare, căutare locală, limite de resurse, previzualizarea citatului și filtrul „Doar urmărite”, inclusiv păstrarea contextului și a descendenților. Compilarea întregii suite `:ui` rămâne blocată de utilizarea `launch(CoroutineStart.UNDISPATCHED)` în teste din alte zone, printre care contacte, plăți, profil, Security Center și mesh.

Testele de modele și lifecycle care sunt în `:app` nu au fost rulate aici, pentru a evita concurența cu buildul de apel local. Rămân de executat `ChannelModelsTest`, `ChannelRouteTest` și `ChannelListRouteTest` după ce buildul de aplicație este disponibil și blocajul UI este reparat.

## Ce lipsește pentru domeniul de forum planificat

| Domeniu | Rămas concret |
| --- | --- |
| Guvernanță DR-07 | Join confirmat de sponsor, carantină/probațiune, pin și lock de topic/canal, jurnal de moderare cu TTL, flag/report, contestații, crash/rollback și review formal. |
| Forum de utilizare | Paginare, reconstrucția arborelui după pierderea stării, căutare locală, bookmark-uri și urmărite validate, răspunsuri/citate validate, reset index și accesibilitate pe telefon. |
| Moderator și owner | Fluxuri complete pentru invitații, remove, succesiune, roluri, propagare și recuperare în partiții. Remove trebuie verificat cu fostul membru care nu deschide generațiile noi. |
| Profiluri DR-08 | Scope per canal, avatar și câmpuri semnate, cache, rotație, revocare și ce poate observa un relay. |
| Raportare | Raport selectiv, preview, confirmare, destinație aprobată, TTL, ștergere și contestație. Nu se activează raportarea automată sau un moderator global cu acces la conținut. |
| Calificare | Scenariu cu 20 participanți, remove, fork, resync, migrare, persistență și UX. Rămân probe pe două telefoane arm64, staging/Tor, captură Forum versus Chat, API/OEM, audit MLS extern și măsurători de performanță. |

## Ordinea recomandată

1. Rulează și repară îmbunătățirile deja scrise pentru follow/bookmark/citate, draft și lifecycle. Este cea mai mică schimbare cu impact vizibil imediat pentru forum.
2. Execută o probă fizică minimă cu două telefoane. Creează canal, invită, acceptă, postează, răspunde, scoate membrul, re-invită și verifică ce rămâne citibil după rotație.
3. Închide guvernanța care blochează siguranța. Join confirmat de sponsor, lock/pin, jurnal minim și flag/report selectiv au prioritate înaintea unei funcții sociale noi.
4. Adaugă profilurile per canal și raportarea numai după ce modelul de acces și retenția lor au teste și decizii aprobate.
5. Rulează scenariul de 20 membri, staging/Tor, două telefoane arm64 și review extern înainte de a formula o promisiune comercială despre forum.

## Surse și limite

[Faza 10](../../docs/design/faza10-forum.md) · DR-06, forum arborescent · DR-07, guvernanță · DR-08, profiluri · [Master Plan](../../docs/GHOST_Master_Plan_v2.1_OPTIMIZAT.md)

Sursele și documentele de design au fost inspectate. Cele 15 teste curente acoperă indexul și preferințele locale. Compose cu lifecycle, staging/Tor și verificarea fizică rămân de executat pe candidatul integrat.
