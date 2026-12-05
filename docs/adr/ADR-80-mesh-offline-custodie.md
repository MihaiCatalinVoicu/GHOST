# ADR-80 — Livrare locală între contacte verificate, cu păstrarea mesajului pe telefonul intermediar

**Stare la 5 decembrie 2026.** Comportament observat în laborator pentru text. Propunere pentru candidatul de pilot. Admiterea în release rămâne la M6/M7.

## Problema și decizia propusă

Mihai și Ana trebuie să poată schimba un mesaj când se întâlnesc, inclusiv printr-un coleg care îi întâlnește pe rând. Păstrăm DM-ul criptat cap la cap și facem transportul local opțional. Pe traseul A → B → C, B acceptă temporar criptograma și o poate preda ulterior. Participarea la retransmitere cere acord separat. B află cu ce vecini comunică, când și ce obiect transportă. Această funcție oferă disponibilitate offline și expune proximitatea fizică.

Păstrăm granturile direcționale de conectare în ambele sensuri, permisiunea distinctă de retransmitere limitată la destinație și permisiunea separată de gateway. În schema 33 un prag monoton per direcție împiedică rejucarea, iar granturile curente per operație pot coexista. În fluxul reușit, B scoate copia din coada de transport după verificarea confirmării de livrare semnate de C. Expirarea și ștergerea locală rămân motive distincte de eliminare. A poate lipsi la livrare. Interfața trebuie să distingă „preluat de B” de „confirmat de C” și să arate pe A doar starea pentru care A are dovadă.

## Dovada și limitele ei

A = SM-N986B, B = SM-S918B, C = SM-S948B. În două probe separate, procesul Ghost de pe B a fost repornit, respectiv telefonul B a trecut prin reboot complet. În cea de-a doua probă s-a schimbat identificatorul de boot. Amprenta criptogramei a rămas aceeași în coadă, C a primit o singură copie și B a verificat confirmarea. Modul avion și absența rutei implicite au fost verificate. Radiourile oprite succesiv pe C și A au exclus legătura directă. USB a pregătit profilurile sintetice și a controlat proba. Datele au trecut prin Wi‑Fi Aware. [Raportul fizic și identificarea APK-ului](https://github.com/MihaiCatalinVoicu/GHOST/blob/72a146e4/docs/design/mesh-trei-telefoane-2026-12-05.md)

## Ce mai trebuie verificat

- Integrarea patch-urilor pe o bază reproductibilă, migrare din schema anterioară și teste pentru granturi expirate, revocate și rejucate. Un grant pentru C trebuie să refuze livrarea către altă destinație.
- Din interfața obișnuită, trei identități de test se verifică prin QR și acordă/refuză permisiunile. Rularea pornește fără pregătirea identităților sau a sesiunilor prin ADB. Se urmărește starea pe A după ce A revine.
- Se întrerupe legătura înainte și după confirmare, se încearcă o confirmare invalidă, o coadă plină și un obiect expirat. Se verifică deduplicarea, limitele de stocare, recuperarea după deblocare și respectarea politicii de lock înainte de prima deblocare.
- Se măsoară distanța cu radiourile pornite și consumul în repaus. Pe dispozitivul fără Aware, aplicația explică indisponibilitatea, iar transportul local rămâne oprit. Un adaptor Wi‑Fi Direct ar fi o extindere distinctă, cu probe de interop și privacy proprii.

**Alternativa evaluată.** Un mesh public care acceptă orice telefon ar adăuga participanți necunoscuți, consum și suprafață de abuz. Pentru pilot, funcția de evaluat este traseul autorizat între trei colegi.
