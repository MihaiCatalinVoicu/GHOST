# ADR-81 — Trei operatori online, disponibilitate și limitele protecției metadatelor

**Stare la 5 decembrie 2026.** Clarificare a [ADR-11](ADR-11-independent-relay-operators.md) și propunere pentru probele E3. Cerința de producție din ADR-11 rămâne aplicabilă.

## Arhitectura

Tor oferă transport către serviciile onion. Releele aplicației stochează obiecte criptate cu expirare și răspund clienților autorizați. ADR-11 cere minimum trei operatori independenți în producție și scrierea fiecărui blob pe cel puțin două relee. Cele trei copii posibile au alt rol decât cele trei salturi ale unui circuit. Telefonul B din proba offline este un al treilea tip de participant.

Dacă Mihai depune o criptogramă și Ana o ridică din aceeași cutie, operatorul poate observa accesul la obiect, timpul și volumul. Atribuirea evenimentelor unor persoane cere informații suplimentare. Doi operatori care își combină observațiile pot compara obiecte, ferestre temporale și reîncercări. Al treilea operator onest nu șterge ce au văzut primii doi. Chiar și cu E2EE, compromiterea unui server permite observarea sau întreruperea serviciului. Compromiterea telefonului deblocat al unui participant poate dezvălui conversația la capăt.

## Operare și probe

Ghost poate opera primul releu. Pentru celelalte două se caută, de exemplu, o organizație tehnică independentă și un furnizor de infrastructură administrată separat. Niciun partener nu este confirmat. Se verifică beneficiarul controlului, administratorii, conturile cloud și de facturare, cheile, copiile de siguranță, accesul la telemetrie și procedura de incident. Trei instanțe cu același administrator rămân staging. Se păstrează o matrice de responsabilități și se testează rotația/retragerea unui operator.

Se oprește câte un releu înainte și după depunere. Când două destinații eligibile acceptă obiectul se verifică pragul de scriere și citirea ulterioară. Sub prag se verifică păstrarea în outbox, reluarea înainte de expirare și absența unui succes prematur. Se repetă cu căderi în timpul unui ACK și cu cititori offline. Se compară în laborator observațiile unui singur operator, ale fiecărei perechi și ale tuturor trei. Raportul consemnează separat potrivirea obiectelor, corelarea temporală și atribuirea identităților. Operatorii nu păstrează asemenea urme de test pe trafic real.

**Alternativa evaluată.** Un lanț de două proxy-uri independente împarte vizibilitatea intrare/ieșire, însă operatorii care colaborează pot corela fluxurile. Un mixnet ar cere trafic de acoperire, participanți și întârzieri măsurate. Numărarea releelor sau trecerea repetată între aceleași două servere nu probează protecția grafului. Pentru ipoteza mai puternică deschidem [experimentul Pung](ADR-82-pung-mesagerie-asincrona.md).
