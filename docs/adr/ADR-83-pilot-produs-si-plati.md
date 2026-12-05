# ADR-83 — Pilot pentru echipe, acces plătit și separarea plăților

**Stare la 5 decembrie 2026.** Propunere de produs și criterii de admitere. Prețul final, periodicitatea, unitatea de vânzare și jurisdicția rămân decizii deschise.

## Ipoteza pentru care ar plăti o echipă

O echipă care lucrează temporar fără internet ar putea cumpăra livrarea asincronă între colegi verificați, inclusiv după repornirea telefonului intermediar. Aceasta este funcția pentru care avem o demonstrație fizică. Disponibilitatea de a plăti 99 USD și superioritatea generală față de Signal sau SimpleX nu au o dovadă de piață. Pung ar răspunde unei nevoi diferite, protecția relației dintre participanți în mesageria online.

**Pilot propus.** Recrutăm echipe cu episoade reale de lipsă a conectivității și inventariem telefoanele pe care le folosesc. Fixăm oferta testată (preț, durată, număr de locuri). Fiecare echipă își înrolează singură dispozitivele, repetă scenariul în propriul flux și evaluează alternativa gratuită pe aceleași criterii. Înregistrăm voluntar finalizarea fără intervenție, timpul până la prima livrare, erorile de interpretare și decizia de cumpărare la prețul ofertat. Succesul tehnic și interesul verbal sunt dovezi diferite de o comandă sau de un pilot plătit. Validarea comercială poate începe fără activarea XMR mainnet.

## Trei fluxuri de bani cu decizii separate

| Flux | Direcție propusă | Probă și decizie înainte de bani reali |
|---|---|---|
| Acces de 99 USD, plătibil în XMR | Se reutilizează emiterea oarbă a dreptului de acces din ADR-02. Factura comercială și dovada de acces au scopuri distincte. | Inventar de câmpuri, roluri și retenție. Se verifică inclusiv dacă timpul, suma, logurile ori exporturile permit corelarea. Se validează separat facturarea, contabilitatea și politica de rambursare. |
| Transfer între utilizatori | Cererea de plată circulă în DM E2EE. În prima variantă, utilizatorul confirmă transferul într-un wallet extern. Walletul integrat cu chei locale are un parcurs ulterior E6 și un model propriu de risc. | Regtest/stagenet, adresă, sumă și destinație afișate corect, anulare, lipsă wallet, confirmări și absența urmăririi automate. Se descrie cine deține cheile și cine poate iniția, opri ori redirecționa transferul. |
| Referral de 10% pentru persoane fizice | [ADR-24](ADR-24-referral-credit-tokens-invite-v2.md) prevede credit la purtător, utilizare la reînnoire și opțiune de revendicare XMR. În pilot se disting explicit creditul și plata efectivă către persoană. | Pentru payout se stabilește cine plătește, ce date fiscale sunt necesare și cine le poate vedea. Se testează răscumpărare dublă, exporturile și separarea dosarului fiscal de identitatea Ghost. Dacă datele obligatorii înving promisiunea, se revizuiesc fluxul și oferta înainte de activare. |

Titularul produsului obține o analiză juridică și fiscală scrisă pentru operator, piețele vizate și conducerea efectivă din România. Decizia precizează pe fiecare flux rolul firmei, necesitatea unui partener sau a unei autorizări, obligațiile față de persoane fizice și limitele afirmației de anonimat. Alegerea unei firme în altă țară și utilizarea XMR nu rezolvă prin ele însele aceste întrebări. Până la admiterea distinctă se folosesc bani sintetici/stagenet. Nicio țară sau structură nu este aprobată prin acest ADR.
