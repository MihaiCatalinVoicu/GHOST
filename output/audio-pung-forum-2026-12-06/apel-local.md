# Apel audio Ghost fără internet pe două Samsung

**Data.** 6 decembrie 2026. **Aparatele.** Note20 Ultra (`SM-N986B`) și S23 Ultra (`SM-S918B`). Apelul a fost inițiat de pe Note20 prin interfața Ghost, din ecranul Nearby communication, și acceptat pe S23. Pe durata probelor, telefoanele erau în mod avion, Wi-Fi neasociat la infrastructură, fără rețea implicită și fără reverse ADB. Profilurile de staging existente erau verificate reciproc prin QR. Granturile `COMMUNICATE` au fost reînnoite prin API-ul aplicației înainte de sesiune.

## WebRTC și transportul experimental

În fluxul WebRTC am corectat dispozitivul expeditor din semnalizare, decodarea tipului și rolului, selectarea codec-ului și interpretarea adreselor IPv6. Pe telefoane, legătura Wi-Fi Aware s-a stabilit, iar filtrul RTC a respins oferta. Android a raportat și o captură scurtă în timpul pregătirii ofertei. În cod am mutat atașarea pistei la momentul acceptării. Recalificarea WebRTC, inclusiv captura, candidații și C0 în ansamblu, rămâne deschisă.

Varianta de laborator `ghost.lab.noiseAudio=true` folosește sesiunea Noise directă autentificată. Android capturează și redă PCM 16 kHz mono. Prima variantă a transportat PCM brut, apoi am măsurat și gruparea cadrelor, respectiv G.711 μ-law la 8 kHz pe fir. Cadrul audio are tip propriu, identificator de apel, nonce, rol și secvență. Are cote și buffere de memorie limitate. Sesiunea cere două granturi `COMMUNICATE` active, contactul verificat și politica `LOCAL_ONLY`. Traficul audio rămâne între dispozitive. Aplicația nu salvează audio, iar rezultatele conțin doar starea microfonului și numărători de cadre. [ITU-T G.711](https://www.itu.int/rec/T-REC-G.711/en)

## Dovezi din testele fizice

| Varianta | Audio | Întreruperea legăturii |
| --- | --- | --- |
| PCM inițial | Interlocutorii s-au auzit, cu întreruperi confirmate prin ascultare. Telefoanele au raportat cadre primite și redate în ambele sensuri. Contoarele indică aproximativ 32 și 21 cadre/s față de 50 cadre/s necesare. | După oprirea Wi-Fi pe Note20, captură inactivă în cel mult 175 ms pe Note20 și 2,19 s pe S23. Ambele au trecut la `ENDED`. |
| Separarea inițială a capturii de trimitere | Apelul afișa `ACTIVE`, dar ascultarea a confirmat lipsa sunetului și blocarea. Captura rămăsese activă după tăiere. Am oprit procesul Ghost de laborator pe ambele telefoane și am verificat că Android nu mai raporta microfon activ. | A fost eliminată blocarea reciprocă între lockul recorderului și cel al apelului. Trimiterea se execută în afara lockului recorderului, iar închiderea microfonului precedă așteptarea închiderii sesiunii. |
| După remedierea blocării | Captura a pornit după acceptare, iar ambele telefoane au primit și redat cadre. Ritmul a rămas sub 50 cadre/s. | După o tăiere reală, Android a raportat microfon inactiv până la 187 ms pe Note20 și 456 ms pe S23. Jurnalul calibrat pune `ENDED` la cel mult 180 ms pe Note20 și 349 ms pe S23. |
| Gruparea cadrelor și G.711 μ-law | Ambele telefoane au primit cadre și au trimis date la `AudioTrack`. Gruparea și reducerea volumului unui cadru nu au restabilit singure rata necesară pentru redare continuă. | În proba G.711, Android a raportat microfon inactiv în cel mult 171 ms pe Note20 și 450 ms pe S23. `ENDED` a fost înregistrat la cel mult 155 ms pe Note20 și 464 ms pe S23, după corelarea ceasurilor. |

Verificarea periodică a permisiunii de transport consulta baza de date sub același lock folosit de trimiterea și primirea cadrelor. În ultima versiune, consultarea are loc în afara zonei critice și rezultatul se aplică numai apelului curent. Astfel, la captură și trimitere reapare ritmul de aproximativ 50 cadre/s pe fiecare telefon. La verificările intermediare, contorul cadrelor eliminate din coada de captură era zero.

## Rezultatul final pe telefoane

**PASS pentru proba funcțională 1:1 de laborator.** Apelul a fost inițiat de pe Note20, iar S23 a afișat `INCOMING` și a fost acceptat din interfața Ghost. Imediat înainte de acceptare, monitorul Android `RECORD_AUDIO` nu indica o captură activă pe niciun telefon. În apel, ambele au raportat captură, cadre primite și scriere către `AudioTrack`. Utilizatorul a verificat prin ascultare și a confirmat că sunetul se aude bine.

În aproximativ 50 s de audio, Note20 a trimis 2.487 cadre și a primit 2.512. S23 a primit toate cele 2.487 de cadre trimise de Note20 și a mai generat cadre în fereastra de timeout după oprirea radioului peer-ului. Contoarele granulare ale capturii au raportat zero cadre eliminate pe ambele telefoane. APK-ul folosit a avut SHA-256 `ebc10b7995902b7b2e4971077bf79266eb51d6b410ca5348dcef336da3220aa0`.

Am oprit Wi-Fi pe Note20 cât timp apelul și ambele intrări erau active. Comanda USB a avut un interval înainte–după de 144 ms. Starea aplicației a fost corelată cu ceasul monoton al fiecărui dispozitiv, iar inactivitatea capturii a fost verificată separat cu `cmd appops`.

| Dispozitiv | Android a raportat captura inactivă, limită superioară de la lansarea comenzii | Apel în `ENDED`, interval estimat de la tăiere |
| --- | ---: | ---: |
| Note20 Ultra | 206 ms | 0–189 ms |
| S23 Ultra | 2.022 ms | 1.827–2.041 ms |

Pe Note20 a declanșat închiderea pierderea legăturii. Pe S23 a expirat termenul fără cadre audio valide. Am confirmat la final lipsa unei rețele implicite pe ambele telefoane. `assembleGate` a trecut, la fel și **54 de teste** pentru `transport-local` și `local-calls`, fără eșecuri sau teste sărite.

După probă, ambele telefoane au revenit la rețelele și setările de reconectare inițiale, iar permisiunea temporară de microfon a fost revocată. APK-ul folosit a rămas în pachetul dedicat `org.ghost.app.meshuipilot`.

## Delimitarea rezultatului

Țintele C0 din Master Plan pentru WebRTC/Opus, latența la p95, rularea de durată, lockscreen, foreground, audio routing, Doze, compatibilitatea OEM și release rămân de calificat. Transportul experimental este activabil în varianta gate.
