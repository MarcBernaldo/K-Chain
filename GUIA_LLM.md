# Guia per omplir la bitàcola amb una LLM

Com s'omple `plantilla/Bitacola_plantilla.xlsx` a partir de les evidències d'un incident perquè K-Chain en pugui fer el mapa d'atac, la línia temporal i la cronologia. Està escrita perquè la pugui seguir un model de llenguatge, però les regles són les mateixes per a l'analista. Per veure-ho aplicat, consulta els fitxers de `exemples/`.

## Principi

La bitàcola és un registre de fets, no una anàlisi. Cada fila és **un fet vist en un sol artefacte**, amb l'hora que hi consta, i les files van en ordre cronològic. La relació entre els fets la dona l'ordre temporal.

- No ajuntis a la mateixa fila el que veus en artefactes diferents. Si el log de l'IIS mostra l'explotació a les 03:02:10 i el `$MFT` la creació de la webshell a les 03:02:11, això són dues files.
- La correlació (per què una cosa porta a l'altra, hipòtesis, conclusions) no va a la bitàcola: explica-la al xat després de l'anàlisi.
- No hi afegeixis fets que no surtin en cap evidència. Una deducció, com ara "la contrasenya es va trencar fora de línia", no és una fila.

## Columnes de la fulla Bitàcola

| Columna | Què hi va |
|---|---|
| Tipus | `Esdeveniment` (acció de l'atacant), `Alerta` (detecció d'una eina), `Contramesura` (acció de resposta) o `Comunicació` (avís a algú). |
| Time (UTC) | Data i hora del fet a l'artefacte, en UTC: `dd/mm/aaaa hh:mm:ss`. Si l'artefacte fa servir l'hora local, converteix-la i explica la conversió al xat (fus horari d'origen, canvi d'horari d'estiu). Un fet sense hora fiable no va a la bitàcola. |
| Host | Equip on passa el fet. `-` si no aplica. |
| Domini | Domini de l'equip (`ENTITAT`). Buit si el Host és `-`. |
| Source / Destination | Origen i destí del fet (equip, IP, domini o adreça). Diversos valors separats per coma o punt i coma. `-` si no aplica. |
| Usuari | Compte amb què es fa (`ENTITAT\usuari`). `-` si no aplica. |
| Rellevància | `Clau`, `Confirmat`, `Potser` o `Descartat` (vegeu més avall). |
| Tàctica | Tàctica MITRE ATT&CK per a Esdeveniment i Alerta; fase per a Contramesura; `Comunicació` per a Comunicació. |
| Descripció | Què significa el fet, en una frase curta. |
| Font Evidència | L'artefacte on es veu el fet: la ruta del fitxer. |
| Vector | Només a la fila d'Accés inicial: com va entrar l'atacant. |

Valors admesos a Tàctica:

- **Esdeveniment i Alerta:** Reconeixement, Desenvolupament de recursos, Accés inicial, Execució, Persistència, Escalada de privilegis, Ocultació, Debilitament de defenses, Accés a credencials, Descobriment, Moviment lateral, Recol·lecció, C2, Exfiltració, Impacte. "Evasió de defenses" ja no existeix: fes servir Ocultació (amagar-se) o Debilitament de defenses (desactivar o degradar proteccions).
- **Contramesura:** Contenció, Erradicació, Recuperació, Disrupció o Remediació.
- **Comunicació:** Comunicació.

## Rellevància: què surt a la cronologia

La cronologia de K-Chain només mostra les files **Clau**. El mapa d'atac i la línia temporal mostren les Clau i les Confirmat.

- **Clau**
  - Per a cada tàctica, el fet més important de l'incident: un, i com a molt dos si tots dos són decisius. Per exemple, a Accés a credencials, el bolcat de LSASS que dona l'administrador del domini, no cada eina que l'atacant prova.
  - Totes les Contramesures: Contenció, Erradicació, Recuperació, Disrupció i Remediació.
  - Totes les Comunicacions.
  - L'alerta que fa reaccionar l'equip, si n'hi ha cap.
- **Confirmat:** la resta de fets demostrats per alguna evidència.
- **Potser:** indicis que no s'han pogut confirmar.
- **Descartat:** activitat revisada que és legítima. Es deixa a la bitàcola perquè consti que s'ha revisat.

## Descripció

- Ha de dir què significa el fet, no què posa l'evidència. Escriu "Bolcat de la memòria de LSASS, que exposa les credencials de l'administrador adm.garcia" i no la línia de comandes sencera.
- Com a molt **120 caràcters**, que és el que cap a la caixa de la cronologia. Si una fila Clau no hi cap, l'informe d'importació avisa.
- No hi posis mides de fitxer, volums de dades, hashos, PID, recomptes de peticions, durades ni cap altre detall que no canviï la interpretació. Els indicadors (hashos, IP, dominis) van a la fulla IOC.
- No hi copiïs l'esdeveniment cru ni hi enganxis fragments de logs.
- No hi escriguis mai secrets: ni contrasenyes, ni hashos NTLM, ni tokens, ni claus d'API, encara que surtin a l'evidència. N'hi ha prou de dir que han quedat exposats ("contrasenya de svc_sql en text pla").

### Registre i estil

La cronologia acaba dins d'un informe tècnic, i les descripcions s'hi han de poder llegir com a part del text: amb un registre formal i precís, i sense sonar a plantilla.

- **No comencis les frases amb "L'atacant".** Qui actua ja es dedueix del Tipus i de la Tàctica. Fes servir:
  - substantius d'acció: "Extracció de la base de dades NTDS.dit amb ntdsutil";
  - formes impersonals: "S'habilita xp_cmdshell per executar ordres del sistema";
  - el sistema o l'objecte com a subjecte: "Una GPO nova desactiva la protecció de Defender a tots els equips del domini";
  - quan qui actua és algú concret, digues qui: "L'usuària descarrega el fitxer ZIP", "El SOC escala l'incident".
- **Varia l'estructura.** Dues files seguides no haurien de començar igual. Si tres files comencen per "Sessió RDP...", reformula'n alguna ("Accés per RDP al servidor de salt...", "Connexió RDP des del rang VPN...").
- **Situa el fet dins de l'incident quan ho aporta.** El primer fet d'una fase es pot marcar com a tal: "Primers indicis d'explotació", "Primer salt a la xarxa interna", "Primera execució de codi maliciós", "S'estableix el canal de C2", "Inici del xifratge".
- **Ajusta la seguretat de l'afirmació a l'evidència.** Per a un fet demostrat, fes servir l'indicatiu, sense matisos. Per a una fila Potser: "Indicis de...", "compatible amb...". No hi posis "possiblement" ni "sembla que" en files Confirmat o Clau.
- **Fes servir vocabulari tècnic precís en català:** restabliment de contrasenyes (no "reset"), aïllament de xarxa, deshabilitació de comptes, sortida de dades, canal de comandament i control (C2), controlador de domini. Els noms d'eines i d'objectes tècnics (PsExec, krbtgt, DCSync, GPO) es mantenen tal com són.
- **Respostes i comunicacions:** descriu l'acció i el seu abast. Per exemple, "Aïllament de xarxa dels servidors compromesos des de la consola EDR" o "Presentació de denúncia davant els Mossos d'Esquadra".

Pautes orientatives per tàctica (adapta-les al cas, no les repeteixis literalment):

| Tàctica | Formulacions possibles |
|---|---|
| Reconeixement | Escaneig automatitzat de..., Indicis de password spraying contra... |
| Accés inicial | Primers indicis d'explotació..., Primer accés a la xarxa: sessió VPN amb..., Recepció d'un correu de pesca que... |
| Execució | Primera execució de codi maliciós..., S'executa..., Desplegament de... |
| Persistència | ... queda configurat com a servei..., Persistència a l'inici de sessió mitjançant... |
| Escalada de privilegis | Obtenció de privilegis de SYSTEM..., El compte ... s'afegeix al grup... |
| Accés a credencials | Bolcat de la memòria de LSASS, que exposa..., Extracció de..., Replicació DCSync de... |
| Descobriment | Reconeixement de l'Active Directory amb..., Escaneig de ports cap a... |
| Moviment lateral | Primer salt a la xarxa interna..., Sessió RDP al controlador de domini..., Execució remota a ... mitjançant... |
| C2 | S'estableix el canal de C2..., Comunicacions periòdiques cap a... |
| Recol·lecció / Exfiltració | Preparació de dades per a l'extracció..., Sortida de dades cap a ... per... |
| Impacte | Inici del xifratge a..., El xifratge s'estén a..., Eliminació dels punts de restauració... |
| Alerta | L'EDR detecta..., El SIEM genera una alerta..., ... però l'alerta queda sense gestionar |

## Font Evidència

- Un sol artefacte per fila: sense `;` ni llistes.
- Si l'evidència és un fitxer, posa'n la ruta completa. Per als `.evtx`, afegeix-hi l'EID entre parèntesis i res més: `C:\Windows\System32\winevt\Logs\Security.evtx (EID 4624)`. No hi copiïs el contingut de l'esdeveniment.
- Altres fitxers: `D:\$MFT`, `C:\Users\m.puig\NTUSER.DAT`, `D:\inetpub\logs\LogFiles\W3SVC2\u_ex260302.log`, `/var/log/auth.log`.
- Si l'artefacte és d'un altre equip, posa davant el nom de l'equip: `SRV-DC01: C:\Windows\System32\winevt\Logs\Security.evtx (EID 4769)`.
- Si no és un fitxer, posa el sistema o el document d'on surt: `Consola EDR`, `SIEM`, `Proxy PRX01: access.log`, `Tallafoc perimetral FW-EXT01: registre de trànsit`.

## Comunicacions

Les comunicacions marquen les fites de gestió de l'incident: Tipus `Comunicació`, Tàctica `Comunicació`, Rellevància `Clau`, Host, Source, Destination i Usuari amb `-`. Fes una fila per a cada comunicació, encara que en surtin diverses alhora:

- Notificació de la bretxa de dades personals a l'APDCat.
- Denúncia als Mossos d'Esquadra.
- Notificació al CSIRT de referència.
- Avisos interns: equip de guàrdia, comitè de crisi, direcció, plantilla.
- Avisos externs: proveïdors, ciutadania, mitjans.

A Font Evidència hi va el document o el canal que ho acredita: `Formulari de notificació a l'APDCat`, `Justificant de la denúncia`, `Correu enviat al CSIRT`, `Acta del comitè de crisi`.

## Contramesures

Una fila per acció, amb la fase a Tàctica i Rellevància `Clau`. Els equips o indicadors afectats van a Destination: `SRV-WEB01; SRV-SQL01` o `203.0.113.45; cdn-update.example`. A Font Evidència hi va el registre de l'acció: `Consola EDR`, `Registre de canvis del tallafoc` o `Tiquet de resposta`.

## Fulla IOC

Només hi van indicadors que serveixin per detectar o bloquejar l'atacant en un altre lloc: IP, dominis, URL, hashos (preferentment SHA256), User-Agent i comptes creats o robats per l'atacant. **Mai noms de fitxer ni rutes**: el nom o la ruta d'un fitxer maliciós van a Observacions, al costat del seu hash.

| Columna | Què hi va |
|---|---|
| ID | Número correlatiu. |
| IOC | El valor: `198.51.100.77`, `cdn-update.example`, el SHA256 complet... |
| Tipus | IPv4, IPv6, Domain, URL, MD5, SHA1, SHA256, SHA512, User-Agent, Username, Hostname, Cookie o Altres. |
| Data inici (UTC) | La primera vegada que l'IOC apareix a les evidències. |
| Data fi (UTC) | L'última vegada que apareix (per exemple, l'última balisa abans del bloqueig). Si només surt una vegada, la mateixa que la Data inici. |
| Evidència Font | L'artefacte on es veu, amb el mateix format que a la bitàcola. |
| Observacions | On es veu: l'equip i què hi fa. Si és un hash, el tipus i el nom del fitxer: `Executable PE PrintSpoofer64.exe a SRV-SQL01 (escalada a SYSTEM)`. |

Les IP i els dominis interns de l'entitat no són IOC.

## Exemple

| Tipus | Time (UTC) | Host | Source | Destination | Usuari | Rellevància | Tàctica | Descripció | Font Evidència |
|---|---|---|---|---|---|---|---|---|---|
| Esdeveniment | 02/03/2026 03:02:10 | SRV-WEB01 | 203.0.113.45 | SRV-WEB01 | - | Clau | Accés inicial | Primers indicis d'explotació: pujada de fitxers sense autenticació al gestor de continguts | D:\inetpub\logs\LogFiles\W3SVC2\u_ex260302.log |
| Esdeveniment | 02/03/2026 03:02:11 | SRV-WEB01 | - | - | IIS APPPOOL\Portal | Clau | Persistència | Creació de la webshell upd_cache.aspx al directori de pujades del portal | D:\$MFT |
| Esdeveniment | 02/03/2026 03:04:38 | SRV-WEB01 | - | - | IIS APPPOOL\Portal | Confirmat | Execució | El procés del servidor web (w3wp.exe) llança cmd.exe, coherent amb l'ús de la webshell | C:\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx (EID 1) |
| Contramesura | 05/03/2026 08:05:00 | - | - | SRV-WEB01; SRV-SQL01 | - | Clau | Contenció | Aïllament de xarxa dels servidors compromesos des de la consola EDR | Consola EDR |
| Comunicació | 06/03/2026 10:00:00 | - | - | - | - | Clau | Comunicació | Notificació de la bretxa de dades personals a l'APDCat | Formulari de notificació a l'APDCat |

Errors habituals:

- Malament: `Bolcat de LSASS amb comsvcs.dll MiniDump (fitxer de 48 MB a C:\Windows\Temp\x.dmp, PID 712): credencials de...`. Massa llarg i amb detalls innecessaris.
- Malament: Font Evidència `Sysmon EID 10; MFT; Security EID 4624`. Són tres artefactes: han de ser tres files.
- Malament: Font Evidència amb el XML de l'esdeveniment enganxat.

## Comprovació final

Abans de lliurar la bitàcola, comprova que:

1. Les files estan en ordre cronològic i totes les hores són UTC.
2. Cada fila té una sola font.
3. Cap descripció passa de 120 caràcters.
4. Cada tàctica present té una o dues files Clau, i totes les Contramesures i Comunicacions són Clau.
5. Les màquines afectades són a la fulla Màquines amb les seves IP, i les xarxes a la fulla Xarxes.
6. La fulla IOC no té noms de fitxer ni rutes com a IOC, i cada IOC té Data inici i Data fi.
7. En obrir l'Excel a K-Chain, l'informe d'importació no mostra errors ni avisos que comencin per «Guia:». K-Chain comprova l'ordre cronològic, el màxim de files Clau per tàctica, que Contramesures i Comunicacions siguin Clau, les descripcions que comencen per «L'atacant» o que semblen contenir un hash o un secret, i les fonts amb més d'un artefacte o amb l'esdeveniment cru enganxat.
