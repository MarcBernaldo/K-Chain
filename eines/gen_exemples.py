"""Regenera les bitàcoles d'exemple, la plantilla i l'exemple incrustat de k-chain.html.

Les dades de cada escenari (files de la Bitàcola i IOC) són en aquest fitxer. L'script les
escriu sobre els .xlsx existents, de manera que es conserven els formats, les taules, els
desplegables i les fulles ocultes. També reescriu la fulla Instruccions (un resum de
GUIA_LLM.md) i la llista de tipus d'IOC de la Llegenda.

Abans d'escriure, comprova que cada exemple segueix la guia: ordre cronològic, descripcions
de 120 caràcters com a màxim, una sola font per fila, Contramesures i Comunicacions Clau,
com a molt dues files Clau d'Esdeveniment per tàctica i cap ruta ni nom de fitxer com a IOC.

Ús (cal openpyxl):  python eines/gen_exemples.py
Després, obre k-chain.html?selftest per comprovar que tot continua bé.
"""
import collections, copy, hashlib, json, re, sys
from datetime import datetime
from pathlib import Path
import openpyxl

ROOT = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent.parent)

EVTX = 'C:\\Windows\\System32\\winevt\\Logs\\'
def ev(log, eid): return f'{EVTX}{log}.evtx (EID {eid})'
SEC = lambda e: ev('Security', e)
SYS = lambda e: ev('System', e)
SYSMON = lambda e: ev('Microsoft-Windows-Sysmon%4Operational', e)
PSOP = ev('Microsoft-Windows-PowerShell%4Operational', 4104)
TASK = ev('Microsoft-Windows-TaskScheduler%4Operational', 106)
GPOP = ev('Microsoft-Windows-GroupPolicy%4Operational', 5016)
DEFOP = ev('Microsoft-Windows-Windows Defender%4Operational', 5001)
APPEV = ev('Application', 325)
IIS = 'D:\\inetpub\\logs\\LogFiles\\W3SVC2\\u_ex260302.log'
SQLLOG = 'C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Log\\ERRORLOG'
BKPLOG = 'C:\\ProgramData\\Backup\\Logs\\console.log'
PROXY = 'Proxy PRX01: access.log'
FWEXT = 'Tallafoc perimetral FW-EXT01: registre de trànsit'
FWINT = 'Tallafoc intern FW-INT01: registre de trànsit'
VPNLOG = 'Concentrador VPN FW-VPN01: registre d\'autenticació'
EDR = 'Consola EDR'
TICKET = 'Tiquet de resposta'

def R(tipus, t, host, src, dst, user, rel, tac, desc, font, vector=None):
    dom = None if host in (None, '-') else 'ENTITAT'
    return [tipus, datetime.strptime(t, '%Y-%m-%d %H:%M:%S' if t.count(':') == 2 else '%Y-%m-%d %H:%M'),
            host, dom, src, dst, user, rel, tac, desc, font, vector]
def E(t, host, src, dst, user, rel, tac, desc, font, vector=None): return R('Esdeveniment', t, host, src, dst, user, rel, tac, desc, font, vector)
def A(t, host, rel, tac, desc, font): return R('Alerta', t, host, '-', '-', '-', rel, tac, desc, font)
def C(t, host, dst, tac, desc, font=TICKET): return R('Contramesura', t, host, '-', dst, '-', 'Clau', tac, desc, font)
def M(t, desc, font): return R('Comunicació', t, '-', '-', '-', '-', 'Clau', 'Comunicació', desc, font)

# ---------- 01 / 02: portal web ----------
WEB_COMMON = [
    E('2026-02-24 10:12', '-', 'cdn-update.example', '-', '-', 'Confirmat', 'Desenvolupament de recursos', 'Registre del domini cdn-update.example, que més endavant actua com a servidor de C2', "Intel·ligència d'amenaces: WHOIS"),
    E('2026-03-02 02:14:51', 'SRV-WEB01', '203.0.113.45', 'SRV-WEB01', '-', 'Confirmat', 'Reconeixement', 'Escaneig automatitzat del portal web amb Nuclei des de 203.0.113.45', IIS),
    E('2026-03-02 03:02:10', 'SRV-WEB01', '203.0.113.45', 'SRV-WEB01', '-', 'Clau', 'Accés inicial', "Primers indicis d'explotació: pujada de fitxers sense autenticació al gestor de continguts", IIS, 'Explotació de vulnerabilitat'),
    E('2026-03-02 03:02:11', 'SRV-WEB01', '-', '-', 'IIS APPPOOL\\Portal', 'Clau', 'Persistència', 'Creació de la webshell upd_cache.aspx al directori de pujades del portal', 'D:\\$MFT'),
    E('2026-03-02 03:04:37', 'SRV-WEB01', '203.0.113.45', 'SRV-WEB01', 'IIS APPPOOL\\Portal', 'Clau', 'Execució', "Primeres ordres a través de la webshell per reconèixer l'equip i el domini", IIS),
    E('2026-03-02 03:04:38', 'SRV-WEB01', '-', '-', 'IIS APPPOOL\\Portal', 'Confirmat', 'Execució', "El procés del servidor web (w3wp.exe) llança cmd.exe, coherent amb l'ús de la webshell", SYSMON(1)),
    A('2026-03-02 03:04:40', 'SRV-WEB01', 'Confirmat', 'Execució', "L'antivirus alerta d'un comportament de webshell, però l'alerta queda sense gestionar", 'Consola antivirus'),
    E('2026-03-02 03:21:15', 'SRV-WEB01', '-', '-', 'IIS APPPOOL\\Portal', 'Confirmat', 'Persistència', "Desplegament d'una segona webshell, cache_err.aspx, amb un nom que imita els fitxers del portal", 'D:\\$MFT'),
    E('2026-03-02 03:33:02', 'SRV-WEB01', '-', '-', 'IIS APPPOOL\\Portal', 'Confirmat', 'Accés a credencials', 'Accés al web.config, que conté en text pla la contrasenya del compte de servei svc_sql', IIS),
    E('2026-03-02 03:41:48', 'SRV-WEB01', '172.16.10.20', '10.20.0.0/24', 'IIS APPPOOL\\Portal', 'Confirmat', 'Descobriment', 'Escaneig de ports cap a la VLAN de servidors des del portal de la DMZ', FWINT),
    E('2026-03-03 01:10:22', 'SRV-SQL01', 'SRV-WEB01', 'SRV-SQL01', 'ENTITAT\\svc_sql', 'Clau', 'Moviment lateral', 'Primer salt a la xarxa interna: connexió MSSQL a SRV-SQL01 amb el compte svc_sql', SQLLOG),
    E('2026-03-03 01:10:40', 'SRV-SQL01', '-', '-', 'ENTITAT\\svc_sql', 'Confirmat', 'Execució', "S'habilita xp_cmdshell per executar ordres del sistema des de SQL Server", SQLLOG),
    E('2026-03-03 01:12:40', 'SRV-SQL01', '-', '-', 'NT SERVICE\\MSSQLSERVER', 'Confirmat', 'Execució', "Descàrrega d'un implant amb certutil i càrrega en memòria mitjançant PowerShell", PSOP),
    E('2026-03-03 01:13:05', 'SRV-SQL01', '10.20.0.30', 'cdn-update.example', 'NT SERVICE\\MSSQLSERVER', 'Clau', 'C2', "S'estableix el canal de C2: balisa HTTPS periòdica cap a cdn-update.example", PROXY),
    E('2026-03-03 01:30:19', 'SRV-SQL01', '-', '-', 'NT AUTHORITY\\SYSTEM', 'Clau', 'Escalada de privilegis', 'Obtenció de privilegis de SYSTEM a SRV-SQL01 amb PrintSpoofer', SYSMON(1)),
    E('2026-03-03 01:44:51', 'SRV-SQL01', '-', '-', 'NT AUTHORITY\\SYSTEM', 'Clau', 'Accés a credencials', "Bolcat de la memòria de LSASS, que exposa les credencials de l'administrador adm.garcia", SYSMON(10)),
    A('2026-03-03 01:44:52', 'SRV-SQL01', 'Confirmat', 'Accés a credencials', "L'EDR detecta l'accés a LSASS amb severitat mitjana i no hi aplica cap resposta automàtica", EDR),
    E('2026-03-03 02:05:10', 'SRV-SQL01', 'SRV-SQL01', 'SRV-DC01, SRV-DC02, SRV-FS01, SRV-APP01, SRV-BKP01, ESX-01', 'ENTITAT\\adm.garcia', 'Clau', 'Descobriment', "Reconeixement de l'Active Directory amb AdFind i SharpHound des de SRV-SQL01", SYSMON(1)),
]
EX01 = WEB_COMMON + [
    E('2026-03-03 02:31:44', 'SRV-DC01', '10.20.0.30', '10.20.0.10', 'ENTITAT\\adm.garcia', 'Confirmat', 'Moviment lateral', 'Sessió RDP al controlador de domini SRV-DC01 amb el compte adm.garcia', SEC(4624)),
    E('2026-03-03 02:48:09', 'SRV-DC01', '-', '-', 'ENTITAT\\adm.garcia', 'Confirmat', 'Accés a credencials', 'Extracció de la base de dades NTDS.dit amb ntdsutil', APPEV),
    E('2026-03-03 03:02:33', 'SRV-DC01', '-', '-', 'ENTITAT\\adm.garcia', 'Clau', 'Debilitament de defenses', 'Una GPO nova desactiva la protecció de Defender a tots els equips del domini', 'C:\\Windows\\SYSVOL\\domain\\Policies\\{6AC1786C-016F-11D2-945F-00C04FB984F9}\\Machine\\Registry.pol'),
    E('2026-03-03 03:05:00', 'SRV-DC01', '-', '-', 'ENTITAT\\adm.garcia', 'Clau', 'Ocultació', 'Eines desades a C:\\PerfLogs amb noms de processos del sistema per passar desapercebudes', 'C:\\$MFT'),
    E('2026-03-03 03:10:00', 'SRV-DC01', '-', '-', 'ENTITAT\\adm.garcia', 'Potser', 'Ocultació', "Indicis d'esborrat del registre de PowerShell, sense entrades a partir de les 03:09", f'{EVTX}Windows PowerShell.evtx'),
    E('2026-03-04 21:15:40', 'SRV-FS01', 'SRV-DC01', 'SRV-FS01', 'ENTITAT\\adm.garcia', 'Confirmat', 'Moviment lateral', 'Execució remota al servidor de fitxers SRV-FS01 mitjançant PsExec', SYS(7045)),
    E('2026-03-04 21:30:12', 'SRV-FS01', '10.30.0.14', 'SRV-FS01', 'ENTITAT\\adm.puig', 'Descartat', 'Moviment lateral', 'Accés SMB des de PC-ADM-014 revisat: correspon a tasques legítimes de sistemes', SEC(4624)),
    E('2026-03-04 22:02:10', 'SRV-FS01', '-', '-', 'ENTITAT\\adm.garcia', 'Clau', 'Recol·lecció', "Preparació de dades per a l'extracció: compressió de les carpetes de Contractació i RRHH", SYSMON(1)),
    E('2026-03-05 00:20:07', 'SRV-FS01', '10.20.0.20', '198.51.100.77', 'ENTITAT\\adm.garcia', 'Clau', 'Exfiltració', 'Sortida de dades cap a 198.51.100.77 per SFTP amb rclone', FWEXT),
    E('2026-03-05 04:12:00', 'SRV-BKP01', 'SRV-DC01', 'SRV-BKP01', 'ENTITAT\\adm.garcia', 'Confirmat', 'Moviment lateral', 'Sessió Accés per RDP al servidor de còpies SRV-BKP01 de seguretat SRV-BKP01', SEC(4624)),
    E('2026-03-05 04:20:31', 'SRV-BKP01', '-', '-', 'ENTITAT\\adm.garcia', 'Clau', 'Impacte', 'Eliminació dels treballs i dels punts de restauració del repositori local de còpies', BKPLOG),
    E('2026-03-05 04:35:10', 'SRV-JUMP01', 'SRV-DC01', 'SRV-JUMP01', 'ENTITAT\\adm.garcia', 'Confirmat', 'Moviment lateral', 'Accés per RDP al servidor de salt de la VLAN de gestió', SEC(4624)),
    E('2026-03-05 04:38:00', 'SRV-JUMP01', '-', '-', 'ENTITAT\\adm.garcia', 'Confirmat', 'Accés a credencials', "Obertura del KeePass de l'equip de sistemes, protegit amb una contrasenya reutilitzada", 'C:\\Users\\adm.garcia\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\sistemes.kdbx.lnk'),
    E('2026-03-05 04:41:22', 'ESX-01', 'SRV-JUMP01', 'ESX-01', 'root', 'Confirmat', 'Moviment lateral', "Accés SSH a l'hipervisor ESX-01 amb el compte root", '/var/log/auth.log'),
    E('2026-03-05 05:02:18', 'ESX-01', '-', '-', 'root', 'Clau', 'Impacte', "Aturada de les màquines virtuals i xifratge dels seus discs a l'hipervisor", '/var/log/shell.log'),
    E('2026-03-05 05:05:00', 'SRV-FS01', '-', '-', 'ENTITAT\\adm.garcia', 'Confirmat', 'Impacte', 'Xifratge de les unitats compartides de SRV-FS01 i aparició de la nota de rescat', 'D:\\$MFT'),
    A('2026-03-05 05:06:12', 'SRV-FS01', 'Clau', 'Impacte', "L'EDR detecta xifratge massiu i atura el procés quan part de les dades ja estan xifrades", EDR),
    M('2026-03-05 06:30', 'El servei de guàrdia rep els primers avisos de serveis no disponibles', 'Telèfon de guàrdia'),
    M('2026-03-05 07:00', 'Convocatòria del comitè de crisi i informació a la direcció', 'Acta del comitè de crisi'),
    C('2026-03-05 07:40', '-', '203.0.113.45; 198.51.100.77; cdn-update.example', 'Contenció', "Bloqueig al tallafoc i al proxy de les IP i el domini vinculats a l'incident", 'Registre de canvis del tallafoc'),
    C('2026-03-05 08:05', '-', 'SRV-WEB01; SRV-SQL01; SRV-FS01', 'Contenció', "Aïllament de xarxa dels servidors compromesos des de la consola EDR", EDR),
    M('2026-03-05 09:00', "Notificació de l'incident al CSIRT de referència", 'Correu enviat al CSIRT'),
    C('2026-03-05 12:00', 'SRV-DC01', '-', 'Erradicació', 'Doble restabliment de krbtgt i dels comptes privilegiats; retirada de la GPO maliciosa'),
    M('2026-03-05 18:00', "Presentació de denúncia davant els Mossos d'Esquadra", 'Justificant de la denúncia'),
    C('2026-03-06 09:00', 'SRV-WEB01', '-', 'Erradicació', 'Reinstal·lació del portal web amb la versió corregida del gestor de continguts'),
    M('2026-03-06 10:00', "Notificació de la bretxa de dades personals a l'APDCat", "Formulari de notificació a l'APDCat"),
    C('2026-03-06 18:00', 'SRV-FS01', 'SRV-FS01; ESX-01', 'Recuperació', 'Restabliment dels serveis a partir de la còpia immutable de NAS-BKP02'),
    M('2026-03-07 09:00', 'Comunicat extern a la ciutadania sobre la interrupció del servei', 'Nota publicada al web'),
]
EX02 = WEB_COMMON + [
    A('2026-03-03 02:06:30', 'SRV-SQL01', 'Clau', 'Descobriment', 'El SOC detecta consultes LDAP massives des del servidor SQL, amb patró de SharpHound', 'SIEM'),
    M('2026-03-03 02:40', "El SOC escala l'incident a l'equip de guàrdia i a la direcció", 'Tiquet del SOC'),
    C('2026-03-03 02:55', '-', 'SRV-SQL01; SRV-WEB01', 'Contenció', "Aïllament de xarxa de SRV-SQL01 i SRV-WEB01 des de la consola EDR", EDR),
    C('2026-03-03 03:10', '-', '203.0.113.45; cdn-update.example', 'Contenció', "Bloqueig de la IP d'origen i del domini de C2 al perímetre", 'Registre de canvis del tallafoc'),
    C('2026-03-03 10:00', 'SRV-DC01', '-', 'Erradicació', 'Restabliment de les contrasenyes de svc_sql i adm.garcia i revocació de les sessions'),
    M('2026-03-03 12:00', "Notificació de l'incident al CSIRT de referència", 'Correu enviat al CSIRT'),
    C('2026-03-04 09:00', 'SRV-WEB01', '-', 'Erradicació', 'Reinstal·lació del portal i del SQL Server, amb xp_cmdshell deshabilitat'),
    C('2026-03-04 16:00', 'SRV-WEB01', '-', 'Recuperació', "Retorn a producció del portal, ara protegit per un WAF"),
    M('2026-03-04 17:00', "Lliurament de l'informe de tancament a la direcció: no hi ha indicis d'exfiltració", 'Informe de tancament'),
]

# ---------- 03 / 04: VPN ----------
def vpn_common(persist_clau):
    return [
        E('2026-05-08 14:02', 'FW-VPN01', '203.0.113.80', 'FW-VPN01', '-', 'Potser', 'Reconeixement', 'Indicis de password spraying contra el concentrador VPN', VPNLOG),
        E('2026-05-11 22:47:13', 'FW-VPN01', '203.0.113.80', '10.99.0.15', 'ext.manteniment', 'Clau', 'Accés inicial', 'Primer accés a la xarxa: sessió VPN amb el compte del proveïdor de manteniment, sense MFA', VPNLOG, 'Credencials vàlides'),
        E('2026-05-11 22:55:40', 'SRV-APP01', '10.99.0.15', 'SRV-APP01', 'ENTITAT\\ext.manteniment', 'Confirmat', 'Moviment lateral', "Connexió RDP des del rang VPN al servidor d'aplicacions SRV-APP01", SEC(4624)),
        E('2026-05-11 23:08:02', 'SRV-APP01', '-', '-', 'ENTITAT\\ext.manteniment', 'Clau', 'Execució', "Instal·lació silenciosa d'AnyDesk a SRV-APP01", SYSMON(1)),
        E('2026-05-11 23:08:30', 'SRV-APP01', '-', '-', 'NT AUTHORITY\\SYSTEM', persist_clau, 'Persistència', "AnyDesk queda configurat com a servei amb inici automàtic i accés desatès", SYS(7045)),
        E('2026-05-11 23:09:11', 'SRV-APP01', '10.20.0.40', 'relay.remote-desk.example', '-', 'Confirmat', 'C2', "Sessions remotes d'AnyDesk a través de relay.remote-desk.example, amb origen 203.0.113.81", 'C:\\ProgramData\\AnyDesk\\ad_svc.trace'),
        E('2026-05-12 01:20:44', 'SRV-APP01', '-', '-', 'ENTITAT\\ext.manteniment', 'Confirmat', 'Execució', "Execució d'un proxy SOCKS amb un nom que imita un procés del sistema (svhost.exe)", SYSMON(1)),
        E('2026-05-12 01:21:00', 'SRV-APP01', 'SRV-APP01', '198.51.100.23', '-', 'Clau', 'C2', 'Túnel SOCKS persistent cap a 198.51.100.23, que fa de segon canal de control', FWEXT),
        E('2026-05-12 01:22:10', 'SRV-APP01', '-', '-', 'NT AUTHORITY\\SYSTEM', 'Confirmat', 'Persistència', 'Es crea la tasca programada SysProxy per reiniciar el proxy cada hora', TASK),
        E('2026-05-12 02:10:33', 'SRV-APP01', '10.20.0.40', '10.20.0.0/24, 10.40.0.0/24, 10.50.0.0/24', 'ENTITAT\\ext.manteniment', 'Clau', 'Descobriment', 'Escaneig de les VLAN de servidors, gestió i còpies amb SoftPerfect NetScan', SYSMON(1)),
        E('2026-05-12 02:40:17', 'SRV-APP01', '-', '-', 'NT AUTHORITY\\SYSTEM', 'Clau', 'Accés a credencials', "Extracció de credencials amb Mimikatz; queda exposat l'administrador del domini adm.lopez", SYSMON(10)),
        A('2026-05-12 02:40:20', 'SRV-APP01', 'Confirmat', 'Accés a credencials', "L'EDR posa l'eina en quarantena, però minuts després s'executa una variant ofuscada", EDR),
    ]
EX03 = vpn_common('Confirmat') + [
    E('2026-05-12 03:05:00', 'SRV-DC01', 'SRV-APP01', 'SRV-DC01', 'ENTITAT\\adm.lopez', 'Clau', 'Moviment lateral', 'Sessió RDP al controlador de domini amb el compte adm.lopez', SEC(4624)),
    E('2026-05-12 03:12:40', 'SRV-DC01', '-', '-', 'ENTITAT\\adm.lopez', 'Confirmat', 'Persistència', 'Creació del compte de domini admin.suport', SEC(4720)),
    E('2026-05-12 03:12:41', 'SRV-DC01', '-', '-', 'ENTITAT\\adm.lopez', 'Clau', 'Persistència', "El compte admin.suport s'afegeix al grup Domain Admins", SEC(4728)),
    E('2026-05-13 21:40:05', 'SRV-BKP01', 'SRV-DC01', 'SRV-BKP01', 'ENTITAT\\admin.suport', 'Confirmat', 'Moviment lateral', 'Accés per RDP al servidor de còpies SRV-BKP01', SEC(4624)),
    E('2026-05-13 21:52:30', 'SRV-BKP01', '-', '-', 'ENTITAT\\admin.suport', 'Confirmat', 'Accés a credencials', 'Obtenció de les credencials emmagatzemades al programari de còpies', PSOP),
    E('2026-05-13 22:10:00', 'SRV-BKP01', 'SRV-BKP01', 'NAS-BKP02', 'ENTITAT\\admin.suport', 'Confirmat', 'Descobriment', 'Revisió dels repositoris de còpia; NAS-BKP02 té la immutabilitat activada', BKPLOG),
    E('2026-05-14 01:00:12', 'SRV-FS01', 'SRV-DC01', 'SRV-FS01', 'ENTITAT\\admin.suport', 'Confirmat', 'Moviment lateral', 'Connexió RDP al servidor de fitxers SRV-FS01', SEC(4624)),
    E('2026-05-14 01:30:00', 'SRV-FS01', '-', '-', 'ENTITAT\\admin.suport', 'Clau', 'Recol·lecció', 'Compressió amb WinRAR de la documentació de Tresoreria i Contractació', SYSMON(1)),
    E('2026-05-14 02:15:44', 'SRV-FS01', 'SRV-FS01', 'files-share.example', 'ENTITAT\\admin.suport', 'Clau', 'Exfiltració', "Transferència de dades amb rclone al servei d'emmagatzematge files-share.example", PROXY),
    E('2026-05-15 02:30:00', 'SRV-DC01', '-', '-', 'ENTITAT\\admin.suport', 'Clau', 'Debilitament de defenses', "Desinstal·lació de l'agent EDR als servidors, que deixen de reportar a la consola", SYS(7036)),
    E('2026-05-15 02:45:10', 'SRV-BKP01', '-', '-', 'ENTITAT\\admin.suport', 'Clau', 'Impacte', 'Eliminació dels treballs i dels punts de restauració locals de còpia', BKPLOG),
    E('2026-05-15 03:00:00', 'SRV-DC01', '-', '-', 'ENTITAT\\admin.suport', 'Confirmat', 'Execució', 'Desplegament del xifrador amb PsExec als servidors llistats a servers.txt', SYSMON(1)),
    E('2026-05-15 03:05:20', 'SRV-FS01', '-', '-', 'ENTITAT\\admin.suport', 'Clau', 'Impacte', 'Inici del xifratge a SRV-FS01 i aparició de la nota de rescat README_RESTORE.txt', 'D:\\$MFT'),
    E('2026-05-15 03:05:40', 'SRV-APP01', '-', '-', 'ENTITAT\\admin.suport', 'Confirmat', 'Impacte', "El servidor de l'aplicació de gestió, SRV-APP01, també queda xifrat", 'C:\\$MFT'),
    A('2026-05-15 03:07:00', 'NAS-BKP02', 'Clau', 'Impacte', "El NAS rebutja els intents de modificar les instantànies gràcies a la immutabilitat", "Registre d'esdeveniments del NAS"),
    M('2026-05-15 06:10', 'Convocatòria del comitè de crisi i informació a la direcció', 'Acta del comitè de crisi'),
    C('2026-05-15 06:30', 'FW-VPN01', '-', 'Contenció', "Desconnexió de la VPN i deshabilitació dels comptes ext.manteniment i admin.suport"),
    C('2026-05-15 06:45', '-', '203.0.113.80; 203.0.113.81; 198.51.100.23; relay.remote-desk.example; files-share.example', 'Contenció', "Bloqueig perimetral de les IP i els dominis identificats com a IOC", 'Registre de canvis del tallafoc'),
    M('2026-05-15 08:00', "Notificació de l'incident al CSIRT de referència", 'Correu enviat al CSIRT'),
    M('2026-05-15 09:00', "Comunicació al proveïdor de manteniment del compromís del seu compte d'accés", 'Correu enviat al proveïdor'),
    C('2026-05-15 12:00', 'SRV-DC01', '-', 'Erradicació', "Doble restabliment de krbtgt i retirada d'AnyDesk, del proxy SOCKS i de la tasca programada"),
    M('2026-05-15 16:00', "Presentació de denúncia davant els Mossos d'Esquadra", 'Justificant de la denúncia'),
    C('2026-05-16 10:00', 'FW-VPN01', '-', 'Remediació', "MFA obligatori a la VPN; l'accés dels proveïdors passa a requerir aprovació prèvia"),
    M('2026-05-16 12:00', "Notificació de la bretxa de dades personals a l'APDCat", "Formulari de notificació a l'APDCat"),
    C('2026-05-17 20:00', '-', 'SRV-FS01; SRV-APP01', 'Recuperació', 'Restauració de SRV-FS01 i SRV-APP01 a partir de les còpies immutables de NAS-BKP02'),
    M('2026-05-18 09:00', 'Comunicat intern a la plantilla sobre el restabliment dels serveis', 'Correu intern'),
]
EX04 = vpn_common('Clau') + [
    M('2026-05-12 03:00', "El SOC revisa la reincidència de l'alerta i escala l'incident a l'equip de guàrdia", 'Tiquet del SOC'),
    C('2026-05-12 03:20', 'FW-VPN01', '-', 'Contenció', "Tancament de la sessió VPN i deshabilitació del compte ext.manteniment"),
    C('2026-05-12 03:25', 'SRV-APP01', '-', 'Contenció', "Aïllament de xarxa de SRV-APP01 des de la consola EDR", EDR),
    C('2026-05-12 03:40', '-', '203.0.113.80; 203.0.113.81; 198.51.100.23; relay.remote-desk.example', 'Contenció', "Bloqueig perimetral de les IP i els dominis identificats com a IOC", 'Registre de canvis del tallafoc'),
    C('2026-05-12 11:00', 'SRV-DC01', '-', 'Erradicació', "Restabliment de la contrasenya d'adm.lopez i revisió dels comptes creats o modificats"),
    M('2026-05-12 12:30', "Comunicació al proveïdor de manteniment del compromís del seu compte d'accés", 'Correu enviat al proveïdor'),
    M('2026-05-12 12:45', "Notificació de l'incident al CSIRT de referència", 'Correu enviat al CSIRT'),
    C('2026-05-13 10:00', 'SRV-APP01', '-', 'Recuperació', 'Reinstal·lació de SRV-APP01 i retorn a producció'),
    C('2026-05-13 12:00', 'FW-VPN01', '-', 'Remediació', "Activació de l'MFA obligatori a la VPN per a tots els comptes"),
]

# ---------- 05 / 06: correu de pesca ----------
PESCA_COMMON = [
    E('2026-09-15 09:00', '-', 'desconegut', '-', '-', 'Confirmat', 'Reconeixement', "Recopilació d'adreces de correu de l'entitat a partir de fonts obertes", "Intel·ligència d'amenaces"),
    E('2026-09-17 08:00', '-', 'factures-online.example', '-', '-', 'Confirmat', 'Desenvolupament de recursos', 'Registre del domini factures-online.example, emprat després en la campanya de pesca', "Intel·ligència d'amenaces: WHOIS"),
    E('2026-09-21 08:12:05', 'PC-COMP-031', 'factures@factures-online.example', 'PC-COMP-031', 'ENTITAT\\m.puig', 'Clau', 'Accés inicial', "Recepció d'un correu de pesca que suplanta una factura i inclou un enllaç de descàrrega", 'Passarel·la de correu SRV-MAIL01: registre de missatges', 'Correu de pesca'),
    E('2026-09-21 08:13:40', 'PC-COMP-031', '-', '-', 'ENTITAT\\m.puig', 'Confirmat', 'Execució', "L'usuària descarrega el fitxer ZIP, que conté una imatge ISO", 'C:\\Users\\m.puig\\Downloads\\Factura_2026-0921.zip:Zone.Identifier'),
    E('2026-09-21 08:14:30', 'PC-COMP-031', '-', '-', 'ENTITAT\\m.puig', 'Clau', 'Execució', "Primera execució de codi maliciós: l'accés directe Factura.lnk carrega una DLL amb rundll32", SYSMON(1)),
    E('2026-09-21 08:14:52', 'PC-COMP-031', '10.30.1.31', 'office-msupdate.example', 'ENTITAT\\m.puig', 'Clau', 'C2', 'Comunicacions periòdiques de C2 cap a office-msupdate.example', PROXY),
    E('2026-09-21 08:20:00', 'PC-COMP-031', '-', '-', 'ENTITAT\\m.puig', 'Clau', 'Persistència', "Persistència a l'inici de sessió mitjançant la clau Run OneDriveUpdate", 'C:\\Users\\m.puig\\NTUSER.DAT'),
    E('2026-09-21 08:35:12', 'PC-COMP-031', 'PC-COMP-031', 'SRV-DC01, SRV-DC02', 'ENTITAT\\m.puig', 'Clau', 'Descobriment', 'Reconeixement del domini amb nltest, net group i SharpHound', SYSMON(1)),
    E('2026-09-21 09:02:44', 'PC-COMP-031', '-', '-', 'ENTITAT\\m.puig', 'Clau', 'Accés a credencials', 'Sol·licitud massiva de tiquets TGS amb RC4 per a comptes de servei, compatible amb Kerberoasting', 'SRV-DC01: ' + SEC(4769)),
    A('2026-09-21 09:02:50', 'SRV-DC01', 'Confirmat', 'Accés a credencials', "El SIEM genera una alerta de prioritat baixa per l'augment de tiquets TGS amb RC4", 'SIEM'),
    E('2026-09-21 09:20:00', 'PC-COMP-031', '-', '-', 'ENTITAT\\m.puig', 'Confirmat', 'Ocultació', "L'implant migra al procés explorer.exe per injecció de codi", SYSMON(8)),
    E('2026-09-21 09:30:00', 'PC-ADM-014', '-', '-', 'ENTITAT\\adm.puig', 'Descartat', 'Execució', "PowerShell codificat a PC-ADM-014 revisat: és un script d'inventari legítim", PSOP),
]
EX05 = PESCA_COMMON + [
    E('2026-09-22 10:05:33', 'SRV-FS01', 'PC-COMP-031', 'SRV-FS01', 'ENTITAT\\svc_backup', 'Confirmat', 'Moviment lateral', 'Execució remota per WMI a SRV-FS01 amb el compte de servei svc_backup', SEC(4624)),
    E('2026-09-22 10:30:00', 'SRV-DC01', 'SRV-FS01', 'SRV-DC01', 'ENTITAT\\svc_backup', 'Clau', 'Moviment lateral', 'Accés SMB al controlador de domini aprofitant la pertinença a Backup Operators', SEC(4624)),
    E('2026-09-22 10:31:40', 'SRV-DC01', '-', '-', 'ENTITAT\\svc_backup', 'Clau', 'Escalada de privilegis', 'Còpia remota dels hives SAM, SYSTEM i SECURITY del controlador de domini', SEC(5145)),
    E('2026-09-22 10:45:12', 'SRV-DC01', '-', '-', 'ENTITAT\\SRV-DC01$', 'Clau', 'Accés a credencials', 'Replicació DCSync de les credencials de tots els comptes del domini', SEC(4662)),
    E('2026-09-22 11:30:00', 'SRV-FS01', '-', '-', 'ENTITAT\\Administrator', 'Clau', 'Debilitament de defenses', 'Desactivació de la protecció en temps real de Defender a SRV-FS01', DEFOP),
    E('2026-09-22 11:30:20', 'SRV-FS01', '-', '-', 'ENTITAT\\Administrator', 'Confirmat', 'Debilitament de defenses', "El servei de còpies d'ombra passa a estar deshabilitat", SYS(7040)),
    E('2026-09-23 00:10:00', 'SRV-FS01', '-', '-', 'ENTITAT\\Administrator', 'Clau', 'Recol·lecció', 'Compressió de la documentació de Recursos Humans', SYSMON(1)),
    E('2026-09-23 00:40:31', 'SRV-FS01', 'SRV-FS01', '198.51.100.140', 'ENTITAT\\Administrator', 'Clau', 'Exfiltració', 'Sortida de dades per HTTPS amb curl cap a 198.51.100.140', PROXY),
    E('2026-09-23 02:00:00', 'SRV-DC01', '-', '-', 'ENTITAT\\Administrator', 'Clau', 'Execució', "Creació de la GPO «Inventari», que programa l'execució del xifrador a tots els equips", 'C:\\Windows\\SYSVOL\\domain\\Policies\\{8F2A1C3E-5B7D-4E9A-B1C2-3D4E5F6A7B8C}\\Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml'),
    E('2026-09-23 02:05:00', 'PC-RRHH-022', 'SRV-DC01', 'PC-RRHH-022', 'ENTITAT\\Administrator', 'Confirmat', 'Moviment lateral', "En aplicar-se la GPO, el xifrador es copia des de SYSVOL als equips d'usuari", GPOP),
    E('2026-09-23 02:30:00', 'SRV-FS01', '-', '-', 'NT AUTHORITY\\SYSTEM', 'Clau', 'Impacte', 'Xifratge de les unitats compartides de SRV-FS01 i nota de rescat', 'D:\\$MFT'),
    A('2026-09-23 02:31:00', 'SRV-FS01', 'Clau', 'Impacte', "L'EDR detecta xifratge massiu en diversos equips de manera simultània", EDR),
    E('2026-09-23 02:32:00', 'PC-RRHH-022', '-', '-', 'NT AUTHORITY\\SYSTEM', 'Confirmat', 'Impacte', "El xifratge s'estén als equips d'usuari de la VLAN 30, entre ells PC-RRHH-022", EDR),
    M('2026-09-23 07:00', 'Primeres incidències al CAU per fitxers inaccessibles', 'Tiquets del CAU'),
    C('2026-09-23 07:30', '-', 'factures-online.example; office-msupdate.example; 198.51.100.140', 'Contenció', "Bloqueig perimetral dels dominis i la IP vinculats a la campanya", 'Registre de canvis del tallafoc'),
    C('2026-09-23 07:45', 'SRV-DC01', '-', 'Contenció', "Retirada de la GPO maliciosa i desconnexió de la VLAN d'usuaris"),
    M('2026-09-23 08:00', "Notificació de l'incident al CSIRT de referència", 'Correu enviat al CSIRT'),
    M('2026-09-23 09:30', 'Convocatòria del comitè de crisi i informació a la direcció', 'Acta del comitè de crisi'),
    C('2026-09-23 15:00', 'SRV-DC01', '-', 'Erradicació', 'Migració dels comptes de servei a gMSA i doble restabliment de krbtgt i dels privilegiats'),
    M('2026-09-24 10:00', "Notificació de la bretxa de dades personals a l'APDCat", "Formulari de notificació a l'APDCat"),
    M('2026-09-24 12:00', "Presentació de denúncia davant els Mossos d'Esquadra", 'Justificant de la denúncia'),
    C('2026-09-24 20:00', '-', 'SRV-FS01; PC-RRHH-022', 'Recuperació', "Restauració de les dades i reinstal·lació dels equips d'usuari afectats"),
]
EX06 = PESCA_COMMON + [
    M('2026-09-21 10:15', "El SOC vincula l'alerta de Kerberoasting amb el trànsit de C2 i escala l'incident", 'Tiquet del SOC'),
    C('2026-09-21 10:30', 'PC-COMP-031', '-', 'Contenció', "Aïllament de xarxa de PC-COMP-031 des de la consola EDR", EDR),
    C('2026-09-21 10:40', '-', 'factures-online.example; office-msupdate.example', 'Contenció', 'Bloqueig dels dominis de la campanya al proxy i a la passarel·la de correu', 'Registre de canvis del proxy'),
    C('2026-09-21 10:50', 'SRV-MAIL01', '-', 'Contenció', 'Retirada del correu de pesca de totes les bústies'),
    C('2026-09-21 14:00', 'SRV-DC01', '-', 'Erradicació', 'Restabliment de les contrasenyes dels comptes de servei exposats i de m.puig'),
    M('2026-09-21 15:00', "Avís intern a tota l'entitat sobre la campanya de factures falses", 'Correu intern'),
    C('2026-09-22 09:00', 'PC-COMP-031', '-', 'Recuperació', "Reinstal·lació de PC-COMP-031 i retorn a l'usuària"),
    C('2026-09-22 12:00', 'SRV-DC01', '-', 'Remediació', "Bloqueig del muntatge d'ISO per GPO i desactivació de RC4 a Kerberos"),
]

EXAMPLES = {
    '01_web_webshell_ransomware.xlsx': EX01, '02_web_webshell_intrusio.xlsx': EX02,
    '03_vpn_rat_ransomware.xlsx': EX03, '04_vpn_rat_intrusio.xlsx': EX04,
    '05_pesca_kerberoasting_ransomware.xlsx': EX05, '06_pesca_kerberoasting_intrusio.xlsx': EX06,
}

INSTR = [
    ("Bitàcola d'incident", None),
    ('Com omplir-la', "Una fila per fet observat en un sol artefacte, en ordre cronològic. No ajuntis a la mateixa fila evidències de diferents artefactes: si dos artefactes mostren el mateix, són dues files, cadascuna amb la seva hora. La relació entre fets la dona l'ordre temporal. Els desplegables de Tipus, Rellevància, Tàctica i Vector surten de la fulla oculta Llegenda."),
    ('Tipus', "Esdeveniment (acció de l'atacant), Alerta (detecció), Contramesura (acció de resposta) o Comunicació (avís a l'APDCat, als Mossos d'Esquadra, al CSIRT, a la direcció, a la plantilla, a un proveïdor o a l'exterior de l'entitat)."),
    ('Time (UTC)', "Data i hora sempre en UTC, format dd/mm/aaaa hh:mm:ss. És l'hora del fet a l'artefacte, no la de l'anàlisi. Si l'artefacte és en hora local, converteix-la tenint en compte l'horari d'estiu. Un fet sense hora fiable no hi va."),
    ('Host / Source / Destination', "Nom d'equip o IP. Source i Destination admeten diversos valors separats per coma, punt i coma o salt de línia. '-' si no aplica."),
    ('Rellevància', "Clau: el que surt a la cronologia. Marca Clau el fet més important de cada tàctica (un, com a molt dos) i totes les Contramesures i Comunicacions. Confirmat: la resta de fets demostrats (mapa i línia temporal). Potser: indici sense confirmar. Descartat: activitat revisada i legítima."),
    ('Tàctica', "Esdeveniment i Alerta: una de les 15 tàctiques de MITRE ATT&CK. Contramesura: la fase (Contenció, Erradicació, Recuperació, Disrupció o Remediació). Comunicació: Comunicació."),
    ('Descripció', "Què significa el fet, en una frase curta: com a molt uns 120 caràcters, el que cap a la caixa de la cronologia. No copiïs l'esdeveniment ni hi posis mides de fitxer, hashos, recomptes, PID ni detalls que no canviïn la interpretació. Registre d'informe tècnic: sense començar amb «L'atacant», variant l'estructura (Primers indicis d'explotació..., S'estableix el canal de C2..., Aïllament de xarxa de...)."),
    ('Font Evidència', "Un sol artefacte. Si és un fitxer (evtx, registre, $MFT, log...), la ruta completa i, per als evtx, l'EID: C:\\Windows\\System32\\winevt\\Logs\\Security.evtx (EID 4624). No hi enganxis el contingut de l'esdeveniment. Si no és un fitxer, el sistema o document d'origen (Consola EDR, SIEM, Correu enviat a l'APDCat)."),
    ('Secrets', "No escriguis mai contrasenyes, hashos NTLM, tokens ni claus d'API, encara que surtin a l'evidència. N'hi ha prou de dir que han quedat exposats."),
    ('Vector', "Només per a files d'Accés inicial: com va entrar l'atacant. Es pot triar de la llista o escriure'n un altre."),
    ('Xarxes', 'Opcional. Una xarxa o VLAN per fila (DMZ, VLAN 20 Servidors...) amb els rangs CIDR, IP o equips separats per coma. K-Chain dibuixa cada xarxa com una caixa i tracta com a internes les IP públiques que hi apareguin.'),
    ('Màquines', "Nom i IP de cada equip afectat (diverses IP a la mateixa cel·la separades per coma). Serveix perquè K-Chain uneixi l'equip quan surt per nom i per IP."),
    ('IOC', "Només indicadors que aportin valor per detectar o bloquejar: IP, dominis, URL, hashos (SHA256 preferentment), User-Agent o comptes creats o robats per l'atacant. Mai noms de fitxer ni rutes. Data inici: primer cop que es veu; Data fi: últim cop. Observacions: on es veu (equip i context); per a un hash, el tipus i el nom del fitxer."),
    (None, None),
    ('Exemple de fila (no copiar a la Bitàcola)', None),
    ('Tipus', 'Esdeveniment'), ('Time (UTC)', '14/09/2026 07:18:33'), ('Host', 'SRV-WEB01'), ('Domini', 'ENTITAT'),
    ('Source', '203.0.113.45'), ('Destination', 'SRV-WEB01'), ('Usuari', '-'), ('Rellevància', 'Clau'), ('Tàctica', 'Accés inicial'),
    ('Descripció', "Explotació del portal web i càrrega d'una webshell"),
    ('Font Evidència', 'D:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex260914.log'),
    ('Vector', 'Explotació de vulnerabilitat'),
]

def fix_legend(wb):
    leg = wb['Llegenda']
    vals = [leg.cell(r, 11).value for r in range(1, 60)]
    if 'Comunicació' not in vals:
        last = max(i for i, v in enumerate(vals) if v is not None) + 1
        src = leg.cell(last, 11)
        c = leg.cell(last + 1, 11, 'Comunicació'); c._style = copy.copy(src._style)
    n = max(i for i, v in enumerate([leg.cell(r, 11).value for r in range(1, 60)]) if v is not None) + 1
    for dv in wb['Bitàcola'].data_validations.dataValidation:
        if dv.formula1 and '$K$' in dv.formula1: dv.formula1 = f'Llegenda!$K$2:$K${n}'

def fix_instructions(wb):
    ws = wb['Instruccions']
    # Estils agafats de la mateixa fulla: una etiqueta, la capçalera de l'exemple i una fila de l'exemple.
    head_row = next(r for r in range(2, 61) if str(ws.cell(r, 1).value or '').startswith('Exemple de fila'))
    lab, txt = copy.copy(ws['A2']._style), copy.copy(ws['B2']._style)
    head = copy.copy(ws.cell(head_row, 1)._style)
    exlab, exval = copy.copy(ws.cell(head_row + 1, 1)._style), copy.copy(ws.cell(head_row + 1, 2)._style)
    for row in ws.iter_rows(min_row=2, max_row=60, max_col=2):
        for c in row: c.value = None
    ex_start = next(i for i, (a, _) in enumerate(INSTR) if a and a.startswith('Exemple de fila')) + 1
    for i, (a, b) in enumerate(INSTR, start=1):
        if i == 1: continue
        ca, cb = ws.cell(i, 1, a), ws.cell(i, 2, b)
        if i < ex_start: ca._style, cb._style = copy.copy(lab), copy.copy(txt)
        elif i == ex_start: ca._style = copy.copy(head)
        else: ca._style, cb._style = copy.copy(exlab), copy.copy(exval)

def write_rows(wb, rows):
    ws = wb['Bitàcola']
    for r in range(2, 502):
        for c in range(1, 13): ws.cell(r, c).value = None
    for i, row in enumerate(rows, start=2):
        for j, v in enumerate(row, start=1): ws.cell(i, j).value = v

def check(name, rows):
    ts = [r[1] for r in rows]
    assert ts == sorted(ts), f'{name}: files fora d\'ordre'
    for r in rows:
        assert len(r[9]) <= 120, f'{name}: descripció llarga ({len(r[9])}): {r[9]}'
        assert ';' not in (r[10] or ''), f'{name}: més d\'una font: {r[10]}'
        assert r[0] not in ('Contramesura', 'Comunicació') or r[7] == 'Clau', f'{name}: {r[0]} sense Clau: {r[9]}'
        assert not re.match(r"(?i)l'atacant", r[9]), f'{name}: comença amb L\'atacant: {r[9]}'
    n = collections.Counter(r[8] for r in rows if r[0] == 'Esdeveniment' and r[7] == 'Clau')
    assert max(n.values()) <= 2, f'{name}: massa files Clau per tàctica: {n}'


def sha(name): return hashlib.sha256(('k-chain-exemple:' + name).encode()).hexdigest()
def I(ioc, tipus, ini, fi, font, obs):
    d = lambda t: datetime.strptime(t, '%Y-%m-%d %H:%M:%S' if t.count(':') == 2 else '%Y-%m-%d %H:%M')
    return [ioc, tipus, d(ini), d(fi), font, obs]
AMC = 'C:\\Windows\\appcompat\\Programs\\Amcache.hve'
IOC_WEB = [
    I('203.0.113.45', 'IPv4', '2026-03-02 02:14:51', '2026-03-02 03:04:37', IIS, "Escaneig, explotació del portal i ordres a la webshell de SRV-WEB01"),
    I('Nuclei - Open-source project (github.com/projectdiscovery/nuclei)', 'User-Agent', '2026-03-02 02:14:51', '2026-03-02 02:25:40', IIS, "Agent de l'escaneig del portal des de 203.0.113.45"),
    I(sha('upd_cache.aspx'), 'SHA256', '2026-03-02 03:02:11', '2026-03-02 03:33:02', 'D:\\inetpub\\portal\\uploads\\upd_cache.aspx', 'Webshell ASPX upd_cache.aspx a SRV-WEB01'),
    I(sha('cache_err.aspx'), 'SHA256', '2026-03-02 03:21:15', '2026-03-02 03:21:15', 'D:\\inetpub\\portal\\uploads\\cache_err.aspx', 'Webshell ASPX cache_err.aspx a SRV-WEB01 (segona webshell)'),
    I('https://cdn-update.example/static/upd.bin', 'URL', '2026-03-03 01:12:40', '2026-03-03 01:12:40', PSOP, "Descàrrega de l'implant amb certutil des de SRV-SQL01"),
    I(sha('PrintSpoofer64.exe'), 'SHA256', '2026-03-03 01:30:19', '2026-03-03 01:30:19', AMC, 'Executable PE PrintSpoofer64.exe a SRV-SQL01 (escalada a SYSTEM)'),
]
IOC01 = IOC_WEB + [
    I('cdn-update.example', 'Domain', '2026-03-03 01:13:05', '2026-03-05 07:40', PROXY, 'Servidor C2: balisa HTTPS des de SRV-SQL01 fins al bloqueig'),
    I('198.51.100.77', 'IPv4', '2026-03-05 00:20:07', '2026-03-05 04:00:07', FWEXT, "Destí de l'exfiltració SFTP des de SRV-FS01"),
    I(sha('svchost.exe-perflogs'), 'SHA256', '2026-03-05 05:05', '2026-03-05 05:06:12', 'D:\\$MFT', 'Executable PE svchost.exe a C:\\PerfLogs de SRV-FS01 (xifrador)'),
]
IOC02 = IOC_WEB + [
    I('cdn-update.example', 'Domain', '2026-03-03 01:13:05', '2026-03-03 03:10', PROXY, 'Servidor C2: balisa HTTPS des de SRV-SQL01 fins al bloqueig'),
]
IOC_VPN = [
    I('203.0.113.80', 'IPv4', '2026-05-08 14:02', '2026-05-11 22:47:13', VPNLOG, "Password spraying i sessió VPN amb el compte ext.manteniment"),
    I('relay.remote-desk.example', 'Domain', '2026-05-11 23:09:11', '2026-05-12 02:40:17', 'C:\\ProgramData\\AnyDesk\\ad_svc.trace', "Relé d'AnyDesk de les sessions de l'atacant a SRV-APP01"),
    I(sha('svhost.exe'), 'SHA256', '2026-05-12 01:20:44', '2026-05-12 01:22:10', AMC, 'Executable PE svhost.exe a C:\\Users\\Public de SRV-APP01 (proxy SOCKS)'),
    I(sha('m64.exe'), 'SHA256', '2026-05-12 02:40:17', '2026-05-12 02:40:17', AMC, 'Executable PE m64.exe a C:\\Windows\\Temp de SRV-APP01 (Mimikatz ofuscat)'),
]
IOC03 = IOC_VPN + [
    I('203.0.113.81', 'IPv4', '2026-05-11 23:09:11', '2026-05-15 02:20', 'C:\\ProgramData\\AnyDesk\\ad_svc.trace', "IP de l'operador a les sessions d'AnyDesk"),
    I('198.51.100.23', 'IPv4', '2026-05-12 01:21', '2026-05-15 06:45', FWEXT, 'Proxy SOCKS de C2: túnel des de SRV-APP01 fins al bloqueig'),
    I('admin.suport', 'Username', '2026-05-12 03:12:40', '2026-05-15 06:30', SEC(4720), "Compte de domini creat per l'atacant i afegit a Domain Admins"),
    I('files-share.example', 'Domain', '2026-05-14 02:15:44', '2026-05-14 04:02:10', PROXY, "Destí de l'exfiltració amb rclone des de SRV-FS01"),
    I(sha('lck.exe'), 'SHA256', '2026-05-15 03:00', '2026-05-15 03:05:40', AMC, 'Executable PE lck.exe a C:\\Windows\\Temp (xifrador distribuït amb PsExec)'),
]
IOC04 = IOC_VPN + [
    I('203.0.113.81', 'IPv4', '2026-05-11 23:09:11', '2026-05-12 02:40:17', 'C:\\ProgramData\\AnyDesk\\ad_svc.trace', "IP de l'operador a les sessions d'AnyDesk"),
    I('198.51.100.23', 'IPv4', '2026-05-12 01:21', '2026-05-12 03:40', FWEXT, 'Proxy SOCKS de C2: túnel des de SRV-APP01 fins al bloqueig'),
]
IOC_PESCA = [
    I('factures-online.example', 'Domain', '2026-09-21 08:12:05', '2026-09-21 08:13:40', 'Passarel·la de correu SRV-MAIL01: registre de missatges', 'Domini remitent del correu de pesca i de la descàrrega'),
    I('https://factures-online.example/d/Factura_2026-0921.zip', 'URL', '2026-09-21 08:13:40', '2026-09-21 08:13:40', 'C:\\Users\\m.puig\\Downloads\\Factura_2026-0921.zip:Zone.Identifier', 'Enllaç del correu de pesca obert a PC-COMP-031'),
    I(sha('Factura_2026-0921.zip'), 'SHA256', '2026-09-21 08:13:40', '2026-09-21 08:13:40', 'C:\\Users\\m.puig\\Downloads\\Factura_2026-0921.zip', 'Arxiu ZIP Factura_2026-0921.zip amb una imatge ISO'),
    I(sha('invoice.dll'), 'SHA256', '2026-09-21 08:14:30', '2026-09-21 08:20', SYSMON(1), "DLL invoice.dll de l'ISO, carregada amb rundll32 (implant)"),
]
IOC05 = IOC_PESCA + [
    I('office-msupdate.example', 'Domain', '2026-09-21 08:14:52', '2026-09-23 07:30', PROXY, 'Servidor C2: balisa HTTPS des de PC-COMP-031 fins al bloqueig'),
    I('svc_backup', 'Username', '2026-09-22 10:05:33', '2026-09-22 10:31:40', SEC(4624), 'Compte de servei obtingut amb Kerberoasting i usat per moure-se'),
    I('198.51.100.140', 'IPv4', '2026-09-23 00:40:31', '2026-09-23 02:10', PROXY, "Destí de l'exfiltració per HTTPS des de SRV-FS01"),
    I(sha('inventari.exe'), 'SHA256', '2026-09-23 02:05', '2026-09-23 02:32', GPOP, 'Executable PE inventari.exe (xifrador) distribuït per la GPO «Inventari»'),
]
IOC06 = IOC_PESCA + [
    I('office-msupdate.example', 'Domain', '2026-09-21 08:14:52', '2026-09-21 10:40', PROXY, 'Servidor C2: balisa HTTPS des de PC-COMP-031 fins al bloqueig'),
]
IOCS = {'01': IOC01, '02': IOC02, '03': IOC03, '04': IOC04, '05': IOC05, '06': IOC06}
IOC_TYPES = ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA1', 'SHA256', 'SHA512', 'User-Agent', 'Username', 'Hostname', 'Cookie', 'Altres']
# Nova fulla IOC: (capçalera, columna antiga d'on es copia l'estil i l'amplada)
IOC_HEADER = ['ID', 'IOC', 'Tipus', 'Data inici (UTC)', 'Data fi (UTC)', 'Evidència Font', 'Observacions']

def fix_ioc(wb, rows):
    ws = wb['IOC']
    for r in range(1, 502):
        for c in range(1, 8): ws.cell(r, c).value = None
    for j, name in enumerate(IOC_HEADER, start=1): ws.cell(1, j, name)
    for i, (ioc, tipus, ini, fi, font, obs) in enumerate(rows, start=2):
        for j, v in enumerate([i - 1, ioc, tipus, ini, fi, font, obs], start=1): ws.cell(i, j).value = v
    leg = wb['Llegenda']
    for r in range(2, 30): leg.cell(r, 5).value = None
    for i, v in enumerate(IOC_TYPES, start=2): leg.cell(i, 5).value = v
    for dv in ws.data_validations.dataValidation:
        if '$E$' in (dv.formula1 or ''): dv.formula1 = f'Llegenda!$E$2:$E${len(IOC_TYPES) + 1}'

def check_ioc(name, rows):
    for ioc, tipus, ini, fi, font, obs in rows:
        assert tipus in IOC_TYPES and ini <= fi, (name, ioc)
        assert not re.search(r'[\\/]', ioc) or tipus in ('URL', 'User-Agent'), f'{name}: ruta com a IOC: {ioc}'

for fn, rows in EXAMPLES.items():
    check(fn, rows)
    p = f'{ROOT}/exemples/{fn}'
    wb = openpyxl.load_workbook(p)
    write_rows(wb, rows); fix_legend(wb); fix_instructions(wb)
    check_ioc(fn, IOCS[fn[:2]]); fix_ioc(wb, IOCS[fn[:2]])
    wb.save(p)
    print(fn, len(rows), 'files,', sum(r[7] == 'Clau' for r in rows), 'Clau')

p = f'{ROOT}/plantilla/Bitacola_plantilla.xlsx'
wb = openpyxl.load_workbook(p); fix_legend(wb); fix_instructions(wb); fix_ioc(wb, []); wb.save(p)

# Exemple incrustat a k-chain.html (01)
wb = openpyxl.load_workbook(f'{ROOT}/exemples/01_web_webshell_ransomware.xlsx')
def sheet_rows(ws):
    out = []
    for row in ws.iter_rows(values_only=True):
        if all(v is None for v in row): continue
        out.append([v.strftime('%Y-%m-%d %H:%M:%S') if isinstance(v, datetime) else v for v in row])
    return out
sheets = [{'name': n, 'rows': sheet_rows(wb[n])} for n in ('Bitàcola', 'Màquines', 'Xarxes')]
html_p = f'{ROOT}/k-chain.html'
html = open(html_p, encoding='utf-8').read()
new = 'const EXAMPLE_SHEETS = ' + json.dumps(sheets, ensure_ascii=False, indent=0) + ';\n'
html2, n = re.subn(r'const EXAMPLE_SHEETS = \[.*?\n\];\n', lambda m: new, html, count=1, flags=re.S)
assert n == 1
open(html_p, 'w', encoding='utf-8', newline='\n').write(html2)
print('html ok')
