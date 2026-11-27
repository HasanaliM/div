# Detection ssenariləri və MITRE ATT&CK xəritəsi

Laboratoriyada dörd mənbə (Palo Alto NGFW, Ubuntu/Postfix, Windows Security, IIS) üzrə hücum ssenariləri canlı generatorlarla yaradılıb ([`modul-a/live-generators/`](../modul-a/live-generators/)). Bütün ssenarilərdə ortaq hücumçu IP `185.220.101.45`-dir; Palo Alto generatoru əlavə olaraq `203.0.113.45` ünvanından da istifadə edir. Cribl hər hadisəyə `mitre_technique_id` və `mitre_tactic` sahələrini əlavə edir ([`modul-b/`](../modul-b/)).

## 1. «Operation Red-Chain» — demo ssenarisi

| # | Mənbə | Mərhələ | EventID | MITRE | OpenSearch hits | Monitor |
|---|---|---|---|---|---:|---|
| 1 | Palo Alto | Kəşfiyyat — port scan | 1001 / 1002 | T1046 | 4,848 | PA-FW-Port-Scan |
| 2 | IIS | Directory brute-force (Gobuster) | 4001 | T1595.003 | 16,478 | Web-Directory-Bruteforce |
| 3 | IIS | SQLi / XSS | 4002 · 4003 | T1190 · T1059.007 | 172 (XSS) | SQLi-XSS-Exploitation |
| 4 | Palo Alto | IPS istismarı (Log4j RCE və s.) | 1004 | T1210 | 9,194 | PA-FW-NGFW-IPS-Threat |
| 5 | Windows | RDP brute-force (`0xC000006D`) | 4625 | T1110 | 4,716 | Windows-RDP-SMB-Bruteforce |
| 6 | Windows | PowerShell + backdoor hesab | 4688 · 4720 | T1059.001 · T1136.001 | 796 · 799 | Windows-PrivEsc-PowerShell |
| 7 | Ubuntu | SSH, sudo, backdoor | 2001–2007 | T1110.001 · T1548.003 · T1136.001 | 268 · 157 · 166 | 3 Linux monitoru |
| 8 | Postfix | SMTP SASL / relay | 3101 · 3102 | T1110.001 · T1071.003 | 246 | 2 Postfix monitoru |
| 9 | Palo Alto | C2 / DLP sızması, SYN flood | 1005 · 1006 | T1041 · T1498 | 6,068 · 3,900 | PA-FW-C2-Exfiltration · PA-FW-SYN-Flood-DDoS |

Vahid hücumçu IP üzrə sorğu `source_ip: "185.220.101.45"` 3 saatlıq pəncərədə 4 mənbədən 42,574 hit qaytarıb. Korrelyasiya DQL ilə əl ilə aparılır.

> Hits müxtəlif zaman pəncərələrində (15 dəq / 3 saat) ölçülüb və toplanmır. Mənbə: final təqdimat («Demo ssenarisi: Operation Red-Chain») və üç texniki hesabat. Bütün DQL sübutları: [opensearch-evidence.md](opensearch-evidence.md).

## 2. Linux Auth və Postfix (`event_id`)

| event_id | Proses | Hadisə | Cribl nəticəsi | MITRE | Taktika (lab) | Monitor |
|---|---|---|---|---|---|---|
| 1001, 1002 | CRON | root üçün CRON sessiyasının açılması / bağlanması | Drop | — | — | — |
| 1003 | systemd-logind | lokal tty sessiyası | Route səviyyəsində `devnull` | — | — | — |
| 2001 | sshd | SSH brute-force (invalid user `admin`), `185.220.101.45` | saxlanılır | T1110.001 | Credential Access | SSH Brute-Force Attack |
| 2002 | sshd | SSH brute-force (`root`), `91.240.118.172` | saxlanılır | T1110.001 | Credential Access | SSH Brute-Force Attack |
| 2003 | sshd | brute-force sonrası uğurlu giriş (`ubuntu`, `185.220.101.45`) | saxlanılır | T1078.003 | Initial Access | ayrıca monitor yoxdur |
| 2004 | sudo | sudo ilə root shell (`/bin/bash`) | saxlanılır | T1548.003 | Privilege Escalation | Sudo Privilege Escalation |
| 2005 | sudo | uğursuz sudo cəhdi | saxlanılır | T1548.003 | Privilege Escalation | Sudo Privilege Escalation |
| 2006 | useradd | backdoor hesabının yaradılması | saxlanılır | T1136.001 | Persistence | Backdoor User & Sudo Group |
| 2007 | usermod | backdoor-un `sudo` qrupuna əlavəsi | saxlanılır | T1098 | Persistence | Backdoor User & Sudo Group |
| 3001, 3002 | postfix/smtpd | boş SMTP connect / disconnect | Drop | — | — | — |
| 3101 | postfix/smtpd | SMTP SASL brute-force, `45.155.205.93` | saxlanılır | T1110.001 | Credential Access | SMTP SASL Brute-Force Attack |
| 3102 | postfix/smtpd | `554 5.7.1 Relay access denied`, `103.145.13.42` | saxlanılır | T1071.003 | Initial Access* | SMTP Open Relay / Spam Probing |
| 3103–3105 | postfix/qmgr, smtp | rutin poçt çatdırılması | Drop | — | — | — |

\* Rəsmi MITRE təsnifatında T1071.003 (Mail Protocols) Command and Control taktikasına aiddir. Laboratoriyada 3102 üçün `Initial Access` şərti xəritələnmə kimi saxlanılıb; ətraflı izah [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) (bölmə 7.3).

İlkin altı ssenarinin dizaynı və yekun realizə statusu (məs. Outbound Spam ssenarisinin monitor-u yoxdur): [`modul-a/live-generators/linux-postfix/`](../modul-a/live-generators/linux-postfix/) (bölmə 3.1).

## 3. Windows Security və IIS (`EventID`)

| EventID | Mənbə | Hadisə | Cribl nəticəsi | MITRE | Taktika | Monitor |
|---|---|---|---|---|---|---|
| 4000 | IIS W3C | normal veb sorğusu | 200 / 304 → Drop; digər status kodları `web_traffic` kimi saxlanılır | — | — | — |
| 4001 | IIS W3C | directory brute-force (Gobuster/3.6, 404) | saxlanılır | T1595.003 | Reconnaissance | Web-Directory-Bruteforce |
| 4002 | IIS W3C | SQL injection (sqlmap, `xp_cmdshell`) | saxlanılır, parol maskalanır | T1190 | Initial Access | SQLi-XSS-Exploitation |
| 4003 | IIS W3C | XSS (`<script>alert(1)</script>`) | saxlanılır | T1059.007 | Execution | SQLi-XSS-Exploitation |
| 4624 / 4634 / 4672 | Windows Security | `svc_webpool` servis girişləri | Drop | — | — | — |
| 4625 | Windows Security | RDP/SMB brute-force (6 ×, LogonType 10, `0xC000006D`) | saxlanılır | T1110 | Credential Access | Windows-RDP-SMB-Bruteforce |
| 4688 | Windows Security | `powershell.exe -enc` | saxlanılır | T1059.001 | Execution | Windows-PrivEsc-PowerShell |
| 4720 | Windows Security | `backdoor_admin` hesabının yaradılması | saxlanılır | T1136.001 | Persistence | Windows-PrivEsc-PowerShell |

Ssenarilərin generatordakı realizəsi: [`modul-a/live-generators/windows-iis/`](../modul-a/live-generators/windows-iis/) (bölmə 5).

## 4. Palo Alto NGFW (`EventID`)

| EventID | Ssenari | Cribl nəticəsi | MITRE | Taktika | Monitor |
|---|---|---|---|---|---|
| 1000 | normal trafik və səs-küy (75%): Cribl-ə log axını, outbound SSL / DNS | Drop | — | — | — |
| 1001 / 1002 | port scan və kəşfiyyat (`Block-Inbound-Scan` deny, açıq port 80) | saxlanılır | T1046 | Discovery | PA-FW-Port-Scan, ümumi Network-Port-Scan |
| 1003 | «Operation Red-Chain»: IIS / RDP / SSH / SMTP hücum korrelyasiyası | saxlanılır, payload maskalanır | T1110 / T1190 | Credential Access / Initial Access | — (çarpaz mənbə korrelyasiyası) |
| 1004 | IPS / Threat Prevention (`reset-both`) | saxlanılır, payload maskalanır | T1210 | Lateral Movement | PA-FW-NGFW-IPS-Threat |
| 1005 | outbound C2 və DLP sızması | saxlanılır, kart / parol / JWT maskalanır | T1041 | Exfiltration | PA-FW-C2-Exfiltration |
| 1006 | perimetr SYN flood / DDoS | saxlanılır | T1498 | Impact | PA-FW-SYN-Flood-DDoS |

Ssenarilərin generatordakı realizəsi: [`modul-a/live-generators/palo-alto/`](../modul-a/live-generators/palo-alto/) (bölmə 2.2).

## 5. MITRE ATT&CK — taktika üzrə icmal

| Taktika | Texnika | Mənbə (event ID) |
|---|---|---|
| Reconnaissance | T1595.003 — Active Scanning: Wordlist Scanning | IIS 4001 |
| Discovery | T1046 — Network Service Discovery | PA 1001 / 1002 |
| Initial Access | T1190 — Exploit Public-Facing Application | IIS 4002, PA 1003 |
| Initial Access | T1078.003 — Valid Accounts: Local Accounts | Linux 2003 |
| Initial Access (lab) | T1071.003 — Application Layer Protocol: Mail Protocols | Postfix 3102 |
| Credential Access | T1110 — Brute Force | Windows 4625, PA 1003 |
| Credential Access | T1110.001 — Brute Force: Password Guessing | Linux 2001 / 2002, Postfix 3101 |
| Execution | T1059.001 — PowerShell | Windows 4688 |
| Execution | T1059.007 — JavaScript | IIS 4003 |
| Privilege Escalation | T1548.003 — Sudo and Sudo Caching | Linux 2004 / 2005 |
| Persistence | T1136.001 — Create Account: Local Account | Linux 2006, Windows 4720 |
| Persistence | T1098 — Account Manipulation | Linux 2007 |
| Lateral Movement | T1210 — Exploitation of Remote Services | PA 1004 |
| Exfiltration | T1041 — Exfiltration Over C2 Channel | PA 1005 |
| Impact | T1498 — Network Denial of Service | PA 1006 |
