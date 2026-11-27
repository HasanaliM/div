# SOC Detection Lab — layihənin xülasəsi

> Mənbə: `PROJECT_SUMMARY.docx`. Ətraflı sənədlər modul qovluqlarındadır, hesabat bölmələrinin xəritəsi isə [report-map.md](report-map.md) faylındadır.

Bir cümlədə: AWS-də qurulmuş SOC laboratoriyası — 4 mənbənin (Palo Alto NGFW, Ubuntu/Postfix, Windows Server, IIS Web Server) logları Cribl Stream-də SIEM-ə çatmazdan əvvəl təmizlənir, maskalanır, vahid sxemə salınır və MITRE ATT&CK ilə zənginləşdirilir, sonra OpenSearch-də hücumlar aşkarlanır və alert-lər Telegram-a göndərilir.

`Mənbələr → Cribl Stream → OpenSearch (soc-logs) → Alerting → Telegram`

## 1. Məqsəd və problem

- Problem: xam loglar həcmcə böyükdür, rutin səs-küydən ibarətdir (CRON, HTTP 200/304, servis hesabı girişləri, Cribl-ə log ötürmə trafiki), hər mənbənin öz sahə adları var, bəzilərində açıq parol/token/kart nömrəsi olur. Bunları birbaşa SIEM-ə yazmaq indeksi şişirdir, axtarışı yavaşladır və korrelyasiyanı çətinləşdirir.

- Həll — Cribl mənbə ilə SIEM arasında “emal qatı” kimi: lazımsız event-ləri Drop ilə kəsir, lazımsız field-ləri silir, həssas dəyərləri Mask edir, sahələri vahid sxemə (`source_ip`, `user`, `severity`, `action`, `asset_name`, `mitre_*`) gətirir. Nəticədə SIEM-ə yalnız analitik dəyəri olan, korrelyasiyaya hazır hadisələr çatır.

## 2. Arxitektura və şəbəkə

- Bulud: AWS `us-east-1`, VPC `172.31.0.0/16`.

- Palo Alto PA-VM (`PA-VM-PROD01`, m5.xlarge, PAN-OS 11.2.16-h1) — perimetr və seqmentasiya:

  - Mgmt `172.31.201.0/24` (EIP 54.237.180.103), Untrust `172.31.202.0/24` (ethernet1/1, EIP 18.207.40.227), Trust `172.31.200.0/24` (ethernet1/2).

  - Trust-dan bütün çıxış firewall-dan keçir (Trust-RT: `0.0.0.0/0 → PA eth2`); `intrazone/interzone-default` — Deny.

  - Əsas qaydalar: `Allow-Logs-To-Cribl` (TCP 9514), `Allow-Cribl`, `Allow-Web-Access` (TCP 80 → IIS), NAT: `Trust-to-Untrust-NAT`, `Web-to-Windows-NAT`.

- Serverlər:

  - `ubuntu-mail-prod01` — Ubuntu + Postfix, `172.31.200.78` (Trust).

  - `Windows_Server` / `WIN-WEB-PROD01.corp.local` — Windows + IIS, 18.206.108.85; Security Group: TCP 80 yalnız firewall-dan (18.207.40.227/32), RDP yalnız admin IP-dən. Daxili (Private IPv4) IP: `172.31.37.103` (OpenSearch canlı loglarında yoxlanılıb). Generatorun sintetik şablonundakı `172.31.20.15` real server deyil.

  - `VM1-Cribl-Stream` — 184.73.247.58 (m7i-flex.large).

  - `VM2-OpenSearch` — 54.166.29.238 (Dashboards :5601, Bulk API :9200, indeks `soc-logs`).

- Cribl giriş nöqtələri: `linux_syslog` TCP 9514 · `palo_alto_syslog` TCP 6514 · `iis-logs` HTTP 10088.

- Real + sintetik data: real trafik (rsyslog, PA Traffic log, IIS) baza kimi istifadə olunub; hücum ssenariləri Python generatorları ilə canlı axın şəklində verilir: `log_generator.py`/`log_streamer.py` (Linux/Postfix, 1.5 s), `stream_windows_live.py` (Windows/IIS, 2 s), `generate_fw_logs.py` (NGFW, 20 EPS, 75% səs-küy / 25% hücum). Bütün ssenarilərdə ortaq hücumçu IP — 185.220.101.45.

## 3. Komponentlərin icmal cədvəli

| Mənbə | Rolu | Cribl-də emal (Source → Route → Pipeline) | Aşkarlanan təhdidlər / MITRE |
|---|---|---|---|
| Palo Alto NGFW (`PA-VM-PROD01`) | Perimetr, NAT, IPS, DLP | `palo_alto_syslog` → `FW` → `palo_alto_traffic`: Parser (JSON) → Drop → Mask (DLP) → Eval (MITRE, Keep 20 sahə) | Port scan T1046; Red-Chain RDP/SSH T1110/T1190; IPS (Log4j, EternalBlue, SQLi, OpenSSH RCE) T1210; C2/DLP exfiltration T1041; SYN flood T1498 |
| Ubuntu / Postfix (`ubuntu-mail-prod01`) | Linux auth + mail server | `linux_syslog` → `linux-auth-route` / `postfix-mail-route` → `linux-auth-parser` / `postfix-mail-parser`: Regex Extract → Drop → Eval (Add/Update + Remove Fields) | SSH brute-force T1110.001, şübhəli giriş T1078.003, sudo abuse T1548.003, backdoor hesab T1136.001, sudo qrupu T1098, SMTP SASL brute-force T1110.001, relay probing T1071.003 |
| Windows Server (Security log) | OS təhlükəsizlik hadisələri | `iis-logs` → `route-windows-sec` → `pipe-win-security`: Drop → Rename → Eval (MITRE + Remove Fields) | RDP/SMB brute-force (4625) T1110, encoded PowerShell (4688) T1059.001, backdoor_admin (4720) T1136.001 |
| IIS Web Server (W3C log) | Hədəf veb tətbiq | `iis-logs` → `route-windows-iis` → `pipe-iis-w3c`: Parser (17 sahə) → Drop → Mask → Rename → Eval (MITRE, Keep 17 sahə) | Directory brute-force (Gobuster) T1595.003, SQL injection (sqlmap, xp_cmdshell) T1190, XSS T1059.007 |

## 4. Cribl-də əsas emal funksiyaları

- Səs-küyün kəsilməsi (Drop): CRON (1001–1002), boş SMTP sessiyaları və rutin çatdırılma (3001–3002, 3103–3105); IIS 200/304 (4000); `svc_webpool` girişləri (4624/4634/4672); PA `Allow-Logs-To-Cribl`/`Allow-Outbound-*` (1000). `systemd-logind` (1003) Route səviyyəsində `devnull`-a gedir. OpenSearch-də bütün səs-küy sorğuları 0 hits qaytarır.

- Field reduction: `_raw`, syslog header və aralıq sahələr silinir; IIS/PA-da Keep fields (17/20 sahə). Simple Preview: IIS −95.3% bytes, PA −75.9% bytes.

- PII / credential maskalama:

  - IIS: `pass|password|token=` → `***MASKED***`;

  - PA: parol, JWT (`***JWT_MASKED***`), kart nömrəsi (`****-****-****-XXXX`); OpenSearch-də `MASKED` → 179 hits;

  - Linux/Postfix: Mask tətbiq edilməyib — sshd/sudo/Postfix logları parol yazmır; `source_ip`/`user` korrelyasiya üçün qəsdən açıq saxlanılıb.

- Normalizasiya: Rename (`c_ip→source_ip`, `IpAddress→source_ip`, `TargetUserName→user` və s.), vahid `severity`, `action`, `category`, `log_type`, `asset_name`, `os_platform`, `event_id`/`EventID` və `mitre_technique_id`/`mitre_tactic`. Bu, bütün mənbələri bir `source_ip` üzrə axtarmağa imkan verir.

- Davamlılıq: OpenSearch dayandırılanda Cribl Persistent Queue hadisələri diskdə saxlayıb, bərpadan sonra növbə 0-a boşalıb (itki müşahidə olunmayıb). Cribl node yük altında: CPU load ≤ 0.08, 0 xəta.

## 5. Əsas nəticə — səs-küyün azalması, korrelyasiya və alert-lər

Hadisə sayının azalması (Cribl Routes, IN → OUT):

| Axın | Göstərici |
|---|---|
| Palo Alto `FW` | ~70.4% (12 saat: 75.75k → 22.40k), ~70.6% (15 dəq) |
| Linux Auth | 79.5% (ilkin test), 41.7% (1 gün, canlı axın) |
| Postfix Mail | 66.5% (ilkin test), 67.2% (1 gün) |
| IIS `route-windows-iis` | 57.7% (12 saat), 59.5% (15 dəq) |
| Windows Security `route-windows-sec` | 16.2% (12 saat), 39.7% (15 dəq) |

Qeyd: göstəricilər fərqli zaman pəncərələrinə aiddir, toplanmır. Ümumi Cribl axını (12 saat): 157.55k hadisə / 57.43 MB.

Kill Chain — bir IP, bir neçə server (`source_ip: "185.220.101.45"`): eyni sorğu firewall (port scan, Log4j/OpenSSH RCE blokları), IIS (dir brute-force, SQLi, XSS), Windows (RDP brute-force, PowerShell, backdoor_admin) və Ubuntu (SSH brute-force) hadisələrini bir zaman xəttində göstərir: Reconnaissance → Initial Access → Credential Access → Execution → Persistence. Hits: 2,402 (15 dəq), 3,249 (15 dəq), 42,574 (3 saat) — fərqli vaxtlarda ölçülüb. Korrelyasiya vahid sxem sayəsində DQL ilə əl ilə aparılır; avtomatik çoxmərhələli korrelyasiya qaydası yoxdur.

OpenSearch Alerting (Query-level monitor-lar, hər dəqiqə):

- Linux/Postfix — 5: SSH Brute-Force (>5/2 dəq, Sev 2), Sudo Privilege Escalation (>2/1 dəq, Sev 1), Backdoor User & Sudo Group (>1/5 dəq, Sev 2), SMTP SASL Brute-Force (>7/2 dəq, Sev 2), SMTP Open Relay (>9/2 dəq, Sev 3) — 5/5 işə düşüb.

- Windows/IIS — 4: Windows-RDP-SMB-Bruteforce (>4/2 dəq, Sev 2), Windows-PrivEsc-PowerShell (>0/1 dəq, Sev 1), Web-Directory-Bruteforce (>19/1 dəq, Sev 2), SQLi-XSS-Exploitation (>0/2 dəq, Sev 1).

- Palo Alto — 4: PA-FW-SYN-Flood-DDoS (>10/1 dəq, Sev 2), PA-FW-Port-Scan (>15/1 dəq, Sev 2, aktiv alert, 7 alerts), PA-FW-NGFW-IPS-Threat (>0/1 dəq, Sev 1), PA-FW-C2-Exfiltration (>0/1 dəq, Sev 1).

- Ümumi: Network-Port-Scan (>14/1 dəq, Sev 2) — bütün şəbəkə mənbələrini əhatə edən ümumi monitor, PA-FW-yə aid deyil.

- Ümumi monitor sayı: 14 (5 Linux/Postfix + 4 Windows/IIS + 4 Palo Alto + 1 ümumi Network-Port-Scan).

Telegram: OpenSearch Notifications API ilə `SOC-Telegram-Alerts` webhook kanalı (Bot API `sendMessage`) → qapalı `SOC Alerts` kanalı. Əvvəl pilot olaraq bir monitorda UI ilə quruldu, sonra REST API ilə (`_search` + `PUT monitors/{id}`) digər monitorlara tətbiq edildi. Mesaj Mustache şablonudur: monitor adı + Severity + hadisə sayı; alert fatigue-a qarşı throttling (60 dəq). Telegram bildirişləri bütün 14 monitorun trigger-lərinə qoşulub.

## 6. Texnologiya stack-i və komanda üzrə bölgü

Stack: AWS (EC2, VPC, Subnets, Route Tables, Security Groups, Elastic IP) · Palo Alto PA-VM (PAN-OS 11.2) · Ubuntu, Postfix, rsyslog · Windows Server, IIS · Python (log generatorları) · Cribl Stream (Syslog/HTTP Sources, Routes, Pipelines, Persistent Queue) · OpenSearch + Dashboards (Discover/DQL, Alerting, Notifications) · Telegram Bot API · MITRE ATT&CK.

| Üzv | Zona (təqdimat slaydları) |
|---|---|
| Aysel | Giriş və ümumi arxitektura; PA-VM-in qurulması (AWS VPC, subnet-lər, zonalar, Security Policy, NAT); Ubuntu/Postfix + rsyslog; Linux/Postfix sintetik logları; Cribl `linux_syslog`, 2 Route, 2 Pipeline; event_id + MITRE; 5 Linux/Postfix monitoru; Telegram bildirişləri |
| Nilufər | Windows Server/IIS + Security Group izolyasiyası; `stream_windows_live.py`; Cribl `iis-logs` (HTTP 10088), `pipe-iis-w3c`, `pipe-win-security`; 4 Windows/IIS monitoru |
| Həsənəli | Palo Alto logları: Traffic/threat analizi; `generate_fw_logs.py` (“Operation Red-Chain”, IPS, DLP); Cribl `palo_alto_syslog` (6514), `FW` route, `palo_alto_traffic`, DLP Mask; 4 PA-FW monitoru; |
| Fəxri | OpenSearch: `soc-logs` indeksi, Dashboards (Discover/DQL), Alerting və Notifications; Persistent Queue failover testi və Cribl performansı |

Təqdimat üçün əsas mesaj: Cribl mənbədən asılı olaraq hadisə sayını 16%-dən 80%-ə qədər azaldır (firewall üzrə ~70%), parolları və kart nömrələrini SIEM-ə çatmazdan əvvəl gizlədir, 4 fərqli mənbəni bir sxemə gətirir. Bu sayədə bir hücumçu IP-si üzrə tam Kill Chain bir sorğu ilə görünür, alert-lər isə analitikə Telegram-da real vaxtda çatır.
