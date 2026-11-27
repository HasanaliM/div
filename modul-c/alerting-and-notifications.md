# OpenSearch Alerting və Telegram bildirişləri

Bütün monitor-lar `query_level_monitor` tiplidir, hər 1 dəqiqədən bir `soc-logs` indeksində işləyir və zaman pəncərəsində şərtə uyğun hadisələrin sayı həddi keçəndə trigger olur. Trigger-lərin hamısı Telegram SOC Alerts kanalına bağlıdır (14/14).

## Monitor-ların ümumi siyahısı (14)

| # | Qrup | Monitor | MITRE | Hədd / pəncərə | Severity | Müəllif |
|---|---|---|---|---|---|---|
| 1 | Linux | SSH Brute-Force Attack (T1110.001) | T1110.001 | > 5 / 2 dəq | 2 (High) | Aysel |
| 2 | Linux | Sudo Privilege Escalation (T1548.003) | T1548.003 | > 2 / 1 dəq | 1 (Critical) | Aysel |
| 3 | Linux | Backdoor User & Sudo Group Persistence (T1136.001 / T1098) | T1136.001, T1098 | > 1 / 5 dəq | 2 (High) | Aysel |
| 4 | Postfix | SMTP SASL Brute-Force Attack (T1110.001) | T1110.001 | > 7 / 2 dəq | 2 (High) | Aysel |
| 5 | Postfix | SMTP Open Relay / Spam Probing (T1071.003) | T1071.003 | > 9 / 2 dəq | 3 (Medium) | Aysel |
| 6 | Windows | Windows-RDP-SMB-Bruteforce | T1110 | ≥ 5 / 5 dəq | 2 (High) | Nilufər |
| 7 | Windows | Windows-PrivEsc-PowerShell | T1059.001, T1136.001 | ≥ 1 / 5 dəq | 1 (Critical) | Nilufər |
| 8 | IIS | Web-Directory-Bruteforce | T1595.003 | ≥ 10 / 5 dəq | 2 (High) | Nilufər |
| 9 | IIS | SQLi-XSS-Exploitation | T1190, T1059.007 | ≥ 1 / 5 dəq | 1 (Critical) | Nilufər |
| 10 | Palo Alto | PA-FW-Port-Scan | T1046 | > 15 / 1 dəq | 2 (High) | Həsənəli |
| 11 | Palo Alto | PA-FW-SYN-Flood-DDoS | T1498 | > 10 / 1 dəq | 2 (High) | Həsənəli |
| 12 | Palo Alto | PA-FW-NGFW-IPS-Threat | T1210 | > 0 / 1 dəq | 1 (Critical) | Həsənəli |
| 13 | Palo Alto | PA-FW-C2-Exfiltration | T1041 | > 0 / 1 dəq | 1 (Critical) | Həsənəli |
| 14 | Ümumi | Network-Port-Scan (Port-Scan-High-Trigger) | T1046 | > 14 / 1 dəq | 2 (High) | — |

> **Qeydlər.** (1) Windows/IIS hədləri Nilufərin hesabatındakı Cədvəl 12.1-dən və təqdimatdan götürülüb. PROJECT_SUMMARY-də həmin dörd monitor üçün fərqli pəncərə və hədlər yazılıb (>4/2 dəq, >0/1 dəq, >19/1 dəq, >0/2 dəq), ona görə OpenSearch-dəki faktiki konfiqurasiya ilə yoxlanılmalıdır. (2) Windows/IIS hesabatındakı Monitors ekran görüntüsündə 11 monitor görünür; yekun say 14-dür (PROJECT_SUMMARY, təqdimat). (3) Ümumi Network-Port-Scan monitoru bütün şəbəkə mənbələrini əhatə edir və PA-FW-* qrupuna aid deyil.

Linux/Postfix monitor-larının REST API tərifləri: [`monitors/`](monitors/).

## Hissə A — Linux və Postfix monitor-ları

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, bölmə 8.4–8.5.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 8.4. OpenSearch Alerting: Monitor-lar

- OpenSearch Plugins → Alerting bölməsində beş query_level_monitor yaradılıb; hamısı `soc-logs` indeksi və `@timestamp` sahəsi üzərində işləyir.

- Schedule: hər Monitor hər 1 dəqiqədən bir (`interval: 1, unit: MINUTES`) icra olunur; zaman pəncərəsi `{{period_end}}||-Nm` range filtri ilə verilir.

- Monitor 1 (SSH Brute-Force Attack) Visual Editor ilə, qalan dörd Monitor Dev Tools-da `POST _plugins/_alerting/monitors` REST API sorğuları ilə yaradılıb; hər sorğu HTTP 201 (Created) cavabı ilə qəbul olunub. Yaradılma zamanı yaranmış təkrar Sudo Monitor-u silinib.

- Monitor-lar yaradılarkən Trigger-lərdə `actions: []` təyin edilib və Alert-lər yalnız OpenSearch Dashboards → Alerting → Alerts panelində yaranırdı; sonradan bütün Trigger-lərə Telegram bildiriş action-u əlavə edilib (8.6).

| # | Monitor | Event ID / MITRE | Query | Pəncərə | Trigger | Severity |
|---|---|---|---|---|---|---|
| 1 | SSH Brute-Force Attack (T1110.001) | 2001, 2002 / T1110.001 | `cribl_pipe: "linux-auth-parser" AND mitre_technique_id: "T1110.001"` | 2 dəq | > 5 (6+ cəhd) | 2 (High) |
| 2 | Sudo Privilege Escalation (T1548.003) | 2004, 2005 / T1548.003 | `cribl_pipe:"linux-auth-parser" AND (event_id:2004 OR event_id:2005)` | 1 dəq | > 2 (3+ hadisə) | 1 (Critical) |
| 3 | Backdoor User & Sudo Group Persistence (T1136.001 / T1098) | 2006, 2007 / T1136.001, T1098 | `cribl_pipe:"linux-auth-parser" AND (event_id:2006 OR event_id:2007)` | 5 dəq | > 1 (2+ hadisə) | 2 (High) |
| 4 | SMTP SASL Brute-Force Attack (T1110.001) | 3101 / T1110.001 | `cribl_pipe:"postfix-mail-parser" AND event_id:3101` | 2 dəq | > 7 (8+ cəhd) | 2 (High) |
| 5 | SMTP Open Relay / Spam Probing (T1071.003) | 3102 / T1071.003 | `cribl_pipe:"postfix-mail-parser" AND event_id:3102` | 2 dəq | > 9 (10+ rədd) | 3 (Medium) |

![Şəkil 19](images/linux/monitors-list.png)

*Şəkil 19. OpenSearch Dashboards — Yaradılmış 5 ədəd Query-level Monitor siyahısı*

#### Monitor 1 — SSH Brute-Force Attack (T1110.001)

- Məqsəd: sshd üzərindən parol təxmin etmə cəhdlərinin (2001 — invalid user, 2002 — root) 2 dəqiqəlik pəncərədə aşkarlanması.

- Yaradılma: Visual Editor (Per query monitor). Visual Editor-da eyni sahə üzrə bir neçə filtr AND məntiqi ilə birləşdiyindən `event_id: 2001` və `event_id: 2002` ayrıca filtrlər kimi bir sorğuda istifadə oluna bilmir; hər iki hadisə `mitre_technique_id is T1110.001` filtri ilə tutulur.

- Trigger: `SSH Brute-Force Threshold (>5 attempts / 2m)` — son 2 dəqiqədə sənəd sayı IS ABOVE 5 olduqda Severity 2 (High).

- Nəticə: Triggered — Active (1 alert).

![Şəkil 20](images/linux/monitor1-visual-editor.png)

*Şəkil 20. OpenSearch Dashboards — Visual Editor ilə Monitor 1-in parametrləri*

#### Monitor 2 — Sudo Privilege Escalation (T1548.003)

- Məqsəd: sudo ilə root shell işə salınması (2004) və uğursuz sudo cəhdlərinin (2005) 1 dəqiqəlik pəncərədə aşkarlanması.

- Trigger: `Sudo Abuse Threshold (>2 events / 1m)`, Painless: `ctx.results[0].hits.total.value > 2`, Severity 1 (Critical).

- Nəticə: Triggered — Active (1 alert). Sudo üçün Additional regex tətbiq edildikdən sonra 2004 və 2005 hadisələri OpenSearch-ə daxil olmuş və Monitor 26.11.2026 saat 12:27-də (Severity 1) uğurla işə düşmüşdür.

#### Monitor 3 — Backdoor User & Sudo Group Persistence (T1136.001 / T1098)

- Məqsəd: lokal `backdoor` istifadəçisinin yaradılması (2006) və sudo qrupuna əlavə edilməsi (2007) hadisələrinin 5 dəqiqəlik pəncərədə tutulması.

- Trigger: `Useradd + Sudo Group Modification (>1 event / 5m)`, Painless: `ctx.results[0].hits.total.value > 1`, Severity 2 (High).

- Nəticə: Triggered — Active (1 alert).

#### Monitor 4 — SMTP SASL Brute-Force Attack (T1110.001)

- Məqsəd: postfix/smtpd üzərində kütləvi SASL autentifikasiya cəhdlərinin (3101) 2 dəqiqəlik pəncərədə aşkarlanması.

- Trigger: `SMTP SASL Brute-Force Threshold (>7 attempts / 2m)`, Painless: `ctx.results[0].hits.total.value > 7`, Severity 2 (High).

- Nəticə: Triggered — Active (1 alert).

#### Monitor 5 — SMTP Open Relay / Spam Probing (T1071.003)

- Məqsəd: xarici ünvanlardan icazəsiz relay cəhdlərinin (`Relay access denied`, 3102) 2 dəqiqəlik pəncərədə aşkarlanması.

- Trigger: `SMTP Relay Denied Threshold (>9 rejections / 2m)`, Painless: `ctx.results[0].hits.total.value > 9`, Severity 3 (Medium).

- Nəticə: Triggered — Active (1 alert).

Monitor 2–5 üçün tam REST API sorğuları Əlavə A-da verilir. Bu Monitor-larda sorğu strukturu eynidir: `size: 0`, `bool.filter` daxilində `@timestamp` range və `query_string` ilə `cribl_pipe` + `event_id` şərti; trigger yalnız tapılan sənədlərin ümumi sayını (`hits.total.value`) yoxlayır.

### 8.5. Alerting test nəticələri

OpenSearch Dashboards → Alerting → Alerts (Alerts by triggers) panelində canlı Python axını üzərində son təsdiqlənmiş vəziyyət:

| Trigger | Monitor | Severity | Nəticə |
|---|---|---|---|
| SSH Brute-Force Threshold (>5 attempts / 2m) | SSH Brute-Force Attack (T1110.001) | 2 (High) | Triggered — Active (1 alert) |
| Useradd + Sudo Group Modification (>1 event / 5m) | Backdoor User & Sudo Group Persistence | 2 (High) | Triggered — Active (1 alert) |
| SMTP SASL Brute-Force Threshold (>7 attempts / 2m) | SMTP SASL Brute-Force Attack (T1110.001) | 2 (High) | Triggered — Active (1 alert) |
| SMTP Relay Denied Threshold (>9 rejections / 2m) | SMTP Open Relay / Spam Probing (T1071.003) | 3 (Medium) | Triggered — Active (1 alert) |
| Sudo Abuse Threshold (>2 events / 1m) | Sudo Privilege Escalation (T1548.003) | 1 (Critical) | Triggered — Active (1 alert) |

Vəziyyət 26.11.2026 saat 13:20 üzrə təsdiqlənib: bütün beş Monitor (5/5) Triggered — Active (1 alert) statusundadır. Monitor 3 (Backdoor User) saat 11:58-də, Monitor 1 (SSH Brute-Force) və Monitor 4 (SMTP SASL) saat 11:59-da, Monitor 2 (Sudo Privilege Escalation) Additional regex tətbiq edildikdən sonra saat 12:27-də (Severity 1), Monitor 5 (SMTP Open Relay) isə saat 13:20-də aktiv Alert vəziyyətində təsdiqlənmişdir.

![Şəkil 21](images/linux/alerts-5-active.png)

*Şəkil 21. OpenSearch Dashboards — Bütün 5 monitor üzrə canlı Alert-lərin aktiv vəziyyəti*

## Hissə B — Windows və IIS monitor-ları

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 12 və yekun nəticə.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 12. OpenSearch Alerting Monitorları və Real Vaxt Xəbərdarlıq Mexanizmi

İndekslənmiş təhlükəsizlik hadisələrinin avtomatik aşkarlanması və SOC analitiklərinə real vaxt rejimində xəbərdarlıq göndərilməsi üçün OpenSearch Dashboards -> Alerting -> Monitors bölməsində bütün infrastruktur qatlarını (Windows, IIS Web, Linux, Mail və Palo Alto NGFW) əhatə edən 11 müstəqil Per query monitoru konfiqurasiya edilmiş və hamısı `Enabled` statusunda aktivləşdirilmişdir:

Məsuliyyət Sahəsinə Daxil Olan 4 Profil Monitoru: Paylaşılan OpenSearch Alerting mühitində komanda üzrə cəmi 11 monitor mövcuddur; onlardan bilavasitə Windows Security (pipe-win-security) və IIS Web Server (pipe-iis-w3c) axınlarına cavabdeh olan 4 profil monitorunun DQL sorğuları, zaman pəncərələri, trigger hədləri və Severity göstəriciləri Cədvəl 12.1-də ümumiləşdirilmişdir:

| Monitor Adı | DQL Aşkarlama Sorğusu (soc-logs*) | Zaman Pəncərəsi | Trigger Həddi | Severity və MITRE ATT&CK |
|---|---|---|---|---|
| Windows-RDP-SMB-Bruteforce | `cribl_pipe: "pipe-win-security" AND EventID: 4625` | Son 5 dəq (5m) | `count() >= 5` | High (Severity 2) — T1110 (Win-Bruteforce-High-Trigger) |
| Windows-PrivEsc-PowerShell | `cribl_pipe: "pipe-win-security" AND (EventID: 4688 OR EventID: 4720)` | Son 5 dəq (5m) | `count() >= 1` | Critical (Severity 1) — T1059.001 / T1136.001 |
| Web-Directory-Bruteforce | `cribl_pipe: "pipe-iis-w3c" AND EventID: 4001 AND status_code: 404` | Son 5 dəq (5m) | `count() >= 10` | High (Severity 2) — T1595.003 (Dir-Bruteforce-High) |
| SQLi-XSS-Exploitation | `cribl_pipe: "pipe-iis-w3c" AND (EventID: 4002 OR EventID: 4003)` | Son 5 dəq (5m) | `count() >= 1` | Critical (Severity 1) — T1190 / T1059.007 |

Cədvəl 12.1: Windows Security və IIS Web Server axınları üzrə 4 SOC Alerting profil monitorunun konfiqurasiya matrisi

1. `Windows-RDP-SMB-Bruteforce` — Enabled | Son bildiriş: 11/26/26 12:09 pm | Active: 1 (Win-Bruteforce-Hi..., Ignored: 13)

2. `Windows-PrivEsc-PowerShell` — Enabled | Son bildiriş: 11/26/26 12:09 pm | Active: 1 (Win-PrivEsc-Critic..., Ignored: 12)

3. `Web-Directory-Bruteforce` — Enabled | Son bildiriş: 11/26/26 1:32 am | Active: 0 (Dir-Bruteforce-Hig..., Ignored: 9)

4. `SQLi-XSS-Exploitation` — Enabled (Per query) | Active: 0

5. `SSH Brute-Force Attack (T1110.001)` — Enabled | Son bildiriş: 11/26/26 12:09 pm | Active: 1 (SSH Brute-Force T..., Ignored: 1)

6. `Sudo Privilege Escalation (T1548.003)` — Enabled (Per query) | Active: 0

7. `SMTP SASL Brute-Force Attack (T1110.001)` — Enabled | Son bildiriş: 11/26/26 12:09 pm | Active: 1 (SMTP SASL Brute-..., Ignored: 1)

8. `SMTP Open Relay / Spam Probing (T1071.003)` — Enabled | Son bildiriş: 11/26/26 12:09 pm | Active: 1 (SMTP Relay Denie..., Ignored: 1)

9. `PA-FW-Port-Scan` — Enabled | Son bildiriş: 11/26/26 2:03 am | Active: 0 (Trigger-PA-Port-Scan, Ignored: 5)

10. `PA-FW-SYN-Flood-DDoS` — Enabled (Per query) | Active: 0

11. `PA-FW-NGFW-IPS-Threat` — Enabled (Per query) | Active: 0

Canlı hücum simulyasiyası icra edildikdən dərhal sonra (`11/26/26 12:09 pm`) sistem 5 paralel aktiv alert (`Windows-RDP-SMB-Bruteforce, Windows-PrivEsc-PowerShell, SSH Brute-Force Attack, SMTP SASL Brute-Force Attack, SMTP Open Relay / Spam Probing`) generasiya edərək çoxqatlı hücum zəncirini real vaxt rejimində aşkarlamışdır.

![Şəkil 12.1](images/windows/alerting-monitors.png)

*Şəkil 12.1: OpenSearch Alerting -> Monitors panelində 11 aktiv (Enabled) aşkarlama qaydası və 12:09 pm tarixində tetiklenmiş 5 aktiv təhlükəsizlik xəbərdarlığı*

- Aktiv Trigger və Xəbərdarlıq Sübutu (Alerts by triggers — Şəkil 12.2): OpenSearch Alerting -> Alerts bölməsində `Active` filtri ilə baxıldıqda profil monitorlarına bağlı `Win-PrivEsc-Critical-Trigger` (`Severity: 1`, `Active: 1`, `Acknowledged: 0`, `Errors: 0`, Monitor: `Windows-PrivEsc-PowerShell`, son yenilənmə: 11/26/26 1:56 pm) və `Win-Bruteforce-High-Trigger` (`Severity: 2`, `Active: 1`, `Acknowledged: 0`, `Errors: 0`, Monitor: `Windows-RDP-SMB-Bruteforce`, son yenilənmə: 11/26/26 1:56 pm) xəbərdarlıqlarının paralel şəkildə tetiklendiyi təsdiqlənir.

![Şəkil 12.2](images/windows/alerts-by-triggers.png)

*Şəkil 12.2: OpenSearch Alerting -> Alerts (Alerts by triggers) panelində Win-PrivEsc-Critical-Trigger (Severity 1) və Win-Bruteforce-High-Trigger (Severity 2) aktiv xəbərdarlıqlarının real vaxt sübutu*

> Yekun Mühəndislik Nəticəsi: AWS EC2 mühitində izolyasiya edilmiş Windows/IIS serveri, Palo Alto NGFW trafik nəzarəti, real şəbəkə bloklarına uyğunlaşdırılmış Python canlı hücum generatoru (stream_windows_live.py), Cribl Stream-in iis-logs (0.0.0.0:10088) HTTP qəbul arxitekturası, iki müstəqil emal konveyeri — pipe-iis-w3c (Parser -> Drop -> Mask -> Rename -> Eval) və pipe-win-security (Drop -> Rename -> Eval) — eləcə də OpenSearch (soc-logs*) indeksləmə və Alerting mexanizmi vahid SOC ekosistemi kimi birləşdirilmişdir. Simple Preview (OUT), Cribl Monitoring, OpenSearch Discover (hər 6 hücum vektoru üzrə ayrı-ayrı DQL sübutları, `pass=***MASKED***` maskalanması, 0 hits səs-küy filtrasiyası və 2,402 hits Kill Chain korelyasiyası) və Alerting (Monitors və Alerts by triggers aktiv xəbərdarlıqları) sübutları təsdiqləyir ki, sistem 0.00 xəta ilə işləyərək rutin səs-küy trafikini 40-60% azaldır, həssas parolları maskalayır və bütün veb, əməliyyat sistemi və şəbəkə hücumlarını vahid MITRE ATT&CK sxemi ilə real vaxtda aşkarlayır.

## Hissə C — Palo Alto monitor-ları

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 7.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 7. OpenSearch Alerting Monitorları və Real Vaxt Təhlükəsizlik Xəbərdarlıqları

Paylaşılan SOC Alerting mühitində bütün infrastruktur komandaları üzrə ümumi monitorlar arasında bilavasitə Palo Alto NGFW (`cribl_pipe: "palo_alto_traffic"`) axınına nəzarət edən 4 ixtisaslaşmış profil monitoru (`PA-FW-*` prefiksli) konfiqurasiya edilmişdir. Hər dörd monitor Enabled statusunda, `Per query` qiymətləndirmə rejimində və 0 xəta (Errors: 0) ilə fəaliyyət göstərir.

#### 7.1. Palo Alto NGFW Profil Monitorlarının Konfiqurasiya və Status Matrisi

| Monitor Adı | Status / Tip | Trigger Adı | Son Bildiriş | Active / Ümumi | İcra Xətası |
|---|---|---|---|---|---|
| `PA-FW-Port-Scan` | Enabled (Per query) | `Trigger-PA-Port-Scan` | 11/26/26 3:45 pm | Active: 1 (7 alerts, 6 ignored) | `0` |
| `PA-FW-SYN-Flood-DDoS` | Enabled (Per query) | `—` | — | Active: 0 (0 alerts) | `0` |
| `PA-FW-NGFW-IPS-Threat` | Enabled (Per query) | `—` | — | Active: 0 (0 alerts) | `0` |
| `PA-FW-C2-Exfiltration` | Enabled (Per query) | `—` | — | Active: 0 (0 alerts) | `0` |

#### 7.2. Aktiv Xəbərdarlıq Sübutu (Alerting → Alerts — Trigger-PA-Port-Scan)

OpenSearch Alerting → Alerts (Alerts by triggers) panelində `PA-FW-Port-Scan` monitorunun `Trigger-PA-Port-Scan` qaydası üzrə Severity: 2 (High) səviyyəli real vaxt xəbərdarlığı yaratdığı sübut edilmişdir. Trigger `11/26/26 2:34 pm` tarixində başlamış, `11/26/26 3:44 pm` tarixində yenilənmiş və cəmi 7 alerts (Active: 1, `Acknowledged: 0`, `Errors: 0`) qeydə almışdır:

![Şəkil 7.1](images/palo-alto/alerts-pa-port-scan.png)

*Şəkil 7.1: OpenSearch Alerting → Alerts (Alerts by triggers) panelində PA-FW-Port-Scan monitoruna bağlı Trigger-PA-Port-Scan (Severity: 2, Active: 1, 7 alerts, 0 errors) aktiv xəbərdarlıq sübutu*

#### 7.3. İxtisaslaşmış NGFW Monitorlarının Siyahısı (Alerting → Monitors — PA-FW-* Profili)

Alerting → Monitors panelində `PA-FW-Port-Scan` ilə yanaşı `PA-FW-SYN-Flood-DDoS`, `PA-FW-NGFW-IPS-Threat` və `PA-FW-C2-Exfiltration` monitorlarının da Enabled (`Per query`, `Errors: 0`) vəziyyətində aktiv saxlanıldığı təsdiqlənmişdir. (Qeyd: Siyahıda paralel görünən `Network-Port-Scan` / `Port-Scan-High-Trigger` qaydası bütün şəbəkə mənbələrini əhatə edən ümumi korrelyasiya monitorudur; `PA-FW-*` prefiksli 4 monitor isə birbaşa Palo Alto NGFW axınına məxsusdur):

![Şəkil 7.2](images/palo-alto/monitors-pa-fw.png)

*Şəkil 7.2: OpenSearch Alerting → Monitors panelində Palo Alto NGFW moduluna məxsus 4 aktiv monitorun (PA-FW-Port-Scan, PA-FW-SYN-Flood-DDoS, PA-FW-NGFW-IPS-Threat, PA-FW-C2-Exfiltration) status görünüşü*

## Telegram bildirişləri

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, bölmə 8.6.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

Bildiriş kanalı pilot olaraq bir monitorda quruldu, sonra REST API ilə digər monitor-lara tətbiq edildi. Yekunda bütün 14 monitorun trigger-ləri eyni kanala bağlıdır.

### 8.6. Real vaxt rejimində Telegram SOC bildirişlərinin inteqrasiyası

8.5-də təsdiqlənən Alert-lər ilkin olaraq yalnız OpenSearch Dashboards → Alerting panelində görünürdü və analitikin paneli müntəzəm izləməsini tələb edirdi. Hadisələrin analitikə dərhal çatdırılması üçün Monitor-ların Trigger-lərinə Telegram-a bildiriş göndərən action əlavə edilib.

#### 8.6.1. Webhook bildiriş kanalı

- OpenSearch Notifications API (`_plugins/_notifications/configs`) vasitəsilə `webhook` tipli `SOC-Telegram-Alerts` kanalı yaradılıb.

- Kanal Telegram Bot API-nin `sendMessage` metodu ilə inteqrasiya olunub; bildirişlər qapalı `SOC Alerts` Telegram kanalına çatdırılır.

- Bot token və kanal identifikatoru yalnız Notifications kanalının konfiqurasiyasında saxlanılır və hesabata daxil edilmir.

#### 8.6.2. İki mərhələli tətbiq: pilot və REST API ilə avtomatlaşdırma

- Pilot mərhələ. Trigger action əvvəlcə bir Monitor üçün — `Backdoor User & Sudo Group Persistence (T1136.001 / T1098)` — OpenSearch Dashboards veb-interfeysində əl ilə konfiqurasiya edilib; bildirişin formatı və Telegram kanalına çatdırılması bu Monitor üzərində yoxlanılıb.

- Miqyaslandırma. Format təsdiqləndikdən sonra eyni action qalan dörd Monitor-a — `SSH Brute-Force Attack (T1110.001)`, `Sudo Privilege Escalation (T1548.003)`, `SMTP SASL Brute-Force Attack (T1110.001)` və `SMTP Open Relay / Spam Probing (T1071.003)` — OpenSearch Alerting REST API ilə proqram yolu ilə tətbiq edilib: Monitor-lar `POST _plugins/_alerting/monitors/_search` sorğusu ilə tapılıb, hər biri `PUT _plugins/_alerting/monitors/{id}` ilə yenilənib.

- Nəticədə beş Monitor-un hamısı eyni kanal və eyni bildiriş şablonundan istifadə edir. Əlavə A-dakı sorğular Monitor-ların ilkin yaradılma vəziyyətini (`actions: []`) əks etdirir.

#### 8.6.3. Bildiriş şablonu və Alert Fatigue-dan qorunma

Bildiriş mətni Mustache şablonu ilə formalaşdırılır və Monitor adını, Trigger-in Severity səviyyəsini və pəncərədəki hadisə sayını ehtiva edir:

**Mustache — message_template**

```text
🚨 SOC ALERT: {{ctx.monitor.name}}
Severity: {{ctx.trigger.severity}}
Events: {{ctx.results.0.hits.total.value}}
```

- `{{ctx.monitor.name}}` — Monitor adı və MITRE texnikası, `{{ctx.trigger.severity}}` — Trigger səviyyəsi (1 — Critical, 2 — High, 3 — Medium), `{{ctx.results.0.hits.total.value}}` — Monitor-un zaman pəncərəsində şərtə uyğun hadisələrin sayı.

- Throttling aktivləşdirilib: hər Monitor üçün bildirişlər 60 dəqiqədə ən çox bir dəfə göndərilir. Bu, hər dəqiqə icra olunan Monitor-ların eyni aktiv Alert üzrə təkrar mesajlarla analitikləri yükləməsinin (alert fatigue) qarşısını alır və Telegram API limitlərinə uyğunluğu təmin edir.

Şəkil 22-də 26.11.2026 saat 14:26 və 14:30-da `SOC Alerts` kanalına daxil olan bildirişlər göstərilir. Bu mesajlar bildiriş formatının yoxlanması mərhələsində, throttling hələ aktivləşdirilmədən alınıb; buna görə eyni Monitor üzrə bildirişlər bir neçə dəqiqə fərqlə təkrarlanır. Throttling yoxlamadan sonra aktivləşdirilib.

Mesajlardakı Severity dəyərləri 8.4-dəki Trigger konfiqurasiyasına uyğundur: Sudo Privilege Escalation — 1, SMTP Open Relay / Spam Probing — 3, qalan Monitor-lar — 2.

![Şəkil 22](images/telegram-soc-alerts.png)

*Şəkil 22. Telegram SOC Alerts kanalına real vaxt rejimində daxil olan avtomatik təhlükəsizlik bildirişləri*

## Məhdudiyyətlər

### 8.7. Korrelyasiyanın əhatə dairəsi

Cari Monitor-lar Query-level Monitor-lardır və göstərilən zaman pəncərəsində şərtə uyğun hadisələrin ümumi sayını hesablayır. `source_ip`, `user` və ya `queue_id` üzrə qruplaşdırma, eləcə də hadisələrin ardıcıllığının yoxlanması (məs., eyni IP-dən 2001/2002 → 2003, eyni istifadəçi üçün 2006 → 2007) bu qaydalarda həyata keçirilməyib. Məsələn, Monitor 1 bir neçə fərqli IP-dən gələn cəhdləri birlikdə sayır, Monitor 3 isə iki 2006 hadisəsində də işə düşə bilər. Bucket-level Monitor-lar və `source_ip` / `user` üzrə qruplaşdırma inkişaf istiqaməti kimi 9.2-də göstərilib.

### 8.8. Outbound Spam / Phishing Burst ssenarisinin yekun vəziyyəti

Outbound Spam / Phishing Burst ilkin altı ssenaridən biri kimi `queue_id`, `sender`, `recipient` və `status` sahələrinə əsaslanmaq üçün layihələndirilmişdi. Yekun Postfix konfiqurasiyasında tətbiq olunan Drop filtri `!process_name || (!auth_status && !reject_code)` rutin poçt hadisələrini — 3103 (qmgr / queue active), 3104 (`status=sent`) və 3105 (removed) — axından çıxarır.

OpenSearch-də 25 noyabr təxminən 19:56-ya aid tarixi 3103 və 3104 hadisələri mövcuddur; onlar əvvəlki Drop konfiqurasiyası dövründə daxil olub və `queue_id`, `sender`, `recipient` və `severity=low` sahələrini düzgün daşıyır. Sonrakı yoxlamada son 15 dəqiqə üçün `cribl_pipe: "postfix-mail-parser" AND (event_id:3103 OR event_id:3104 OR event_id:3105)` sorğusu 0 hits qaytarıb. Generator bu hadisə tiplərini yaratmağa davam etdiyi müddətdə bu nəticə aktual filtrasiyaya uyğun müşahidədir; generatorun həmin pəncərədəki aktivliyi Cribl tərəfində IN göstəriciləri ilə birlikdə qiymətləndirilir.

Yekun konfiqurasiyada ayrıca Outbound Spam / Phishing Burst Monitor-u yoxdur və bu ssenari tam realizə olunmuş Detection Monitor-lar siyahısına daxil edilmir. SMTP Open Relay / Spam Probing Monitor-u (3102) daxil olan icazəsiz relay cəhdlərini sayır; o, xaricə kütləvi göndərişin aşkarlanmasını və ya unikal alıcılar üzrə Recipient Enumeration-u əvəz etmir.

## İnkişaf istiqamətləri

### 9.2. İnkişaf istiqamətləri

- IP və istifadəçi əsaslı korrelyasiya: Bucket-level Monitor-larla `source_ip` / `user` üzrə qruplaşdırma; eyni IP-dən brute-force → uğurlu giriş (2001/2002 → 2003) və eyni istifadəçi üçün 2006 → 2007 ardıcıllığının aşkarlanması.

- Detection coverage-in genişləndirilməsi: Outbound Spam üçün `sender` üzrə unikal `queue_id` sayına əsaslanan qayda (bunun üçün 3103/3104 hadisələrinin aqreqasiya edilmiş formada saxlanması), unikal alıcılar üzrə Recipient Enumeration (`550 5.1.1`), Linux-da auditd vasitəsilə icra olunan əmrlərin daha dərindən auditi.

- Bildirişlərin zənginləşdirilməsi: Telegram mesajlarına `source_ip`, `user` və `host` kimi açar sahələrin əlavə edilməsi (bunun üçün Monitor sorğularında nümunə sənədlərin qaytarılması) və Alert-lərin incident idarəetmə sisteminə ötürülməsi.

- Əlavə maskalama: mənbələrdə həssas dəyərlər yarandıqda Cribl Mask funksiyası və ya sabit identifikatorlu psevdonimizasiya.

- Şəbəkə icazələrinin dəqiqləşdirilməsi: Allow-Cribl qaydasının source, destination və service üzrə daraldılması və qayda sırasının dar qaydalardan sonra yerləşdirilməsi; Cribl Security Group-unda TCP 9514 üçün mənbə CIDR-in məhdudlaşdırılması.

- Bayt səviyyəsində ölçmə: data reduction-ın Destination və OpenSearch indeks ölçüsü göstəriciləri ilə qiymətləndirilməsi.
