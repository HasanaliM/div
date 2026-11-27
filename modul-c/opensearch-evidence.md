# OpenSearch (`soc-logs`) sübutları — DQL yoxlamaları və Kill Chain

Cribl-dən keçən bütün hadisələr OpenSearch-də `soc-logs` indeksinə yazılır. Dashboards → Discover-də `soc-logs*` index pattern-i və `@timestamp` zaman sahəsi istifadə olunur. Hər hadisədə onu emal edən pipeline-ın adı `cribl_pipe` sahəsində saxlanılır, ona görə sorğular mənbəyə görə `cribl_pipe` ilə məhdudlaşdırılır.

## Ümumi icmal

| Mənbə | Səs-küy sorğusu | Nəticə | Hücum vektorları (hits) |
|---|---|---:|---|
| Linux / Postfix | `event_id` 1001–1003, 3001–3002, 3103–3105 | 0 | 2001–2003: 268 · 2004–2005: 157 · 2006–2007: 166 · 3101–3102: 246 (hər biri 15 dəq) |
| Windows / IIS | `(EventID: 4000 AND status_code: 200) OR (EventID: 4624 AND user: "svc_webpool")` | 0 | 4001: 16,478 · 4003: 172 · 4625: 4,716 · 4688: 796 · 4720: 799 (3 saat); 4002 + 4003: 57 |
| Palo Alto | `cribl_pipe: "palo_alto_traffic" AND EventID: 1000` | 0 | 1001/1002: 4,848 · 1003: 15,204 · 1004: 9,194 · 1005: 6,068 · 1006: 3,900 (3 saat); cəmi 37,755 |
| Kill Chain | `source_ip: "185.220.101.45"` | — | 2,402 (15 dəq) · 3,249 (15 dəq) · 42,574 (3 saat) |

> Nəticə: emaldan sonra hər hücum vektoru indeksdə tapılır, səs-küy sorğuları isə 0 qaytarır. Bu, optimallaşdırmanın detection itkisinə səbəb olmadığını göstərir. Pəncərələr fərqlidir, rəqəmlər toplanmır.

## Hissə A — Linux Auth və Postfix

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, bölmə 8.1–8.3.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 8.1. Cribl → OpenSearch inteqrasiyası

- Hər iki Route `elastic:opensearch` Destination-a yönləndirilir: tip Elasticsearch, Bulk API URL `https://54.166.29.238:9200/_bulk`, indeks `soc-logs`.

- OpenSearch Dashboards → Discover-də `soc-logs*` index pattern-i və `@timestamp` zaman sahəsi istifadə olunur. İlkin yoxlamada xidməti `security-auditlog-*` indeksi seçilmişdi; yoxlamalar `soc-logs*` üzərinə keçirildi.

- Cribl hər hadisəyə emal etdiyi Pipeline-ın adını `cribl_pipe` sahəsində yazır. `soc-logs`-a komandanın digər mənbələrindən (`palo_alto_traffic`, Windows pipeline-ları) də hadisələr daxil olur; məsələn, `CORP\Administrator` və köhnə `Ubuntu-Postfix-Server` dəyərləri həmin mənbələrə aiddir. Buna görə bu hesabatdakı bütün sorğular `cribl_pipe` ilə linux-auth-parser və postfix-mail-parser-ə məhdudlaşdırılıb.

### 8.2. Discover yoxlamaları və DQL sorğuları

Aşağıdakı göstəricilər müxtəlif mərhələlərə və zaman pəncərələrinə aiddir; onlar toplanmır və bir testin nəticəsi kimi şərh olunmur.

| Mərhələ | Sistem / sorğu | Nəticə | Kontekst |
|---|---|---|---|
| Streaming-in bərpası | OpenSearch Discover, `soc-logs*` | 5 122 hits | Streamer yenidən işə salındıqdan sonra 23:02:02-yə qədər daxil olan canlı hadisələr |
| Linux 0 OUT diaqnostikası | `cribl_pipe: "linux-auth-parser"` | 0 hits | Drop-un Regex Extract-dan əvvəl işlədiyi mərhələ |
| Postfix yoxlaması | `cribl_pipe: "linux-auth-parser" OR cribl_pipe: "postfix-mail-parser"` | 112 hits | Həmin anda Linux axını 0 OUT olduğu üçün nəticələr yalnız postfix-mail-parser hadisələridir; low (qmgr / status=sent) hadisə qalmayıb |
| event_id tətbiqi | `(cribl_pipe: "postfix-mail-parser" OR cribl_pipe: "linux-auth-parser") AND event_id: *` | 288 hits | event_id sahəsi doldurulmuş canlı hadisələr (2001, 2002, 2003, 3101 və s.) |
| Simple Preview | Cribl, linux-auth-parser, `eventid.log` | 489 IN / 282 OUT / 0 Err | Tutulmuş nümunə üzərində ayrıca test |
| Route monitorinqi | Cribl Monitoring → Routes | linux-auth-route 2.69k OUT; postfix-mail-route 2.62k OUT | event_id mərhələsində stabil çıxış axını |
| MITRE enrichment (tarixi) | `(cribl_pipe: "linux-auth-parser" OR cribl_pipe: "postfix-mail-parser") AND mitre_technique_id: *` | 677 hits | MITRE tətbiq edildikdən sonra son 15 dəqiqə |
| MITRE enrichment (cari, 26.11.2026 13:18) | eyni sorğu, Last 15 minutes | 841 hits | Yekun konfiqurasiya üzrə canlı axın kəsiyi |
| Sudo-patch verifikasiyası | `cribl_pipe: "linux-auth-parser" AND (event_id: 2004 OR event_id: 2005)` | 27 hits | Son 15 dəqiqə (26.11.2026 12:14–12:29); 2004 və 2005 hadisələrinin indeksə daxil olması təsdiqləndi |
| Rutin Postfix hadisələri | `cribl_pipe: "postfix-mail-parser" AND (event_id:3103 OR event_id:3104 OR event_id:3105)` | 0 hits | Son 15 dəqiqə; yekun Drop konfiqurasiyası (8.8) |

### 8.3. Strukturlaşdırılmış hadisələrin yoxlanması

| Hadisə | Müşahidə olunan sahələr | Mənbə |
|---|---|---|
| postfix-mail-parser, SASL brute-force | `event_id: 3101`, `source_type: postfix_mail`, `process_name: smtpd`, `source_ip: 45.155.205.93`, `severity: high`, `action: failure`, `mitre_technique_id: T1110.001`, `mitre_tactic: Credential Access` | OpenSearch Discover |
| linux-auth-parser, event_id 2003 | `user: ubuntu`, `source_ip: 185.220.101.45`, `host: ubuntu-mail-prod01`, `asset_name: Ubuntu-Mail-Server`, `severity: medium`, `action: success` — massiv dublikatları yoxdur | Cribl Simple Preview |
| postfix-mail-parser, 3103 / 3104 (tarixi) | `queue_id`, `sender`, `recipient`, `severity: low` — 25.11 təxminən 19:56, əvvəlki Drop konfiqurasiyası | OpenSearch Discover |

![Şəkil 18](images/linux/opensearch-structured-events.png)

*Şəkil 18. OpenSearch Dashboards — Strukturlaşdırılmış və zənginləşdirilmiş hadisələrin OpenSearch-də qeydiyyatı*

Aşağıdakı altbölmələrdə hər ssenari üçün ayrıca DQL sorğusu ilə yoxlama aparılıb. Bütün sorğular `soc-logs*` index pattern-i üzərində, Last 15 minutes zaman pəncərəsində (26.11.2026) icra olunub; hits sayları müxtəlif pəncərələrə aiddir və toplanmır.

#### 8.3.1. Səs-küy hadisələrinin Drop funksiyası ilə kəsilməsi (0 hits sübutu)

**DQL**

```text
(cribl_pipe: "linux-auth-parser" OR cribl_pipe: "postfix-mail-parser") AND (event_id: 1001 OR event_id: 1002 OR event_id: 1003 OR event_id: 3001 OR event_id: 3002 OR event_id: 3103 OR event_id: 3104 OR event_id: 3105)
```

Nəticə: 0 hits — *“No results match your search criteria”* (Last 15 minutes).

Təhlil: Generator bu hadisə tiplərini yaratmağa davam etdiyi halda, son 15 dəqiqədə indeksdə onların heç biri yoxdur. Bu, Cribl Pipeline-larındakı Drop funksiyalarının rutin sistem hadisələrini (CRON — 1001–1002) və normal SMTP sessiya/çatdırılma hadisələrini (3001–3002, 3103–3105) OpenSearch-ə ötürmədiyini təsdiqləyir. 1003 (systemd-logind) hadisələri isə Pipeline-a çatmadan Route səviyyəsində `devnull`-a yönləndirilir (4.2).

![Şəkil 18a](images/linux/dql-noise-0-hits.png)

*Şəkil 18a. OpenSearch Discover — Drop edilmiş səs-küy hadisələri üzrə 0 hits sübutu*

#### 8.3.2. Ssenari 1 — SSH Brute-Force və şübhəli giriş (event_id: 2001, 2002, 2003)

**DQL**

```text
cribl_pipe: "linux-auth-parser" AND (event_id: 2001 OR event_id: 2002 OR event_id: 2003)
```

Nəticə: 268 hits (Nov 26, 2026 @ 13:28:31 – 13:43:31).

Təhlil: `ubuntu-mail-prod01` serverində `sshd` prosesi üzərindən `admin` və `root` hesablarına qarşı uğursuz giriş cəhdləri (`event_id: 2001, 2002`, `severity: high`, `action: failure`, `mitre_technique_id: T1110.001`) və şübhəli uğurlu giriş (`event_id: 2003`, `user: ubuntu`, `severity: medium`, `action: success`, `mitre_technique_id: T1078.003`) qeydə alınıb.

![Şəkil 18b](images/linux/dql-ssh-bruteforce-268.png)

*Şəkil 18b. OpenSearch Discover — SSH Brute-Force (2001, 2002) və uğurlu giriş (2003) hadisələri (268 hits)*

#### 8.3.3. Ssenari 2 — Sudo Privilege Escalation (event_id: 2004, 2005)

**DQL**

```text
cribl_pipe: "linux-auth-parser" AND (event_id: 2004 OR event_id: 2005)
```

Nəticə: 157 hits (Nov 26, 2026 @ 13:28:58 – 13:43:58).

Təhlil: `process_name: sudo` üzrə imtiyaz yüksəltmə cəhdləri (`event_id: 2004`, `command: /bin/bash`, `action: success`) və uğursuz `sudo` autentifikasiya xətaları (`event_id: 2005`, `severity: high`, `action: failure`) `mitre_tactic: Privilege Escalation` və `mitre_technique_id: T1548.003` teqləri ilə indekslənib. Bu nəticə 5.1.1-də təsvir olunan Additional regex düzəlişinin canlı axında işlədiyini təsdiqləyir.

![Şəkil 18c](images/linux/dql-sudo-157.png)

*Şəkil 18c. OpenSearch Discover — Sudo Privilege Escalation (event_id: 2004, 2005) hadisələri (157 hits)*

#### 8.3.4. Ssenari 4 — Backdoor hesab yaradılması və sudo qrupuna əlavə (event_id: 2006, 2007)

**DQL**

```text
cribl_pipe: "linux-auth-parser" AND (event_id: 2006 OR event_id: 2007)
```

Nəticə: 166 hits (Nov 26, 2026 @ 13:29:23 – 13:44:23).

Təhlil: Sistemdə daimi giriş (Persistence) yaratmaq məqsədilə `useradd` ilə `backdoor` hesabının yaradılması (`event_id: 2006`, `mitre_technique_id: T1136.001`) və `usermod` vasitəsilə `group: sudo` qrupuna əlavə edilməsi (`event_id: 2007`, `mitre_technique_id: T1098`) `severity: high` səviyyəsi ilə qeydə alınıb.

![Şəkil 18d](images/linux/dql-backdoor-166.png)

*Şəkil 18d. OpenSearch Discover — Backdoor istifadəçi (2006) və sudo qrupuna əlavə (2007) hadisələri (166 hits)*

#### 8.3.5. Ssenari 3 və 6 — SMTP SASL Brute-Force və Open Relay Probing (event_id: 3101, 3102)

**DQL**

```text
cribl_pipe: "postfix-mail-parser" AND (event_id: 3101 OR event_id: 3102)
```

Nəticə: 246 hits (Nov 26, 2026 @ 13:29:45 – 13:44:45).

Təhlil: `postfix-mail-parser` Pipeline-ı ilə emal olunan poçt loqlarında `smtpd` prosesi üzərindən SASL autentifikasiya hücumları (`event_id: 3101`, `severity: high`, `action: failure`, `mitre_technique_id: T1110.001`) və icazəsiz mail relay cəhdləri (`event_id: 3102`, `mitre_technique_id: T1071.003`) strukturlaşdırılmış şəkildə indekslənib. 3102 üçün taktika xəritələnməsi barədə qeyd 7.3-də verilir.

![Şəkil 18e](images/linux/dql-smtp-246.png)

*Şəkil 18e. OpenSearch Discover — Postfix SASL Brute-Force (3101) və Relay Probing (3102) hadisələri (246 hits)*

#### 8.3.6. Vahid hücumçu IP üzrə çarpaz sistem korrelyasiyası (Kill Chain)

**DQL**

```text
source_ip: "185.220.101.45"
```

Nəticə: 3,249 hits (Nov 26, 2026 @ 13:30:04 – 13:45:04).

Təhlil: Ssenarilərdə istifadə olunan xarici hücumçu IP ünvanı (`185.220.101.45`) üzrə axtarış aparıldıqda vahid `soc-logs` sxemi sayəsində üç mənbənin hadisələri bir nəticədə və vahid xronologiyada görünür:

- perimetr firewall — `PA-VM-PROD01`, `palo_alto_traffic`: `EventID: 1004` Apache Log4j RCE (`T1210`) və SMTP (`T1071.003`);

- Linux poçt serveri — `ubuntu-mail-prod01`, `linux-auth-parser`: SSH (`T1110.001` / `T1078.003`);

- Windows/IIS serveri — `WIN-WEB-PROD01.corp.local`, `pipe-win-security`: PowerShell (`T1059.001`) və backdoor hesab (`T1136.001`).

`palo_alto_traffic` və `pipe-win-security` mənbələri komandanın digər üzvlərinin işidir (8.1); bu hesabatın töhfəsi `linux-auth-parser` hadisələrinin eyni sahə sxemi ilə həmin indeksə yazılmasıdır. Korrelyasiya analitikin DQL sorğusu ilə əl ilə aparılır; avtomatik çoxmərhələli korrelyasiya qaydası qurulmayıb (8.7).

![Şəkil 18f](images/linux/dql-killchain-3249.png)

*Şəkil 18f. OpenSearch Discover — source_ip: "185.220.101.45" üzrə çoxqatlı Kill Chain korrelyasiyası (3,249 hits)*

#### 8.3.7. Sübutların icmalı

| Sübut mərhələsi | DQL sorğusu | Nəticə (Hits) | Təsdiqlənən SOC funksiyası |
|---|---|---|---|
| 8.3.1 — Səs-küyün kəsilməsi (Şəkil 18a) | `(cribl_pipe: "linux-auth-parser" OR cribl_pipe: "postfix-mail-parser") AND (event_id: 1001 OR event_id: 1002 OR event_id: 1003 OR event_id: 3001 OR event_id: 3002 OR event_id: 3103 OR event_id: 3104 OR event_id: 3105)` | 0 | Data Reduction: Drop və Route səviyyəsində devnull |
| 8.3.2 — SSH Brute-Force (Şəkil 18b) | `cribl_pipe: "linux-auth-parser" AND (event_id: 2001 OR event_id: 2002 OR event_id: 2003)` | 268 | Credential Access / Initial Access aşkarlanması (T1110.001, T1078.003) |
| 8.3.3 — Sudo (Şəkil 18c) | `cribl_pipe: "linux-auth-parser" AND (event_id: 2004 OR event_id: 2005)` | 157 | Privilege Escalation aşkarlanması (T1548.003) |
| 8.3.4 — Backdoor hesab (Şəkil 18d) | `cribl_pipe: "linux-auth-parser" AND (event_id: 2006 OR event_id: 2007)` | 166 | Persistence aşkarlanması (T1136.001, T1098) |
| 8.3.5 — SMTP SASL / Relay (Şəkil 18e) | `cribl_pipe: "postfix-mail-parser" AND (event_id: 3101 OR event_id: 3102)` | 246 | Poçt təhlükəsizliyi hadisələrinin strukturlaşdırılması (T1110.001, T1071.003) |
| 8.3.6 — Kill Chain (Şəkil 18f) | `source_ip: "185.220.101.45"` | 3,249 | Vahid sxem üzrə çarpaz mənbə axtarışı (əl ilə korrelyasiya) |

## Hissə B — Windows Security və IIS

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 11.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 11. OpenSearch (soc-logs) İndeks Sübutları və Kill Chain Korelyasiyası

Cribl Stream emal konveyerlərindən (`pipe-iis-w3c` və `pipe-win-security`) keçərək normallaşdırılan bütün telemetriya axını OpenSearch Dashboards (`http://54.166.29.238:5601`) mühitində vahid `soc-logs` indeksinə yazılmışdır. Discover panelində icra edilən DQL (Dashboards Query Language) sorğuları məlumatların itkisiz çatdırılmasını, səs-küy filtrasiyasını, həssas parolların maskalanmasını və vahid sxem üzrə çarpaz korelyasiyanı əyani sübut edir.

#### 11.1. İndeksin Ümumi Axını və Vahid Sxem Sübutu (Discover — soc-logs*)

- DQL Sorğusu və Zaman Aralığı: `asset_name: "IIS-Web-Server"` (Last 15 minutes — `Nov 26, 2026 @ 11:49:04.152 – 12:04:04.152`) filtri ilə ümumilikdə 2,332 hits qeydə alınmışdır.

- Vahid Sxem və MITRE Zənginləşdirməsi: Sol sahələr panelində (`Popular fields / Available fields`) `cribl_pipe, source_ip, destination_ip, http_method, status_code, url_path, url_query, action` sahələrinin vahid SOC sxemində indeksləndiyi görünür. Ekranda əks olunan `EventID: 4001` hadisələri (`WIN-WEB-PROD01.corp.local`, `Gobuster/3.6`, `/trace.axd, /swagger/index.html, /web.config.old, /api/v1/users/export`) `pipe-iis-w3c` konveyeri vasitəsilə `log_type: WEB`, `category: attack_dir_bruteforce`, `mitre_tactic: Reconnaissance` və `mitre_technique_id: T1595.003` teqləri ilə indekslənmişdir.

![Şəkil 11.1](images/windows/dql-iis-web-server-2332.png)

*Şəkil 11.1: OpenSearch Discover bölməsində soc-logs* indeksi üzrə asset_name: "IIS-Web-Server" sorğusunun 2,332 hadisəlik ümumi axını və vahid sahə sxemi*

#### 11.2. Səs-Küy Filtrasiyasının (Drop) Təsdiqi (0 Hits Sübutu)

- DQL Sorğusu və Nəticə: `(EventID: 4000 AND status_code: 200) OR (EventID: 4624 AND user: "svc_webpool")` sorğusu icra edildikdə sistem 0 hits ("No results match your search criteria") nəticəsini qaytarmışdır.

- Mühəndislik Təsdiqi: Bu nəticə `pipe-iis-w3c` konveyerindəki `Drop` funksiyasının rutin HTTP 200 sorğularını (`EventID: 4000`), `pipe-win-security` konveyerindəki `Drop` funksiyasının isə daxili servis hesabı (`svc_webpool`) girişlərini (`EventID: 4624`) 100% filtrasiya edərək OpenSearch indeksinə ümumiyyətlə buraxmadığını təsdiqləyir.

![Şəkil 11.2](images/windows/dql-noise-0-hits.png)

*Şəkil 11.2: OpenSearch Discover üzərində filtrasiya edilmiş səs-küy hadisələrinin yoxlanılması və 0 hits ("No results match your search criteria") sübutu*

#### 11.3. Sübut 1 — Web Directory Brute-Force (EventID: 4001 / T1595.003)

- Discover DQL Sorğusu və Nəticə: `cribl_pipe: "pipe-iis-w3c" AND EventID: 4001` sorğusu ilə (Last 3 hours — Nov 26, 2026 @ 10:47:03.055 – 13:47:03.055) ümumilikdə 16,478 hits qeydə alınmışdır.

- Sahə Analizi və MITRE Təsdiqi: `WIN-WEB-PROD01.corp.local` (`destination_ip: 172.31.37.103`) üzərində `source_ip: 185.220.101.45` ünvanından `Gobuster/3.6` aləti ilə `/backup.zip`, `/swagger/index.html` və `/admin` yollarına göndərilən GET sorğuları (`status_code: 404`) vahid SOC sxemində `cribl_pipe: pipe-iis-w3c`, `log_type: WEB`, `severity: medium`, `category: attack_dir_bruteforce`, `mitre_tactic: Reconnaissance` və `mitre_technique_id: T1595.003` etiketləri ilə indekslənmişdir.

![Şəkil 11.3](images/windows/dql-4001-dir-bruteforce.png)

*Şəkil 11.3: OpenSearch Discover panelində cribl_pipe: "pipe-iis-w3c" AND EventID: 4001 sorğusu ilə Web Directory Brute-Force (16,478 hits, MITRE T1595.003) sübutu*

#### 11.4. Sübut 2 — SQL Injection və Credential Maskalama (EventID: 4002 / T1190)

- Discover DQL Sorğusu və Nəticə: `cribl_pipe: "pipe-iis-w3c" AND EventID: 4002` filtri ilə SQL Injection hücum paketləri və maskalanmış giriş sorğuları dəqiq ayrılmışdır.

- Payload Analizi və Maskalama Sübutu: `sqlmap/1.8.4` agenti ilə icra edilən `GET /api/v1/products` (`url_query: id=10;EXEC xp_cmdshell('whoami')--`, `status_code: 403`) və `POST /login.asp` (`url_query: user=admin' OR 1=1--&pass=***MASKED***`, `status_code: 500`) hadisələrində Cribl Mask funksiyasının şifrə dəyərini `***MASKED***` ilə gizlətdiyi, Eval funksiyasının isə `category: attack_web_sqli`, `mitre_tactic: Initial Access` və `mitre_technique_id: T1190` teqlərini əlavə etdiyi aydın görünür.

![Şəkil 11.4](images/windows/dql-4002-sqli-masked.png)

*Şəkil 11.4: OpenSearch Discover panelində cribl_pipe: "pipe-iis-w3c" AND EventID: 4002 sorğusu ilə SQL Injection (xp_cmdshell) və `pass=***MASKED***` credential maskalama sübutu (MITRE T1190)*

#### 11.5. Sübut 3 — Cross-Site Scripting / XSS Hücumu (EventID: 4003 / T1059.007)

- Discover DQL Sorğusu və Nəticə: `cribl_pipe: "pipe-iis-w3c" AND EventID: 4003` sorğusu ilə (Last 3 hours — Nov 26, 2026 @ 10:52:41.640 – 13:52:41.640) 172 hits aşkarlanmışdır.

- URL Dekodlaşdırma və MITRE Təsdiqi: `GET /search.aspx` sorğusunda `decodeURIComponent()` ilə açılmış `url_query: q=<script>alert(1)</script>` payload-ı `cribl_pipe: pipe-iis-w3c`, `source_ip: 185.220.101.45`, `status_code: 200`, `severity: medium`, `category: attack_web_xss`, `mitre_tactic: Execution` və `mitre_technique_id: T1059.007` sahələri ilə indekslənmişdir.

![Şəkil 11.5](images/windows/dql-4003-xss.png)

*Şəkil 11.5: OpenSearch Discover panelində cribl_pipe: "pipe-iis-w3c" AND EventID: 4003 sorğusu ilə Cross-Site Scripting / XSS payload-ının (172 hits, MITRE T1059.007) sübutu*

#### 11.6. Sübut 4 — Windows RDP / SMB Brute-Force Hücumu (EventID: 4625 / T1110)

- Discover DQL Sorğusu və Nəticə: `cribl_pipe: "pipe-win-security" AND EventID: 4625` sorğusu ilə (Last 3 hours — Nov 26, 2026 @ 10:53:24.867 – 13:53:24.867) 4,716 hits qeydə alınmışdır.

- Normallaşdırılmış Sahələr və Təsnifat: `pipe-win-security` konveyerindən keçən uğursuz autentifikasiya hadisələri (`Message: An account failed to log on.`, `LogonType: 10`, `Status: 0xC000006D`) vahid `source_ip: 185.220.101.45` və `user: Administrator` sahələri, eləcə də `os_platform: windows`, `log_type: SECURITY`, `severity: high`, `category: attack_bruteforce`, `mitre_tactic: Credential Access` və `mitre_technique_id: T1110` etiketləri ilə indekslənmişdir.

![Şəkil 11.6](images/windows/dql-4625-rdp-bruteforce.png)

*Şəkil 11.6: OpenSearch Discover panelində cribl_pipe: "pipe-win-security" AND EventID: 4625 sorğusu ilə Windows RDP/SMB Brute-Force hücumunun (4,716 hits, MITRE T1110) sübutu*

#### 11.7. Sübut 5 — Encoded PowerShell İcrası (EventID: 4688 / T1059.001)

- Discover DQL Sorğusu və Nəticə: `cribl_pipe: "pipe-win-security" AND EventID: 4688` sorğusu ilə (Last 3 hours — Nov 26, 2026 @ 10:53:57.150 – 13:53:57.150) 796 hits aşkarlanmışdır.

- Kritik Proses İcrası Təhlili: `Message: A new process has been created: powershell.exe -enc SQBFAFgA` hadisələri `cribl_pipe: pipe-win-security`, `user: Administrator`, `source_ip: 185.220.101.45`, `severity: critical`, `category: attack_suspicious_process`, `mitre_tactic: Execution` və `mitre_technique_id: T1059.001` teqləri ilə yüksək kritik dərəcədə qeydə alınmışdır.

![Şəkil 11.7](images/windows/dql-4688-powershell.png)

*Şəkil 11.7: OpenSearch Discover panelində cribl_pipe: "pipe-win-security" AND EventID: 4688 sorğusu ilə gizlədilmiş PowerShell (-enc) icrasının (796 hits, MITRE T1059.001) sübutu*

#### 11.8. Sübut 6 — Backdoor Lokal Hesab Yaradılması (EventID: 4720 / T1136.001)

- Discover DQL Sorğusu və Nəticə: `cribl_pipe: "pipe-win-security" AND EventID: 4720` sorğusu ilə (Last 3 hours — Nov 26, 2026 @ 10:54:28.686 – 13:54:28.686) 799 hits qeydə alınmışdır.

- Persistence (Davamlılıq) Sübutu: `Message: A user account was created: backdoor_admin` hadisələri `cribl_pipe: pipe-win-security`, `user: backdoor_admin`, `source_ip: 185.220.101.45`, `severity: critical`, `category: attack_persistence`, `mitre_tactic: Persistence` və `mitre_technique_id: T1136.001` etiketləri ilə indekslənmişdir.

![Şəkil 11.8](images/windows/dql-4720-backdoor.png)

*Şəkil 11.8: OpenSearch Discover panelində cribl_pipe: "pipe-win-security" AND EventID: 4720 sorğusu ilə backdoor_admin hesabının yaradılması (799 hits, MITRE T1136.001) sübutu*

#### 11.9. Vahid Hücumçu IP Üzrə Kill Chain Korelyasiyası (source_ip)

- DQL Sorğusu və Nəticə: `source_ip: "185.220.101.45"` sorğusu ilə 2,402 hits (`Nov 26, 2026 @ 11:52:28.549 – 12:07:28.549`) əldə edilmişdir.

- Çarpaz Sistem Korelyasiyası (Windows IIS + Linux Ubuntu): Eyni xarici hücumçu IP ünvanı (`185.220.101.45`) üzrə axtarış aparıldıqda həm `WIN-WEB-PROD01.corp.local` (`IIS-Web-Server, log_type: WEB` — `EventID: 4001` `/elmah.axd, /v1/debug` `T1595.003` və `EventID: 4002` `POST /login.asp` `T1190`), həm də `ubuntu-mail-prod01` (`Ubuntu-Mail-Server, log_type: AUTH` — `sshd` üzərindən `admin` hesabına qarşı `event_id: 2001` `T1110.001` SSH Brute-Force) serverlərinə edilən hücumlar vahid Kill Chain xronologiyasında birləşdirilmişdir.

![Şəkil 11.9](images/windows/dql-killchain-2402.png)

*Şəkil 11.9: OpenSearch Discover panelində source_ip: "185.220.101.45" sorğusu ilə Windows IIS və Linux Ubuntu serverləri üzrə vahid Kill Chain korelyasiyası (2,402 hits)*

| Sübut Mərhələsi | İcra Olunan DQL Sorğusu | Nəticə (Hits) | Təsdiqlənən SOC Funksiyası |
|---|---|---|---|
| Ümumi Axın | `asset_name: "IIS-Web-Server"` | 2,332 hits | Vahid soc-logs sxemi və MITRE zənginləşdirməsi |
| Səs-Küy Atılması | `(EventID: 4000 AND status_code: 200) OR (EventID: 4624 AND user: "svc_webpool")` | 0 hits | HTTP 200 və svc_webpool loqlarının 100% filtrasiyası |
| Veb Hücumları | `EventID: 4002 OR EventID: 4003` | 57 hits | SQLi/XSS aşkarlanması (T1190) və `pass=***MASKED***` |
| Windows Security | `log_type: "SECURITY" AND (EventID: 4625 OR EventID: 4688 OR EventID: 4720)` | 550 hits | T1059.001 (PowerShell) və T1136.001 (Backdoor) alertləri |
| Kill Chain | `source_ip: "185.220.101.45"` | 2,402 hits | Windows IIS (WEB) və Ubuntu Mail (AUTH) çarpaz korelyasiyası |

## Hissə C — Palo Alto NGFW

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 6.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 6. OpenSearch (soc-logs*) İndeks Sübutları, Sıfır Aşkarlama İtkisi (Zero Detection Loss), DLP Mask və Kill Chain Korelyasiyası

Cribl Stream `palo_alto_traffic` emal konveyerindən keçərək təmizlənmiş və zənginləşdirilmiş bütün NGFW təhlükəsizlik hadisələri mərkəzi SIEM platforması olan OpenSearch Dashboards mühitində vahid `soc-logs*` indeksinə yazılmışdır. Discover panelində icra edilən DQL (Dashboards Query Language) sorğuları sıfır aşkarlama itkisinin (Zero Detection Loss) təmin edildiyini — yəni rutin səs-küy paketlərinin (`EventID: 1000`) 100% bloklandığını, əvəzində bütün 6 hücum və sızma ssenarisinin (`EventID: 1001–1006`) itkisiz, vahid sxemlə və MITRE ATT&CK teqləri ilə indeksləndiyini sübut edir.

#### 6.1. OpenSearch Discover Üzrə Sıfır Aşkarlama İtkisi (Zero Detection Loss) və DLP Mask Matrisi

`Last 3 hours` monitorinq pəncərəsində (`Nov 26, 2026 @ 12:28 – 15:38`) aparılan bütün DQL sorğularının xülasəsi aşağıdakı cədvəldə verilmişdir; növbəti alt-bölmələrdə isə hər bir sorğunun texniki təhlili və birbaşa ekran sübutu təqdim olunur:

| Alt-Bölmə & Şəkil | DQL Sorğusu (soc-logs*) | Qeydə Alınan Hits | MITRE ATT&CK & Aşkarlama Statusu |
|---|---|---|---|
| 6.2 (Şəkil 6.1) | `cribl_pipe: "palo_alto_traffic"` | `37,755 hits` | Bütün kritik NGFW hadisələri 20 vahid sahə ilə itkisiz indekslənib. |
| 6.3 (Şəkil 6.2) | `cribl_pipe: "palo_alto_traffic" AND EventID: 1000` | `0 hits` | 100% Drop təsdiqi — rutin trafik SIEM-ə yazılmır, indeks yükü 0-dır. |
| 6.4 (Şəkil 6.3) | `cribl_pipe: "palo_alto_traffic" AND (EventID: 1001 OR EventID: 1002)` | `4,848 hits` | T1046 (Discovery) \| Block-Inbound-Scan (deny) — itkisiz aşkarlama. |
| 6.5 (Şəkil 6.4) | `cribl_pipe: "palo_alto_traffic" AND EventID: 1003` | `15,204 hits` | T1110 / T1190 (Credential Access / Initial Access) — itkisiz aşkarlama. |
| 6.6 (Şəkil 6.5) | `cribl_pipe: "palo_alto_traffic" AND EventID: 1004` | `9,194 hits` | T1210 (Lateral Movement) \| action: reset-both — itkisiz aşkarlama. |
| 6.7 (Şəkil 6.6) | `cribl_pipe: "palo_alto_traffic" AND EventID: 1005` | `6,068 hits` | T1041 (Exfiltration) \| Alert-Suspicious-Outbound-C2 — itkisiz aşkarlama. |
| 6.8 (Şəkil 6.7) | `cribl_pipe: "palo_alto_traffic" AND EventID: 1006` | `3,900 hits` | T1498 (Impact) \| DoS-Protection-SYN-Flood (deny) — itkisiz aşkarlama. |
| 6.9 (Şəkil 6.8) | `source_ip: "185.220.101.45"` | `42,574 hits` | Palo Alto NGFW + Windows Security (4625) vahid hücumçu zənciri. |
| 6.10 (Şəkil 6.9) | `MASKED` | `179 hits` | DLP Mask təsdiqi — parol `(***MASKED***)` və kredit kartı `(****-****-****-XXXX)` maskalanıb. |

#### 6.2. Ümumi İndekslənmiş NGFW Təhlükəsizlik Axını (cribl_pipe: "palo_alto_traffic" — 37,755 hits)

OpenSearch Discover bölməsində `cribl_pipe: "palo_alto_traffic"` sorğusu icra edildikdə 37,755 hits qeydə alınmışdır. Sol paneldəki `Available fields` siyahısı və `_source` görünüşü Cribl `Eval` funksiyasında təyin edilmiş `asset_name`, `os_platform: pan-os`, `severity`, `mitre_technique_id` və `mitre_tactic` sahələrinin vahid sxemlə `soc-logs*` indeksinə yazıldığını sübut edir:

![Şəkil 6.1](images/palo-alto/dql-palo_alto_traffic-37755.png)

*Şəkil 6.1: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" sorğusu üzrə 37,755 hits ümumi NGFW təhlükəsizlik axını və normallaşdırılmış sahə sxemi*

#### 6.3. Səs-Küy Hadisələrinin 100% Filtrasiyası (EventID: 1000 — 0 hits Sübutu)

`cribl_pipe: "palo_alto_traffic" AND EventID: 1000` sorğusu icra edildikdə sistem "No results match your search criteria" (0 hits) nəticəsi qaytarmışdır. Bu nəticə generasiya olunan trafikin 75%-ni təşkil edən rutin səs-küy paketlərinin Cribl `Drop` mərhələsində 100% kəsildiyini, lakin təhlükəsizlik siqnallarının aşkarlanmasına heç bir mənfi təsir göstərmədiyini təsdiqləyir:

![Şəkil 6.2](images/palo-alto/dql-1000-0-hits.png)

*Şəkil 6.2: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" AND EventID: 1000 sorğusu üzrə 0 hits ("No results match your search criteria") — səs-küy filtrasiyasının tam təsdiqi*

#### 6.4. Network Port Scan & Reconnaissance Sübutu (EventID: 1001 OR EventID: 1002 — 4,848 hits)

`cribl_pipe: "palo_alto_traffic" AND (EventID: 1001 OR EventID: 1002)` sorğusu üzrə 4,848 hits qeydə alınmışdır. Nəticələrdə `185.220.101.45` hücumçu IP-sindən `172.31.200.78` (`asset_name: Ubuntu-Postfix-Server`) ünvanının 21, 22, 23 və digər portlarına yönəlmiş ardıcıl skan cəhdləri `rule: Block-Inbound-Scan`, `action: deny`, `severity: high` və `mitre_technique_id: T1046 (Discovery)` teqləri ilə əks olunmuşdur:

![Şəkil 6.3](images/palo-alto/dql-1001-1002-port-scan.png)

*Şəkil 6.3: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" AND (EventID: 1001 OR EventID: 1002) sorğusu ilə Port Scan & Recon (4,848 hits, T1046 Discovery) sübutu*

#### 6.5. "Operation Red-Chain" Çoxvektorlu Hücum Korrelyasiyası (EventID: 1003 — 15,204 hits)

`cribl_pipe: "palo_alto_traffic" AND EventID: 1003` sorğusunda 15,204 hits aşkarlanmışdır. Burada `203.0.113.45` hücumçu ünvanından paralel olaraq `Windows-AD-Server` (`172.31.10.10:3389`, `category: red_chain_rdp`) və `Ubuntu-Postfix-Server` (`172.31.200.78:22`, `category: red_chain_ssh`) xidmətlərinə edilən çoxvektorlu giriş cəhdləri `T1110 (Credential Access)` altında indekslənmişdir:

![Şəkil 6.4](images/palo-alto/dql-1003-red-chain.png)

*Şəkil 6.4: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" AND EventID: 1003 sorğusu ilə "Operation Red-Chain" RDP/SSH hücum korrelyasiyası (15,204 hits, T1110)*

#### 6.6. NGFW IPS / Threat Prevention İstismar Blokları (EventID: 1004 — 9,194 hits)

`cribl_pipe: "palo_alto_traffic" AND EventID: 1004` sorğusu üzrə 9,194 hits qeydə alınmışdır. Bütün hadisələr `log_type: THREAT`, `action: reset-both` və `rule: IPS-Threat-Prevention-Strict` statusu ilə 4 kritik istismar vektorunu itkisiz aşkarlamışdır: SMB EternalBlue Exploit (MS17-010) (`Windows-AD-Server`), Apache Log4j RCE (CVE-2021-44228) (`IIS-Web-Server`), HTTP SQL Injection Payload Block (`IIS-Web-Server`) və OpenSSH Pre-Auth RCE Attempt (`Ubuntu-Postfix-Server`):

![Şəkil 6.5](images/palo-alto/dql-1004-ips.png)

*Şəkil 6.5: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" AND EventID: 1004 sorğusu ilə NGFW IPS istismar blokları (9,194 hits: EternalBlue, Log4j RCE, SQLi, OpenSSH RCE)*

#### 6.7. Outbound C2 & DLP Exfiltration Axınlarının Aşkarlanması (EventID: 1005 — 6,068 hits)

`cribl_pipe: "palo_alto_traffic" AND EventID: 1005` sorğusu ilə 6,068 hits qeydə alınmışdır. Daxili serverlərdən (`172.31.10.10` və `172.31.20.15`) xarici C2 ünvanlarına (`91.214.124.88:8443` və `45.155.205.99:8443`) yönəlmiş şübhəli məlumat sızması sessiyaları `rule: Alert-Suspicious-Outbound-C2`, `category: attack_c2_exfiltration` və `mitre_technique_id: T1041 (Exfiltration)` teqləri ilə indekslənmişdir:

![Şəkil 6.6](images/palo-alto/dql-1005-c2-dlp.png)

*Şəkil 6.6: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" AND EventID: 1005 sorğusu ilə Outbound C2 & DLP Exfiltration axınları (6,068 hits, T1041 Exfiltration)*

#### 6.8. Perimeter SYN Flood / DDoS Hücumunun Bloklanması (EventID: 1006 — 3,900 hits)

`cribl_pipe: "palo_alto_traffic" AND EventID: 1006` sorğusu üzrə 3,900 hits aşkarlanmışdır. `185.220.101.45` ünvanından perimetr firewall-un `54.237.180.103:80` interfeysinə yönəlmiş SYN Flood paket partlayışları `rule: DoS-Protection-SYN-Flood`, `reason: syn-flood`, `action: deny` və `mitre_technique_id: T1498 (Impact)` teqləri ilə bloklanmışdır:

![Şəkil 6.7](images/palo-alto/dql-1006-syn-flood.png)

*Şəkil 6.7: OpenSearch Discover panelində cribl_pipe: "palo_alto_traffic" AND EventID: 1006 sorğusu ilə Perimeter SYN Flood / DDoS blokları (3,900 hits, T1498 Impact)*

#### 6.9. Çarpaz Sistem Kill Chain Korelyasiyası (source_ip: "185.220.101.45" — 42,574 hits)

Vahid hücumçu IP ünvanı (`source_ip: "185.220.101.45"`) üzrə icra edilən korrelyasiya sorğusu (42,574 hits) bütün təhlükəsizlik təbəqələrinin vahid sxem altında birləşdirildiyini əyani şəkildə sübut edir. Eyni axtarış nəticəsində həm perimetr firewall-un (`PA-VM-PROD01`, `cribl_pipe: palo_alto_traffic`) blokladığı Apache Log4j RCE, OpenSSH Pre-Auth RCE və `red_chain_iis` hadisələri, həm də daxili Windows serverinin (`WIN-WEB-PROD01.corp.local`, `cribl_pipe: pipe-win-security`) qeydə aldığı `EventID: 4625` RDP/SMB Brute-Force giriş cəhdləri vahid zaman xətti üzərində əks olunmuşdur:

![Şəkil 6.8](images/palo-alto/dql-killchain-42574.png)

*Şəkil 6.8: OpenSearch Discover panelində source_ip: "185.220.101.45" sorğusu ilə Palo Alto NGFW (palo_alto_traffic) və Windows Security (pipe-win-security) üzrə vahid Kill Chain korelyasiyası (42,574 hits)*

#### 6.10. DLP Maskalanma Təsdiqi: Həssas Parol və Kredit Kartı Məlumatlarının Maskalanması (DQL: MASKED — 179 hits)

Cribl Stream `palo_alto_traffic` konveyerindəki 3-cü funksiyanın (`Mask`) canlı axında işlədiyini sübut etmək üçün OpenSearch Discover panelində `MASKED` sorğusu icra edilmiş və 179 hits maskalanmış təhlükəsizlik hadisəsi təsdiqlənmişdir:

- Outbound DLP Sızmasında Parol və Kredit Kartının Maskalanması (`EventID: 1005`): `172.31.20.15 → 45.155.205.99:8443` istiqamətində `Alert-Suspicious-Outbound-DLP` qaydası ilə qeydə alınan `attack_c2_exfiltration` (`T1041 Exfiltration`) hadisəsində `url_or_payload` sahəsi `DLP-EXFIL: dump_user=sa&1=***MASKED***&card=****-****-****-XXXX` formatında maskalanaraq həm verilənlər bazası parolunu, həm də 16 rəqəmli kart nömrəsini SIEM indeksində gizlətmişdir.

- SQL Injection Payload Daxilində Parolun Maskalanması (`EventID: 1004`): `203.0.113.45 → 18.206.108.85:80` ünvanında `IPS-Threat-Prevention-Strict` (`action: reset-both`, `T1210 Lateral Movement`) ilə bloklanan HTTP SQL Injection Payload Block hadisəsində `url_or_payload` sahəsi `POST /portal/auth?user=admin'%20OR%201=1--&1=***MASKED***` şəklində normallaşdırılmışdır.

![Şəkil 6.9](images/palo-alto/dql-masked-179.png)

*Şəkil 6.9: OpenSearch Discover panelində MASKED sorğusu üzrə 179 hits DLP maskalanma sübutu: EventID: 1005 (DLP-EXFIL: `***MASKED***` və `****-****-****-XXXX`) və EventID: 1004 (SQLi payload maskalanması)*

## Kill Chain — bir IP, bir neçə server

| Ölçmə | DQL | Hits | Pəncərə | Nəticədə görünən mənbələr |
|---|---|---:|---|---|
| Windows/IIS hesabatı, 11.9 | `source_ip: "185.220.101.45"` | 2,402 | 15 dəq (26.11.2026, 11:52–12:07) | IIS (WEB), Ubuntu (AUTH) |
| Linux/Postfix hesabatı, 8.3.6 | `source_ip: "185.220.101.45"` | 3,249 | 15 dəq (26.11.2026, 13:30–13:45) | Palo Alto, Ubuntu, Windows |
| Palo Alto hesabatı, 6.9 | `source_ip: "185.220.101.45"` | 42,574 | 3 saat | Palo Alto, Windows Security (4625) |

Vahid sxem sayəsində eyni sorğu firewall (port scan, Log4j / OpenSSH RCE blokları), IIS (dir brute-force, SQLi, XSS), Windows (RDP brute-force, PowerShell, `backdoor_admin`) və Ubuntu (SSH brute-force) hadisələrini bir zaman xəttində göstərir: Reconnaissance → Initial Access → Credential Access → Execution → Persistence. Korrelyasiya DQL ilə əl ilə aparılır; avtomatik çoxmərhələli korrelyasiya qaydası yoxdur.
