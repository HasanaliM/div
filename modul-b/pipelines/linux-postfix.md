# Pipeline-lar: `linux-auth-parser` və `postfix-mail-parser`

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, giriş hissəsi, bölmə 5–7 və 9.1.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../docs/report-map.md).

Generator: [`modul-a/live-generators/linux-postfix/`](../../modul-a/live-generators/linux-postfix/) · Source və Route-lar: [`../sources-and-routes.md`](../sources-and-routes.md) · OpenSearch sübutları: [`modul-c/opensearch-evidence.md`](../../modul-c/opensearch-evidence.md) · Monitor-lar: [`modul-c/alerting-and-notifications.md`](../../modul-c/alerting-and-notifications.md)

## Layihənin məqsədi və ümumi arxitekturası

Əsas məqsəd. Təhlükəsizlik loglarını mərkəzləşdirilmiş monitorinq sisteminə çatdırmazdan əvvəl emal etmək: analitik dəyəri olmayan event-ləri axından kəsmək, lazımsız field-ləri silmək, saxlanılan hadisələri vahid sxemə normallaşdırmaq, həssas məlumatların idarə edilməsini təmin etmək və strukturlaşdırılmış hadisələri OpenSearch-ə ötürmək.

Sistemin həll etdiyi məsələlər:

- Event Filtering — CRON, systemd-logind, boş SMTP connect/disconnect və rutin poçt çatdırılması hadisələrinin Cribl Drop funksiyası ilə kəsilməsi.

- Field Reduction / Data Minimization — `_raw`, syslog header field-ləri və aralıq Regex field-lərinin Eval → Remove Fields ilə silinməsi.

- Normalizasiya — `severity`, `action`, `category`, `log_type`, `asset_name`, `host`, `os_platform` sahələrinin vahid formatda formalaşdırılması.

- Təsnifat və enrichment — hər hadisə tipinə `event_id`, təhlükəsizlik hadisələrinə `mitre_technique_id` və `mitre_tactic` əlavə edilməsi.

- Detection və bildiriş — OpenSearch `soc-logs` indeksi üzərində beş Query-level Monitor və Alert-lərin real vaxt rejimində Telegram kanalına çatdırılması.

Texnologiyalar: AWS (EC2, VPC, Elastic IP, Security Groups, Route Tables), Palo Alto PA-VM (PAN-OS 11.2.16-h1), Ubuntu Linux, Postfix, rsyslog, Bash və netcat, Python, Cribl Stream, OpenSearch Dashboards (Discover, Alerting, Notifications, Dev Tools), Telegram Bot API.

Məsuliyyət zonası. Komanda layihəsində mənim hissəm: AWS-də Palo Alto NGFW infrastrukturunun və şəbəkə seqmentasiyasının qurulması; Ubuntu/Postfix serverinin və rsyslog forwarding-in konfiqurasiyası; Linux Auth və Postfix Mail üçün sintetik logların hazırlanması və davamlı göndərilməsi; Cribl Stream-də `linux_syslog` Source, iki Data Route və iki Pipeline; `event_id` və MITRE ATT&CK enrichment; bu iki mənbə üzrə OpenSearch yoxlaması, Alerting Monitor-ları və Telegram bildirişləri. Palo Alto traffic/threat loglarının Cribl və OpenSearch-ə inteqrasiyası, eləcə də Windows mənbələri komandanın digər üzvlərinə aiddir.

| Axın | Komponentlər zənciri |
|---|---|
| A. Real sistem logları | Ubuntu/Postfix (172.31.200.78) → rsyslog (TCP 9514, disk queue) → Palo Alto NGFW (Trust → Untrust, Allow-Logs-To-Cribl) → Cribl Stream 184.73.247.58:9514 |
| B. Sintetik test hadisələri | log_generator.py → log_streamer.py (lokal VS Code mühiti) → TCP streaming, hər 1.5 saniyə → Cribl Stream 184.73.247.58:9514 |
| Ümumi emal zənciri | Cribl Syslog Source (linux_syslog) → Data Routes (linux-auth-route / postfix-mail-route) → Regex Extract → Drop → Eval → Event ID və MITRE ATT&CK enrichment → OpenSearch (soc-logs) → Alerting → Telegram (SOC Alerts) |

Real və sintetik hadisələr. rsyslog ilə ötürülən hadisələr Ubuntu serverinin faktiki sistem və Postfix loglarıdır və Trust seqmentindən Palo Alto vasitəsilə Cribl-ə çatır. Detection ssenarilərində istifadə olunan hücum hadisələri (SSH brute-force, sudo abuse, SMTP SASL brute-force, relay rədd edilməsi, backdoor istifadəçi) isə auth.log və Postfix formatında sintetik generasiya olunub və mətndə `event_id` etiketi daşıyır. Python streamer lokal iş mühitindən birbaşa Cribl Syslog Source-a qoşulur; bu axın Palo Alto siyasətlərinin yoxlanması üçün istifadə olunmur.

Nəticə. Hər iki mənbə üzrə hadisələr Cribl-də parse edilir, filtrlənir və normallaşdırılır. İlkin filtrasiya testində event sayı Linux Auth üzrə təxminən 79.5%, Postfix Mail üzrə 66.5% azalıb. Strukturlaşdırılmış hadisələr `event_id` və MITRE sahələri ilə `soc-logs` indeksinə yazılır; beş Query-level Monitor-un hamısı (5/5) canlı axında uğurla işə düşərək Triggered — Active (1 alert) vəziyyətinə keçib və Alert-lər webhook vasitəsilə Telegram kanalına avtomatik göndərilir.

## 5. Cribl Stream — Pipeline konfiqurasiyası və log emalı

Hər iki Pipeline-ın yekun quruluşu eynidir: 1 — Regex Extract → 2 — Drop → 3 — Eval. Eval funksiyası həm Add/Update Fields (normalizasiya, `event_id` əsaslı təsnifat və MITRE enrichment), həm də Remove Fields hissəsini ehtiva edir. Bu ardıcıllıq iki asılılıqdan irəli gəlir:

- Drop filtrləri Regex Extract-ın yaratdığı sahələrdən (`process_name`, `auth_status`, `reject_code`) istifadə edir, buna görə də Regex Extract Drop-dan əvvəl icra olunmalıdır.

- `_raw` sahəsi Eval-da silinir, buna görə də `event_id` daxil olmaqla bütün atributlar Eval-dan əvvəl çıxarılmalıdır.

### 5.1. linux-auth-parser

![Şəkil 05](../images/linux/linux-auth-parser-functions.png)

*Şəkil 05. Cribl Stream — Linux Pipeline-ın funksiya ardıcıllığı*

#### 5.1.1. Regex Extract

| Parametr | Dəyər |
|---|---|
| Sıra / Filter | 1 / `true` |
| Source field | `_raw` |
| Additional regex | 3 qayda: `event_id`, `sudo 2004` və `sudo 2005` |
| Named Capture Groups | JavaScript sintaksisi `(?<field>...)`; Python üslubundakı `(?P<field>...)` Cribl-də istifadə olunmur |

Bir əsas Regex Extract funksiyası sshd (2001–2003) və useradd/usermod (2006–2007) hadisələrini tam əhatə edir. İfadə əvvəlcə proses adını tutur, sonra iki əsas budaqdan birini tətbiq edir: sshd autentifikasiya budağı (`auth_status`, `user`, `source_ip`) və hesab dəyişikliyi budağı (`target_user`, `group`).

**Regex — əsas ifadə (yekun konfiqurasiya)**

```text
(?<process_name>sshd|sudo|useradd|usermod)(?:\[\d+\])?:\s+(?:(?<auth_status>Failed password|Accepted password|authentication failure)(?: for (?:invalid user )?(?<user>\S+) from (?<source_ip>\d+\.\d+\.\d+\.\d+)|;.*user=(?<sudo_user>\S+))|(?:new user: name=|add ')(?<target_user>[^,']+)'?(?: to group '(?<group>[^']+)')?)
```

Sudo hadisələri (2004 və 2005) üçün xüsusi Additional regex ifadələri tətbiq edilmişdir: generatorun real sətirlərində `sudo[pid]:`  prefiksindən dərhal sonra istifadəçi adı (`ubuntu : TTY=... ; USER=root ; COMMAND=/bin/bash` — 2004) və ya `pam_unix(sudo:auth):` prefiksi (2005) gəldiyi üçün əsas şablon bu sətirləri tutmurdu. Additional regex bölməsinə əlavə edilən iki xüsusi ifadə sayəsində 2004 və 2005 hadisələri də `process_name=sudo` alaraq Drop mərhələsindən uğurla keçir:

**Regex — Additional regex (yekun konfiqurasiya: event_id, sudo 2004, sudo 2005)**

```text
event_id=(?<event_id>\d+)
(?<process_name>sudo)(?:\[\d+\])?:\s+(?<sudo_user>\S+)\s*:.*?USER=(?<runas_user>\S+)\s*;\s*COMMAND=(?<command>\S+)
(?<process_name>sudo)(?:\[\d+\])?:\s+pam_unix\(sudo:auth\):\s+(?<auth_status>authentication failure);.*\buser=(?<sudo_user>\S+)
```

| Field | Mənbə hadisələr | Nümunə dəyər | Mərhələ |
|---|---|---|---|
| `process_name` | sshd, sudo, useradd, usermod | sshd, sudo, useradd, usermod | Drop və Eval-da istifadə olunur, yekun hadisədə saxlanılır |
| `event_id` | Bütün generator hadisələri | 2001 … 2007 | Yekun (MITRE və Monitor-lar üçün) |
| `auth_status` | sshd, sudo 2005 | Failed password, Accepted password, authentication failure | Aralıq: severity və action hesablandıqdan sonra silinir |
| `user` | sshd | ubuntu, admin, root | Yekun; Eval-da `sudo_user` və `target_user` dəyərləri də bu sahəyə birləşdirilir |
| `source_ip` | sshd | 185.220.101.45 | Yekun |
| `sudo_user` | sudo 2004, 2005 | ubuntu | Aralıq: `user`-ə birləşdirilir və silinir |
| `runas_user` | sudo 2004 (`USER=root`) | root | Aralıq: Eval → Remove Fields ilə silinir |
| `command` | sudo 2004 (`COMMAND=/bin/bash`) | /bin/bash | Yekun: yekun hadisədə saxlanılır |
| `target_user` | useradd, usermod | backdoor | Aralıq: `user`-ə birləşdirilir və silinir |
| `group` | usermod | sudo | Yekun |

CRON və systemd-logind sətirləri ifadəyə uyğun gəlmir, buna görə onlarda `process_name` yaranmır və hadisələr Drop-da `!process_name` şərti ilə kəsilir. İlkin mərhələdə ayrı-ayrı ifadələr (`user_name`, `sudo_command` sahələri ilə) və `process_name == 'sshd'` filtrli ikinci Regex Extract istifadə olunurdu; ikinci blok dublikat sahələr yaratdığı üçün silinib (bax: 5.3).

![Şəkil 06](../images/linux/linux-auth-parser-regex-extract.png)

*Şəkil 06. Cribl Stream — Linux Regex Extract-ın yekun konfiqurasiyası*

#### 5.1.2. Drop

**JavaScript Filter — yekun konfiqurasiya**

```js
!process_name || ((appname == 'CRON' || _raw.includes('CRON') || _raw.includes('pam_unix(cron:session)') || _raw.includes('systemd-logind') || (_raw.includes('pam_unix(sshd:session): session opened') && !_raw.includes('user root')) || _raw.includes('session closed for user')) && !_raw.includes('Failed password') && !_raw.includes('NOT in sudoers') && !_raw.includes('authentication failure') && !_raw.includes('useradd') && !_raw.includes('usermod'))
```

Filtr iki halda hadisəni kəsir:

- `process_name` yoxdur — hadisə Regex Extract tərəfindən tanınmayıb (CRON, systemd-logind və digər parse olunmayan sətirlər).

- Hadisə səs-küy əlamətlərindən birini daşıyır — `appname == 'CRON'`, `CRON`, `pam_unix(cron:session)`, `systemd-logind`, root olmayan istifadəçi üçün `pam_unix(sshd:session): session opened`, `session closed for user` — və təhlükəsizlik açar sözlərindən heç birini daşımır: `Failed password`, `NOT in sudoers`, `authentication failure`, `useradd`, `usermod`.

İkinci hissədəki istisnalar qoruyucu rol oynayır: səs-küy açar sözü ilə eyni sətirdə təhlükəsizlik əlaməti olarsa, hadisə saxlanılır. Nəticədə 2001–2007 hadisələrinin hamısı saxlanılır (Additional regex sayəsində 2004 və 2005 hadisələri də `process_name=sudo` alaraq Drop-dan uğurla keçir), 1001–1002 kəsilir; 1003 isə Route səviyyəsində devnull-a düşür (4.2). Filtr şərtlərinin ardıcıl versiyaları:

| Mərhələ | Sıra | Filter | Nəticə |
|---|---|---|---|
| İlkin (23.11) | 2 | `(_raw.includes('CRON') \|\| _raw.includes('systemd-logind'))` | CRON və systemd-logind hadisələri kəsilir; filtrasiya statistikası 6.3-də. |
| Səs-küyün erkən kəsilməsi | 1 | `appname == 'CRON'` şərti ilə gücləndirilmiş ifadə | `appname` Syslog Source-un header sahəsi olduğu üçün Regex-dən əvvəl də mövcuddur. |
| Boş hadisələrin kəsilməsi (25.11) | 1 | `!process_name \|\| ...` şərti əlavə edildi | Drop Regex Extract-dan əvvəl olduğundan `process_name` hələ yaranmamışdı: bütün hadisələr atıldı (517 IN / 0 OUT, bax: 5.3). |
| Yekun | 2 | yuxarıdakı tam ifadə | Regex Extract 1-ci sıraya keçirildikdən sonra filtr çıxarılmış sahələr üzərində işləyir; Additional regex ilə 2004/2005 saxlanılır. |

![Şəkil 07](../images/linux/linux-auth-parser-drop.png)

*Şəkil 07. Cribl Stream — Linux Drop filtrinin yekun ifadəsi*

#### 5.1.3. Eval — Add/Update Fields

| Field | Dəyər / JavaScript ifadəsi | Təyinat |
|---|---|---|
| `user` | `user \|\| sudo_user \|\| target_user` | sshd, sudo və useradd/usermod hadisələrində istifadəçini bir sahədə toplayır |
| `severity` | aşağıdakı ifadə | useradd/usermod və uğursuz autentifikasiya → `high`, qalanları → `medium`; Syslog-un rəqəmsal severity dəyərini (6) əvəz edir |
| `action` | aşağıdakı ifadə | `failure` / `success` |
| `log_type` | `'AUTH'` | Log tipi üzrə filtr |
| `category` | `'authentication'` | Hadisə kateqoriyası |
| `os_platform` | `'ubuntu'` | Platforma üzrə vahid filtr |
| `asset_name` | `'Ubuntu-Mail-Server'` | Aktivin biznes adı |
| `host` | `'ubuntu-mail-prod01'` | Syslog Source-un doldurduğu dəyişkən `host` dəyəri (göndərən ünvanı) əvəzinə sabit host adı |
| `host.name` | `'ubuntu-mail-prod01'` | OpenSearch-də `host.name` üzrə axtarış və vizuallaşdırma ilə uyğunluq |
| `event_id` | Regex Extract-dan gələn sətir dəyəri | MITRE ifadələrində sətir kimi müqayisə olunur (`'2001'`) |
| `mitre_technique_id`, `mitre_tactic` | event_id əsaslı ifadələr (bax: 7.2) | MITRE ATT&CK enrichment |

**JavaScript — severity və action (linux-auth-parser)**

```js
severity = (process_name == 'useradd' || process_name == 'usermod' || (auth_status && (auth_status.includes('Failed') || auth_status.includes('failure')))) ? 'high' : 'medium'
action = (auth_status && (auth_status.includes('Failed') || auth_status.includes('failure'))) ? 'failure' : 'success'
```

`severity` və `action` ifadələri həm `Failed` (sshd: `Failed password`), həm də `failure` (sudo: `authentication failure`) dəyərlərini yoxlayır, buna görə 2001, 2002 və 2005 hadisələri `failure` və `high`, 2003 isə `success` və `medium` alır; 2004 hadisəsi `command` sahəsi (`/bin/bash`) ilə saxlanılır və `action=success` alır. Əvvəlki mərhələdə boş hadisələr default olaraq `action=success` alırdı; Drop-dakı `!process_name` şərti belə hadisələrin Eval-a çatmasının qarşısını alır.

Vahid adlandırma. Hadisələr müxtəlif yollarla (rsyslog, netcat, Python streamer) daxil olduğundan Syslog Source-un `host` sahəsi göndərənə görə dəyişir (məs., Live Data-da 18.207.40.227). `asset_name = Ubuntu-Mail-Server`, `host = host.name = ubuntu-mail-prod01` və `os_platform = ubuntu` hər iki Pipeline-da eyni dəyərlərlə verilir; bu, Linux Auth və Postfix hadisələrini OpenSearch-də bir aktiv altında axtarmağa və komandanın digər mənbələri ilə qarışdırmamağa imkan verir.

![Şəkil 08](../images/linux/linux-auth-parser-eval.png)

*Şəkil 08. Cribl Stream — Linux Eval normalizasiyası*

#### 5.1.4. Eval — Remove Fields

| Silinən field | Səbəb |
|---|---|
| `_raw` | Bütün lazımi atributlar (event_id daxil) Regex Extract ilə çıxarıldıqdan sonra xam mətn məlumatı təkrarlayır və hadisənin ən böyük hissəsidir. |
| `facility`, `facilityName` | Syslog header sahələri; mənbə `log_type` və `process_name` ilə müəyyən olunur. |
| `severityName` | Syslog-un severity adı; SOC səviyyəsi Eval-da mətn `severity` ilə verilir. |
| `procid` | Proses PID-i; detection ssenarilərində istifadə olunmur. |
| `source_type` | Linux hadisələrində mənbə `log_type = AUTH`, `category = authentication` və `cribl_pipe` ilə müəyyən olunur. Evaluate fields-də `source_type = 'linux_auth'` təyinatı ilkin sxemdən qalıb və eyni Eval-da silindiyi üçün OpenSearch-də Linux hadisələrində (məs., 2002, 2003) bu sahə yoxdur; Postfix Pipeline-ında isə `source_type` saxlanılır. |
| `auth_status` | Aralıq sahə: `severity` və `action` hesablandıqdan sonra ehtiyac qalmır. |
| `sudo_user`, `sudo_exec_user`, `target_user`, `runas_user` | Aralıq istifadəçi sahələri: dəyər `user` sahəsinə birləşdirildikdən sonra silinir. |

![Şəkil 09](../images/linux/linux-auth-parser-remove-fields.png)

*Şəkil 09. Cribl Stream — Linux Field Reduction konfiqurasiyasını*

#### 5.1.5. Simple Preview nəticəsi

Canlı trafikdən tutulmuş `eventid.log` nümunəsində linux-auth-parser 489 IN / 282 OUT / 0 Err nəticəsi verib. Event #5 (`event_id: 2004`) üzrə `process_name: sudo`, `user: ubuntu`, `command: /bin/bash`, `action: success`, Event #7 (`event_id: 2003`) üzrə isə `user: ubuntu`, `source_ip: 185.220.101.45`, `host: ubuntu-mail-prod01`, `asset_name: Ubuntu-Mail-Server`, `severity: medium`, `action: success` sahələri formalaşıb; hər iki halda sahələr tək nüsxədir və `_raw` silinib.

![Şəkil 15](../images/linux/linux-auth-parser-simple-preview.png)

*Şəkil 15. Cribl Stream — Linux hadisəsinin parse, normalizasiya və Field Reduction nəticəsini (sudo 2004 və sshd 2003)*

### 5.2. postfix-mail-parser

![Şəkil 10](../images/linux/postfix-mail-parser-functions.png)

*Şəkil 10. Cribl Stream — Postfix Pipeline-ın funksiya ardıcıllığını*

#### 5.2.1. Regex Extract

| Parametr | Dəyər |
|---|---|
| Sıra / Filter | 1 / `true` |
| Source field | `_raw` |
| Additional regex | `event_id=(?<event_id>\d+)` |

Postfix sətirlərində sahələr eyni anda mövcud olmur: qmgr sətrində `from=`, smtp çatdırılma sətrində `to=` və `status=`, smtpd sətirlərində isə relay reject və ya SASL xəbərdarlığı olur. Yekun ifadə proses adını tutduqdan sonra üç budaqdan birini tətbiq edir: Queue ID-li çatdırılma sətri, `NOQUEUE: reject` sətri və SASL `warning` sətri.

**Regex — əsas ifadə (yekun konfiqurasiya)**

```text
postfix\/(?<process_name>smtpd|qmgr|smtp)\[\d+\]:\s+(?:(?<queue_id>[A-F0-9]{6,12}):\s+(?:from=<(?<sender>[^>]*)>|to=<(?<recipient>[^>]*)>.*status=(?<status>\w+))|NOQUEUE:\s+reject:\s+RCPT\s+from\s+\S+\[(?<reject_ip>\d+\.\d+\.\d+\.\d+)\]:\s+(?<reject_code>\d{3})\s+[\d.]+\s+<(?<reject_recipient>[^>]*)>|warning:\s+\S+\[(?<sasl_ip>\d+\.\d+\.\d+\.\d+)\]:\s+(?<auth_status>SASL\s+\S+\s+authentication\s+failed))
```

**Regex — Additional regex (yekun konfiqurasiya)**

```text
event_id=(?<event_id>\d+)
```

| Field | Mənbə sətir | Nümunə dəyər | Mərhələ |
|---|---|---|---|
| `process_name` | Bütün tanınan Postfix sətirləri | smtpd, qmgr, smtp | Drop-da istifadə olunur, yekun hadisədə saxlanılır |
| `event_id` | Bütün generator hadisələri | 3101, 3102 | Yekun |
| `queue_id` | qmgr, smtp | 01BF31A906 | Çatdırılma hadisələrində |
| `sender` | qmgr (`from=<...>`) | user26@example.com | Çatdırılma hadisələrində |
| `recipient` | smtp (`to=<...>`) | dest2@test.local | Yekun; reject hadisələrində Eval-da `reject_recipient`-dən doldurulur |
| `status` | smtp (`status=...`) | sent, bounced, deferred | `action` üçün istifadə olunur |
| `auth_status` | smtpd SASL warning | SASL LOGIN authentication failed | Aralıq: Drop, severity və action üçün istifadə olunur, sonra silinir |
| `reject_code` | smtpd NOQUEUE reject | 554 | Aralıq: Drop, severity və action üçün istifadə olunur, sonra silinir |
| `reject_recipient` | smtpd NOQUEUE reject | rədd edilmiş alıcı ünvanı | Aralıq: `recipient`-ə köçürülür, sonra silinir |
| `sasl_ip`, `reject_ip` | smtpd | 45.155.205.93, 103.145.13.42 | Aralıq: Eval-da `source_ip`-yə birləşdirilir, sonra silinir |

connect/disconnect (3001–3002) və `removed` (3105) sətirləri heç bir budağa uyğun gəlmir, buna görə onlarda `process_name` yaranmır. İlkin mərhələdə ayrı-ayrı ifadələr istifadə olunurdu (status sahəsi `delivery_status`, SASL xətası isə `sasl_error` adlanırdı); yekun ifadədə SASL nəticəsi `auth_status` sahəsinə yazılır. İlk mərhələnin Simple Preview nəticəsində (`mail_attacks_demo.log`) qmgr hadisəsi üçün `process_name: qmgr`, `queue_id: 01BF31A906`, `sender: user26@example.com`, eyni Queue ID-li smtp hadisəsi üçün isə `process_name: smtp`, `recipient: dest2@test.local`, `status: sent` sahələri ayrıca çıxarılıb.

![Şəkil 11](../images/linux/postfix-mail-parser-regex-extract.png)

*Şəkil 11. Cribl Stream — Postfix Regex Extract-ın yekun konfiqurasiyası*

#### 5.2.2. Drop

**JavaScript Filter — yekun konfiqurasiya**

```js
!process_name || (!auth_status && !reject_code)
```

Hadisə yalnız `process_name` mövcud olduqda və SASL autentifikasiya nəticəsi (`auth_status`) və ya reject kodu (`reject_code`) daşıdıqda saxlanılır. Nəticədə 3101 (SASL brute-force) və 3102 (relay rədd edilməsi) keçir; boş connect/disconnect (3001–3002), növbə və çatdırılma hadisələri (3103–3105) və parse olunmayan sətirlər kəsilir. Filtr şərtlərinin ardıcıl versiyaları:

| Mərhələ | Filter | Nəticə |
|---|---|---|
| İlkin | `(_raw.includes('connect from') \|\| _raw.includes('disconnect from')) && !_raw.includes('SASL') && !_raw.includes('reject')` | Yalnız SASL və reject əlaməti olmayan boş TCP sessiyaları kəsilir; qmgr və `status=sent` hadisələri keçir. |
| Low trafikin kəsilməsi | `!process_name \|\| process_name == 'CRON' \|\| _raw.includes('postfix/qmgr') \|\| _raw.includes('status=sent') \|\| ... && !_raw.includes('SASL') && !_raw.includes('reject:')` | qmgr, cleanup, CRON və `status=sent` hadisələri kəsilir; OpenSearch yoxlamasında yalnız SASL və reject hadisələri qalıb (112 hits). İfadə mənbə qeydlərində qısaldılmış (`...`) formada saxlanılıb. |
| Sahə əsaslı filtr | `!process_name \|\| (!auth_status && !reject_code && !sender && !recipient)` | `sender` və ya `recipient` olan rutin çatdırılma hadisələri (3103, 3104) keçirdi. |
| Yekun | `!process_name \|\| (!auth_status && !reject_code)` | Rutin çatdırılma hadisələri də kəsilir; yalnız təhlükəsizlik hadisələri qalır. |

![Şəkil 12](../images/linux/postfix-mail-parser-drop.png)

*Şəkil 12. Cribl Stream — Postfix Drop filtrinin yekun ifadəsi*

#### 5.2.3. Eval — Add/Update Fields

| Field | Dəyər / JavaScript ifadəsi | Təyinat |
|---|---|---|
| `source_ip` | `sasl_ip \|\| reject_ip` | SASL və reject hadisələrində müştəri IP-si vahid sahədə |
| `recipient` | `recipient \|\| reject_recipient` | Çatdırılma və reject hadisələrində alıcı vahid sahədə |
| `severity` | `auth_status ? 'high' : (reject_code ? 'medium' : 'low')` | SASL brute-force → `high`, relay reject → `medium`, digər → `low` |
| `action` | `(auth_status \|\| reject_code) ? 'failure' : (status \|\| 'queued')` | Təhlükəsizlik hadisələri → `failure`; əks halda çatdırılma statusu və ya `queued` |
| `log_type` | `'MAIL'` | Log tipi üzrə filtr |
| `category` | `'email'` | Hadisə kateqoriyası |
| `source_type` | `'postfix_mail'` | Mənbə tipinin identifikatoru |
| `os_platform` | `'ubuntu'` | Vahid platforma adı |
| `asset_name` | `'Ubuntu-Mail-Server'` | Linux Auth ilə eyni aktiv adı |
| `host`, `host.name` | `'ubuntu-mail-prod01'` | Vahid host adı |
| `mitre_technique_id`, `mitre_tactic` | event_id əsaslı ifadələr (bax: 7.2) | MITRE ATT&CK enrichment |

Əvvəlki mərhələdə `action = sasl_error ? 'failure' : (status || 'processed')` ifadəsi istifadə olunurdu; yekun ifadə həm SASL, həm də reject hadisələrini `failure` kimi işarələyir.

![Şəkil 13](../images/linux/postfix-mail-parser-eval.png)

*Şəkil 13. Cribl Stream — Postfix Eval normalizasiyası*

#### 5.2.4. Eval — Remove Fields

| Silinən field | Səbəb |
|---|---|
| `_raw` | Bütün atributlar çıxarıldıqdan sonra xam mətn artıq lazım deyil. |
| `facility`, `facilityName`, `severityName`, `procid` | Syslog header və proses identifikatoru; analizdə istifadə olunmur. |
| `sasl_ip`, `reject_ip` | Aralıq IP sahələri; dəyər `source_ip`-yə birləşdirilib. |
| `reject_recipient` | Aralıq sahə; dəyər `recipient`-ə köçürülüb. |
| `auth_status`, `reject_code` | Drop, severity və action üçün aralıq sahələr; emaldan sonra lazım deyil. |

Yekun hadisədə `source_type`, `process_name`, `source_ip`, `event_id`, `severity`, `action` və MITRE sahələri saxlanılır: OpenSearch-də 3101 hadisələri bu sahələrlə müşahidə olunub (bax: 8.3).

![Şəkil 14](../images/linux/postfix-mail-parser-remove-fields.png)

*Şəkil 14. Cribl Stream — Postfix Field Reduction konfiqurasiyası*

![Şəkil 16](../images/linux/postfix-mail-parser-simple-preview.png)

*Şəkil 16. Cribl Stream — Postfix hadisələrinin parse, normalizasiya və Field Reduction nəticəsi (smtpd 3101)*

### 5.3. İnkişaf və optimallaşdırma mərhələləri

| Müşahidə | Səbəb | Həll | Nəticə |
|---|---|---|---|
| linux-auth-route: son 10 dəqiqədə 517 IN / 0 OUT; OpenSearch-də `cribl_pipe: "linux-auth-parser"` 0 nəticə | 1-ci sıradakı Drop (`!process_name \|\| ...`) Regex Extract-dan əvvəl işləyirdi; `process_name` boş olduğu üçün bütün hadisələr atılırdı | Capture Data ilə canlı nümunə tutuldu, Simple Preview-da atan funksiya müəyyən edildi; Regex Extract 1-ci sıraya, Drop 2-ci sıraya keçirildi | Linux hadisələri yenidən ötürülür (Simple Preview 489 IN / 282 OUT; Route 2.69k OUT) |
| `user` və `source_ip` massiv kimi dublikat (məs., `admin, admin`) | `process_name == 'sshd'` filtrli ikinci Regex Extract eyni sahələri təkrar çıxarırdı | Birinci Regex Extract-ın sshd (user, source_ip) və sudo/useradd/usermod (sudo_user, target_user, group) hadisələrini tam əhatə etdiyi ssenarilər 1, 2 və 4 üzrə yoxlandı; ikinci blok silindi | Sahələr tək sətir dəyəri kimi formalaşır |
| Boş hadisələrə `action=success` verilirdi | action üçün default dəyər | Drop-a `!process_name` şərti əlavə edildi; action yalnız Regex tərəfindən tanınmış hadisələr üçün hesablanır | Boş hadisələr axına düşmür və `success` almır |
| Postfix-dən OpenSearch-ə rutin low trafik (qmgr, `status=sent`) düşürdü | Drop yalnız boş connect/disconnect-ı kəsirdi | Drop ardıcıl olaraq sərtləşdirildi (5.2.2) | Yalnız 3101 və 3102 qalır |
| 25.11 saat 22:12:03-də axın dayandı, backend bağlantı xətası | Streamer prosesi dayanmışdı; `generate_batch()` kodu səhv faylda idi | Modullar ayrıldı, streamer yenidən işə salındı | 23:02:02-yə qədər `soc-logs*`-da 5 122 canlı hadisə |
| Hadisə tiplərini vahid təsnif etmək tələbi | Mesajlarda identifikator yox idi | Generatora `event_id=<ID>`, hər iki Pipeline-a `event_id=(?<event_id>\d+)` əlavə edildi | OpenSearch-də event_id ilə 288 hadisə |
| Sudo Privilege Escalation Monitor (2004, 2005) Active: 0 idi; OpenSearch-də sudo hadisələri görünmürdü | Əsas Regex `sudo:`-dan dərhal sonra `authentication failure` gözləyirdi, real sətirlərdə isə `pam_unix(sudo:auth):` (2005) və ya `ubuntu : TTY=...` (2004) gəldiyi üçün `process_name` boş qalır və Drop (`!process_name`) hadisələri kəsirdi | `linux-auth-parser → Regex Extract → Additional regex` bölməsinə 2004 və 2005 üçün iki xüsusi ifadə əlavə edildi və Commit & Deploy olundu | Simple Preview-da 2004 və 2005 düzgün parse olunur; OpenSearch Discover-də son 15 dəqiqədə 27 hits qeydə alınıb və Monitor 2 (Sudo) Triggered — Active (1 alert) vəziyyətinə keçib |
| Konfiqurasiya dəyişiklikləri tətbiq olunmalı idi | — | Hər mərhələdən sonra Commit & Deploy; ilk mərhələdə Sample, Routing və Pipeline faylları commit edildi, sonra gözləyən 2 commit deploy olundu | Status: 0 commits pending, 0 Err |

## 6. Data Reduction və həssas məlumatların idarə edilməsi

### 6.1. Üç mexanizmin ayrılması

| Mexanizm | Cribl funksiyası | Mənim hissəmdə tətbiqi | Nümunə |
|---|---|---|---|
| Event Filtering — lazımsız event-lərin kəsilməsi | Drop | Tətbiq olunub | 1001–1002 (CRON), 3001–3002 (connect/disconnect), 3103–3105 (qmgr, status=sent, removed), parse olunmayan sətirlər |
| Field Reduction / Data Minimization — lazımsız field-lərin silinməsi | Eval → Remove Fields | Tətbiq olunub | `_raw`, `facility`, `facilityName`, `severityName`, `procid`, aralıq Regex sahələri |
| Data Masking — həssas dəyərlərin maskalanması | Mask | Tətbiq olunmayıb | Linux Auth və Postfix sintetik dəstində maskalanmalı dəyər yoxdur (6.2) |

### 6.2. Həssas məlumatların idarə edilməsi

Layihənin mənim hissəsində Linux Auth və Postfix Mail logları emal olunur. sshd, sudo/PAM və Postfix smtpd jurnallara açıq parolu və ya parol hash-ini yazmır, yalnız autentifikasiya nəticəsini qeyd edir (`Failed password`, `Accepted password`, `SASL LOGIN authentication failed`). İstifadə olunan sintetik dəstdə də açıq parollar, password hash-lər, API token-lər və ya digər gizli dəyərlər yoxdur; buna görə Mask funksiyası tətbiq edilməyib.

`source_ip` və `user` sahələri qəsdən açıq saxlanılıb: brute-force mənbəyinin müəyyən edilməsi, eyni IP və ya istifadəçi üzrə hadisələrin qruplaşdırılması və gələcək korrelyasiya bu sahələrə əsaslanır. Bu hissədə əsas diqqət Event Filtering, Field Reduction və Data Minimization-a yönəlib. Mənbələrdə həssas dəyərlər yarandıqda (məs., mesaj mətnində token və ya şəxsi məlumat) Cribl Mask funksiyası ilə maskalama və ya korrelyasiya üçün sabit identifikator saxlayan psevdonimizasiya tətbiq oluna bilər.

### 6.3. Filtrasiya nəticələri

İlk mərhələdə (23.11) Bash sintetik faylları Cribl-ə iki dəfə göndərilib; Monitoring → Data → Routes paneli 15 dəqiqəlik pəncərədə aşağıdakı göstəriciləri verib. Bu, həmin mərhələdəki Drop konfiqurasiyasının tamamlanmış testinin tarixi nəticəsidir.

| Route / Pipeline | Events IN | Events OUT | Event sayının azalması | Bytes IN | Errors |
|---|---|---|---|---|---|
| linux-auth-route / linux-auth-parser (1 keçid) | 20.22k | 4.14k | ≈79.5% | 2.35 MB | 0 |
| linux-auth-route / linux-auth-parser (cəmi) | 40.43k | 8.29k | ≈79.5% | 4.70 MB | 0 |
| postfix-mail-route / postfix-mail-parser (1 keçid) | 25.42k | 8.51k | ≈66.5% | 3.39 MB | 0 |
| postfix-mail-route / postfix-mail-parser (cəmi) | 50.84k | 17.03k | ≈66.5% | 6.78 MB | 0 |

Faiz event sayına görə hesablanıb: Linux üzrə 1 − 8.29k / 40.43k ≈ 79.5%, Postfix üzrə 1 − 17.03k / 50.84k ≈ 66.5%. Bayt ölçüsü üzrə azalma ayrıca göstəricidir (6.4).

Yekun konfiqurasiyada, Python streaming axını üzərində, Monitoring → Data → Routes panelində 1 day pəncərəsi üçün (26.11.2026 13:13) aşağıdakı faktiki göstəricilər qeydə alınıb:

| Route / Pipeline | Events IN | Events OUT | Event sayının azalması | Bytes IN | Bytes OUT |
|---|---|---|---|---|---|
| linux-auth-route / linux-auth-parser | 24.18k | 14.09k | ≈41.7% | 3.22 MB | 0.00 B |
| postfix-mail-route / postfix-mail-parser | 26.51k | 8.69k | ≈67.2% | 3.91 MB | 0.00 B |

Python generatorunun hadisə paylanması Bash fayllarından fərqlidir: Linux axınında təhlükəsizlik hadisələrinin (2001–2007) payı daha yüksəkdir, 1003 hadisələri isə Route səviyyəsində devnull-a düşdüyü üçün linux-auth-route-un IN göstəricisinə daxil olmur. Buna görə Linux üzrə faiz ilkin testlə birbaşa müqayisə olunmur. Əvvəlki aralıq sınaq mərhələlərində linux-auth-route üçün 4.85k IN / 2.69k OUT (25.11) və 20.39k IN / 11.47k OUT qeydə alınmışdı.

![Şəkil 17](../images/linux/routes-monitoring-linux-postfix.png)

*Şəkil 17. Cribl Stream — Hər iki marşrut üzrə hadisə axını və cari filtrasiya göstəriciləri*

### 6.4. Event sayı və bayt həcmi

Monitoring → Data → Routes panelində `_raw` silindikdən sonra linux-auth-route və postfix-mail-route üçün Total Bytes OUT = 0.00B göstərilir. Cribl-in marşrut üzrə bayt sayğacı `_raw` sahəsinin ölçüsünə əsaslanır; `_raw` Eval-da qəsdən silindiyi üçün sayğac sıfır göstərir. Bu göstərici şəbəkə trafikinin sıfır olduğunu və ya həcmin 100% azaldığını göstərmir: strukturlaşdırılmış JSON hadisələr Destination-a ötürülür və onların çatdırılması OpenSearch-də hadisələrin mövcudluğu ilə təsdiqlənir (bölmə 8).

Bayt səviyyəsində dəyişiklik Simple Preview statistikasında görünür: ilk mərhələdə `mail_attacks_demo.log` nümunəsi üçün postfix-mail-parser OUT-da sahə sayı ↑200.0%, bayt ölçüsü isə ↓16.8% olub. Sahə sayı Regex Extract və Eval ilə yeni atributlar hesabına artır, ölçü isə əsasən `_raw` və header sahələrinin silinməsi hesabına azalır.

## 7. MITRE ATT&CK enrichment

MITRE ATT&CK konteksti hər iki Pipeline-ın 3-cü funksiyası olan Eval-a (Add/Update Fields) iki sahə — `mitre_technique_id` və `mitre_tactic` — kimi əlavə edilib. Enrichment `event_id` əsasında aparılır, buna görə generatorun mesaj strukturunu dəyişmək tələb olunmayıb. `event_id` Regex Extract-dan sətir kimi gəldiyi üçün müqayisələr sətir dəyərləri ilə (`'2001'`) yazılıb; xəritədə olmayan hadisələr üçün ifadə `undefined` qaytarır və sahə hadisəyə əlavə olunmur.

### 7.1. Mapping cədvəli

| Event ID | Hadisə | mitre_technique_id | MITRE texnikası | mitre_tactic (lab konfiqurasiyası) |
|---|---|---|---|---|
| 2001, 2002 | SSH Brute-Force (sshd) | T1110.001 | Brute Force: Password Guessing | Credential Access |
| 2003 | Brute-force sonrası uğurlu SSH girişi (sshd) | T1078.003 | Valid Accounts: Local Accounts | Initial Access |
| 2004, 2005 | sudo ilə root shell və uğursuz sudo cəhdi | T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation |
| 2006 | Lokal backdoor hesabının yaradılması (useradd) | T1136.001 | Create Account: Local Account | Persistence |
| 2007 | İstifadəçinin sudo qrupuna əlavə edilməsi (usermod) | T1098 | Account Manipulation | Persistence |
| 3101 | SMTP SASL Brute-Force (smtpd) | T1110.001 | Brute Force: Password Guessing | Credential Access |
| 3102 | SMTP Open Relay / Spam yoxlaması — Relay access denied (smtpd) | T1071.003 | Application Layer Protocol: Mail Protocols | Initial Access |

### 7.2. Eval JavaScript ifadələri

**JavaScript — linux-auth-parser → Eval → Add/Update Fields**

```js
mitre_technique_id:
['2001','2002'].includes(event_id) ? 'T1110.001' : event_id == '2003' ? 'T1078.003' : ['2004','2005'].includes(event_id) ? 'T1548.003' : event_id == '2006' ? 'T1136.001' : event_id == '2007' ? 'T1098' : undefined
mitre_tactic:
['2001','2002'].includes(event_id) ? 'Credential Access' : event_id == '2003' ? 'Initial Access' : ['2004','2005'].includes(event_id) ? 'Privilege Escalation' : ['2006','2007'].includes(event_id) ? 'Persistence' : undefined
```

**JavaScript — postfix-mail-parser → Eval → Add/Update Fields**

```js
mitre_technique_id:
event_id == '3101' ? 'T1110.001' : event_id == '3102' ? 'T1071.003' : undefined
mitre_tactic:
event_id == '3101' ? 'Credential Access' : event_id == '3102' ? 'Initial Access' : undefined
```

Dəyişikliklər hər iki Pipeline-da yadda saxlanıldıqdan sonra Commit & Deploy edilib (0 commits pending); MITRE sahələrinin OpenSearch-də yoxlanması 8.2-də verilir.

### 7.3. T1071.003 üzrə qeyd

Rəsmi MITRE ATT&CK təsnifatında T1071.003 (Application Layer Protocol: Mail Protocols) Command and Control taktikasına aiddir. Laboratoriya konfiqurasiyasında event_id 3102 üçün `mitre_tactic = Initial Access` təyin edilib və bu konfiqurasiya dəyişdirilmədən saxlanılır. Bu, SMTP relay hadisələrinin şərti laboratoriya xəritələnməsidir: `Relay access denied` qeydi özlüyündə C2 fəaliyyətini təsdiqləmir.

## 9. Yekun nəticələr

### 9.1. Görülən işlər və nəticələr

| İstiqamət | Reallaşdırılan iş | Nəticə |
|---|---|---|
| AWS infrastructure deployment | PA-VM (m5.xlarge, PAN-OS 11.2.16-h1), VPC, 3 subnet, 3 ENI, 2 Elastic IP, Route Tables, Security Groups | Firewall us-east-1a-da işləyir; Trust seqmentinin xarici trafiki firewall-dan keçir |
| Palo Alto network segmentation | Trust/Untrust Layer3 zonaları, default Virtual Router, 8 Security Policy, 2 NAT qaydası | Allow-Logs-To-Cribl ilə TCP 9514 log ötürülməsi; Allow-Mail-Logs deaktiv; intrazone/interzone default Deny |
| Ubuntu/Postfix configuration | Postfix Internet Site (lab.local), chroot resolv.conf, SMTP 25 testi | Lokal məktub göndərilməsi və qəbulu təsdiqlənib |
| Log collection | rsyslog → TCP 9514, disk queue, 10075 port xətasının aradan qaldırılması | Cribl Live Data-da FINAL_ZERO_TRUST_OK qəbul olunub |
| Synthetic log generation | 6 ssenari; Bash ilə 20 215 + 25 420 hadisə; Python generator, 16 event_id tipi | Linux Auth və Postfix hücum və səs-küy hadisələri |
| Continuous streaming | log_generator.py + log_streamer.py, TCP, 1.5 saniyə | Cribl və OpenSearch üçün daimi canlı axın |
| Cribl Source və Data Routes | linux_syslog (0.0.0.0:9514), linux-auth-route, postfix-mail-route, `startsWith()`, Final = ON | Bir Source-dan iki məntiqi axın |
| Regex extraction | Hər Pipeline-da bir Regex Extract + `event_id` Additional regex | Tək dəyərli strukturlaşdırılmış sahələr |
| Event filtering | Drop: 1001–1002, 3001–3002, 3103–3105; 1003 — Route səviyyəsində devnull | İlkin testdə event sayı −79.5% (Linux), −66.5% (Postfix) |
| Field reduction və normalization | Remove Fields (`_raw`, header, aralıq sahələr); severity, action, category, log_type, vahid adlandırma | OpenSearch-də vahid sxem: ubuntu-mail-prod01 / Ubuntu-Mail-Server |
| Event ID classification | 1001–1003, 2001–2007, 3001–3002, 3101–3105 | OpenSearch-də event_id ilə sorğulama (288 hits mərhələsi) |
| MITRE ATT&CK enrichment | Eval-da mitre_technique_id və mitre_tactic | OpenSearch-də MITRE sahələri ilə hadisələr (677 hits mərhələsi) |
| OpenSearch integration | soc-logs indeksi, soc-logs* pattern, DQL yoxlamaları | Strukturlaşdırılmış hadisələrin çatdırılması təsdiqlənib |
| Alerting | 5 Query-level Monitor (1 Visual Editor, 4 REST API) | Bütün 5 Monitor (5/5) canlı axında uğurla işə düşüb və Triggered — Active (1 alert) vəziyyətinə keçib |
| Real vaxt bildirişləri | Notifications API ilə `SOC-Telegram-Alerts` webhook kanalı; pilot + REST API ilə 5 Monitor-a action; Mustache şablonu, 60 dəqiqəlik throttling | Alert-lər `SOC Alerts` Telegram kanalına avtomatik çatdırılır |

Nəticədə layihənin əsas məqsədi mənim hissəm üzrə yerinə yetirilib: Linux Auth və Postfix Mail hadisələri Cribl Stream-də parse edilir, lazımsız event-lər Drop ilə kəsilir, lazımsız field-lər silinir, saxlanılan hadisələr vahid sxemə salınır, `event_id` və MITRE ATT&CK konteksti ilə zənginləşdirilir və OpenSearch-də avtomatik Alerting üçün istifadə olunur. Həssas məlumatların idarə edilməsi bu mənbələrdə Data Minimization və korrelyasiya sahələrinin şüurlu saxlanması ilə təmin olunur; Mask funksiyası maskalanmalı dəyər olmadığı üçün tətbiq edilməyib.
