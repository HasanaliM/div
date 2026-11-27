# Linux Auth və Postfix Mail generatoru (`log_generator.py` + `log_streamer.py`)

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, bölmə 2–3.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../../docs/report-map.md).

| Fayl | Təyinat |
|---|---|
| [`log_generator.py`](log_generator.py) | `generate_batch()` hər çağırışda Syslog formatında (ISO 8601) 2–4 sətirlik batch qaytarır: Linux Auth səs-küyü (40% ehtimalla) + 1 Linux hücum hadisəsi, Postfix səs-küyü (40% ehtimalla) + 1 Postfix hadisəsi. Hər sətir `event_id=<ID>` etiketi ilə bitir; syslog host adı `mail-server`-dir. |
| [`log_streamer.py`](log_streamer.py) | Batch-ləri davamlı TCP bağlantısı ilə `184.73.247.58:9514` (Cribl `linux_syslog`) ünvanına göndərir; interval 1.5 san (`INTERVAL_SECONDS`), bağlantı kəsiləndə 3 san sonra yenidən qoşulur. |

```bash
python3 log_streamer.py      # Ctrl+C ilə dayandırılır
```

Cribl tərəfi (Source, Route, Pipeline): [`modul-b/pipelines/linux-postfix.md`](../../../modul-b/pipelines/linux-postfix.md) · OpenSearch sübutları və monitor-lar: [`modul-c/`](../../../modul-c/)

---

## 2. Ubuntu Linux, Postfix və log forwarding

### 2.1. Serverin parametrləri

| Parametr | Dəyər |
|---|---|
| Əməliyyat sistemi | Ubuntu Linux, AWS EC2 |
| Syslog header-dəki hostname | `mail-server` |
| Normallaşdırılmış aktiv adları (Cribl) | `host` / `host.name` = `ubuntu-mail-prod01`, `asset_name` = `Ubuntu-Mail-Server` |
| Private IP | 172.31.200.78 (Trust-Subnet) |
| EC2 Public IP | 18.206.111.206 |
| Domen | lab.local |
| MTA | Postfix, Internet Site konfiqurasiyası |
| Log qəbuledicisi | Cribl Stream 184.73.247.58 (UI: 9000, Syslog: TCP/UDP 9514) |

### 2.2. Postfix MTA

- Postfix `lab.local` domeni üçün Internet Site rejimində quraşdırılıb.

- Postfix-in chroot mühitində `resolv.conf` faylının icazələri tənzimlənib ki, ad həlli chroot daxilində işləsin.

- Daxili şəbəkədə `bsd-mailx` vasitəsilə SMTP (port 25) üzərindən lokal məktub göndərilməsi və qəbulu test edilib.

- Postfix-də SMTP AUTH/SASL aktiv deyil. Real SMTP AUTH/SASL hücumları icra edilməyib: SASL brute-force hadisələri yalnız Postfix log formatı imitasiya edilərək sintetik yaradılıb (bax: 3).

### 2.3. rsyslog forwarding

- rsyslog poçt loglarını (`facilityName: mail`) TCP protokolu ilə Cribl Stream-in 184.73.247.58:9514 ünvanına yönləndirir.

- Şəbəkə kəsintiləri zamanı hadisələrin itməməsi üçün lokal disk queue aktivləşdirilib: Cribl əlçatmaz olduqda hadisələr diskdə növbəyə yığılır və bağlantı bərpa olunduqdan sonra göndərilir.

- Test mərhələsindən qalmış və firewall tərəfindən bloklanan 10075 portuna yönləndirən köhnə konfiqurasiya faylı silinib. Xidmət yenidən başladıldıqdan sonra `Connection timed out` xətası aradan qalxıb və Cribl Live Data-da `FINAL_ZERO_TRUST_OK` test mesajı qəbul olunub.

- Linux Auth ssenariləri üçün `auth,authpriv.*` facility-lərinin də TCP 9514-ə yönləndirilməsi tələb olunur; detection testlərində Linux Auth hadisələri sintetik mənbələrdən ötürülüb.

### 2.4. Log ötürmə mexanizmləri

Layihədə üç ayrı ötürmə mexanizmi istifadə olunub. Onların hər biri fərqli məqsəd daşıyır və bir-birini əvəz etmir.

| Mexanizm | Mənbə | Nəqliyyat | Təyinat | Şəbəkə yolu |
|---|---|---|---|---|
| rsyslog forwarding | Ubuntu serverinin faktiki sistem və Postfix logları | TCP 9514, disk queue | Davamlı host-based log toplanması | Ubuntu → Palo Alto (Allow-Logs-To-Cribl) → Cribl |
| netcat (ilkin test) | /tmp/synthetic_auth.log, /tmp/synthetic_mail.log | `nc` ilə birdəfəlik TCP göndərişi | Route, Regex və Drop məntiqinin ilk sınağı, filtrasiya statistikası | mail-server-dən göndərildiyi üçün eyni Trust → Untrust yolu |
| Python streaming | log_generator.py ilə generasiya olunan hadisələr | Davamlı TCP, 1.5 saniyə interval | Cribl, OpenSearch və Alerting üçün daimi canlı axın | Lokal iş mühiti → Cribl 184.73.247.58:9514 |

## 3. SOC Detection ssenariləri və sintetik logların yaradılması

### 3.1. İlkin altı ssenari

Ssenarilər Linux auth.log (sshd, sudo, PAM, useradd, usermod) və Postfix mail.log (smtpd, qmgr, smtp) mənbələri üzrə layihələndirilib. Nümunələrdəki 203.0.113.45 sənədləşdirmə üçün ayrılmış IP-dir.

| № | Ssenari | Mənbə / proses | Xarakterik log pattern-ləri | Analiz üçün field-lər |
|---|---|---|---|---|
| 1 | SSH Brute-Force və şübhəli uğurlu giriş | auth.log / sshd | `Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2` <br> `Accepted password for ubuntu from 203.0.113.45 port 51235 ssh2` | process_name, user, source_ip, auth_status, event_id |
| 2 | Sudo Abuse / Privilege Escalation | auth.log / sudo, PAM | `user NOT in sudoers` <br> `pam_unix(sudo:auth): authentication failure` <br> `USER=root ; COMMAND=/bin/bash` | sudo_user, target_user, command, auth_status, event_id |
| 3 | SMTP SASL Brute-Force | mail.log / postfix/smtpd | `warning: unknown[203.0.113.45]: SASL LOGIN authentication failed: authentication failure` | source_ip, auth_status, process_name, event_id |
| 4 | Şübhəli istifadəçi yaradılması və sudo qrupuna əlavə | auth.log / sudo, useradd, usermod | `COMMAND=/usr/sbin/useradd ...` <br> `COMMAND=/usr/sbin/usermod -aG sudo ...` | user, target_user, group, command, event_id |
| 5 | Outbound Spam / Phishing Burst | mail.log / qmgr, smtp, smtpd | `ABC123: from=<alerts@lab.local>, size=...` <br> `ABC123: to=<recipient@example.net>, relay=..., status=sent (...)` | queue_id, sender, recipient, status |
| 6 | Recipient Enumeration / SMTP Rejections | mail.log / postfix/smtpd | `NOQUEUE: reject: RCPT from unknown[203.0.113.45]: 550 5.1.1 <missing@lab.local>: Recipient address rejected: User unknown in local recipient table` | source_ip, recipient, reject_code |

Aşağıdakı cədvəldə ilkin dizayndakı severity və detection hədləri yekun realizə ilə yanaşı verilir. İlkin hədlər laboratoriya üçün başlanğıc dəyərlər idi; yekun OpenSearch Monitor parametrləri 8.4-cü bölmədə təsvir olunur.

| № | İlkin severity | Planlaşdırılan detection (ilkin dizayn) | Yekun realizə statusu |
|---|---|---|---|
| 1 | HIGH | Eyni source IP üzrə 2 dəqiqədə ≥6 `Failed password`; eyni IP-dən sonrakı uğurlu giriş üçün ayrıca korrelyasiya qaydası | event_id 2001, 2002, 2003. Monitor 1: T1110.001 hadisələrinin ümumi sayı, >5 / 2 dəq. 2003 üçün ayrıca Monitor və IP korrelyasiyası yoxdur. |
| 2 | CRITICAL | `user NOT in sudoers` ≥1 və ya eyni istifadəçi üzrə 1 dəqiqədə ≥3 sudo authentication failure | event_id 2004, 2005. Monitor 2: >2 / 1 dəq, Severity 1. Sudo üçün Additional regex tətbiq edildikdən sonra Triggered — Active (1 alert) vəziyyətinə keçib (8.5). |
| 3 | HIGH | Eyni source IP üzrə 2 dəqiqədə ≥8 `SASL authentication failed` | event_id 3101. Monitor 4: ümumi say, >7 / 2 dəq. |
| 4 | HIGH | Təsdiqlənmiş dəyişiklik pəncərəsindən kənar useradd və 5 dəqiqə ərzində sudo qrupuna əlavə | event_id 2006, 2007. Monitor 3: ümumi say, >1 / 5 dəq; hadisələrin ardıcıllığı yoxlanmır. |
| 5 | HIGH | Eyni sender üçün 1 dəqiqədə ≥15 unikal Queue ID | event_id 3103–3105 generasiya olunur, yekun Drop ilə kəsilir; Monitor yoxdur (bax: 8.8). |
| 6 | MEDIUM | Eyni source IP üzrə 2 dəqiqədə ≥10 unikal rədd edilmiş recipient | Generatorda 3102 — `554 5.7.1 Relay access denied` kimi realizə olunub. Monitor 5 relay rədd hadisələrinin sayını hesablayır; unikal recipient sayılmır. |

### 3.2. Bash ilə ilkin sintetik log dəstləri

İlk mərhələdə Ubuntu serverində iki Bash skripti syslog formatında (ISO 8601 vaxt damğası ilə) sintetik hadisələr yaradıb və onları real sistem jurnallarından ayrı fayllara yazıb. Hər dəst üçün 4–5 MB ölçü hədəf kimi götürülmüşdü; faktiki yaradılmış faylların ölçüsü aşağıdakı kimidir.

| Fayl | Hadisə sayı | Ölçü | Məzmun |
|---|---|---|---|
| `/tmp/synthetic_auth.log` | 20 215 | ~2.35 MB | Səs-küy (~80%): CRON `pam_unix(cron:session)` session opened/closed, systemd-logind lokal sessiyaları. Hücumlar: SSH brute-force / password spraying (`Failed password for invalid user ...`), uğurlu giriş (`Accepted password` / `Accepted publickey`), sudo əmrləri və autentifikasiya xətaları, `useradd` və `usermod -aG sudo`. |
| `/tmp/synthetic_mail.log` | 25 420 | ~3.39 MB | Səs-küy: boş `connect from` / `disconnect from` qeydləri. Hücumlar: SASL LOGIN brute-force, `NOQUEUE: reject: ... 554 5.7.1 Relay access denied`. Normal trafik: `postfix/qmgr: from=<...>`, `postfix/smtp: to=<...>, status=sent`. |

Dizaynda paylanma faylın bayt ölçüsünə görə təxminən 80% normal hadisə, 15% şübhəli fəaliyyət və 5% xəta/səs-küy kimi müəyyən edilmişdi; hücum blokları məhdud zaman pəncərələrində, normal fəaliyyət isə bütün zaman aralığı boyunca yerləşdirilib. Cribl Live Data-da qəbul olunan xam hadisələrin nümunəsi:

**Syslog (ISO 8601) — Live Data nümunəsi**

```text
2026-11-23T00:00:00.971494+00:00 mail-server CRON[1567]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)
2026-11-23T00:00:04.538818+00:00 mail-server systemd-logind[724]: New session '81' of user 'ubuntu' with class 'user' and type 'tty'.
```

Fayllar mail-server-dən netcat ilə Cribl Syslog Source-a göndərilib. Canlı trafik testində `nc -w 2` variantı da istifadə olunub:

**Bash**

```bash
nc -w 1 184.73.247.58 9514 < /tmp/synthetic_auth.log
nc -w 1 184.73.247.58 9514 < /tmp/synthetic_mail.log
```

Pipeline-ları canlı axına toxunmadan yoxlamaq üçün Cribl Samples bölməsinə nümunə fayllar import edilib: `synthetic_test.log`, `auth_attacks_demo.log` (14 hadisə), `mail_attacks_demo.log` (30 hadisə) və `auth_synthetic_test.log` (103 hadisə). Simple Preview (IN/OUT) ilə Regex Extract və Drop nəticələri bu nümunələr üzərində müqayisə edilib.

### 3.3. Python generator və davamlı TCP streaming

netcat göndərişi birdəfəlik idi: fayl ötürüldükdən sonra axın dayanırdı və OpenSearch-də canlı monitorinq və vaxt pəncərəsinə əsaslanan Alerting-i sınamaq mümkün deyildi. Buna görə generasiya və göndəriş lokal VS Code mühitində iki ayrı Python moduluna bölündü:

| Modul / element | Təyinat |
|---|---|
| `log_generator.py` | Hadisələri dinamik generasiya edir. `generate_batch()` funksiyası Syslog formatında (ISO 8601 vaxt damğası ilə) mesaj batch-ları formalaşdırır; hər şablon mesaj `event_id=<ID>` etiketi ilə tamamlanır. |
| `log_streamer.py` | Generatorun batch-larını davamlı TCP bağlantısı ilə `184.73.247.58:9514` ünvanına göndərir; göndərişlər arası interval 1.5 saniyədir. |
| Syslog / ISO 8601 | Mesajlar Cribl Syslog Source-un parse etdiyi formatdadır; vaxt damğası ISO 8601 ilə verilir və OpenSearch-də `@timestamp` üçün əsas olur. |
| TCP streaming | Fasiləsiz axın Cribl Monitoring, OpenSearch Discover və 1–5 dəqiqəlik Monitor pəncərələri üçün daimi məlumat təmin edir. |

Generator və streamer-in ayrılması hadisə məzmununu (ssenarilər, `event_id`, paylanma) ötürmə məntiqindən müstəqil dəyişməyə imkan verdi və Cribl ilə OpenSearch-in yoxlanması üçün sabit, davamlı hadisə axını yaratdı. Lokal layihə qovluğu: `C:\Users\aysel\Desktop\laayihe\`.

generate_batch() xətasının düzəldilməsi. Bir mərhələdə `generate_batch()` funksiyasının kodu `log_generator.py` əvəzinə `log_streamer.py` faylına düşmüşdü və modulların qarışması nəticəsində göndəriş pozulmuşdu. Funksiya generator moduluna qaytarıldı, modullar təyinatına görə ayrıldı və davamlı TCP axını yenidən işə salındı.

### 3.4. Event ID Mapping

Komandanın müxtəlif mənbələr üzrə hadisələri vahid qaydada təsnif etmək tələbinə uyğun olaraq hər hadisə tipinə unikal `event_id` verilib. Cədvəldə Drop ilə qəsdən kəsilən hadisələr də göstərilir.

| Event ID | Mənbə / proses | Hadisə | Cribl nəticəsi | Səbəb |
|---|---|---|---|---|
| 1001 | Linux Auth / CRON | root üçün planlı CRON sessiyasının açılması (session opened) | Drop | Rutin sistem səs-küyü |
| 1002 | Linux Auth / CRON | root üçün planlı CRON sessiyasının bağlanması (session closed) | Drop | Rutin sistem səs-küyü |
| 1003 | Linux Auth / systemd-logind | ubuntu istifadəçisinin lokal tty sessiyası | default → devnull | Rutin lokal sessiya; Route filtrinə düşmür |
| 2001 | Linux Auth / sshd | SSH Brute-Force (invalid user): mövcud olmayan `admin` üçün parol cəhdi, 185.220.101.45 | Saxlanılır | Credential Access |
| 2002 | Linux Auth / sshd | SSH Brute-Force (root): `root` hesabına parol cəhdi, 91.240.118.172 | Saxlanılır | Credential Access |
| 2003 | Linux Auth / sshd | Uğurlu giriş (`Accepted password`) — `ubuntu`, hücum edən IP 185.220.101.45 | Saxlanılır | Brute-force sonrası giriş |
| 2004 | Linux Auth / sudo | sudo ilə root adından `/bin/bash` interaktiv shell-in işə salınması | Saxlanılır | Privilege Escalation |
| 2005 | Linux Auth / sudo | Uğursuz sudo cəhdi (authentication failure) | Saxlanılır | Privilege Escalation cəhdi |
| 2006 | Linux Auth / useradd | Gizli `backdoor` hesabının yaradılması | Saxlanılır | Persistence |
| 2007 | Linux Auth / usermod | `backdoor` istifadəçisinin sudo qrupuna əlavə edilməsi | Saxlanılır | Persistence |
| 3001–3002 | Postfix / smtpd | Lokal SMTP connect / disconnect (192.168.1.55) | Drop | Boş TCP sessiyaları |
| 3101 | Postfix / smtpd | SMTP SASL Brute-Force: `SASL LOGIN authentication failed`, 45.155.205.93 | Saxlanılır | Credential Access |
| 3102 | Postfix / smtpd | Open Relay / Spam: `554 5.7.1 Relay access denied`, 103.145.13.42 | Saxlanılır | İcazəsiz relay cəhdi |
| 3103 | Postfix / qmgr | Növbə: queue active | Drop | Rutin poçt trafiki |
| 3104 | Postfix / smtp | Çatdırılma: `status=sent` | Drop | Rutin poçt trafiki |
| 3105 | Postfix / qmgr | Növbədən silinmə: removed | Drop | Rutin poçt trafiki |

Saxlanılan hadisələr detection və MITRE enrichment üçün istifadə olunur. Drop edilən hadisələr təhlükəsizlik ssenarilərinə məlumat vermir və onların OpenSearch-ə ötürülməsi indeks həcmini artırardı. 3103–3105 hadisələri Outbound Spam ssenarisinin ilkin dizaynına aid olsa da, yekun Postfix filtrində kəsilir (bax: 8.8).
