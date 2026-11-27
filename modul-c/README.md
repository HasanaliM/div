# Modul C — Detection, SIEM (OpenSearch) və Palo Alto infrastrukturu

Modul iki hissədən ibarətdir:

1. **Yekun realizə.** SOC Detection Lab-da qurulmuş infrastruktur (AWS, Palo Alto NGFW), detection ssenariləri, OpenSearch-dəki DQL sübutları, 14 Alerting monitoru və Telegram bildirişləri. Sənədlər aşağıdakı cədvəldədir.
2. **İlkin təlimat (plan).** Modul A və B üçün yazılmış ilk texniki tapşırıq. Dəyişdirilmədən bu faylın sonunda saxlanılıb.

## Yekun realizə — sənədlər

| Sənəd | Məzmun |
| --- | --- |
| [infrastructure.md](infrastructure.md) | Server inventarı; AWS VPC, subnet, ENI, route table, Security Group; PA-VM (PAN-OS 11.2) zonaları, Security və NAT qaydaları, log forwarding; Windows/IIS izolyasiyası; Data / Telemetry plane |
| [detection-scenarios.md](detection-scenarios.md) | «Operation Red-Chain» demo ssenarisi; 4 mənbə üzrə event ID xəritələri; MITRE ATT&CK icmalı |
| [opensearch-evidence.md](opensearch-evidence.md) | `soc-logs` indeksində DQL sübutları: səs-küy = 0 hits, hər hücum vektoru üzrə hits, DLP maskalama, Kill Chain |
| [alerting-and-notifications.md](alerting-and-notifications.md) | 14 query-level monitor, trigger-lər, test nəticələri; Telegram (webhook, Mustache şablonu, throttling); məhdudiyyətlər |
| [monitors/](monitors/) | Linux/Postfix monitor-larının REST API (Dev Tools) JSON tərifləri |
| [raw-detection-counts.md](raw-detection-counts.md) | 2026-10-29 tarixli köhnə raw logların ölçüsü (ilkin plan dövrü) |

## Qısa nəticə

- **Mənbələr:** Palo Alto NGFW, Ubuntu/Postfix, Windows Security, IIS. Hamısı vahid `soc-logs` sxemində və `source_ip` üzrə birlikdə axtarılır.
- **Detection itkisi yoxdur:** emaldan sonra hər hücum vektoru OpenSearch-də hit verir, səs-küy sorğuları 0 qaytarır.
- **Alerting:** 14 monitor: 5 Linux/Postfix, 4 Windows/IIS, 4 Palo Alto və 1 ümumi Network-Port-Scan. Alert-lər Telegram SOC Alerts kanalına gedir (60 dəq throttling).
- **Kill Chain:** `source_ip: "185.220.101.45"` sorğusu 15 dəqiqəlik pəncərələrdə 2,402 və 3,249, 3 saatlıq pəncərədə 42,574 hit qaytarıb.

## İlkin plan ilə yekun realizə arasındakı fərqlər

| Mövzu | İlkin plan (aşağıdakı təlimat) | Yekun realizə |
| --- | --- | --- |
| Portlar | Linux 10071, Web 10072, Windows 10074, Mail 10075 | `linux_syslog` TCP 9514 (Linux + Postfix), `iis-logs` HTTP 10088 (IIS + Windows Security), `palo_alto_syslog` TCP 6514 (Palo Alto) |
| Palo Alto | Firewall log mənbəyi deyil, yalnız trafiki ötürür | Palo Alto həm perimetr və seqmentasiyanı təmin edir, həm də TRAFFIC / THREAT log mənbəyidir (`palo_alto_traffic`, 4 PA-FW monitoru) |
| Log formatı | JSON: `linux_auth`, `web_access`, `windows_security`, `mail` | Syslog (Linux/Postfix), IIS W3C və Windows Security (JSON, HTTP), Palo Alto JSON (TCP) |
| Maskalama | `[REDACTED]` | `***MASKED***`, `***JWT_MASKED***`, `****-****-****-XXXX`; Linux/Postfix-də maskalanmalı dəyər yoxdur |
| Detection | Eyni `source_ip` / `username` üzrə pəncərə qaydaları | OpenSearch query-level monitor-lar: pəncərədə ümumi say həddi keçir; `source_ip` / `user` üzrə qruplaşdırma yoxdur |

---

## İlkin təlimat (plan): SOC Modul C — Loq Optimizasiyası və Deteksiya Təlimatı

Əməliyyat təlimatı və komandalararası texniki tapşırıq. Məsul: Modul C.

**Arxitektura qeydi.** Modul C Palo Alto firewall-u da qaldırır. Firewall log mənbəyi deyil və öz sintetik logu yoxdur. Linux, Web, Windows və Mail paketləri firewall-dan keçib Cribl-ə gedir. Portlar: Linux 10071, Web 10072, Windows 10074, Mail 10075. Port 10073 istifadə olunmur.

### 1. Mənbələr və Həsənəli (Modul A) üçün tələblər

Bütün mənbələrdə IP sahəsi `source_ip` adlanır. Raw logda parol və token açıq qalır. Positive və negative eyni `source_ip` üzərində olmasın.

| Mənbə | Sahələr | Raw sirr | Rol |
|---|---|---|---|
| `linux_auth` | `timestamp`, `source_ip`, `username`, `outcome`, `process`, `password_sample` | `password_sample: "Secret123!"` | SSH Brute-Force, Suspicious Admin Login, Password Spraying, parol maskası |
| `web_access` | `timestamp`, `source_ip`, `http_method`, `url_path`, `url_query`, `status_code` | `url_query: "token=xyz123secret"` | Repeated Failed Login, token maskası |
| `windows_security` | `timestamp`, `source_ip`, `username`, `event_id`, `logon_type`, `outcome` | yoxdur | Windows RDP Brute-Force |
| `mail` | `timestamp`, `source_ip`, `username`, `outcome`, `auth_password` | `auth_password: "Secret123!"` | Repeated SMTP Auth Failure. `auth_password` yalnız maskalama üçündür |

Dataset:

- SSH Brute-Force: eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `outcome: "failure"`, `process: "sshd"`. Negative: 3 failure.
- Suspicious Admin Login: `root` və `demo_admin` üçün `outcome: "success"`.
- Repeated Failed Login: eyni `source_ip`, 60 saniyədə >= 5 `POST /login`, `status_code: 401`.
- Password Spraying: eyni `source_ip`, 60 saniyədə >= 5 fərqli `username`, hər birinə 1 failure. Negative 1: başqa IP, yalnız 3 username. Negative 2: üçüncü IP, eyni username-ə 5 failure. Bu, yalnız brute-force üçündür.
- Windows RDP: eyni IP və eyni username, 60 saniyədə 5 ədəd `event_id: 4625`, `logon_type: 10`, `outcome: "failure"`. Negative: başqa IP, 3 failure.
- Mail SMTP: eyni IP və eyni username, 60 saniyədə 5 ədəd `outcome: "failure"`. Negative: başqa IP, 3 failure.

### 2. Altı deteksiya ssenarisi

| # | Ssenari | Mənbə | Qayda | Vacib sahələr |
|---|---|---|---|---|
| 1 | SSH Brute-Force | `linux_auth` | eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `outcome: "failure"`, `process: "sshd"` | `timestamp`, `source_ip`, `username`, `outcome`, `process` |
| 2 | Suspicious Admin Login | `linux_auth` | `process: "sshd"`, `outcome: "success"`, `username` `root` və ya `demo_admin` | `timestamp`, `source_ip`, `username`, `outcome`, `process` |
| 3 | Repeated Failed Login | `web_access` | eyni `source_ip`, 60 saniyədə >= 5 `POST /login`, `status_code: 401` | `timestamp`, `source_ip`, `http_method`, `url_path`, `status_code` |
| 4 | Password Spraying | `linux_auth` | eyni `source_ip`, 60 saniyədə >= 5 fərqli `username`, hər username üçün <= 2 failure, cəmi >= 5, `process: "sshd"`. Bir username-ə 5 failure spraying deyil | `timestamp`, `source_ip`, `username`, `outcome`, `process` |
| 5 | Windows RDP Brute-Force | `windows_security` | eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `event_id: 4625`, `logon_type: 10`, `outcome: "failure"` | `timestamp`, `source_ip`, `username`, `event_id`, `logon_type`, `outcome` |
| 6 | Repeated SMTP Auth Failure | `mail` | eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `outcome: "failure"` | `timestamp`, `source_ip`, `username`, `outcome` |

### 3. Nilufər (Modul B) üçün emal qaydaları

| Sahə | Aksiya | Qayda |
|---|---|---|
| `source_ip`, `timestamp`, `username`, `outcome`, `process`, `http_method`, `url_path`, `status_code`, `event_id`, `logon_type` | MUST KEEP | Dəyişdirilmədən saxlanılır |
| `password_sample`, `auth_password` | MASKING | Bütün dəyər `[REDACTED]`. Sahə silinmir |
| `url_query` | MASKING | `token=[REDACTED]`. `url_path` qalır |
| `debug_info`, `message`, `user_agent`, `response_bytes`, `raw_message`, `rule`, `protocol` | SAFE TO DROP | Heç bir ssenaridə istifadə olunmur |

`outcome: "failure"`, `status_code: 401` və `event_id: 4625` hadisələri həcm üçün silinmir.

### 4. Yoxlama

Raw və processed üzrə ssenari sayları bərabər olmalıdır. Raw-da parol və token açıqdır, processed-da `[REDACTED]`.
