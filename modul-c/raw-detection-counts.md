# Modul C — raw log yoxlaması

Mənbə: `linux_auth.jsonl`, `web_access.jsonl`  
Tarix: 2026-10-29  
Bu, emaldan əvvəlki nəticədir. Processed log hələ yoxdur.

Bu fayl 2026-10-29 tarixli köhnə raw logların ölçüsüdür. Firewall və Critical Port artıq ssenari deyil. Windows və Mail bu ölçüyə daxil deyil, çünki həmin loglar hələ yoxdur. Linux və web sətirlərindəki saylar qalır.

## Ssenarilər

| # | Ssenari | Qayda | Raw nəticə |
|---|---|---|---|
| 1 | SSH Brute-Force | eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `outcome: "failure"`, `process: "sshd"` | 4 IP |
| 2 | Suspicious Admin Login | `process: "sshd"`, `outcome: "success"`, `username` `root` və ya `demo_admin` | 168011 hadisə |
| 3 | Repeated Failed Login | eyni `source_ip`, 60 saniyədə >= 5 `POST /login`, `status_code: 401` | 4 IP, 1440977 hadisə |
| 4 | Password Spraying | eyni `source_ip`, 60 saniyədə >= 5 fərqli `username`, hər username üçün <= 2 `failure`, cəmi >= 5, `process: "sshd"` | bu ölçüdə yoxdur |
| 5 | Windows RDP Brute-Force | eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `event_id: 4625`, `logon_type: 10`, `outcome: "failure"` | log hələ yoxdur |
| 6 | Repeated SMTP Auth Failure | eyni `source_ip` və eyni `username`, 60 saniyədə >= 5 `outcome: "failure"` | log hələ yoxdur |

Köhnə Port Scanning və Critical Port Access sətirləri çıxarılıb. Onlar artıq ssenari deyil.

## Maskalama üçün raw vəziyyət

- `linux_auth.jsonl`: `password_sample` açıqdır, dəyər `Secret123!`
- `web_access.jsonl`: `url_query` açıqdır, dəyər `token=xyz123secret`
- `windows_security` və `mail`: fayl hələ yoxdur. `auth_password` raw-da açıq olmalıdır, processed-da `[REDACTED]`

Jsonl faylları repoya əlavə olunmur. Hər biri təxminən 360 MB-dir.
