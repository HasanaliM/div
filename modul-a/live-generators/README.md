# Canlı axın generatorları (SOC Detection Lab)

Bu qovluqda SOC Detection Lab-da **Cribl Stream → OpenSearch → Alerting → Telegram** zəncirini canlı sınamaq üçün istifadə olunan Python generatorları yerləşir. Hər generator real infrastrukturun topologiyasına (IP-lər, host adları, firewall qaydaları) uyğunlaşdırılmış normal trafik (səs-küy) və hücum hadisələri yaradır və onları fasiləsiz olaraq Cribl Stream-in müvafiq qəbul nöqtəsinə göndərir.

> **Real + sintetik yanaşma.** Real trafik (rsyslog, Palo Alto Traffic log, IIS) baza kimi götürülüb, hücum ssenariləri isə bu generatorlarla canlı axın şəklində verilib. Bütün ssenarilərdə ortaq hücumçu IP `185.220.101.45`-dir; bu, OpenSearch-də bir sorğu ilə Kill Chain korrelyasiyasına imkan verir.

| Qovluq | Skript(lər) | Mənbə / log növü | Format | Cribl qəbul nöqtəsi | Sürət | Müəllif |
|---|---|---|---|---|---|---|
| [`linux-postfix/`](linux-postfix/) | `log_generator.py` + `log_streamer.py` | Ubuntu `auth.log` (sshd, sudo, CRON, systemd-logind, useradd/usermod) + Postfix `mail.log` | Syslog sətri (ISO 8601) + `event_id=<ID>` | `linux_syslog` — TCP `184.73.247.58:9514` | hər 1.5 san bir batch | Aysel |
| [`windows-iis/`](windows-iis/) | `stream_windows_live.py` | IIS W3C (`iis_w3c`) + Windows Security (`win_security`) | NDJSON (Cribl HTTP `_bulk`) | `iis-logs` — HTTP `http://184.73.247.58:10088/cribl/_bulk` | hər 2 san bir batch | Nilufər |
| [`palo-alto/`](palo-alto/) | `generate_fw_logs.py` | Palo Alto NGFW `TRAFFIC` / `THREAT` (PA-VM-PROD01) | JSON sətri | `palo_alto_syslog` — TCP `184.73.247.58:6514` | 20 EPS (default), 75% səs-küy / 25% hücum | Həsənəli |

## Event ID diapazonları

| Generator | Sahə adı | Diapazon | Səs-küy (Cribl-də kəsilir) |
|---|---|---|---|
| Linux / Postfix | `event_id` (mətndə `event_id=<ID>`, Cribl Regex ilə çıxarılır) | 1001–1003, 2001–2007, 3001–3002, 3101–3105 | 1001–1003, 3001–3002, 3103–3105 |
| Windows / IIS | `EventID` | 4000–4003 (IIS), 4624, 4625, 4688, 4720 (Security) | 4000 (200/304), `svc_webpool` üçün 4624 |
| Palo Alto | `EventID` | 1000–1006 | 1000 |

> **Diqqət:** Linux (`event_id: 1001`) və Palo Alto (`EventID: 1001`) diapazonları üst-üstə düşür, lakin sahə adları və `cribl_pipe` dəyərləri fərqlidir. OpenSearch sorğularında həmişə `cribl_pipe` filtrindən istifadə edin, məsələn `cribl_pipe: "palo_alto_traffic" AND EventID: 1001`.

Ssenarilərin tam siyahısı və MITRE ATT&CK xəritəsi: [`modul-c/detection-scenarios.md`](../../modul-c/detection-scenarios.md).

## İşə salma

Tələb: Python 3.9+ (yalnız standart kitabxana, əlavə paket lazım deyil).

```bash
# Linux Auth + Postfix → TCP 9514 (log_streamer.py eyni qovluqdakı log_generator.py-ni import edir)
cd linux-postfix && python3 log_streamer.py

# Windows Security + IIS W3C → HTTP 10088
cd windows-iis && python3 stream_windows_live.py

# Palo Alto NGFW → TCP 6514
cd palo-alto && python3 generate_fw_logs.py --host 184.73.247.58 --port 6514 --eps 20
```

- Hər üç skript `Ctrl+C` ilə dayandırılana qədər fasiləsiz işləyir.
- Default ünvanlar laboratoriyanın Cribl serverinə (`184.73.247.58`, AWS `us-east-1`) yönəlib. Başqa Cribl üçün `log_streamer.py`-də `CRIBL_HOST` / `CRIBL_PORT`, `stream_windows_live.py`-də `CRIBL_BULK_URL` sabitlərini dəyişin; `generate_fw_logs.py` üçün `--host`, `--port`, `--eps` parametrlərindən istifadə edin.
- `log_streamer.py` və `generate_fw_logs.py` bağlantı kəsiləndə 3 saniyədən sonra yenidən qoşulur. `stream_windows_live.py` xəta zamanı batch-i yenidən göndərmir, amma hər batch-i əvvəlcə lokal fayla yazır (`synthetic_iis_u_ex.log`, `synthetic_winsec.json`; hər ikisi `.gitignore`-dadır).
- Generatorlardakı parol, token və kart nömrələri sintetikdir və Cribl maskalama qaydalarını yoxlamaq üçün qəsdən açıq yazılıb.

## Nümunə hadisələr

`log_generator.generate_batch()`:

```text
2026-11-27T11:32:09.707858+00:00 mail-server CRON[1567]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0) event_id=1001
2026-11-27T11:32:09.707858+00:00 mail-server sshd[4125]: Accepted password for ubuntu from 185.220.101.45 port 54329 ssh2 event_id=2003
2026-11-27T11:32:09.707858+00:00 mail-server postfix/smtpd[8810]: disconnect from unknown[192.168.1.55] ehlo=1 quit=1 commands=2 event_id=3002
2026-11-27T11:32:09.707858+00:00 mail-server postfix/smtp[8830]: 9F4A21C08E: to=<employee@company.local>, relay=127.0.0.1[127.0.0.1]:10024, delay=0.45, status=sent (250 2.0.0 Ok) event_id=3104
```

`stream_windows_live.py` (IIS W3C və Windows Security):

```json
{"_time": 1795779130.17495, "host": "WIN-WEB-PROD01.corp.local", "source": "C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex.log", "sourcetype": "iis_w3c", "EventID": 4001, "_raw": "2026-11-27 11:32:10 172.31.37.103 GET /elmah.axd - 443 - 185.220.101.45 Gobuster/3.6 - 404 0 0 1383 1139 95"}
{"_time": 1795779130.174955, "host": "WIN-WEB-PROD01.corp.local", "source": "WinEventLog:Security", "sourcetype": "win_security", "EventID": 4625, "TargetUserName": "Administrator", "IpAddress": "185.220.101.45", "Message": "An account failed to log on.", "LogonType": "10", "Status": "0xC000006D"}
```

`generate_fw_logs.py` (EventID 1004, IPS):

```json
{"timestamp": "2026-11-26T12:00:00Z", "host": "PA-VM-PROD01", "log_type": "THREAT", "EventID": 1004, "source_ip": "203.0.113.45", "destination_ip": "172.31.10.10", "nat_ip": "172.31.10.10", "source_port": 61986, "destination_port": 445, "protocol": "TCP", "app": "ms-ds-smb", "action": "reset-both", "bytes": 2217, "rule": "IPS-Threat-Prevention-Strict", "src_zone": "untrust", "dst_zone": "trust", "reason": "threat", "threat_name": "SMB EternalBlue Exploit (MS17-010)", "url_or_payload": "SMB2_SESSION_SETUP user=Administrator pwd=CorpRoot2026!", "session_id": 382519, "category": "attack_ngfw_threat"}
```

## Növbəti addım

Generatorların göndərdiyi hadisələrin Cribl-də necə emal olunduğu: [`modul-b/`](../../modul-b/). Canlı axının həcm göstəriciləri (baseline, EPS): [`modul-d/benchmark-template.md`](../../modul-d/benchmark-template.md).
