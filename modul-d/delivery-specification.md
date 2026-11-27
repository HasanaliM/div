# Delivery Specification — logların SIEM-ə çatdırılması

> **Modul:** Module D — Log Delivery, Reliability & Benchmarking · **Sənəd:** Delivery Specification
> SOC Detection Lab-ın faktiki konfiqurasiyası əsasında yazılıb (üç texniki hesabat və PROJECT_SUMMARY, 26.11.2026).

## 1. Məqsəd və əhatə

Bu sənəd optimallaşdırılmış logların mənbədən Cribl Stream-ə, Cribl-dən OpenSearch-ə və alert-lərin OpenSearch-dən Telegram-a çatdırılması üçün texniki parametrləri və qəbul meyarlarını müəyyən edir. Ölçülmüş göstəricilər [benchmark-template.md](benchmark-template.md), etibarlılıq testləri [reliability-test-plan.md](reliability-test-plan.md) sənədindədir.

## 2. Çatdırılma zənciri

```text
Mənbə ──TCP / HTTP──► Cribl Source ──► Route ──► Pipeline ──► elastic:opensearch ──HTTPS Bulk API──► OpenSearch (soc-logs)
                                                               (Persistent Queue)                          │
                                                                                                 Alerting (14 monitor)
                                                                                                           │ webhook
                                                                                                 Telegram «SOC Alerts»
```

## 3. Mənbə → Cribl Stream

| Mənbə | Göndərən | Nəqliyyat | Format | Cribl Source | Şəbəkə yolu / qeyd | Davamlılıq mexanizmi |
|---|---|---|---|---|---|---|
| Ubuntu sistem və Postfix logları (real) | rsyslog (`facilityName: mail`) | TCP 9514 | Syslog | `linux_syslog` | Ubuntu (Trust) → Palo Alto `Allow-Logs-To-Cribl` (`TCP-9514-Cribl`) → Cribl | rsyslog lokal disk queue |
| Linux Auth / Postfix (sintetik) | `log_streamer.py` | TCP 9514, batch hər 1.5 san | Syslog (ISO 8601) + `event_id=<ID>` | `linux_syslog` | lokal iş mühitindən birbaşa Cribl-ə; Palo Alto siyasətlərinin yoxlanması üçün istifadə olunmur | 3 san sonra yenidən qoşulma |
| Windows Security + IIS W3C | `stream_windows_live.py` | HTTP POST `/cribl/_bulk` :10088, batch hər 2 san | NDJSON (`application/x-ndjson`) | `iis-logs` | Windows_Server telemetriyası `Allow-Cribl` qaydası ilə firewall-dan keçir | hər batch lokal fayla yazılır; yenidən göndərmə yoxdur |
| Palo Alto NGFW | `generate_fw_logs.py` | TCP 6514, 20 EPS (default) | JSON sətirləri | `palo_alto_syslog` | — | 3 san sonra yenidən qoşulma |

## 4. Cribl Stream → OpenSearch

| Parametr | Dəyər |
|---|---|
| Destination | `elastic:opensearch` (tip: Elasticsearch) |
| Bulk API URL | `https://54.166.29.238:9200/_bulk` |
| İndeks | `soc-logs`; Dashboards-da `soc-logs*` index pattern-i, zaman sahəsi `@timestamp` |
| Backpressure | Persistent Queue (Destination əlçatmaz olanda hadisələr diskdə növbəyə yığılır) |
| Marşrutlar | `linux-auth-route`, `postfix-mail-route`, `route-windows-iis`, `route-windows-sec`, `FW` → `elastic:opensearch`; `default` → `devnull` |
| Pipeline identifikatoru | `cribl_pipe` sahəsi (Cribl avtomatik yazır) |
| Dashboards | `http://54.166.29.238:5601` |

## 5. Format və sxem tələbləri

1. Hər hadisə vahid sxem sahələrini daşımalıdır: `source_ip`, `user`, `severity`, `action`, `category`, `log_type`, `asset_name`, `os_platform`, `host`, `event_id` / `EventID`, `mitre_technique_id`, `mitre_tactic` ([Modul B — vahid sxem](../modul-b/README.md#vahid-sxem-opensearch-soc-logs)).
2. Həssas dəyərlər (parol, token, JWT, kart nömrəsi) SIEM-ə çatmazdan əvvəl maskalanmalıdır: IIS `***MASKED***`, Palo Alto `***MASKED***` / `***JWT_MASKED***` / `****-****-****-XXXX`.
3. Səs-küy hadisələri (CRON, boş SMTP sessiyaları, HTTP 200/304, `svc_webpool` girişləri, PA `Allow-Logs-To-Cribl` / `Allow-Outbound-*`) çatdırılmamalıdır.
4. `_raw` və aralıq sahələr çatdırılmadan əvvəl silinir. Buna görə Cribl route-larında Bytes OUT sayğacı `0.00 B` göstərə bilər; çatdırılma OpenSearch-də hadisələrin mövcudluğu ilə yoxlanılır.

## 6. Alert çatdırılması (OpenSearch → Telegram)

| Parametr | Dəyər |
|---|---|
| Kanal | OpenSearch Notifications API (`_plugins/_notifications/configs`), webhook tipli `SOC-Telegram-Alerts` |
| Hədəf | Telegram Bot API `sendMessage` → qapalı «SOC Alerts» kanalı |
| Mesaj | Mustache şablonu: monitor adı, severity, pəncərədəki hadisə sayı |
| Throttling | hər monitor üçün 60 dəqiqədə ən çox 1 bildiriş |
| Əhatə | 14 / 14 monitor |
| Gizli məlumat | Bot token və kanal ID-si yalnız Notifications konfiqurasiyasında saxlanılır, repoda yoxdur |

Ətraflı: [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md).

## 7. Şəbəkə və təhlükəsizlik nəzarətləri

- Palo Alto: `Allow-Logs-To-Cribl` (`172.31.200.78` → `184.73.247.58`, `TCP-9514-Cribl`), `Allow-Cribl` (Trust any → Untrust any, `Cribl-Log-Forwarding` profili); `intrazone-default` və `interzone-default` — Deny.
- Cribl EC2 Security Group-unda TCP 9514 üçün inbound qayda var.
- Windows_Server Security Group: TCP 80 yalnız Palo Alto-nun çıxış IP-sindən (`18.207.40.227/32`), RDP yalnız administratorun IP-sindən.
- `iis-logs` HTTP Source-da TLS laboratoriyada söndürülüb; OpenSearch Bulk API HTTPS üzərindən işləyir.
- Tövsiyə (Linux/Postfix hesabatı, 9.2): `Allow-Cribl` qaydasını source, destination və service üzrə daraltmaq və daha dar qaydalardan sonra yerləşdirmək; Cribl Security Group-unda TCP 9514 üçün mənbə CIDR-i məhdudlaşdırmaq.

Ətraflı: [`modul-c/infrastructure.md`](../modul-c/infrastructure.md).

## 8. Qəbul meyarları və yoxlama

| Meyar | Yoxlama metodu | Nəticə (26.11.2026) |
|---|---|---|
| Hadisələr indeksə çatır | DQL `cribl_pipe: "<pipeline>"` | `palo_alto_traffic`: 37,755 hits (3 saat); `asset_name: "IIS-Web-Server"`: 2,332 hits (15 dəq); Linux/Postfix ssenariləri: 268 · 157 · 166 · 246 hits (15 dəq) |
| Səs-küy çatdırılmır | Hər mənbə üzrə səs-küy DQL sorğusu | 0 hits (bütün mənbələr) |
| Pipeline xətası yoxdur | Cribl Monitoring → Pipelines / Routes | 0 Err |
| Həssas dəyər açıq çatmır | DQL `MASKED`, `EventID: 4002` | 179 hits maskalanmış PA hadisəsi; IIS `pass=***MASKED***` |
| Kəsinti zamanı itki yoxdur | Persistent Queue testi | [reliability-test-plan.md](reliability-test-plan.md) |
| Gecikmə (latency) | — | ölçülməyib |
