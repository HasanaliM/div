# OpenSearch Alerting monitor tərifləri (REST API)

Bu JSON faylları Aysel-in hesabatının «Əlavə A. Monitor-ların REST API sorğuları» bölməsindən götürülüb. Sorğular OpenSearch Dashboards → Dev Tools-da icra olunub və `HTTP 201 (Created)` cavabı alıb.

| Fayl | Monitor | Sorğu (`query_string`) | Pəncərə | Trigger şərti | Severity |
|---|---|---|---|---|---|
| [`sudo-privilege-escalation.json`](sudo-privilege-escalation.json) | Sudo Privilege Escalation (T1548.003) | `cribl_pipe:"linux-auth-parser" AND (event_id:2004 OR event_id:2005)` | 1 dəq | `hits.total.value > 2` | 1 |
| [`backdoor-user-sudo-group.json`](backdoor-user-sudo-group.json) | Backdoor User & Sudo Group Persistence (T1136.001 / T1098) | `cribl_pipe:"linux-auth-parser" AND (event_id:2006 OR event_id:2007)` | 5 dəq | `hits.total.value > 1` | 2 |
| [`smtp-sasl-bruteforce.json`](smtp-sasl-bruteforce.json) | SMTP SASL Brute-Force Attack (T1110.001) | `cribl_pipe:"postfix-mail-parser" AND event_id:3101` | 2 dəq | `hits.total.value > 7` | 2 |
| [`smtp-open-relay.json`](smtp-open-relay.json) | SMTP Open Relay / Spam Probing (T1071.003) | `cribl_pipe:"postfix-mail-parser" AND event_id:3102` | 2 dəq | `hits.total.value > 9` | 3 |

## İstifadə

OpenSearch Dashboards → Dev Tools:

```text
POST _plugins/_alerting/monitors
<faylın məzmunu>
```

## Qeydlər

- Monitor 1 (SSH Brute-Force Attack, T1110.001) Visual Editor ilə yaradılıb, ona görə JSON tərifi yoxdur. Parametrləri: `cribl_pipe: "linux-auth-parser" AND mitre_technique_id: "T1110.001"`, 2 dəq, `> 5`, Severity 2.
- Fayllar monitor-ların ilk yaradılma vəziyyətini göstərir (`"actions": []`). Telegram action-u sonradan REST API ilə əlavə olunub: monitor-lar `POST _plugins/_alerting/monitors/_search` ilə tapılıb, hər biri `PUT _plugins/_alerting/monitors/{id}` ilə yenilənib. Bot token və kanal ID-si yalnız Notifications kanalının konfiqurasiyasında saxlanılır və repoya daxil edilmir.
- Windows/IIS və Palo Alto monitor-larının JSON tərifləri hesabatlarda verilməyib. Onların parametrləri: [`../alerting-and-notifications.md`](../alerting-and-notifications.md).
