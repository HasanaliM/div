# Hesabat bölmələrinin repodakı yeri

Komanda üzvlərinin texniki hesabatları (`.docx`) Markdown-a çevrilib və mövzusuna görə modullara bölünüb. Modul sənədlərində bölmə nömrələri və “Şəkil X.Y” istinadları orijinal hesabatdakı kimi saxlanılıb; bu cədvəl hər bölmənin hansı fayla düşdüyünü göstərir.

## SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti (Aysel)

| Bölmə | Repo faylı |
|---|---|
| Layihənin məqsədi və ümumi arxitekturası | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 1. AWS və Palo Alto NGFW infrastrukturunun qurulması | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.1. EC2 instance və əsas parametrlər | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.2. Subnet-lər və seqmentasiya | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.3. Network Interfaces və Source/Destination Check | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.4. Route Tables, Internet Gateway və Security Groups | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.5. PAN-OS Zones, Layer3 Interfaces və Virtual Router | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.6. Security Policies | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.7. NAT Policies | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.8. Log Forwarding və TCP 9514 | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 2. Ubuntu Linux, Postfix və log forwarding | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 2.1. Serverin parametrləri | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 2.2. Postfix MTA | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 2.3. rsyslog forwarding | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 2.4. Log ötürmə mexanizmləri | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 3. SOC Detection ssenariləri və sintetik logların yaradılması | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 3.1. İlkin altı ssenari | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 3.2. Bash ilə ilkin sintetik log dəstləri | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 3.3. Python generator və davamlı TCP streaming | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 3.4. Event ID Mapping | [`modul-a/live-generators/linux-postfix/README.md`](../modul-a/live-generators/linux-postfix/README.md) |
| 4. Cribl Stream — Log Collection və Data Routing | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 4.1. Syslog Source: linux_syslog | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 4.2. Data Routes | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 4.3. Route filter-lərinin inkişafı və startsWith() | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 5. Cribl Stream — Pipeline konfiqurasiyası və log emalı | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.1. linux-auth-parser | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.1.1. Regex Extract | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.1.2. Drop | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.1.3. Eval — Add/Update Fields | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.1.4. Eval — Remove Fields | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.1.5. Simple Preview nəticəsi | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.2. postfix-mail-parser | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.2.1. Regex Extract | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.2.2. Drop | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.2.3. Eval — Add/Update Fields | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.2.4. Eval — Remove Fields | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 5.3. İnkişaf və optimallaşdırma mərhələləri | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 6. Data Reduction və həssas məlumatların idarə edilməsi | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 6.1. Üç mexanizmin ayrılması | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 6.2. Həssas məlumatların idarə edilməsi | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 6.3. Filtrasiya nəticələri | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 6.4. Event sayı və bayt həcmi | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 7. MITRE ATT&CK enrichment | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 7.1. Mapping cədvəli | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 7.2. Eval JavaScript ifadələri | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 7.3. T1071.003 üzrə qeyd | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 8.1. Cribl → OpenSearch inteqrasiyası | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.2. Discover yoxlamaları və DQL sorğuları | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3. Strukturlaşdırılmış hadisələrin yoxlanması | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.1. Səs-küy hadisələrinin Drop funksiyası ilə kəsilməsi (0 hits sübutu) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.2. Ssenari 1 — SSH Brute-Force və şübhəli giriş (event_id: 2001, 2002, 2003) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.3. Ssenari 2 — Sudo Privilege Escalation (event_id: 2004, 2005) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.4. Ssenari 4 — Backdoor hesab yaradılması və sudo qrupuna əlavə (event_id: 2006, 2007) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.5. Ssenari 3 və 6 — SMTP SASL Brute-Force və Open Relay Probing (event_id: 3101, 3102) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.6. Vahid hücumçu IP üzrə çarpaz sistem korrelyasiyası (Kill Chain) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.3.7. Sübutların icmalı | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 8.4. OpenSearch Alerting: Monitor-lar | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| Monitor 1 — SSH Brute-Force Attack (T1110.001) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| Monitor 2 — Sudo Privilege Escalation (T1548.003) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| Monitor 3 — Backdoor User & Sudo Group Persistence (T1136.001 / T1098) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| Monitor 4 — SMTP SASL Brute-Force Attack (T1110.001) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| Monitor 5 — SMTP Open Relay / Spam Probing (T1071.003) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.5. Alerting test nəticələri | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.6. Real vaxt rejimində Telegram SOC bildirişlərinin inteqrasiyası | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.6.1. Webhook bildiriş kanalı | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.6.2. İki mərhələli tətbiq: pilot və REST API ilə avtomatlaşdırma | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.6.3. Bildiriş şablonu və Alert Fatigue-dan qorunma | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.7. Korrelyasiyanın əhatə dairəsi | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8.8. Outbound Spam / Phishing Burst ssenarisinin yekun vəziyyəti | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 9. Yekun nəticələr | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 9.1. Görülən işlər və nəticələr | [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) |
| 9.2. İnkişaf istiqamətləri | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| Əlavə A. Monitor-ların REST API sorğuları | [`modul-c/monitors/`](../modul-c/monitors/) (JSON faylları) |

## SIEM / SOC İnfrastruktur və Telemetriya Modulu — Windows Server / IIS (Nilufər)

| Bölmə | Repo faylı |
|---|---|
| 1. Bulud İnfrastrukturu (AWS EC2) və Serverlərin Hazırlanması | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 1.1. Windows Server və IIS İzolyasiyası (AWS Security Group) | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 2. Palo Alto NGFW (PA-VM) Şəbəkə və Təhlükəsizlik Konfiqurasiyaları | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 3. Trafik və Loq Axınının Məntiqi (Firewall, Windows/IIS və Cribl HTTP) | [`modul-c/infrastructure.md`](../modul-c/infrastructure.md) |
| 4. Real Firewall Trafiki Əsasında Sintetik Hücum Ssenarilərinin Generasiyası | [`modul-a/live-generators/windows-iis/README.md`](../modul-a/live-generators/windows-iis/README.md) |
| 5. Seçilmiş Hücum Ssenariləri və Real Vaxt (Live Stream) Loq Generasiyası | [`modul-a/live-generators/windows-iis/README.md`](../modul-a/live-generators/windows-iis/README.md) |
| 6. Loqların Cribl Stream Platformasına HTTP Qəbul Nöqtəsi (iis-logs) Vasitəsilə Ötürülməsi | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 7. Cribl Stream Canlı Telemetriya Performansı və Məlumat Həcmi Metrikaları | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |
| 8. Data Routes (route-windows-iis və route-windows-sec) Üzrə Marşrutlaşdırma və Həcm Optimizasiyası | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 9. IIS Web Server Emal Konveyeri (pipe-iis-w3c) və Simple Preview (OUT) Analizi | [`modul-b/pipelines/pipe-iis-w3c.md`](../modul-b/pipelines/pipe-iis-w3c.md) |
| 9.1. İlkin Mərhələ: Canlı Nümunə Məlumatlarının Tutulması (Capture Sample Data) | [`modul-b/pipelines/pipe-iis-w3c.md`](../modul-b/pipelines/pipe-iis-w3c.md) |
| 9.2. pipe-iis-w3c Pipeline Funksiyalarının Addım-Addım İzahı | [`modul-b/pipelines/pipe-iis-w3c.md`](../modul-b/pipelines/pipe-iis-w3c.md) |
| 9.3. Mühəndislik Sınaqları, Aşkarlanan Xətalar və Arxitektura Düzəlişləri (Troubleshooting) | [`modul-b/pipelines/pipe-iis-w3c.md`](../modul-b/pipelines/pipe-iis-w3c.md) |
| 9.4. Simple Preview (OUT) Nəticələrinin Təhlili (iis-test Sınaq Nümunəsi Üzrə) | [`modul-b/pipelines/pipe-iis-w3c.md`](../modul-b/pipelines/pipe-iis-w3c.md) |
| 10. Windows Security Emal Konveyeri (pipe-win-security) və Simple Preview (OUT) Analizi | [`modul-b/pipelines/pipe-win-security.md`](../modul-b/pipelines/pipe-win-security.md) |
| 10.1. Capture Sample Data (sourcetype == 'win_security') və Struktur Fərqi | [`modul-b/pipelines/pipe-win-security.md`](../modul-b/pipelines/pipe-win-security.md) |
| 10.2. pipe-win-security Konveyerinin 3 Mərhələli Funksional Arxitekturası | [`modul-b/pipelines/pipe-win-security.md`](../modul-b/pipelines/pipe-win-security.md) |
| 10.3. Simple Preview (OUT) Nəticələrinin Təhlili (pipe-win-security Üzrə) | [`modul-b/pipelines/pipe-win-security.md`](../modul-b/pipelines/pipe-win-security.md) |
| 11. OpenSearch (soc-logs) İndeks Sübutları və Kill Chain Korelyasiyası | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.1. İndeksin Ümumi Axını və Vahid Sxem Sübutu (Discover — soc-logs*) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.2. Səs-Küy Filtrasiyasının (Drop) Təsdiqi (0 Hits Sübutu) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.3. Sübut 1 — Web Directory Brute-Force (EventID: 4001 / T1595.003) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.4. Sübut 2 — SQL Injection və Credential Maskalama (EventID: 4002 / T1190) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.5. Sübut 3 — Cross-Site Scripting / XSS Hücumu (EventID: 4003 / T1059.007) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.6. Sübut 4 — Windows RDP / SMB Brute-Force Hücumu (EventID: 4625 / T1110) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.7. Sübut 5 — Encoded PowerShell İcrası (EventID: 4688 / T1059.001) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.8. Sübut 6 — Backdoor Lokal Hesab Yaradılması (EventID: 4720 / T1136.001) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 11.9. Vahid Hücumçu IP Üzrə Kill Chain Korelyasiyası (source_ip) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 12. OpenSearch Alerting Monitorları və Real Vaxt Xəbərdarlıq Mexanizmi | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |

## SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW (Həsənəli)

| Bölmə | Repo faylı |
|---|---|
| 1. Palo Alto NGFW (PA-VM) Real Trafik Monitorinqi | [`modul-a/live-generators/palo-alto/README.md`](../modul-a/live-generators/palo-alto/README.md) |
| 2. Real Trafik Əsasında Sintetik NGFW Hücum və DLP Generatoru (generate_fw_logs.py) | [`modul-a/live-generators/palo-alto/README.md`](../modul-a/live-generators/palo-alto/README.md) |
| 2.1. Simulyasiya Edilən İnfrastruktur Topologiyası | [`modul-a/live-generators/palo-alto/README.md`](../modul-a/live-generators/palo-alto/README.md) |
| 2.2. "Operation Red-Chain", IPS və DLP Hücum Ssenariləri (EventID Xəritəsi) | [`modul-a/live-generators/palo-alto/README.md`](../modul-a/live-generators/palo-alto/README.md) |
| 2.3. Canlı Axın İcrası (Live Streaming — 69,055+ Hadisə) | [`modul-a/live-generators/palo-alto/README.md`](../modul-a/live-generators/palo-alto/README.md) |
| 3. Cribl Stream Syslog Qəbul Nöqtələri və Canlı Telemetriya Metrikaları | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 3.1. Syslog Qəbul Nöqtələrinin Konfiqurasiyası (Data → Sources / Syslog) | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 3.2. Mənbələr Üzrə Ümumi Telemetriya Müqayisəsi (15min vs 12hr) | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |
| 3.3. Qısamüddətli Canlı Axın Monitorinqi (15min Live Görünüşü) | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |
| 3.4. Uzunmüddətli Canlı Axın Monitorinqi (12hr Live Görünüşü) | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |
| 4. Data Routes (FW) Üzrə Marşrutlaşdırma və Səs-Küy (Noise) Optimizasiyası | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 4.1. FW Marşrutunun Giriş (IN) və Çıxış (OUT) Effektivlik Matrisi | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 4.2. FW Marşrutu Üzrə 15 Dəqiqəlik (15min) Canlı Filtrasiya Sübutu | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 4.3. FW Marşrutu Üzrə 12 Saatlıq (12hr) Ümumi Səs-Küy Azaldılması | [`modul-b/sources-and-routes.md`](../modul-b/sources-and-routes.md) |
| 5. Cribl Stream Emal Konveyeri (palo_alto_traffic) — Parser, Drop, DLP Mask və MITRE ATT&CK Zənginləşdirməsi | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.1. Canlı Nümunə Məlumatlarının Tutulması (Capture Sample Data — fw-test) | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.2. palo_alto_traffic Konveyerinin Ümumi Axın Arxitekturası (19k In → 6k Out) | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.3. 1-ci Mərhələ (Parser): Xam JSON Strukturunun Çıxarılması (_raw) | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.4. 2-ci Mərhələ (Drop): Rutin Outbound Səs-Küy Paketlərinin Kəsilməsi | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.5. 3-cü Mərhələ (Mask): Parol, JWT Token və Kredit Kartı Nömrələrinin DLP Maskalanması | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.6. 4-cü Mərhələ (Eval): Dinamik Kontekst, MITRE ATT&CK Teqləri və Keep fields Optimizasiyası | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.7. Simple Preview (OUT) — Sahə Zənginləşdirməsi (+533.3%), Bayt Qənaəti (-75.9%) və EventID: 1003 Çıxışı | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.8. Simple Preview (OUT) — Drop Funksiyasının Bloklama Təsdiqi (EventID: 1000) | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 5.9. Simple Preview (OUT) — IPS Kritik İstismar Zənginləşdirməsi (Event #7 / EventID: 1004) | [`modul-b/pipelines/palo_alto_traffic.md`](../modul-b/pipelines/palo_alto_traffic.md) |
| 6. OpenSearch (soc-logs*) İndeks Sübutları, Sıfır Aşkarlama İtkisi (Zero Detection Loss), DLP Mask və Kill Chain Korelyasiyası | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.1. OpenSearch Discover Üzrə Sıfır Aşkarlama İtkisi (Zero Detection Loss) və DLP Mask Matrisi | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.2. Ümumi İndekslənmiş NGFW Təhlükəsizlik Axını (cribl_pipe: "palo_alto_traffic" — 37,755 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.3. Səs-Küy Hadisələrinin 100% Filtrasiyası (EventID: 1000 — 0 hits Sübutu) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.4. Network Port Scan & Reconnaissance Sübutu (EventID: 1001 OR EventID: 1002 — 4,848 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.5. "Operation Red-Chain" Çoxvektorlu Hücum Korrelyasiyası (EventID: 1003 — 15,204 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.6. NGFW IPS / Threat Prevention İstismar Blokları (EventID: 1004 — 9,194 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.7. Outbound C2 & DLP Exfiltration Axınlarının Aşkarlanması (EventID: 1005 — 6,068 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.8. Perimeter SYN Flood / DDoS Hücumunun Bloklanması (EventID: 1006 — 3,900 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.9. Çarpaz Sistem Kill Chain Korelyasiyası (source_ip: "185.220.101.45" — 42,574 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 6.10. DLP Maskalanma Təsdiqi: Həssas Parol və Kredit Kartı Məlumatlarının Maskalanması (DQL: MASKED — 179 hits) | [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md) |
| 7. OpenSearch Alerting Monitorları və Real Vaxt Təhlükəsizlik Xəbərdarlıqları | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 7.1. Palo Alto NGFW Profil Monitorlarının Konfiqurasiya və Status Matrisi | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 7.2. Aktiv Xəbərdarlıq Sübutu (Alerting → Alerts — Trigger-PA-Port-Scan) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 7.3. İxtisaslaşmış NGFW Monitorlarının Siyahısı (Alerting → Monitors — PA-FW-* Profili) | [`modul-c/alerting-and-notifications.md`](../modul-c/alerting-and-notifications.md) |
| 8. SIEM Kəsintisinə Davamlılıq və Cribl Persistent Queue (Zero Data Loss Failover) Sübutları | [`modul-d/reliability-test-plan.md`](../modul-d/reliability-test-plan.md) |
| 8.1. OpenSearch Kəsintisi və Bərpası Üzrə Persistent Queue (PQ) Metrikaları Matrisi | [`modul-d/reliability-test-plan.md`](../modul-d/reliability-test-plan.md) |
| 8.2. Mərhələ 1 — OpenSearch Kəsintisi Zamanı Hadisələrin Persistent Queue-da Toplanması | [`modul-d/reliability-test-plan.md`](../modul-d/reliability-test-plan.md) |
| 8.3. Mərhələ 2 — OpenSearch Servisinin Bərpası və Növbənin Tam Boşalması (Queue Drain) | [`modul-d/reliability-test-plan.md`](../modul-d/reliability-test-plan.md) |
| 9. Cribl Stream Sistem Performansı, CPU və Resurs Səmərəliliyi Sübutları | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |
| 9.1. Sistem Resursları və Canlı Performans Metrikaları Matrisi | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |
| 9.2. Canlı Axın və Persistent Queue Boşalması Zamanı CPU və Yaddaş Sabitliyi | [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md) |

## PROJECT_SUMMARY — layihənin xülasəsi

| Bölmə | Repo faylı |
|---|---|
| 1. Məqsəd və problem | [`docs/project-summary.md`](project-summary.md) |
| 2. Arxitektura və şəbəkə | [`docs/project-summary.md`](project-summary.md) |
| 3. Komponentlərin icmal cədvəli | [`docs/project-summary.md`](project-summary.md) |
| 4. Cribl-də əsas emal funksiyaları | [`docs/project-summary.md`](project-summary.md) |
| 5. Əsas nəticə — səs-küyün azalması, korrelyasiya və alert-lər | [`docs/project-summary.md`](project-summary.md) |
| 6. Texnologiya stack-i və komanda üzrə bölgü | [`docs/project-summary.md`](project-summary.md) |

## Təqdimat

Final təqdimat (43 slayd, internet tələb etməyən tək HTML faylı): [`docs/presentation/SOC_Detection_Lab.html`](presentation/SOC_Detection_Lab.html).
