# Palo Alto NGFW generatoru — «Operation Red-Chain» (`generate_fw_logs.py`)

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 1–2.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../../docs/report-map.md).

`generate_fw_logs.py` PA-VM-PROD01 firewall-unu simulyasiya edir: hər saniyə `--eps` sayda JSON hadisə yaradır və onları davamlı TCP bağlantısı ilə Cribl `palo_alto_syslog` (TCP 6514) qəbul nöqtəsinə göndərir.

```bash
python3 generate_fw_logs.py                                   # default: --host 184.73.247.58 --port 6514 --eps 20
python3 generate_fw_logs.py --host <cribl-ip> --port 6514 --eps 50
```

| Komponent (funksiya) | Kodda davranış |
|---|---|
| `generate_single_event` | 75% — `EventID 1000` səs-küy (`noise_cribl_loop`, outbound SSL, DNS); 25% — hücum: Red-Chain `1003` (45%), IPS `1004` (30%), C2 / DLP `1005` (25%). Nəticədə tək hadisələrin ~75% / 11.25% / 7.5% / 6.25%-i |
| `generate_port_scan_burst` | hər 15 saniyədən bir 12 hadisə: 11 × `1001` (deny) + 1 × `1002` (port 80, allow) |
| `generate_syn_flood_burst` | hər 25 saniyədən bir 15 × `1006` (deny, `DoS-Protection-SYN-Flood`) |
| `stream_logs` | TCP bağlantısı kəsiləndə 3 san sonra yenidən qoşulur |

> **Repodakı versiya ilə hesabat arasında fərqlər.** Hesabatın OpenSearch sübutlarında (bölmə 6.6 və 6.9) görünən `OpenSSH Pre-Auth RCE Attempt` imzası və 6.7-dəki `Alert-Suspicious-Outbound-C2` qayda adı bu skriptdə yoxdur: burada IPS imzaları Log4j, SQL Injection, API Bearer Token Hijack və SMB EternalBlue-dur, DLP qaydası isə `Alert-Suspicious-Outbound-DLP` adlanır. Həmin hadisələr skriptin başqa versiyası ilə yaradılıbsa, o versiya da repoya əlavə edilməlidir. Skriptdəki IIS daxili IP-si `172.31.20.15` sintetik şablondur; real Windows/IIS serverinin daxili IP-si `172.31.37.103`-dür.

Cribl tərəfi: [`palo_alto_traffic`](../../../modul-b/pipelines/palo_alto_traffic.md) · OpenSearch sübutları və monitor-lar: [`modul-c/`](../../../modul-c/)

---

## 1. Palo Alto NGFW (PA-VM) Real Trafik Monitorinqi

Firewall interfeysləri və ilkin təhlükəsizlik siyasətləri (`Security Policies`) tətbiq edildikdən sonra MONITOR → Logs → Traffic bölməsində real şəbəkə paketlərinin qeydə alındığı və müvafiq qaydalarla emal edildiyi təsdiqlənmişdir:

- Daxil olan Veb Trafiki (`Allow-Web-Access`): Xarici `Untrust` zonasındakı müxtəlif IP ünvanlarından (məsələn, `65.49.1.10`, `65.49.1.17`, `142.93.112.245`, `20.80.86.244`) firewall-un `172.31.202.166` interfeysinə `TCP/80` portu üzərindən gələn `web-browsing` və `incomplete` sessiyaları `allow` statusu ilə qeydə alınmışdır.

- Cribl Telemetriya Çıxış Trafiki (`Allow-Cribl`): Daxili `Trust` zonasında yerləşən Ubuntu / Postfix serverindən (`172.31.200.78`) xarici `Untrust` seqmentindəki bulud ünvanlarına (`13.220.36.112`, `44.216.199.76`) `TCP/443` (`ssl`) protokolu ilə çıxan log axını icazəli trafik kimi emal olunur.

Qeyd: Real trafik jurnalında xarici sorğular `Untrust → Untrust` marşrutu üzrə əks olunduğundan, növbəti mərhələdə hazırlanan sintetik log generatorunda SOC korrelyasiyasını və NAT çevrilmələrini tam modelləşdirmək məqsədilə zonalar `untrust → dmz` və daxili hədəf ünvanları `nat_ip: 172.31.20.15` formatında zənginləşdirilmişdir.

![Şəkil 1.1](images/pa-real-traffic-monitor.png)

*Şəkil 1.1: Palo Alto NGFW (PA-VM) veb interfeysində MONITOR → Logs → Traffic bölməsində Allow-Web-Access (TCP/80) və Allow-Cribl (TCP/443) qaydaları üzrə real şəbəkə axını*

## 2. Real Trafik Əsasında Sintetik NGFW Hücum və DLP Generatoru (generate_fw_logs.py)

Laboratoriya mühitində mürəkkəb kiberhücum zəncirlərini, NGFW IPS imzalarını və həssas məlumatların (DLP) sızması hallarını real vaxt rejimində sınaqdan keçirmək üçün `PA-VM-PROD01` (`54.237.180.103`) cihazını simulyasiya edən Python axın skripti (`generate_fw_logs.py`) hazırlanmışdır.

### 2.1. Simulyasiya Edilən İnfrastruktur Topologiyası

Skript bütün hadisələri vahid şəbəkə xəritəsinə uyğun strukturlaşdırılmış JSON formatında generasiya edir:

| Şəbəkə Komponenti | İctimai / NAT IP | Daxili (Private) IP | Zona | İnfrastrukturdakı Rolu |
|---|---|---|---|---|
| Palo Alto NGFW (PA-VM-PROD01) | `54.237.180.103` | `—` | `Perimeter` | Mərkəzi NGFW, NAT, IPS və DLP nəzarət nöqtəsi |
| Windows IIS Web Server | `18.206.108.85` | `172.31.20.15` | `dmz` | Hədəf veb tətbiq serveri (TCP/80) |
| Windows Security Server | `—` | `172.31.10.10` | `trust` | Daxili Windows domen və SMB/RDP serveri (TCP/445, 3389) |
| Ubuntu / Postfix Mail Server | `—` | `172.31.200.78` | `dmz` | Linux SSH (TCP/22) və Postfix SMTP (TCP/25) serveri |
| Cribl Stream Collector | `184.73.247.58` | `—` | `untrust` | Syslog qəbul nöqtəsi (TCP/6514 və TCP/9514) |

### 2.2. "Operation Red-Chain", IPS və DLP Hücum Ssenariləri (EventID Xəritəsi)

Generator saniyədə `20 hadisə (20 EPS)` sürəti ilə birbaşa TCP soket bağlantısı üzərindən JSON axını yaradır və ümumi trafiki 75% normal səs-küy / 25% hücum və DLP korrelyasiyası nisbətində bölüşdürür:

| EventID | Ssenari və Kateqoriya | Texniki Mexanizm və Simulyasiya Detalları | Cribl Stream & SOC Məqsədi |
|---|---|---|---|
| `1000` | Normal Trafik və Səs-küy (75%) | Daxili serverlərin Cribl-a loq göndərmə dövrəsi (`noise_cribl_loop`, port `6514/9514`), standart xarici `SSL (443)` və `DNS (53)` sorğuları (`aged-out`, `tcp-fin`). | SIEM indeks yükünü azaltmaq üçün Cribl Drop funksiyası ilə kəsilir. |
| `1001 & 1002` | Network Port Scan & Recon | Hər 15 saniyədən bir `185.220.101.45` və `203.0.113.45` IP-lərindən 12 porta (`21–8443`) skan dalğası. Bağlı portlar `Block-Inbound-Scan` (`1001`, `deny`) ilə bloklanır, açıq `80`-ci port (`1002`, `allow`) kəşfiyyat kimi qeydə alınır. | Kəşfiyyat (Reconnaissance) mərhələsinin və açıq qalan xidmətlərin aşkarlanması. |
| `1003` | "Operation Red-Chain" Korrelyasiya | Eyni hücumçu IP-lərinin paralel olaraq IIS Web (`80` — açıq parol, JWT və kart nömrəsi ilə), Windows RDP (`3389`), Ubuntu SSH (`22`) və Postfix SMTP (`25`) xidmətlərinə çoxvektorlu hücumu. | Çarpaz sistem (Firewall + Windows + Linux) Kill Chain korrelyasiyası və həssas sahələrin maskalanması. |
| `1004` | NGFW IPS / Threat Prevention | `log_type: THREAT` və `action: reset-both` ilə bloklanan kritik istismarlar: Apache Log4j RCE (CVE-2021-44228), SQL Injection, API Bearer Token Hijack və SMB EternalBlue (MS17-010). | IPS müdaxilə qarşısının alınması və payload daxilindəki parol/tokenlərin Cribl Mask ilə gizlədilməsi. |
| `1005` | Outbound C2 & DLP Exfiltration | Yoluxmuş serverlərdən (`172.31.10.10`, `172.31.20.15`) C2 serverlərinə (`91.214.124.88`, `45.155.205.99`) `4444/8443/9001` portları ilə `450 KB – 1.25 MB` həcmində məlumat sızması (`Alert-Suspicious-Outbound-DLP`). | Kredit kartı, verilənlər bazası parolu və JWT token sızmasının aşkarlanması və maskalanması. |
| `1006` | Perimeter SYN Flood / DDoS | Hər 25 saniyədən bir `80` və `443` portlarına 15 paketlik SYN Flood partlayışı (`DoS-Protection-SYN-Flood`, `reason: syn-flood`, `action: deny`). | Perimetr səviyyəsində DDoS / DoS hücum dalğalarının qeydə alınması. |

### 2.3. Canlı Axın İcrası (Live Streaming — 69,055+ Hadisə)

VS Code mühitində `generate_fw_logs.py` skripti işə salındıqda `184.73.247.58:6514` ünvanına davamlı TCP bağlantısı qurulmuş və terminal çıxışında təsdiqləndiyi kimi paralel Windows log axını ilə birlikdə 69,055-dən çox NGFW hadisəsi real vaxt rejimində Cribl Stream platformasına ötürülmüşdür:

![Şəkil 2.1](images/generate-fw-logs-vscode-69055.png)

*Şəkil 2.1: VS Code mühitində generate_fw_logs.py skriptinin DLP payload strukturu və terminalda 69,055+ NGFW hadisəsinin canlı rejimdə Cribl Stream-ə göndərilməsi sübutu*
