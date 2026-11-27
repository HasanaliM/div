# Windows Server / IIS generatoru (`stream_windows_live.py`)

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 4–5.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../../docs/report-map.md).

`stream_windows_live.py` hər 2 saniyədən bir IIS W3C və Windows Security hadisələrindən ibarət batch formalaşdırır, onu əvvəlcə lokal fayllara yazır (`save_events_locally`), sonra NDJSON kimi Cribl HTTP `_bulk` endpoint-inə göndərir (`send_to_cribl`).

```bash
python3 stream_windows_live.py      # Ctrl+C ilə dayandırılır
```

| Parametr (skriptdə) | Dəyər |
|---|---|
| `CRIBL_BULK_URL` | `http://184.73.247.58:10088/cribl/_bulk` (Cribl `iis-logs` HTTP Source) |
| `HOSTNAME` | `WIN-WEB-PROD01.corp.local` |
| `SERVER_IP` / `PUBLIC_IP` | `172.31.37.103` / `18.206.108.85` |
| `ATTACKER_IP` | `185.220.101.45` |
| Lokal fayllar | `synthetic_iis_u_ex.log` (W3C başlığı ilə), `synthetic_winsec.json` (JSON Lines) |
| Batch intervalı | 2 san (`time.sleep(2)`) |

**Hər batch-in tərkibi**

| Hissə | EventID | Hadisə sayı | Təsvir |
|---|---|---|---|
| Normal IIS trafiki | 4000 | 4–7 | `NORMAL_ENDPOINTS` siyahısından çəkili seçim (200 / 304 cavablar) |
| Normal Windows logon | 4624 | 1 | `svc_webpool`, `172.31.10.5`, LogonType 3 |
| Hücum (hər 2-ci dövrdə və ya 45% ehtimalla) | 4001 · 4002/4003 · 4625 · 4688 + 4720 | 22 · 1 · 6 · 2 | `bruteforce`, `sqli_xss`, `winsec_bruteforce`, `winsec_privesc` ssenarilərindən biri |

Cribl tərəfi: [`pipe-iis-w3c`](../../../modul-b/pipelines/pipe-iis-w3c.md), [`pipe-win-security`](../../../modul-b/pipelines/pipe-win-security.md) · OpenSearch sübutları və monitor-lar: [`modul-c/`](../../../modul-c/)

---

## 4. Real Firewall Trafiki Əsasında Sintetik Hücum Ssenarilərinin Generasiyası

Palo Alto Firewall-un Monitor -> Traffic panelində aparılan real vaxt müşahidələri zamanı port 80 üzərindən firewall interfeysinə (172.31.202.166) xarici mənbələrdən real HTTP sorğularının (web-browsing və incomplete sessiyalar, Allow-Web-Access qaydası) daxil olduğu təsdiqlənmişdir.

![Şəkil 4.1](images/pa-real-web-traffic-port80.png)

*Şəkil 4.1: Palo Alto Monitor panelində port.dst eq 80 filtri ilə 172.31.202.166 ünvanına gələn real veb trafikinin qeydə alınması*

Canlı laboratoriya mühitində bütün mürəkkəb kiberhücum vektorlarının (Directory Brute-Force, SQL Injection, Cross-Site Scripting, kodlaşdırılmış PowerShell icrası, Backdoor istifadəçi yaradılması) təbii yolla baş verməsini gözləmək həm vaxt baxımından səmərəsizdir, həm də aktiv sistem üçün əlavə risk yaradır. Buna görə də layihədə real şəbəkə topologiyasına əsaslanan hibrid telemetriya yanaşması tətbiq edilmişdir:

- Real Host Bloklarının və Topologiyanın Baza Kimi Götürülməsi: Firewall dashboard-unda müşahidə olunan real IP seqmentləri (`172.31.x.x` daxili şəbəkəsi, `172.31.202.166` firewall interfeysi, `37.26.63.168` xarici mənbə ünvanı) və aktiv təhlükəsizlik qaydaları (`Allow-Web-Access`) dəyişməz baza şablonu kimi götürülmüşdür.

- Məqsədli Hücum Ssenarilərinin Cribl HTTP Endpoint-inə Ötürülməsi: Həmin real host bloklarına tam uyğunlaşdırılmış strukturda xüsusi sintetik hücum və normal trafik loqları generasiya edilərək birbaşa `Cribl Stream`-in `iis-logs (port 10088)` HTTP giriş nöqtəsinə göndərilmişdir. Bu metod sayəsində həm rutin istifadəçi səs-küyünün (`EventID 4000`, servis hesabı girişləri) 75-85% azaldılması, həm də MITRE ATT&CK zənciri üzrə çoxmərhələli hücumların (Reconnaissance -> Initial Access -> Execution -> Persistence) OpenSearch-də real vaxt rejimində aşkarlanması tam sınaqdan keçirilmişdir.

## 5. Seçilmiş Hücum Ssenariləri və Real Vaxt (Live Stream) Loq Generasiyası

SOC monitorinq mexanizmlərinin, Cribl Stream filtrlərinin və OpenSearch korelyasiya qaydalarının real vaxt rejimində sınaqdan keçirilməsi üçün Python əsaslı modul tipli telemetriya generatoru (stream_windows_live.py) hazırlanmışdır. Skript daxilindəki run_stream() funksiyası seçilmiş hücum ssenariləri üzrə hadisə paketlərini (batch) dinamik şəkildə formalaşdırır və hər 2 saniyədən bir (time.sleep(2)) HTTP POST sorğusu ilə Cribl Stream-in 10088 portuna ötürür:

- Lokal Ehtiyat Nüsxələmə (save_events_locally(batch)): Generasiya olunan hər bir hadisə paketi audit və təkrar yoxlama məqsədilə lokal fayl sistemində saxlanılır.

- Cribl HTTP Endpoint-inə Canlı Ötürmə (send_to_cribl(batch, scenario_tag)): Loqlar həmin an baş verən hücum mərhələsini bildirən xüsusi `scenario_tag` etiketi ilə birbaşa `VM1-Cribl-Stream` (`http://184.73.247.58:10088`) HTTP endpoint-inə göndərilir.

- Vahid Hücumçu İdentifikatoru (ATTACKER_IP): Bütün ssenarilərdə eyni xarici hücumçu IP ünvanından (`185.220.101.45`) istifadə edilməsi OpenSearch-də tək bir mənbə üzrə zəncirvari hücum xronologiyasını (Kill Chain) izləməyə imkan verir.

| Hücum Kateqoriyası | Mənbə / EventID | Skriptdə İcra Olunan Texniki Ssenari və Payload | MITRE ATT&CK Taktika və Texnika |
|---|---|---|---|
| Directory Brute-Force | `IIS W3C` `(EventID: 4001)` | Gobuster/3.6 aləti ilə veb serverdə gizli inzibati və diaqnostika yollarının (/elmah.axd və s.) skan edilməsi (status_code: 404) | Reconnaissance (T1595.003 — Wordlist Scanning) |
| SQL Injection (SQLi) | `IIS W3C` `(EventID: 4002)` | sqlmap/1.8.4 aləti ilə /search.aspx son nöqtəsinə UNION SELECT null,username,password FROM users-- sorğusunun göndərilməsi | Initial Access (T1190 — Exploit Public-Facing App) |
| Cross-Site Scripting (XSS) | `IIS W3C` `(EventID: 4003)` | /search.aspx parametrinə zərərli JavaScript kodunun `(q=<script>alert(1)</script>)` yeridilməsi cəhdi | Execution (T1059.007 — JavaScript) |
| RDP / SMB Brute-Force (winsec_bruteforce) | `WinSec` `(6x EventID: 4625)` | Eyni ATTACKER_IP ünvanından Administrator hesabına qarşı ardıcıl 6 dəfə uğursuz giriş cəhdi (logon_type="10", status_code="0xC000006D") | Credential Access (T1110 — Brute Force) |
| Encoded PowerShell (winsec_privesc — Addım 1) | `WinSec` `(EventID: 4688)` | Administrator kontekstində Base64 ilə kodlaşdırılmış powershell.exe -enc SQBFAFgA (IEX) prosesinin işə salınması | Execution (T1059.001 — PowerShell) |
| Backdoor Account (winsec_privesc — Addım 2) | `WinSec` `(EventID: 4720)` | Sistemdə daimi giriş (Persistence) əldə etmək üçün icazəsiz backdoor_admin lokal istifadəçi hesabının yaradılması | Persistence (T1136.001 — Local Account) |

![Şəkil 5.1](images/stream-windows-live-vscode.png)

*Şəkil 5.1: VS Code mühitində stream_windows_live.py skriptinin run_stream() funksiyası daxilində hücum ssenariləri və send_to_cribl axın məntiqi*
