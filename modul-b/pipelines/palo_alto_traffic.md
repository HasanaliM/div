# Pipeline: `palo_alto_traffic` (Palo Alto NGFW)

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 5.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../docs/report-map.md).

Generator: [`generate_fw_logs.py`](../../modul-a/live-generators/palo-alto/) · Source / Route: `palo_alto_syslog` → `FW` ([`../sources-and-routes.md`](../sources-and-routes.md)) · OpenSearch sübutları: [`modul-c/opensearch-evidence.md`](../../modul-c/opensearch-evidence.md)

## 5. Cribl Stream Emal Konveyeri (palo_alto_traffic) — Parser, Drop, DLP Mask və MITRE ATT&CK Zənginləşdirməsi

Data Routes (`FW`) marşrutuna bağlanmış `palo_alto_traffic` emal konveyeri (Pipeline) daxil olan 19k hadisəni sıfır xəta (`0 Err`) ilə emal edərək 6k təmizlənmiş və zənginləşdirilmiş təhlükəsizlik hadisəsinə çevirir. Konveyerin qurulması üçün əvvəlcə canlı axından nümunə paketlər tutulmuş, daha sonra 4 ardıcıl funksiya (`Parser → Drop → Mask → Eval`) tətbiq edilmişdir.

### 5.1. Canlı Nümunə Məlumatlarının Tutulması (Capture Sample Data — fw-test)

Konveyer qaydalarını real vaxt məlumatları üzərində sınaqdan keçirmək üçün Capture Sample Data modulunda `__inputId.startsWith('syslog:palo_alto_syslog:')` filtri ilə canlı paketlər tutulmuş və `fw-test` nümunə faylı kimi yadda saxlanılmışdır. Tutulan nümunədə həm hücum korrelyasiya hadisələri (məsələn, Event #1: `EventID: 1003`, `185.220.101.45 → 172.31.200.78:22`, `red_chain_ssh`), həm də rutin outbound səs-küy paketləri (Event #2–#4: `EventID: 1000`, `142.250.185.78` və `8.8.8.8`) əks olunmuşdur:

![Şəkil 5.1](../images/palo-alto/capture-fw-test.png)

*Şəkil 5.1: Cribl Stream Capture Sample Data panelində `__inputId.startsWith('syslog:palo_alto_syslog:')` filtri ilə canlı NGFW hadisələrinin tutulması və fw-test nümunə faylı kimi saxlanması*

### 5.2. palo_alto_traffic Konveyerinin Ümumi Axın Arxitekturası (19k In → 6k Out)

`palo_alto_traffic` konveyeri 4 ardıcıl emal funksiyasından ibarətdir və `1 Route (FW)` marşrutuna qoşulmuş halda 19k In → 6k Out (0 Err) göstəricisi ilə işləyir:

| Sıra | Funksiya | Filter Şərti | Konfiqurasiya və Texniki İcra Detalları |
|---|---|---|---|
| `1` | `Parser` | `true` | Operation mode: `Extract`, Type: `JSON Object`, Source field: `_raw`. Xam JSON mətnini strukturlaşdırılmış sahələrə ayırır. |
| `2` | `Drop` | `action == 'allow' && (rule == 'Allow-Logs-To-Cribl' \|\| ...)` | İcazə verilmiş rutin outbound trafiki (`EventID: 1000`) kəsir; konveyer girişindəki 19k hadisəni 6k kritik hadisəyə endirir. |
| `3` | `Mask (DLP)` | `true` | `_raw`, `url_or_payload` və `cs_uri_query` sahələrində parol, JWT token və 16 rəqəmli kart nömrələrini maskalayır. |
| `4` | `Eval` | `true` | 8 dinamik sahə hesablayır (`severity`, `asset_name`, `os_platform: 'pan-os'`, `mitre_technique_id`, `mitre_tactic`) və Keep fields ilə 20 standart sahəni saxlayır. |

![Şəkil 5.2](../images/palo-alto/palo_alto_traffic-functions.png)

*Şəkil 5.2: Processing → Pipelines / palo_alto_traffic ümumi görünüşü: 19k In → 6k Out (0 Err) axını və 4 aktiv emal funksiyası (Parser, Drop, Mask, Eval)*

### 5.3. 1-ci Mərhələ (Parser): Xam JSON Strukturunun Çıxarılması (_raw)

Birinci mərhələdə `Parser` funksiyası `Operation mode: Extract` və `Type: JSON Object` parametrləri ilə `_raw` sahəsindəki xam JSON sətirini parslayaraq `EventID`, `source_ip`, `destination_ip`, `rule`, `action` və `url_or_payload` kimi müstəqil sahələr yaradır:

![Şəkil 5.3](../images/palo-alto/palo_alto_traffic-parser.png)

*Şəkil 5.3: palo_alto_traffic konveyerində 1-ci funksiya (Parser): Extract rejimi və JSON Object tipi ilə `_raw` sahəsinin avtomatik parslanması*

### 5.4. 2-ci Mərhələ (Drop): Rutin Outbound Səs-Küy Paketlərinin Kəsilməsi

İkinci mərhələdə `Drop` funksiyası `action == 'allow' && (rule == 'Allow-Logs-To-Cribl' || rule == 'Allow-Outbound-Internet' || rule == 'Allow-Outbound-DNS')` filtri ilə normal əməliyyat səs-küyünü (`EventID: 1000`) SIEM indeksinə yazılmadan kəsir:

![Şəkil 5.4](../images/palo-alto/palo_alto_traffic-drop.png)

*Şəkil 5.4: palo_alto_traffic konveyerində 2-ci funksiya (Drop): Allow-Logs-To-Cribl, Allow-Outbound-Internet və Allow-Outbound-DNS səs-küy qaydalarının filtrasiyası*

### 5.5. 3-cü Mərhələ (Mask): Parol, JWT Token və Kredit Kartı Nömrələrinin DLP Maskalanması

Üçüncü mərhələdə `Mask` funksiyası `_raw`, `url_or_payload` və `cs_uri_query` sahələri üzərində 3 Regex qaydası tətbiq edərək parolları (`${1}=***MASKED***`), JWT sessiya tokenlərini (`***JWT_MASKED***`) və 16 rəqəmli kredit kartı nömrələrini (`****-****-****-XXXX`) avtomatik gizlədir:

![Şəkil 5.5](../images/palo-alto/palo_alto_traffic-mask.png)

*Şəkil 5.5: palo_alto_traffic konveyerində 3-cü funksiya (Mask): Parol, JWT token və kredit kartı nömrələrinin Regex əsasında DLP maskalanması*

### 5.6. 4-cü Mərhələ (Eval): Dinamik Kontekst, MITRE ATT&CK Teqləri və Keep fields Optimizasiyası

Dördüncü mərhələdə `Eval` funksiyası hədəf IP ünvanlarına əsasən `asset_name` (`IIS-Web-Server`, `Windows-AD-Server`, `Ubuntu-Postfix-Server`), hadisə kateqoriyasına əsasən `severity`, `mitre_technique_id` və `mitre_tactic` sahələrini əlavə edir, sonda isə Keep fields siyahısı ilə yalnız 20 standartlaşdırılmış sahəni saxlayaraq ağır `_raw` mətnini silir:

![Şəkil 5.6](../images/palo-alto/palo_alto_traffic-eval.png)

*Şəkil 5.6: palo_alto_traffic konveyerində 4-cü funksiya (Eval): asset_name, severity, MITRE ATT&CK sahələrinin yaradılması və Keep fields (20 sahə) optimizasiyası*

### 5.7. Simple Preview (OUT) — Sahə Zənginləşdirməsi (+533.3%), Bayt Qənaəti (-75.9%) və EventID: 1003 Çıxışı

`fw-test` nümunə faylı üzərində Simple Preview (OUT) icra edildikdə strukturlaşdırılmış sahələrin sayı +533.3% artmış, ümumi bayt həcmi isə 75.9% azalmışdır. Event #1 (`EventID: 1003`, `185.220.101.45 → 172.31.200.78:22`) `asset_name: Ubuntu-Postfix-Server` və `mitre_technique_id: T1110 (Credential Access)` sahələri ilə zənginləşdirilmişdir:

![Şəkil 5.7](../images/palo-alto/palo_alto_traffic-preview-1003.png)

*Şəkil 5.7: Simple Preview (OUT) nəticəsi: +533.3% sahə zənginləşdirməsi, -75.9% bayt qənaəti və Event #1 (EventID: 1003, Ubuntu-Postfix-Server, T1110 Credential Access) çıxış strukturu*

### 5.8. Simple Preview (OUT) — Drop Funksiyasının Bloklama Təsdiqi (EventID: 1000)

Eyni önizləmədə Event #2 (`EventID: 1000`, `172.31.20.15 → 142.250.185.78:443`, `rule: Allow-Outbound-Internet`) Drop funksiyası tərəfindən tamamilə kəsilmiş (strikethrough) və OpenSearch indeksinə göndərilməsi dayandırılmışdır:

![Şəkil 5.8](../images/palo-alto/palo_alto_traffic-preview-dropped.png)

*Şəkil 5.8: Simple Preview (OUT) üzərində Drop funksiyasının təsdiqi: EventID: 1000 (Allow-Outbound-Internet) səs-küy paketinin üzərindən xətt çəkilərək bloklanması*

### 5.9. Simple Preview (OUT) — IPS Kritik İstismar Zənginləşdirməsi (Event #7 / EventID: 1004)

Event #7 (`EventID: 1004`, `log_type: THREAT`) nümunəsində `203.0.113.45 → 172.31.10.10:445` üzərində bloklanan SMB EternalBlue Exploit (MS17-010) hadisəsi `action: reset-both`, `asset_name: Windows-AD-Server`, `severity: high` və `mitre_technique_id: T1210 (Lateral Movement)` sahələri ilə normallaşdırılmışdır:

![Şəkil 5.9](../images/palo-alto/palo_alto_traffic-preview-1004.png)

*Şəkil 5.9: Simple Preview (OUT) üzərində Event #7 (EventID: 1004, THREAT): Windows-AD-Server (172.31.10.10:445) üzərində SMB EternalBlue (MS17-010) hücumunun reset-both və T1210 (Lateral Movement) ilə zənginləşdirilməsi*

## Təqdimatdan əlavə detallar

Final təqdimatdakı «palo_alto_traffic: log optimization funksiyaları» slaydı funksiyaları belə ümumiləşdirir:

| Funksiya | Nə edir |
|---|---|
| 1 · Parser | Gələn Palo Alto hadisələrini sahələrə ayırır; sonrakı funksiyalar bu sahələr üzərində işləyir. |
| 2 · Drop | `action == allow` olan və `Allow-Logs-To-Cribl` / `Allow-Outbound-*` qaydalarına düşən hadisələri atır (EventID 1000 səs-küyü). |
| 3 · Mask | 3 qayda: `password` / `pwd` / `pass` → `***MASKED***`, JWT (`eyJ…`) → `***JWT_MASKED***`, kart nömrəsi → `****-****-****-XXXX`. Sahələr: `_raw`, `url_or_payload`, `cs_uri_query`. |
| 4 · Eval | `severity`, `asset_name` (hədəf IP-yə görə), `os_platform: pan-os`, `user`-dən `CORP\` prefiksinin silinməsi, MITRE (məs. port scan → T1046 Discovery), `"-"` dəyərlərinin təmizlənməsi. Keep fields: 20 sahə. |

## Məlum problem: Mask əvəzetmə ifadəsi

Parol qaydasının əvəzetməsi `${1}=***MASKED***` kimi yazılıb. OpenSearch-də nəticə `DLP-EXFIL: dump_user=sa&1=***MASKED***&card=****-****-****-XXXX` olur (bölmə 6.10), yəni parametr adı (`password`, `pwd`) itir. Cribl Mask funksiyasında tutma qrupları `g1`, `g2`, … adlanır; `pipe-iis-w3c`-dəki kimi `${g1}=***MASKED***` yazılarsa parametr adı saxlanılar. Gizli dəyər hər iki halda maskalanır.
