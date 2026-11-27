# Pipeline: `pipe-iis-w3c` (IIS Web Server, W3C)

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 9.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../docs/report-map.md).

Generator: [`stream_windows_live.py`](../../modul-a/live-generators/windows-iis/) · Source / Route: `iis-logs` → `route-windows-iis` ([`../sources-and-routes.md`](../sources-and-routes.md)) · OpenSearch sübutları: [`modul-c/opensearch-evidence.md`](../../modul-c/opensearch-evidence.md)

## 9. IIS Web Server Emal Konveyeri (pipe-iis-w3c) və Simple Preview (OUT) Analizi

Data Routes mərhələsindən sonra daxil olan xam loqların strukturlaşdırılması, səs-küy trafikinin təmizlənməsi, həssas məlumatların maskalanması və MITRE ATT&CK konteksti ilə zənginləşdirilməsi Cribl Stream-in Processing -> Pipelines bölməsində qurulmuş pipe-iis-w3c və pipe-win-security konveyerləri vasitəsilə icra edilir. Monitoring / Data -> Pipelines (15min) panelindən də təsdiqləndiyi kimi, hər iki konveyer sıfır xəta (0.00 Errors) ilə yüksək səmərəlilik nümayiş etdirir:

| Sübut Mərhələsi | İcra Olunan DQL Sorğusu | Nəticə (Hits) | Təsdiqlənən SOC Funksiyası və MITRE Teqi |
|---|---|---|---|
| Ümumi Axın | `asset_name: "IIS-Web-Server"` | 2,332 hits (15m) | Vahid soc-logs* sxemi və sahə normallaşdırılması |
| Səs-Küy Atılması (Drop) | `(EventID: 4000 AND status_code: 200) OR (EventID: 4624 AND user: "svc_webpool")` | 0 hits | HTTP 200 və svc_webpool loqlarının 100% filtrasiyası |
| 1. Dir Brute-Force | `cribl_pipe: "pipe-iis-w3c" AND EventID: 4001` | 16,478 hits (3h) | Gobuster 404 skanı — T1595.003 (Reconnaissance) |
| 2. SQLi & Maskalama | `cribl_pipe: "pipe-iis-w3c" AND EventID: 4002` | 57 hits (SQLi/XSS) | xp_cmdshell + `pass=***MASKED***` — T1190 (Initial Access) |
| 3. XSS Hücumu | `cribl_pipe: "pipe-iis-w3c" AND EventID: 4003` | 172 hits (3h) | `<script>alert(1)</script>` payload — T1059.007 (Execution) |
| 4. RDP/SMB Brute-Force | `cribl_pipe: "pipe-win-security" AND EventID: 4625` | 4,716 hits (3h) | LogonType: 10, 0xC000006D — T1110 (Credential Access) |
| 5. Encoded PowerShell | `cribl_pipe: "pipe-win-security" AND EventID: 4688` | 796 hits (3h) | powershell.exe -enc SQBFAFgA — T1059.001 (critical) |
| 6. Backdoor Hesab | `cribl_pipe: "pipe-win-security" AND EventID: 4720` | 799 hits (3h) | backdoor_admin yaradılması — T1136.001 (Persistence) |
| Kill Chain Korelyasiya | `source_ip: "185.220.101.45"` | 2,402 hits (15m) | Windows IIS (WEB) + Security + Linux (AUTH) birləşməsi |

![Şəkil 9.1](../images/windows/pipelines-windows-15min.png)

*Şəkil 9.1: Cribl Stream Monitoring / Data -> Pipelines (15min) panelində pipe-iis-w3c və pipe-win-security konveyerlərinin giriş/çıxış və 0.00 xəta göstəriciləri*

### 9.1. İlkin Mərhələ: Canlı Nümunə Məlumatlarının Tutulması (Capture Sample Data)

Pipeline funksiyalarını qurmazdan əvvəl sourcetype == 'iis_w3c' filtri ilə canlı axından nümunə paketlər tutulmuşdur (Capture Sample Data). Bu addım məcburi ilkin mərhələdir, çünki daxil olan hadisənin xam formatını görmədən sahə ayırıcılarını (delimiter) və emal qaydalarını düzgün təyin etmək mümkün deyil:

- Xam Giriş Strukturunun Təhlili: Tutulan nümunə paketlərdə yalnız 6 baza metaməlumat sahəsi (`_raw`, `_time`, `EventID`, `host`, `source`, `sourcetype`) strukturlaşdırılmış halda görünür. Bütün veb sorğu parametrləri (tarix, saat, müştəri IP-si, HTTP metodu, URL yolu, status kodu və User-Agent) `_raw` sahəsinin daxilində boşluqla ayrılmış tək sətirlik mətn kimi yerləşir.

![Şəkil 9.2](../images/windows/capture-iis_w3c.png)

*Şəkil 9.2: Cribl Stream Capture Sample Data pəncərəsində sourcetype == 'iis_w3c' filtri ilə tutulmuş xam nümunə loq formatı*

### 9.2. pipe-iis-w3c Pipeline Funksiyalarının Addım-Addım İzahı

pipe-iis-w3c konveyerində loqların xam mətndən təmiz SOC hadisəsinə çevrilməsi üçün 5 ardıcıl funksiya (Parser -> Drop -> Mask -> Rename -> Eval) tətbiq edilmişdir:

![Şəkil 9.3](../images/windows/pipe-iis-w3c-functions.png)

*Şəkil 9.3: Processing -> Pipelines / pipe-iis-w3c daxilində 5 funksiyanın ardıcıl emal zənciri (4k In -> 1k Out, 0 Err)*

1. Parser Funksiyası (Strukturlaşdırma və Sahələrin Çıxarılması): sourcetype == 'iis_w3c' filtri üzrə `Extract` rejimində `Delimited values` (boşluq ayırıcılı, `Null value: -`) alqoritmi ilə `_raw` mətnindən 17 ayrı IIS W3C sahəsi (`log_date, log_time, s_ip, cs_method, cs_uri_stem, cs_uri_query, s_port, cs_username, c_ip, cs_user_agent, cs_referer, sc_status, sc_substatus, sc_win32_status, sc_bytes, cs_bytes, time_taken`) çıxarılır. Xam mətn üzərində filtrasiya və ya SIEM axtarışı mümkün olmadığı üçün ilk addımda hadisə açar-dəyər (key-value) formatına salınır.

![Şəkil 9.4](../images/windows/pipe-iis-w3c-parser.png)

*Şəkil 9.4: 1-ci funksiya (Parser): Delimited values rejimi ilə `_raw` mətnindən 17 IIS W3C sahəsinin çıxarılması*

2. Drop Funksiyası (Səs-Küy Trafikinin Atılması və Həcm Optimizasiyası): `EventID == 4000 && (sc_status == '200' || sc_status == '304')` şərtinə uyğun gələn normal istifadəçi müraciətləri konveyerdən kənarlaşdırılır. Veb server trafikinin böyük hissəsini təşkil edən uğurlu (200 OK) və keşlənmiş (304 Not Modified) rutin sorğuların OpenSearch-ə yazılmasının qarşısını alaraq indeks yaddaşına ~60% qənaət edir.

![Şəkil 9.5](../images/windows/pipe-iis-w3c-drop.png)

*Şəkil 9.5: 2-ci funksiya (Drop): EventID == 4000 və 200/304 status kodlu rutin sorğuların konveyerdən kənarlaşdırılması*

3. Mask Funksiyası (Həssas Məlumatların — PII / Credential Gizlədilməsi): `/(pass|password|token)=([^&\s]+)/g` müntəzəm ifadəsi (Regex) ilə həm `cs_uri_query`, həm də `_raw` sahələrində açıq şəkildə ötürülən şifrə və sessiya tokenləri `${g1}=***MASKED***` şablonu ilə əvəz olunur. HTTP GET sorğularının URL parametrlərində sızan parolların SIEM bazasında açıq mətn kimi saxlanmasının qarşısını alır.

![Şəkil 9.6](../images/windows/pipe-iis-w3c-mask.png)

*Şəkil 9.6: 3-cü funksiya (Mask): cs_uri_query və `_raw` sahələrində şifrə və token dəyərlərinin `***MASKED***` ilə gizlədilməsi*

4. Rename Funksiyası (Sahə Adlarının Standartlaşdırılması — Schema Normalization): IIS-ə məxsus qısaldılmış texniki sahə adları universal SOC standartına uyğunlaşdırılır: `c_ip -> source_ip, s_ip -> destination_ip, s_port -> destination_port, cs_method -> http_method, cs_uri_stem -> url_path, cs_uri_query -> url_query, cs_user_agent -> user_agent, sc_status -> status_code`. Müxtəlif mənbələrdən gələn loqların OpenSearch-də vahid sahə adları üzərindən korelyasiya edilməsini təmin edir.

![Şəkil 9.7](../images/windows/pipe-iis-w3c-rename.png)

*Şəkil 9.7: 4-cü funksiya (Rename): IIS W3C sahə adlarının universal SOC sxeminə (source_ip, destination_ip, url_path, status_code və s.) çevrilməsi*

5. Eval Funksiyası (MITRE ATT&CK Zənginləşdirməsi, URL Dekodlaşdırma və Keep Fields Təmizliyi): Hər hadisəyə `asset_name ('IIS-Web-Server'), os_platform ('windows'), log_type ('WEB'), severity, category, action, mitre_technique_id, mitre_tactic` sahələri əlavə edilir; `decodeURIComponent(url_query)` ilə kodlaşdırılmış payload-lar oxunaqlı hala gətirilir və `Keep fields` siyahısı ilə yalnız 17 zəruri sahə saxlanılaraq `_raw` və digər artıq sahələr tam silinir.

![Şəkil 9.8](../images/windows/pipe-iis-w3c-eval.png)

*Şəkil 9.8: 5-ci funksiya (Eval): MITRE ATT&CK teqlərinin əlavə edilməsi, URL dekodlaşdırılması və Keep fields ilə yalnız 17 zəruri sahənin saxlanması*

### 9.3. Mühəndislik Sınaqları, Aşkarlanan Xətalar və Arxitektura Düzəlişləri (Troubleshooting)

Konveyerin qurulması və canlı sınaqları zamanı mühəndislik baxımından kritik əhəmiyyət daşıyan 4 texniki uyğunsuzluq aşkarlanmış və aradan qaldırılmışdır:

- Funksiya Ardıcıllığının Kritik Asılılığı (Execution Order Dependency): Cribl Stream funksiyaları yuxarıdan aşağıya ardıcıl icra edir. İlkin sınaqlarda `Drop` funksiyası `Parser`-dən əvvəl yerləşdirildikdə `sc_status` sahəsi hələ `_raw` mətnindən ayrılmadığı (undefined) üçün filtr işləmirdi. Eyni şəkildə, `Rename` funksiyası `Mask`-dan əvvələ keçirildikdə `cs_uri_query` sahəsi artıq `url_query` adına dəyişdiyi üçün maskalama qaydası işə düşmür, `Eval` isə `Rename`-dən əvvəl olduqda `status_code` və `url_query` sahələrini tanımırdı. Düzəliş olaraq zəncir ciddi şəkildə `Parser -> Drop -> Mask -> Rename -> Eval` ardıcıllığı ilə sabitləşdirilmişdir.

- Məlumat Tipi Uyğunsuzluğu (String vs Number Müqayisəsi): Drop filtrində HTTP status kodları rəqəm kimi (`sc_status == 200`) yazıldıqda hadisələr atılmırdı, çünki `Delimited values` parser-i çıxarılan bütün sahələri mətn (string) tipində saxlayır. Filtr mətn müqayisəsinə (`sc_status == '200' || sc_status == '304'`) keçirildikdən sonra rutin trafik dərhal filtrasiya olunmuşdur.

- URL Dekodlaşdırma və Maskalama Ardıcıllığı: url_query sahəsinin `decodeURIComponent()` ilə açılması maskalamadan əvvəl aparıldıqda xüsusi simvollu şifrə nümunələrinin uyğunluğu pozula bilərdi. Buna görə əvvəlcə 3-cü addımda (`Mask`) xam sorğu sətri maskalanmış, yalnız 5-ci addımda (`Eval`) təhlükəsiz hala gətirilmiş parametrlər dekodlaşdırılmışdır.

- Regex Global (g) Bayrağının Çoxlu Parametrlərə Təsiri: Eyni URL sorğusunda həm `password=`, həm də `token=` yan-yana göndərildikdə (`user=admin&password=SuperSecret123&token=eyJ...`), `g` (global) bayrağı deaktiv olduqda Regex birinci uyğunluğu (`password=***MASKED***`) gizlədib dayanır. Bütün həssas parametrlərin eyni sətirdə maskalanması üçün `g` bayrağının aktiv saxlanılması müəyyən edilmişdir.

### 9.4. Simple Preview (OUT) Nəticələrinin Təhlili (iis-test Sınaq Nümunəsi Üzrə)

Bütün funksiyalar sabitləşdirildikdən sonra iis-test nümunə faylı üzərində Run əmri icra edilmiş və sağ paneldəki Simple Preview (OUT) görünüşündə emalın real nəticələri təsdiqlənmişdir. Ümumi statistika göstərir ki, konveyer daxil olan xam məlumatı struktur baxımından +200.0% fields zənginləşdirmiş, eyni zamanda bayt həcmini -95.3% bytes azaltmışdır:

- Rutin Səs-Küy Hadisələrinin Kənarlaşdırılması (Dropped Event — Şəkil 9.9): Simple Preview (OUT) panelində 1-ci hadisə (`EventID: 4000`, `sc_status: 304`, `c_ip: 35.158.92.41`, `cs_uri_stem: /`) bütün sahələri üzərindən xətt çəkilmiş (Dropped) vəziyyətdə görünür. Bu nəticə təsdiqləyir ki, `Drop` funksiyası normal istifadəçi müraciətlərini OpenSearch-ə göndərmədən yerindəcə bloklayır.

![Şəkil 9.9](../images/windows/pipe-iis-w3c-preview-dropped.png)

*Şəkil 9.9: Simple Preview (OUT) görünüşündə +200.0% fields / -95.3% bytes optimizasiyası və EventID: 4000 (sc_status: 304) hadisəsinin atılması (Dropped)*

- Hücum Hadisəsinin Zənginləşdirilməsi və Artıq Sahələrin Silinməsi (XSS EventID: 4003 — Şəkil 9.10): 11-ci hadisə (`EventID: 4003`, `source_ip: 185.220.101.45`, `url_path: /search.aspx`, `url_query: q=<script>alert(1)</script>`) üzərində iki mühüm dəyişiklik aydın görünür: (1) qırmızı rənglə işarələnmiş `_raw, source, sourcetype` və aralıq texniki sahələr `Keep fields` qaydası ilə tam silinmişdir; (2) yaşıl rənglə vurğulanan `action: allow, asset_name: IIS-Web-Server, category: attack_web_xss, mitre_tactic: Execution, mitre_technique_id: T1059.007, severity: medium` sahələri əlavə edilərək OpenSearch üçün hazır SOC alert strukturu formalaşdırılmışdır.

![Şəkil 9.10](../images/windows/pipe-iis-w3c-preview-xss.png)

*Şəkil 9.10: Simple Preview (OUT) görünüşündə EventID: 4003 (XSS) hücum hadisəsinin yaşıl rəngli SOC/MITRE sahələri ilə zənginləşdirilməsi və qırmızı rəngli `_raw` sahələrinin silinməsi*

- Həssas Şifrə Məlumatlarının Maskalanması (Credential Masking — Şəkil 9.11): 26-cı sınaq hadisəsində (`EventID: 4000`, `status_code: 401`, `url_path: /api/v1/login`) uğursuz autentifikasiya cəhdi `Drop` filtrindən keçərək saxlanılmış (`severity: medium`, `category: web_traffic`) və `url_query` sahəsindəki açıq şifrə dəyəri `user=admin&password=***MASKED***&token=eyJhbGciOiJIUzI1NiJ9` formasında maskalanmışdır.

![Şəkil 9.11](../images/windows/pipe-iis-w3c-preview-masked.png)

*Şəkil 9.11: Simple Preview (OUT) görünüşündə /api/v1/login (status_code: 401) sorğusunda password dəyərinin `***MASKED***` ilə gizlədilməsi*

## Yoxlama qeydi

Şəkil 9.11-in təsvirində `url_query` dəyəri `user=admin&password=***MASKED***&token=eyJhbGciOiJIUzI1NiJ9` kimi göstərilib: `password` maskalanıb, `token` isə açıq qalıb. 9.3-cü bölməyə görə Regex-də `g` bayrağı aktiv olduqda bir sətirdəki bütün gizli parametrlər maskalanmalıdır. Yekun konfiqurasiyanın `token` parametrini də maskaladığı yenidən yoxlanılmalıdır.
