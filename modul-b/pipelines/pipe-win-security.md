# Pipeline: `pipe-win-security` (Windows Security)

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 10.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../../docs/report-map.md).

Generator: [`stream_windows_live.py`](../../modul-a/live-generators/windows-iis/) · Source / Route: `iis-logs` → `route-windows-sec` ([`../sources-and-routes.md`](../sources-and-routes.md)) · OpenSearch sübutları: [`modul-c/opensearch-evidence.md`](../../modul-c/opensearch-evidence.md)

## 10. Windows Security Emal Konveyeri (pipe-win-security) və Simple Preview (OUT) Analizi

Windows_Server əməliyyat sistemindən toplanan təhlükəsizlik hadisələri (sourcetype == 'win_security') route-windows-sec marşrutu vasitəsilə Processing -> Pipelines / pipe-win-security konveyerinə yönləndirilir. Bu konveyer daxili servis hesablarının yaratdığı təkrarlanan giriş səs-küyünü süzgəcdən keçirir, Windows Event sahə adlarını universal SOC standartına uyğunlaşdırır və kritik hücum ssenarilərinə (RDP Brute-Force, Encoded PowerShell icrası, Backdoor istifadəçi yaradılması) MITRE ATT&CK teqləri əlavə edir.

### 10.1. Capture Sample Data (sourcetype == 'win_security') və Struktur Fərqi

Konveyeri qurmazdan əvvəl Capture Sample Data pəncərəsində sourcetype == 'win_security' filtri ilə canlı axından nümunə paketlər tutulmuşdur. IIS W3C loqlarından fərqli olaraq, Windows Security hadisələri Cribl HTTP endpoint-inə əvvəlcədən strukturlaşdırılmış JSON açar-dəyər sahələri şəklində daxil olur:

- Hazır JSON Sahə Strukturu (Parser-ə Ehtiyac Olmaması): Tutulan nümunələrdə `_time, EventID, host, IpAddress, LogonType, Message, source, sourcetype, Status, TargetUserName` sahələri artıq ayrılmış şəkildə mövcuddur. Bütün məlumat tək bir `_raw` sətrində toplanmadığı üçün `pipe-win-security` konveyerində əlavə `Parser` funksiyasına ehtiyac qalmır və emal birbaşa `Drop -> Rename -> Eval` ardıcıllığı ilə icra olunur.

![Şəkil 10.1](../images/windows/capture-win_security.png)

*Şəkil 10.1: Capture Sample Data pəncərəsində sourcetype == 'win_security' filtri ilə tutulmuş strukturlaşdırılmış Windows Security hadisələri (EventID: 4624, svc_webpool)*

### 10.2. pipe-win-security Konveyerinin 3 Mərhələli Funksional Arxitekturası

pipe-win-security konveyerində 967 giriş hadisəsi sıfır xəta (0 Err) ilə emal edilərək 582 kritik təhlükəsizlik hadisəsinə endirilmişdir (39.8% səs-küy azalması). Konveyer 3 ardıcıl funksiyadan ibarətdir:

![Şəkil 10.2](../images/windows/pipe-win-security-functions.png)

*Şəkil 10.2: Processing -> Pipelines / pipe-win-security daxilində 3 funksiyanın (Drop -> Rename -> Eval) ardıcıl emal zənciri (967 In -> 582 Out, 0 Err)*

1. Drop Funksiyası (Daxili Servis Hesabları Səs-Küyünün Atılması): `sourcetype == 'win_security' && EventID == 4624 && (TargetUserName == 'svc_webpool' || ...)` filtri ilə veb tətbiq hovuzu (`svc_webpool`) və daxili servis hesablarının təkrarlanan lokal giriş/çıxış (`4624, 4634, 4672`) hadisələri kənarlaşdırılır. Eyni zamanda Ssenari 4 (`EventID 4625` — RDP Brute-Force) və Ssenari 5 (`EventID 4688` — PowerShell, `EventID 4720` — Backdoor User) hadisələrinə toxunulmur.

![Şəkil 10.3](../images/windows/pipe-win-security-drop.png)

*Şəkil 10.3: 1-ci funksiya (Drop): Daxili servis hesablarının (svc_webpool) təkrarlanan lokal 4624/4634/4672 səs-küyünün konveyerdən kənarlaşdırılması*

2. Rename Funksiyası (Sahə Adlarının Vahid SOC Sxeminə Uyğunlaşdırılması): Windows Event Log sahələri `IpAddress -> source_ip` və `TargetUserName -> user` olaraq dəyişdirilir. Bu standartlaşdırma nəticəsində eyni hücumçu IP ünvanının (`185.220.101.45`) həm IIS veb loqlarında, həm də Windows Security loqlarında vahid `source_ip` sahəsi üzərindən korelyasiya edilməsi təmin olunur.

![Şəkil 10.4](../images/windows/pipe-win-security-rename.png)

*Şəkil 10.4: 2-ci funksiya (Rename): IpAddress -> source_ip və TargetUserName -> user sahə adlarının normallaşdırılması*

3. Eval Funksiyası (MITRE ATT&CK Zənginləşdirməsi və Remove Fields Təmizliyi): Hadisələrə `os_platform ('windows'), asset_name ('IIS-Web-Server'), log_type ('SECURITY')` sabitləri; hadisə növünə uyğun dinamik `severity` (`4688 / 4720 -> critical`, `4625 -> high`), `category` (`attack_suspicious_process, attack_bruteforce`), `action` (`4625 -> deny`), `mitre_technique_id` (`T1110, T1059.001, T1136.001`) və `mitre_tactic` (`Credential Access, Execution, Persistence`) sahələri əlavə edilir. Sonda `Remove fields` ilə `source, _raw, sourcetype, cribl_pipe` sahələri silinir.

![Şəkil 10.5](../images/windows/pipe-win-security-eval.png)

*Şəkil 10.5: 3-cü funksiya (Eval): MITRE ATT&CK teqlərinin əlavə edilməsi və Remove fields ilə artıq texniki sahələrin silinməsi*

### 10.3. Simple Preview (OUT) Nəticələrinin Təhlili (pipe-win-security Üzrə)

pipe-win-security konveyerinin Simple Preview (OUT) panelində aparılan yoxlama zamanı həm daxili servis səs-küyünün bloklanması, həm də RDP Brute-Force hücum hadisələrinin zənginləşdirilməsi əyani şəkildə təsdiqlənmişdir:

- Daxili Servis Hesabı Səs-Küyünün Atılması (Dropped Events — Şəkil 10.6): 2-ci və 3-cü hadisələr (`EventID: 4624`, `TargetUserName: svc_webpool`, `LogonType: 3`, `IpAddress: 172.31.10.5`) bütün sahələri üzərindən xətt çəkilmiş (Dropped) vəziyyətdə görünür. Beləliklə, normal veb hovuzu əməliyyatları OpenSearch indeksini yükləmədən süzülür.

![Şəkil 10.6](../images/windows/pipe-win-security-preview-dropped.png)

*Şəkil 10.6: pipe-win-security Simple Preview (OUT) görünüşündə EventID: 4624 (svc_webpool, LogonType: 3) servis hadisələrinin atılması (Dropped)*

- RDP Brute-Force Hücum Hadisəsinin Zənginləşdirilməsi (EventID: 4625 — Şəkil 10.7): 5-ci hadisədə (`EventID: 4625`, `LogonType: 10`, `Status: 0xC000006D`) qırmızı rənglə işarələnmiş `IpAddress, TargetUserName, source, sourcetype` sahələrinin silindiyi/dəyişdirildiyi, əvəzində yaşıl rənglə vurğulanan `source_ip: 185.220.101.45, user: Administrator, action: deny, severity: high, category: attack_bruteforce, mitre_tactic: Credential Access, mitre_technique_id: T1110` sahələrinin əlavə edildiyi aydın görünür.

![Şəkil 10.7](../images/windows/pipe-win-security-preview-4625.png)

*Şəkil 10.7: pipe-win-security Simple Preview (OUT) görünüşündə EventID: 4625 (RDP Brute-Force) hadisəsinin MITRE T1110 teqləri ilə zənginləşdirilməsi*
