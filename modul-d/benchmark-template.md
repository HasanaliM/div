# Benchmark Template və nəticələr

> **Modul:** Module D — Log Delivery, Reliability & Benchmarking · **Sənəd:** Benchmark Template
> Fayl iki hissədən ibarətdir: (1) növbəti ölçmələr üçün boş şablon, (2) SOC Detection Lab-ın 26.11.2026 tarixli faktiki nəticələri. Metrikaların tərifi və düsturları: [metrics-definition.md](metrics-definition.md).

## Hissə 1 — Şablon

### 1.1. Test məlumatları

| Parametr | Dəyər |
|---|---|
| Tarix / vaxt | |
| Mühit (node, CPU, RAM, disk) | |
| Mənbə(lər) və dataset | |
| Generator parametrləri (EPS, interval) | |
| Ölçmə pəncərəsi | |
| Təkrar sayı | |
| Şəbəkə şəraiti | |

### 1.2. Raw və optimized müqayisəsi

| Metrika | Raw | Optimized | Dəyişiklik | Düstur |
|---|---|---|---|---|
| Hadisə sayı | | | | metrics-definition 2.3 |
| Həcm (MB) | | | | metrics-definition 2.3–2.4 |
| EPS (in / out) | | | | metrics-definition 3.1 |
| Throughput (KB/s) | | | | metrics-definition 3.2 |
| Average / P95 latency | | | | metrics-definition 3.3–3.4 |
| CPU / RAM | | | | metrics-definition 5.1–5.2 |
| Disk I/O | | | | metrics-definition 5.3 |
| Data Loss Rate | | | | metrics-definition 4.1 |
| Detection Coverage | | | | metrics-definition 7.1 |

### 1.3. Mənbə üzrə

| Mənbə | Route | Pəncərə | IN | OUT | Azalma % | Bytes IN | Bytes OUT | Errors |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

## Hissə 2 — SOC Detection Lab nəticələri (26.11.2026)

### 2.1. Baseline — xam giriş həcmi (Cribl Sources)

| Mənbə (Source) | 12 saat: hadisə · həcm | MB/gün* | Orta EPS (12 saat) | EPS (15 dəq) |
|---|---:|---:|---:|---:|
| Palo Alto (`palo_alto_syslog`) | 73.20k · 33.43 MB | 66.9 | 1.69 | 17.3 |
| IIS + Windows Security (`iis-logs`) | 63.68k · 21.02 MB | 42.0 | 1.47 | 4.0 |
| Linux + Postfix (`linux_syslog`) | 20.67k · 2.98 MB | 6.0 | 0.48 | 1.9 |
| **Cəmi** | **157.55k · 57.43 MB** | **114.9** | **3.65** | **23.2** |

\* 12 saatlıq həcmin ikiqatı (ekstrapolyasiya). Orta EPS = 12 saatlıq hadisə sayı / 43 200 san; EPS (15 dəq) = 15 dəqiqəlik hadisə sayı / 900 san. Mənbə: Cribl Monitoring → Sources (Palo Alto hesabatı, 3.2) və final təqdimat.

Palo Alto hesabatından (bölmə 3.2–3.4) və Windows/IIS hesabatından (bölmə 7) olan ilkin ölçmələr aşağıdadır. `iis-logs` üçün 12 saatlıq rəqəmlər fərqli vaxtlarda ölçüldüyü üçün fərqlənir (49.13k və 63.68k).

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 3.2–3.4.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

#### 3.2. Mənbələr Üzrə Ümumi Telemetriya Müqayisəsi (15min vs 12hr)

Cribl Stream monitorinq panelində bütün mənbələrin (`palo_alto_syslog`, `iis-logs`, `linux_syslog`) paralel və stabil şəkildə telemetriya qəbul etdiyi təsdiqlənmişdir:

| Mənbə Adı (Source) | Protokol / Port | 15 Dəqiqəlik İnterval (15min) | 12 Saatlıq İnterval (12hr) | Status |
|---|---|---|---|---|
| `palo_alto_syslog` | `Syslog (TCP/6514)` | 15.54k hadisə / 7.09 MB | 73.20k hadisə / 33.43 MB | `Live` |
| `iis-logs` | `HTTP (TCP/10088)` | 3.64k hadisə / 1.21 MB | 63.68k hadisə / 21.02 MB | `Live` |
| `linux_syslog` | `Syslog (TCP/9514)` | 1.71k hadisə / 247.59 KB | 20.67k hadisə / 2.98 MB | `Live` |
| `Cəmi Telemetriya Axını` | `Bütün Aktiv Mənbələr` | 20.89k hadisə / 8.55 MB | 157.55k hadisə / 57.43 MB | `Aktiv` |

#### 3.3. Qısamüddətli Canlı Axın Monitorinqi (15min Live Görünüşü)

15 dəqiqəlik canlı monitorinq intervalında (`Monitoring / Data → Sources — 15min`) `palo_alto_syslog` mənbəyi 15.54k hadisə (7.09 MB) həcmində fasiləsiz daxilolma sürəti göstərmiş, paralel olaraq `iis-logs` (`3.64k`) və `linux_syslog` (`1.71k`) mənbələri ilə birlikdə sabit ötürmə zolağı saxlamışdır:

![Şəkil 3.2](images/sources-all-15min.png)

*Şəkil 3.2: Cribl Stream Monitoring / Data → Sources (15min Live görünüşü) bölməsində palo_alto_syslog (15.54k hadisə, 7.09 MB), iis-logs (3.64k) və linux_syslog (1.71k) axın qrafikləri*

#### 3.4. Uzunmüddətli Canlı Axın Monitorinqi (12hr Live Görünüşü)

12 saatlıq ümumi müşahidə pəncərəsində (`Monitoring / Data → Sources — 12hr`) `palo_alto_syslog` girişi ümumilikdə 73.20k hadisə (33.43 MB) məlumat qəbul etmiş, bütün aktiv mənbələr üzrə cəmi telemetriya həcmi 157.55k hadisə (57.43 MB) səviyyəsinə çatmışdır:

![Şəkil 3.3](images/sources-all-12hr.png)

*Şəkil 3.3: Cribl Stream Monitoring / Data → Sources (12hr Live görünüşü) bölməsində palo_alto_syslog (73.20k hadisə, 33.43 MB), iis-logs (63.68k) və linux_syslog (20.67k) üzrə ümumi məlumat həcmi*

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 7.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

#### 7. Cribl Stream Canlı Telemetriya Performansı və Məlumat Həcmi Metrikaları

stream_windows_live.py generatoru vasitəsilə VM1-Cribl-Stream (184.73.247.58:10088) HTTP qəbul nöqtəsinə göndərilən IIS W3C və Windows Security telemetriya axınları Cribl Stream Monitoring paneli üzərindən həm qısamüddətli (15min), həm də uzunmüddətli (12hr) zaman intervallarında ölçülmüşdür:

| Zaman İntervalı | Mənbə (Source) | Ümumi Hadisə Sayı | Ümumi Həcm | Orta Hadisə Ölçüsü | Axın və EPS Vəziyyəti |
|---|---|---|---|---|---|
| Son 12 Saat (12hr) | `iis-logs (Live)` | 49.13k (49,130) | 16.26 MB | `~331 – 347 B` | Uzunmüddətli test və simulyasiya toplanması |
| Son 15 Dəqiqə (15min) | `iis-logs (Live)` | 1.60k (1,600) | 546.78 KB | `~342 B` | Canlı skript işə salındıqda aktiv yüksəliş (~1.78 EPS ümumi orta; aktiv pəncərədə ~4.5–5.5 EPS) |

- Ümumi Toplanmış Telemetriya (12hr İntervalı): 12 saatlıq monitorinq müddətində yalnız `iis-logs` HTTP mənbəyi üzərindən cəmi 49.13k (49,130) hadisə və 16.26 MB məlumat itkisiz (`Live` statusunda) emal mərhələsinə ötürülmüşdür.

- Qısamüddətli Canlı Axın (15min İntervalı): Canlı hücum simulyasiyası aktiv edildikdə `iis-logs` mənbəyi üzərindən ümumilikdə 1.60k (1,600) hadisə və 546.78 KB xam məlumat daxil olmuş, Avg Thruput (Events Per Second) və Bytes Per Second qrafiklərində anlıq trafik artımı qeydə alınmışdır.

- Hadisə Başına Orta Ölçü: Daxil olan xam JSON paketlərində bir hadisənin orta ölçüsü ~340 Bayt səviyyəsində ölçülmüşdür ki, bu da pipeline mərhələsindəki artıq sahələrin silinməsi və səs-küy filtrasiyasından əvvəlki giriş yükünü əks etdirir.

![Şəkil 7.1](images/sources-iis-logs-12hr.png)

*Şəkil 7.1: Cribl Stream Monitoring / Data -> Sources bölməsində 12hr intervalında iis-logs mənbəyinin 49.13k hadisə və 16.26 MB həcm göstəriciləri*

![Şəkil 7.2](images/sources-iis-logs-15min.png)

*Şəkil 7.2: Cribl Stream Monitoring / Data -> Sources bölməsində 15min intervalında canlı skript axını zamanı 1.60k hadisə, 546.78 KB həcm və EPS artım əyrisi*

### 2.2. Hadisə sayının azalması (Cribl Routes, IN → OUT)

| Route / pipeline | Pəncərə | IN | OUT | Hadisə azalması | Həcm IN → OUT | Həcm dəyişimi |
|---|---|---:|---:|---:|---|---:|
| `FW` / `palo_alto_traffic` | 12 saat | 75.75k (34.59 MB) | 22.40k | ~70.4% | — | — |
| `FW` / `palo_alto_traffic` | 15 dəq | 16.83k (7.68 MB) | 4.95k | ~70.6% | — | — |
| `route-windows-iis` / `pipe-iis-w3c` | 12 saat | 37.66k | 15.93k | 57.7% | 12.99 MB → 7.34 MB | −43.5% |
| `route-windows-iis` / `pipe-iis-w3c` | 15 dəq | 2.04k | 827 | 59.5% | 724.53 KB → 242.80 KB | −66.5% |
| `route-windows-sec` / `pipe-win-security` | 12 saat | 9.49k | 7.95k | 16.2% | 2.60 MB → 2.92 MB | +12.3% (MITRE sahələri) |
| `route-windows-sec` / `pipe-win-security` | 15 dəq | 554 | 334 | 39.7% | 155.61 KB → 95.73 KB | −38.5% |
| `linux-auth-route` / `linux-auth-parser` | ilkin test (Bash dəsti, 2 keçid) | 40.43k | 8.29k | ≈79.5% | 4.70 MB → — | — |
| `linux-auth-route` / `linux-auth-parser` | 1 gün, canlı axın | 24.18k | 14.09k | ≈41.7% | 3.22 MB → 0.00 B\*\* | — |
| `postfix-mail-route` / `postfix-mail-parser` | ilkin test (Bash dəsti, 2 keçid) | 50.84k | 17.03k | ≈66.5% | 6.78 MB → — | — |
| `postfix-mail-route` / `postfix-mail-parser` | 1 gün, canlı axın | 26.51k | 8.69k | ≈67.2% | 3.91 MB → 0.00 B\*\* | — |

\*\* `_raw` Eval-da silindiyi üçün route bayt sayğacı `0.00 B` göstərir; bu, trafikin sıfır olduğunu göstərmir. Linux üzrə 1 günlük faiz ilkin testlə birbaşa müqayisə olunmur: Python generatorunda təhlükəsizlik hadisələrinin payı daha yüksəkdir, 1003 isə route səviyyəsində `devnull`-a düşür. Ətraflı: [`modul-b/pipelines/linux-postfix.md`](../modul-b/pipelines/linux-postfix.md) (bölmə 6.3–6.4).

### 2.3. Bayt səviyyəsində dəyişiklik (Simple Preview)

| Pipeline | Nümunə | Sahə sayı | Bayt həcmi |
|---|---|---:|---:|
| `pipe-iis-w3c` | `iis-test` | +200.0% | −95.3% |
| `palo_alto_traffic` | `fw-test` | +533.3% | −75.9% |
| `postfix-mail-parser` | `mail_attacks_demo.log` | +200.0% | −16.8% |

Sahə sayı Parser / Regex Extract və Eval ilə yaranan yeni atributlar hesabına artır, bayt həcmi isə əsasən `_raw` və header sahələrinin silinməsi hesabına azalır.

### 2.4. Resurs istifadəsi və performans

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 9.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

#### 9. Cribl Stream Sistem Performansı, CPU və Resurs Səmərəliliyi Sübutları

Telemetriya emal qatının istehsalat (production) dayanıqlığını qiymətləndirmək məqsədilə `palo_alto_syslog`, `iis-logs` və `linux_syslog` mənbələrindən eyni vaxtda gələn loq axını üzərində JSON parsinq, Drop filtrasiyası, 3 Regex qaydalı DLP maskalanma, MITRE ATT&CK zənginləşdirməsi və Persistent Queue disk buferləməsi icra olunarkən Cribl Stream node-unun hesablama resursları (`Monitoring / Overview — 15min Live`) təhlil edilmişdir.

##### 9.1. Sistem Resursları və Canlı Performans Metrikaları Matrisi

15 dəqiqəlik canlı müşahidə intervalında (`16:45:00 – 16:58:00`) Cribl Stream infrastrukturunun aparat konfiqurasiyası və yük altındakı göstəriciləri aşağıdakı cədvəldə ümumiləşdirilmişdir:

| Performans Parametri | Qeydə Alınan Dəyər | Pik / Dinamika Göstəricisi | Texniki Qiymətləndirmə |
|---|---|---|---|
| Hesablama Topologiyası | `2 Processes \| 2 CPUs \| 7.59 GB RAM` | `Storage: 34.60 GB / 37.65 GB` | Yüngül bulud node konfiqurasiyası üzərində tam stabil işləmə. |
| CPU Load Average (1min) | `Maksimum 0.08 (0.00 – 0.08 aralığı)` | `2 vCPU üzrə cəmi ~4% resurs istifadəsi` | DLP Regex və JSON emalı zamanı CPU yüklənməsi (bottleneck) yoxdur. |
| Boş Operativ Yaddaş (Free Memory) | `6.47 GB sabit boş yaddaş` | `7.59 GB ümumi RAM-dan ~1.12 GB istifadə` | Yaddaş sızması (memory leak) və swap gecikməsi müşahidə edilmir. |
| Events In / Out Thruput | `In: 26.35 EPS (22.13k) \| Out: 23.47 EPS (19.71k)` | `16:51:00 pik sıçrayışı: 76.43 EPS` | PQ drain partlayışı zamanı belə axın itkisiz emal edilmişdir. |
| Bytes In / Out Thruput | `In: 12.42 KBPS (10.19 MB) \| Out: 13.02 KBPS (10.68 MB)` | `16:51:00 pik sıçrayışı: 42.29 KBPS` | Zənginləşdirilmiş təhlükəsizlik sahələri sabit zolaqla ötürülür. |

##### 9.2. Canlı Axın və Persistent Queue Boşalması Zamanı CPU və Yaddaş Sabitliyi

`Monitoring / Overview` panelində `16:51:00` zaman nöqtəsində Events In and Out və Bytes In and Out qrafiklərində `76.43 EPS / 42.29 KBPS` səviyyəsində sıçrayış (OpenSearch bərpasından sonra Persistent Queue növbəsinin boşalması) baş verməsinə baxmayaraq, CPU Load Average (1min) göstəricisi `0.08` həddini aşmamış, Free Memory əyrisi isə `6.47 GB` səviyyəsində tam üfüqi sabitlik nümayiş etdirmişdir:

![Şəkil 9.1](images/cribl-overview-performance.png)

*Şəkil 9.1: Cribl Stream Monitoring / Overview (15min Live): 2 Processes / 2 CPUs / 7.59 GB RAM konfiqurasiyasında Events In/Out (22.13k / 19.71k, pik 76.43 EPS), Bytes In/Out (10.19 MB / 10.68 MB), sabit 6.47 GB Free Memory və maksimal 0.08 CPU Load Average göstəriciləri*

### 2.5. Detection-un qorunması

| Mənbə | Səs-küy sorğusu | Hücum vektorları | Nəticə |
|---|---|---|---|
| Linux / Postfix | 0 hits | 2001–2007, 3101–3102: 268 · 157 · 166 · 246 hits | hamısı indeksdədir |
| Windows / IIS | 0 hits | 4001: 16,478 · 4002/4003 · 4625: 4,716 · 4688: 796 · 4720: 799 hits | hamısı indeksdədir |
| Palo Alto | 0 hits (EventID 1000) | 1001–1006: 4,848 · 15,204 · 9,194 · 6,068 · 3,900 hits | hamısı indeksdədir |

Realizə olunmuş bütün hücum vektorları emaldan sonra OpenSearch-də tapılır və 14 monitordan uyğun olanlar trigger olur. Linux/Postfix-in ilkin dizaynındakı Outbound Spam / Phishing Burst ssenarisi üçün monitor qurulmayıb. Sübutlar: [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md).

### 2.6. Raw və optimized müqayisəsi (metrics-definition 8.1 formatında)

| Metrika | Raw | Optimized | Dəyişiklik |
|---|---|---|---|
| Hadisə sayı (12 saat, route-lar) | PA 75.75k · IIS 37.66k · WinSec 9.49k | PA 22.40k · IIS 15.93k · WinSec 7.95k | −70.4% · −57.7% · −16.2% |
| Hadisə sayı (1 gün, route-lar) | Linux 24.18k · Postfix 26.51k | Linux 14.09k · Postfix 8.69k | −41.7% · −67.2% |
| Həcm (12 saat) | IIS 12.99 MB · WinSec 2.60 MB | IIS 7.34 MB · WinSec 2.92 MB | −43.5% · +12.3% |
| Bayt (Simple Preview nümunələri) | — | — | IIS −95.3% · PA −75.9% · Postfix −16.8% |
| EPS (Cribl Overview, 15 dəq) | In 26.35 | Out 23.47 | — |
| Throughput (Cribl Overview, 15 dəq) | In 12.42 KBPS | Out 13.02 KBPS | — |
| Average / P95 latency | ölçülməyib | ölçülməyib | — |
| CPU | — | load average ≤ 0.08 (2 vCPU-da ~4%) | — |
| RAM | — | 6.47 GB boş / 7.59 GB | — |
| Disk I/O | ölçülməyib | ölçülməyib | — |
| Data Loss Rate | — | PQ testində itki müşahidə olunmayıb | — |
| Detection Coverage | — | realizə olunmuş bütün vektorlar indeksdədir, səs-küy 0 | itki yoxdur |
