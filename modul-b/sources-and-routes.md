# Cribl Stream — Sources və Data Routes

Bu sənəd üç hesabatın Cribl qəbul nöqtələri (Sources) və marşrutlaşdırma (Data Routes) bölmələrini birləşdirir. Hər hissənin əvvəlində mənbə hesabat göstərilib.

## Hissə A — Linux Auth və Postfix: `linux_syslog` (TCP 9514)

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, bölmə 4.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 4. Cribl Stream — Log Collection və Data Routing

#### 4.1. Syslog Source: linux_syslog

| Parametr | Dəyər |
|---|---|
| Source tipi / yol | Data → Sources → Syslog |
| Input ID | `linux_syslog` |
| `__inputId` dəyəri | `syslog:linux_syslog:tcp` (TCP ilə qəbul olunan hadisələr üçün; protokol sonluğu Source tərəfindən əlavə olunur) |
| Bind Address | `0.0.0.0` |
| TCP / UDP port | 9514 / 9514 |
| Status | Enabled |
| Eyni siyahıdakı digər Source-lar | `in_syslog` (9514, deaktiv), `palo_alto_syslog` (6514, komanda yoldaşının Palo Alto inteqrasiyası) |

`0.0.0.0` dinləyicinin Cribl hostunun bütün şəbəkə interfeyslərinə bağlandığını göstərir; xaricdən girişi Cribl EC2 instance-ının Security Group-undakı TCP 9514 Inbound qaydası məhdudlaşdırır. Eyni portda konfiqurasiya edilmiş `in_syslog` deaktiv olduğundan port konflikti yaranmır.

![Şəkil 02](images/linux/syslog-source-linux_syslog.png)

*Şəkil 02. Cribl Stream — Syslog Source konfiqurasiyası*

Linux Auth və Postfix Mail hadisələri eyni host-dan və eyni Source üzərindən daxil olur. Ayrı TCP dinləyiciləri yaradılmayıb: hadisələr Data Routes səviyyəsində məzmun əsasında iki məntiqi axına ayrılır və hər biri öz Pipeline-ına yönləndirilir.

#### 4.2. Data Routes

Routing → Data Routes cədvəlində iki xüsusi marşrut 1-ci və 2-ci sırada, `default` marşrutundan yuxarıda yerləşdirilib. Hər ikisində Final = ON-dur: uyğun gələn hadisə öz Pipeline-ında emal olunur və sonrakı marşrutlara (komandanın FW və Windows marşrutları, default) ötürülmür.

| Sıra | Route | Pipeline | Destination | Final | Enable expression |
|---|---|---|---|---|---|
| 1 | linux-auth-route | linux-auth-parser | `elastic:opensearch` | ON | Off |
| 2 | postfix-mail-route | postfix-mail-parser | `elastic:opensearch` | ON | Off |
| 6 | default | — | Default Destination: `devnull` | — | — |

**JavaScript Filter — linux-auth-route**

```js
__inputId.startsWith('syslog:linux_syslog:') && (_raw.includes('sshd') || _raw.includes('sudo') || _raw.includes('useradd') || _raw.includes('usermod') || _raw.includes('CRON'))
```

**JavaScript Filter — postfix-mail-route**

```js
__inputId.startsWith('syslog:linux_syslog:') && _raw.includes('postfix/')
```

Linux filtrinə `CRON` şərti daxil edilib: CRON hadisələri (1001–1002) linux-auth-parser-ə daxil olur və orada Drop ilə kəsilir. Filtrdə `systemd-logind` şərti yoxdur, buna görə 1003 hadisələri heç bir xüsusi marşruta uyğun gəlmir, `default` marşrutuna düşür və Default Destination `devnull` vasitəsilə hələ marşrutlaşdırma mərhələsində atılır. linux-auth-parser Drop-undakı `_raw.includes('systemd-logind')` şərti qoruyucu yoxlama kimi saxlanılıb. Postfix filtri `postfix/` prefiksinə əsaslanır ki, mətnin başqa yerində “postfix” sözü keçən Linux hadisələri mail Pipeline-ına düşməsin.

![Şəkil 03](images/linux/route-linux-auth-route.png)

*Şəkil 03. Cribl Stream — Route konfiqurasiyası (linux-auth-route)*

![Şəkil 04](images/linux/route-postfix-mail-route.png)

*Şəkil 04. Cribl Stream — Route konfiqurasiyası (postfix-mail-route)*

#### 4.3. Route filter-lərinin inkişafı və startsWith()

| Mərhələ | Filter | Nəticə |
|---|---|---|
| İlkin | `_raw.includes('sshd') \|\| _raw.includes('sudo')` <br> `_raw.includes('postfix')` | Yalnız mətn əsaslı seçim; filtr bütün Source-lardan gələn hadisələrə tətbiq olunurdu. |
| Source ilə məhdudlaşdırma | `__inputId == 'syslog:linux_syslog' && (_raw...` | Hər iki marşrutun Events (In) göstəricisi 0.000% idi: faktiki `__inputId` dəyəri protokol sonluğu ilə (`syslog:linux_syslog:tcp`) gəldiyindən dəqiq bərabərlik şərti ödənmirdi. |
| Yekun | `__inputId.startsWith('syslog:linux_syslog:')` + məzmun şərtləri | Prefiks yoxlaması həm `:tcp`, həm `:udp` sonluğunu əhatə edir; hadisələr yalnız linux_syslog Source-dan seçilir. |

## Hissə B — Windows Security və IIS: `iis-logs` (HTTP 10088)

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 6 və 8.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 6. Loqların Cribl Stream Platformasına HTTP Qəbul Nöqtəsi (iis-logs) Vasitəsilə Ötürülməsi

Hazırlanmış modulda Windows Server və IIS Web Server mənbələrindən gələn bütün telemetriya məlumatlarının mərkəzləşdirilmiş şəkildə qəbul edilməsi üçün VM1-Cribl-Stream (184.73.247.58) serveri üzərində yalnız HTTP qəbul kanalı (Data -> Sources / HTTP) konfiqurasiya edilmişdir:

- Xüsusi HTTP Qəbul Nöqtəsi (iis-logs — Port 10088): Standart `10080` HTTP portu deaktiv saxlanılmış, əvəzində `iis-logs` adlı xüsusi HTTP Source yaradılaraq `0.0.0.0:10088` ünvanında aktiv (`Enabled / Live`, `TLS: Disabled`) vəziyyətə gətirilmişdir.

- Vahid HTTP Girişindən Məlumatların Qəbulu: Həm IIS Web Server-in W3C formatlı loqları (`sourcetype: iis_w3c`), həm də `stream_windows_live.py` skripti vasitəsilə generasiya olunan sintetik veb və Windows Security (`sourcetype: win_security`) hadisələri HTTP POST sorğusu ilə birbaşa `http://184.73.247.58:10088` ünvanına göndərilir.

- Routes Mexanizmi ilə Pipeline Bölgüsü: `iis-logs` HTTP qəbul nöqtəsindən daxil olan bütün hadisələr emal edilmədən əvvəl Cribl Stream-in `Routes` bölməsinə ötürülür və burada `sourcetype` dəyərinə uyğun olaraq müvafiq emal pipeline-larına (`pipe-iis-w3c` və `pipe-win-security`) yönləndirilərək təmizlənmiş şəkildə OpenSearch `soc-logs` indeksinə yazılır.

![Şəkil 6.1](images/windows/http-source-iis-logs.png)

*Şəkil 6.1: Cribl Stream Data -> Sources / HTTP bölməsində iis-logs (0.0.0.0:10088, Live) qəbul nöqtəsinin konfiqurasiyası*

### 8. Data Routes (route-windows-iis və route-windows-sec) Üzrə Marşrutlaşdırma və Həcm Optimizasiyası

iis-logs (port 10088) HTTP qəbul nöqtəsinə daxil olan bütün telemetriya məlumatları Cribl Stream-in Data Routes mexanizmi vasitəsilə sourcetype atributuna əsasən iki müstəqil marşruta (route-windows-iis və route-windows-sec) yönləndirilmişdir:

| Zaman İntervalı | Marşrut Adı (Route) | Giriş (IN) | Çıxış (OUT) | Hadisə Azalması | Həcm (IN -> OUT) | Həcm Dəyişimi |
|---|---|---|---|---|---|---|
| Son 12 Saat (12hr) | `route-windows-iis` | 37.66k | 15.93k | -57.7% | 12.99 MB -> 7.34 MB | -43.5% azalma |
| Son 12 Saat (12hr) | `route-windows-sec` | 9.49k | 7.95k | -16.2% | 2.60 MB -> 2.92 MB | +12.3% (MITRE əlavəsi) |
| Son 15 Dəqiqə (15min) | `route-windows-iis` | 2.04k | 827.00 | -59.5% | 724.53 KB -> 242.80 KB | -66.5% azalma |
| Son 15 Dəqiqə (15min) | `route-windows-sec` | 554.00 | 334.00 | -39.7% | 155.61 KB -> 95.73 KB | -38.5% azalma |

- route-windows-iis Marşrutu (pipe-iis-w3c): IIS Web Server W3C loqlarını (`sourcetype: iis_w3c`) qəbul edərək `pipe-iis-w3c` pipeline-ına ötürür. 12 saatlıq periodda daxil olan 37.66k hadisə filtrasiyadan sonra 15.93k-ya (-57.7%), həcm isə 12.99 MB-dan 7.34 MB-a (-43.5%) endirilmişdir. Yenilənmiş drop və sahə təmizləmə qaydaları tətbiq edildikdən sonrakı 15 dəqiqəlik canlı axında isə həcm 724.53 KB-dan 242.80 KB-a düşərək 66.5% optimizasiya təmin etmişdir.

- route-windows-sec Marşrutu (pipe-win-security): Windows Security (`sourcetype: win_security`) hadisələrini `pipe-win-security` pipeline-ına yönləndirir. 12 saatlıq ümumi axında 9.49k giriş hadisəsi 7.95k kritik təhlükəsizlik hadisəsinə (-16.2%) süzülmüş, əlavə edilən MITRE ATT&CK və SOC kontekst sahələri hesabına çıxış həcmi 2.92 MB təşkil etmişdir. Son 15 dəqiqəlik canlı sınaqda isə rutin servis girişlərinin atılması və artıq sahələrin silinməsi nəticəsində hadisə sayı 554-dən 334-ə (-39.7%), məlumat həcmi isə 155.61 KB-dan 95.73 KB-a (-38.5%) azaldılmışdır.

![Şəkil 8.1](images/windows/routes-windows-12hr.png)

*Şəkil 8.1: Cribl Stream Monitoring / Data -> Routes panelində 12hr intervalı üzrə route-windows-iis və route-windows-sec marşrutlarının IN / OUT göstəriciləri*

![Şəkil 8.2](images/windows/routes-windows-15min.png)

*Şəkil 8.2: Cribl Stream Monitoring / Data -> Routes panelində 15min canlı test intervalında hər iki marşrut üzrə trafik sıxılması və EPS qrafikləri*

## Hissə C — Palo Alto NGFW: `palo_alto_syslog` (TCP 6514)

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 3.1 və 4.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 3. Cribl Stream Syslog Qəbul Nöqtələri və Canlı Telemetriya Metrikaları

Palo Alto NGFW və Linux sistemlərindən gələn strukturlaşdırılmış loqların mərkəzləşdirilmiş şəkildə qəbul edilməsi üçün `VM1-Cribl-Stream (184.73.247.58)` üzərində xüsusi Syslog dinləyiciləri (`Sources`) konfiqurasiya edilmişdir.

#### 3.1. Syslog Qəbul Nöqtələrinin Konfiqurasiyası (Data → Sources / Syslog)

Standart `in_syslog` (`9514`) girişi deaktiv saxlanılmış, əvəzində mənbə izolyasiyasını təmin etmək üçün iki ayrı Live Syslog qəbul nöqtəsi yaradılmışdır:

- `palo_alto_syslog` (`0.0.0.0`, UDP/TCP Port `6514`, Status: Live): Yalnız Palo Alto NGFW (`PA-VM-PROD01`) cihazından və sintetik NGFW generatorundan gələn `TRAFFIC`, `THREAT` və `DLP` hadisələrini qəbul edir.

- `linux_syslog` (`0.0.0.0`, UDP/TCP Port `9514`, Status: Live): Ubuntu / Postfix Mail serverindən (`172.31.200.78`) gələn autentifikasiya və poçt sistem loqlarını qəbul edir.

![Şəkil 3.1](images/palo-alto/syslog-sources.png)

*Şəkil 3.1: Cribl Stream Data → Sources / Syslog bölməsində palo_alto_syslog (port 6514, Live) və linux_syslog (port 9514, Live) qəbul nöqtələrinin konfiqurasiyası*

### 4. Data Routes (FW) Üzrə Marşrutlaşdırma və Səs-Küy (Noise) Optimizasiyası

`palo_alto_syslog` girişindən daxil olan yüksək həcmli firewall trafiki birbaşa SIEM platformasına (OpenSearch) göndərilməzdən əvvəl Cribl Stream Data Routes bölməsində xüsusi `FW` marşrutuna yönləndirilir. Bu marşrut daxilində `EventID == 1000` olan rutin səs-küy hadisələri (`noise_cribl_loop`, adi `DNS` və `SSL` sorğuları) Drop funksiyası ilə kəsilir, yalnız təhlükəsizlik baxımından kritik hadisələr (`EventID 1001–1006`) saxlanılır və həssas məlumatlar maskalanır.

#### 4.1. FW Marşrutunun Giriş (IN) və Çıxış (OUT) Effektivlik Matrisi

Monitorinq metrikaları `FW` marşrutunun həm qısamüddətli canlı axında (`15min`), həm də uzunmüddətli dövrdə (`12hr`) 70%-dən artıq səs-küy azaldılması təmin etdiyini və SIEM indeks yaddaşına 53,350 lazımsız qeyd həcmində qənaət qazandırdığını göstərir:

| Monitorinq İntervalı | Marşrut | Daxil Olan (IN) | Çıxan (OUT) | Kəsilən Səs-Küy | Optimizasiya |
|---|---|---|---|---|---|
| 15 Dəqiqəlik (15min) | `FW` | 16.83k hadisə (7.68 MB) | 4.95k hadisə | 11.88k hadisə | ~70.6% Azalma |
| 15 Dəqiqəlik (15min) | `default` | 104.00 hadisə (15.05 KB) | 104.00 hadisə (15.85 KB) | 0 hadisə | Pass-through |
| 12 Saatlıq (12hr) | `FW` | 75.75k hadisə (34.59 MB) | 22.40k hadisə | 53.35k hadisə | ~70.4% Azalma |
| 12 Saatlıq (12hr) | `default` | 2.69k hadisə (429.40 KB) | 2.69k hadisə (456.09 KB) | 0 hadisə | Pass-through |

#### 4.2. FW Marşrutu Üzrə 15 Dəqiqəlik (15min) Canlı Filtrasiya Sübutu

15 dəqiqəlik canlı görünüşdə (`Monitoring / Data → Routes — 15min`) `FW` marşrutuna daxil olan 16.83k hadisə (7.68 MB) axınından 11.88k səs-küy paketi kəsilmiş və yalnız 4.95k OUT təhlükəsizlik hadisəsi OpenSearch istiqamətinə ötürülmüşdür (~70.6% filtrasiya):

![Şəkil 4.1](images/palo-alto/route-fw-15min.png)

*Şəkil 4.1: Cribl Stream Monitoring / Data → Routes (15min Live görünüşü) bölməsində FW marşrutunun 16.83k IN (7.68 MB) trafikini emal edərək 4.95k OUT səviyyəsinə endirməsi (~70.6% filtrasiya)*

#### 4.3. FW Marşrutu Üzrə 12 Saatlıq (12hr) Ümumi Səs-Küy Azaldılması

12 saatlıq ümumi dövrdə (`Monitoring / Data → Routes — 12hr`) `FW` marşrutu 75.75k IN (34.59 MB) həcmində xam trafiki qəbul edərək 53.35k rutin paketi təmizləmiş və 22.40k OUT yüksək siqnallı hücum/DLP hadisəsini SIEM-ə yönləndirmişdir:

![Şəkil 4.2](images/palo-alto/route-fw-12hr.png)

*Şəkil 4.2: Cribl Stream Monitoring / Data → Routes (12hr Live görünüşü) bölməsində FW marşrutu üzrə ümumi 75.75k IN (34.59 MB) hadisədən 53.35k səs-küy paketinin təmizlənərək 22.40k OUT kritik hadisənin ötürülməsi*

> Mənbələr üzrə 15 dəqiqəlik və 12 saatlıq giriş həcmi (bölmə 3.2–3.4) baseline göstəricisi kimi [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md)-dədir.
