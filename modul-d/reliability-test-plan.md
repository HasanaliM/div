# Reliability Test Plan — etibarlılıq və nasazlıqlara davamlılıq

> **Modul:** Module D — Log Delivery, Reliability & Benchmarking · **Sənəd:** Reliability Test Plan
> Test ssenariləri [README.md](README.md)-nin 5.1-ci bölməsindəki cədvələ əsaslanır. İcra olunmuş testin mənbəyi Palo Alto NGFW hesabatının 8-ci bölməsidir.

## 1. Məqsəd

Log çatdırılma zəncirinin (mənbə → Cribl → OpenSearch) nasazlıqlar zamanı hadisələri itirmədiyini, nasazlıq aradan qalxdıqdan sonra normal işə qayıtdığını və bu müddətdə Cribl node-unun stabil qaldığını yoxlamaq.

## 2. Test mühiti

| Komponent | Parametr |
|---|---|
| Cribl Stream node | VM1-Cribl-Stream (`184.73.247.58`), 2 Processes, 2 CPU, 7.59 GB RAM, Storage 34.60 / 37.65 GB |
| SIEM | VM2-OpenSearch (`54.166.29.238`), `soc-logs` |
| Destination | `elastic:opensearch`, Backpressure Behavior: Persistent Queue |
| Yük | `generate_fw_logs.py` canlı rejimdə; `palo_alto_syslog`, `iis-logs`, `linux_syslog` mənbələri paralel işləyir |
| Monitorinq | Cribl Monitoring → System → Queues (Destinations), Monitoring → Overview |

## 3. Test planı və status

Status: ✅ icra olunub · ⚠️ qismən · ⬜ icra olunmayıb

| ID | Test (README 5.1) | Metod | Status | Nəticə |
|---|---|---|---|---|
| R-01 | Destination Unavailability | Generator işləyərkən `sudo systemctl stop opensearch` | ✅ | Destination `! Live` (backpressure) vəziyyətinə keçir, gələn hadisələr (In 2.15k / 1.66 MB) Persistent Queue-da diskdə buferlənir |
| R-02 | Recovery Testing | `sudo systemctl start opensearch` | ✅ | Destination `✓ Live`-a qayıdır, Queue Size 0-a enir (drain), Out 12.13k / 9.35 MB |
| R-03 | Data Loss Prevention | Persistent Queue + növbənin boşalmasının müşahidəsi | ✅ | Hesabata görə itki müşahidə olunmayıb. Göndərilən və indeksə yazılan hadisələrin sayca müqayisəsi (Data Loss Rate) hesabatda göstərilməyib |
| R-04 | Retry Mechanism | Cribl PQ-nin avtomatik yenidən göndərməsi; generatorların yenidən qoşulması | ⚠️ | Cribl tərəfi R-02 ilə təsdiqlənib. `log_streamer.py` və `generate_fw_logs.py` bağlantı kəsiləndə 3 san sonra yenidən qoşulur (kodda), ayrıca ölçülməyib. `stream_windows_live.py`-də yenidən göndərmə yoxdur, batch yalnız lokal faylda qalır |
| R-05 | Network Interruption (mənbə tərəfi) | — | ⬜ | Ayrıca test edilməyib. rsyslog-da disk queue konfiqurasiya edilib (bax bölmə 5) |
| R-06 | Duplicate Detection | — | ⬜ | Dublikat hadisə nisbəti ölçülməyib |

## 4. İcra olunmuş test: OpenSearch kəsintisi və Persistent Queue

> **Mənbə:** «SIEM / SOC Şəbəkə Təhlükəsizliyi Modulu — Palo Alto NGFW» texniki hesabatı (v8, 26.11.2026), müəllif: **Həsənəli**, bölmə 8.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 8. SIEM Kəsintisinə Davamlılıq və Cribl Persistent Queue (Zero Data Loss Failover) Sübutları

Real SOC mühitlərində mərkəzi SIEM indeksatorunun (OpenSearch) planlı texniki xidmət və ya qəfil servis dayanması zamanı perimetr firewall-dan (`PA-VM-PROD01`) gələn kritik təhlükəsizlik hadisələrinin itirilməməsi üçün Cribl Stream `opensearch` çıxışında (Destination) Backpressure Behavior: Persistent Queue (PQ) mexanizmi aktivləşdirilmişdir. Davamlılığı sınaqdan keçirmək məqsədilə `generate_fw_logs.py` generatoru canlı rejimdə loq ötürməyə davam edərkən OpenSearch servisi məqsədli şəkildə dayandırılmış (`sudo systemctl stop opensearch`), növbənin diskdə yığılması müşahidə edilmiş və daha sonra servis yenidən işə salınaraq (`sudo systemctl start opensearch`) toplanmış bütün loqların itkisiz indeksə boşaldılması (drain) təsdiqlənmişdir.

#### 8.1. OpenSearch Kəsintisi və Bərpası Üzrə Persistent Queue (PQ) Metrikaları Matrisi

Cribl Stream `Monitoring / System → Queues (Destinations)` panelində `5min Live` müşahidə intervalı üzrə qeydə alınan kəmiyyət göstəriciləri aşağıdakı cədvəldə müqayisə edilmişdir:

| Sınaq Mərhələsi | Destination Status | Queue Size Qrafiki | Events In / Out / Committed | Bytes In / Out / Committed | Texniki Nəticə |
|---|---|---|---|---|---|
| Mərhələ 1: SIEM Kəsintisi (OpenSearch Stopped) | `! Live (Backpressure / Alert)` | Yuxarı qalxan xətt (Diskdə yığılma) | `In: 2.15k \| Out: 3.06k \| Comm: 1.11k (Out aşağı enir)` | `In: 1.66 MB \| Out: 2.36 MB \| Comm: 876.00 KB` | Gələn loqlar atılmır, Persistent Queue daxilində buferlənir. |
| Mərhələ 2: SIEM Bərpası (OpenSearch Started) | `✓ Live (Sağlam / Aktiv)` | 0-a enən xətt (Tam boşalma / Drain) | `In: 2.57k \| Out: 12.13k \| Comm: 4.07k (Out sıçrayışı)` | `In: 1.99 MB \| Out: 9.35 MB \| Comm: 3.14 MB` | Yığılmış bütün növbə avtomatik OpenSearch-ə ötürülür (0 itki). |

#### 8.2. Mərhələ 1 — OpenSearch Kəsintisi Zamanı Hadisələrin Persistent Queue-da Toplanması

OpenSearch servisi dayandırıldıqda (`systemctl stop opensearch`) Cribl Stream `opensearch` çıxışı hədəf node-un əlçatmaz olduğunu aşkarlayaraq statusu qırmızı xəbərdarlıq (! Live) vəziyyətinə keçirmiş və Backpressure rejimini aktivləşdirmişdir. `Monitoring / System → Queues (Destinations)` panelində `Events Out` (yaşıl xətt) kəskin aşağı endiyi halda `Events In` (`2.15k` / `1.66 MB`) stabil axmağa davam etmiş və Queue Size qrafiki fasiləsiz yüksələrək bütün NGFW hücum loqlarını təhlükəsiz şəkildə disk növbəsində saxlamışdır:

![Şəkil 8.1](images/pq-opensearch-stopped.png)

*Şəkil 8.1: Cribl Stream Monitoring / System → Queues (Destinations — 5min Live): OpenSearch kəsintisi zamanı opensearch çıxışında Backpressure (! Live) yaranması, Events Out axınının enməsi və Queue Size qrafikinin artaraq hadisələri diskdə toplaması*

#### 8.3. Mərhələ 2 — OpenSearch Servisinin Bərpası və Növbənin Tam Boşalması (Queue Drain)

OpenSearch servisi yenidən işə salındıqdan (`systemctl start opensearch`) dərhal sonra `opensearch` çıxışı avtomatik olaraq yaşıl təsdiq (✓ Live) statusuna qayıtmışdır. Queue Size qrafiki kəskin enişlə 0 səviyyəsinə düşmüş (tam drain), paralel olaraq `Events Out` göstəricisi 12.13k hadisəyə (9.35 MB), `Events Committed` isə 4.07k hadisəyə (3.14 MB) yüksələrək kəsinti müddətində diskdə saxlanılmış bütün NGFW hadisələrinin sıfır məlumat itkisi ilə OpenSearch indeksinə yazıldığını təsdiqləmişdir:

![Şəkil 8.2](images/pq-opensearch-started-drain.png)

*Şəkil 8.2: Cribl Stream Monitoring / System → Queues (Destinations — 5min Live): OpenSearch bərpa edildikdən sonra statusun ✓ Live olması, Queue Size növbəsinin 0-a boşalması (drain) və Events Out (12.13k / 9.35 MB) axını ilə bütün yığılmış loqların indeksə ötürülməsi*

## 5. Mənbə tərəfində davamlılıq mexanizmləri

| Mexanizm | Harada | Davranış |
|---|---|---|
| rsyslog disk queue | Ubuntu (`ubuntu-mail-prod01`) | Cribl əlçatmaz olduqda hadisələr diskdə növbəyə yığılır, bağlantı bərpa olunanda göndərilir (Linux/Postfix hesabatı, 2.3) |
| Konfiqurasiya düzəlişi | Ubuntu rsyslog | Firewall-un blokladığı 10075 portuna yönləndirən köhnə konfiqurasiya silindikdən sonra `Connection timed out` xətası aradan qalxıb, `FINAL_ZERO_TRUST_OK` test mesajı Cribl-də qəbul olunub |
| Yenidən qoşulma | `log_streamer.py`, `generate_fw_logs.py` | `OSError` / istisna zamanı 3 san gözləyib TCP bağlantısını yenidən qurur |
| Lokal nüsxə | `stream_windows_live.py` | Hər batch göndərilməzdən əvvəl `synthetic_iis_u_ex.log` / `synthetic_winsec.json` fayllarına yazılır; göndərmə xətası yalnız konsola yazılır |

## 6. Açıq qalan məsələlər

- Çatdırılma gecikməsi (Average / P95 / P99 latency) ölçülməyib; bunun üçün mənbə və OpenSearch saatları NTP ilə sinxronlaşdırılmalı və `@timestamp` ilə qəbul vaxtı müqayisə edilməlidir ([metrics-definition.md](metrics-definition.md), 3.3–3.5).
- Recovery Time / MTTR dəqiq ölçülməyib; testdə yalnız 5 dəqiqəlik Queues paneli müşahidə olunub.
- Mənbə tərəfində şəbəkə kəsintisi (R-05) və dublikat hadisələr (R-06) ayrıca test edilməlidir.
- Uzun kəsinti zamanı Persistent Queue-nun disk tutumu (Buffer Utilization) qiymətləndirilməyib.
