# Test Cases — test ssenariləri və nəticələr

> **Modul:** Module D — Log Delivery, Reliability & Benchmarking · **Sənəd:** Test Cases
> Test ssenariləri [README.md](README.md)-nin 8-ci bölməsindəki TC-01…TC-08 siyahısına əsaslanır. Nəticələr SOC Detection Lab-da 26.11.2026 tarixində toplanmış sübutlardandır.

Status: ✅ keçdi · ⚠️ qismən · ⬜ icra olunmayıb

| Test ID | Test adı | Status | Qısa nəticə |
|---|---|---|---|
| TC-01 | Successful Log Delivery | ✅ | 5 pipeline-ın hadisələri `soc-logs`-dadır, 0 Err |
| TC-02 | Network Failure | ⚠️ | SIEM kəsintisi test olunub (PQ); mənbə tərəfində şəbəkə kəsintisi ayrıca test olunmayıb |
| TC-03 | Retry Validation | ⚠️ | Cribl PQ yığılmış növbəni avtomatik göndərir; generator səviyyəsində retry ölçülməyib |
| TC-04 | Data Integrity | ⚠️ | Sahələr, maskalama və detection Simple Preview və DQL ilə təsdiqlənib; hash yoxlaması aparılmayıb |
| TC-05 | Duplicate Detection | ⬜ | İcra olunmayıb |
| TC-06 | High Load Testing | ⚠️ | PQ boşalması zamanı pik 76.43 EPS itkisiz emal olunub; ayrıca stress test yoxdur |
| TC-07 | Resource Monitoring | ✅ | CPU load ≤ 0.08, 6.47 GB boş RAM, EPS / KBPS ölçülüb |
| TC-08 | Recovery Validation | ✅ | OpenSearch bərpasından sonra növbə 0-a boşalıb, Out 12.13k / 9.35 MB |

## TC-01 — Successful Log Delivery

- **Məqsəd:** logların SIEM-ə çatdırılmasını yoxlamaq.
- **Prosedur:** generatorlar işə salınır (`log_streamer.py`, `stream_windows_live.py`, `generate_fw_logs.py`) → Cribl Monitoring-də Sources / Routes / Pipelines izlənilir → OpenSearch Discover-də `cribl_pipe` üzrə DQL icra olunur.
- **Gözlənilən:** loglar uğurla qəbul edilir.
- **Faktiki:** `cribl_pipe: "palo_alto_traffic"` — 37,755 hits (3 saat); `asset_name: "IIS-Web-Server"` — 2,332 hits (15 dəq); Linux/Postfix ssenariləri — 268 · 157 · 166 · 246 hits (15 dəq). Bütün pipeline-lar 0 Err.
- **Sübut:** [`modul-c/opensearch-evidence.md`](../modul-c/opensearch-evidence.md)
- **Status:** ✅

## TC-02 — Network Failure

- **Məqsəd:** şəbəkə kəsintisinin təsirini yoxlamaq.
- **Prosedur:** SIEM tərəfində kəsinti `sudo systemctl stop opensearch` ilə yaradılıb.
- **Gözlənilən:** sistem nasazlığı qeydə alır.
- **Faktiki:** Cribl `opensearch` Destination-ı `! Live` (backpressure) vəziyyətinə keçib, hadisələr Persistent Queue-da diskdə toplanıb (In 2.15k / 1.66 MB). Mənbə ilə Cribl arasında şəbəkə kəsintisi ayrıca test olunmayıb. İnkişaf mərhələsində rsyslog-un bloklanmış 10075 portuna yönləndirilməsi `Connection timed out` xətası verib və konfiqurasiya düzəldilib.
- **Sübut:** [reliability-test-plan.md](reliability-test-plan.md)
- **Status:** ⚠️

## TC-03 — Retry Validation

- **Məqsəd:** yenidən ötürülmə mexanizmini yoxlamaq.
- **Gözlənilən:** loglar yenidən göndərilir.
- **Faktiki:** OpenSearch bərpa olunandan sonra Cribl yığılmış növbəni avtomatik göndərib (Out 12.13k / 9.35 MB, Committed 4.07k / 3.14 MB). `log_streamer.py` və `generate_fw_logs.py` bağlantı xətasında 3 san sonra yenidən qoşulur, lakin bu davranış ölçülməyib. `stream_windows_live.py`-də yenidən göndərmə yoxdur.
- **Status:** ⚠️

## TC-04 — Data Integrity

- **Məqsəd:** mənbə və təyinat məlumatlarının uyğunluğunu yoxlamaq.
- **Faktiki:** Simple Preview-da detection üçün lazım olan sahələrin (`source_ip`, `user`, `event_id` / `EventID`, `status_code`, `url_path` …) saxlanıldığı, `_raw` və aralıq sahələrin silindiyi, həssas dəyərlərin maskalandığı göstərilib. OpenSearch-də hər hücum vektoru tapılır. Mənbə və təyinat arasında hash müqayisəsi aparılmayıb.
- **Qeyd:** [Modul B-dəki məlum qeydlər](../modul-b/README.md#məlum-qeydlər-və-tövsiyələr) (PA Mask `${1}`, IIS `token`) bütövlük baxımından yoxlanılmalıdır.
- **Status:** ⚠️

## TC-05 — Duplicate Detection

- **Məqsəd:** təkrar logları müəyyən etmək.
- **Faktiki:** icra olunmayıb. Linux pipeline-ında aradan qaldırılan "dublikat sahələr" problemi (`user`, `source_ip` massiv kimi) hadisə dublikatı deyil.
- **Status:** ⬜

## TC-06 — High Load Testing

- **Məqsəd:** yüksək yük altında performansı yoxlamaq.
- **Faktiki:** PA generatoru 20 EPS ilə, iki digər axınla paralel işləyib. OpenSearch bərpasından sonra PQ boşalanda pik 76.43 EPS / 42.29 KBPS olub, CPU load 0.08-i keçməyib və itki olmayıb. Yükü mərhələli artıran ayrıca stress test aparılmayıb.
- **Sübut:** [benchmark-template.md](benchmark-template.md) (2.4)
- **Status:** ⚠️

## TC-07 — Resource Monitoring

- **Məqsəd:** CPU və RAM istifadəsini ölçmək.
- **Faktiki:** Cribl Monitoring → Overview (15 dəq): 2 Processes / 2 CPU / 7.59 GB RAM; CPU load average maksimum 0.08 (~4%); 6.47 GB boş yaddaş; Events In / Out 26.35 / 23.47 EPS; Bytes In / Out 12.42 / 13.02 KBPS.
- **Sübut:** [benchmark-template.md](benchmark-template.md) (2.4)
- **Status:** ✅

## TC-08 — Recovery Validation

- **Məqsəd:** nasazlıqdan sonra bərpanı yoxlamaq.
- **Faktiki:** `sudo systemctl start opensearch`-dən sonra Destination `✓ Live`-a qayıdıb, Queue Size 0-a enib, yığılmış hadisələr indeksə yazılıb (Out 12.13k / 9.35 MB). Bərpa müddəti saniyə dəqiqliyi ilə ölçülməyib.
- **Sübut:** [reliability-test-plan.md](reliability-test-plan.md)
- **Status:** ✅
