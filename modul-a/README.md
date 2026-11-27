# Modul A — Log Generatorları

**Məsul:** Həsənəli | **İnteqrasiya:** Modul B — Nilufər

Modul iki hissədən ibarətdir:

| Hissə | Fayllar | Təyinat |
| --- | --- | --- |
| 1. Test dataset generatoru | `generate_logs.py`, `small/`, `Large_Logs.rar`, `expected_results.md`, `baseline.md` | Cribl qaydalarının ilkin yoxlanması üçün seed-li, təkrarlana bilən JSONL dataset (`linux_auth`, `web_access`, `firewall`) — bu sənədin əsas hissəsi |
| 2. Canlı axın generatorları | [`live-generators/`](live-generators/) | SOC Detection Lab-da Cribl → OpenSearch → Alerting zəncirini canlı sınamaq üçün fasiləsiz hücum + səs-küy axını (Linux/Postfix, Windows/IIS, Palo Alto NGFW) — sənədin sonunda |

`generate_logs.py` Linux authentication, web access və firewall mənbələri üçün **sintetik** raw loglar yaradır. Loglar Cribl Stream-də qəbul, emal, detection və maskalama testləri üçün nəzərdə tutulub.

## Quraşdırma

Yalnız **Python 3.8+** lazımdır. Əlavə paket quraşdırılmır.

```bash
python3 --version
```

## İşə salma

```bash
# 1) Hər iki dataset (small + large) + expected_results.md + baseline.md
python3 generate_logs.py --out .

# 2) Yalnız kiçik test dataset (Modul B-yə ilk təhvil: 20–50 event/mənbə + bütün ssenarilər)
python3 generate_logs.py --profile small --out .

# 3) Böyük dataset-in həcmini dəyişmək
python3 generate_logs.py --profile large --linux-events 100000 --web-events 200000 --firewall-events 200000 --out .

# 4) Mövcud (köhnə) böyük dataset-ə yalnız yeni ssenari event-lərini əlavə etmək
python3 generate_logs.py --append-to /yol/köhnə_dataset

# 5) Format və detection yoxlaması
python3 generate_logs.py --verify small
python3 generate_logs.py --verify large

# 6) İstənilən qovluq üçün baseline cədvəli (event sayı, ölçü, EPS, GB/day)
python3 generate_logs.py --measure large
```

Parametrlər: `--seed` (default 42; eyni seed = eyni dataset), `--scenario-time` (default `2026-11-07T10:00:00Z`).

## Nəticə strukturu

```
.
├── generate_logs.py
├── README.md
├── expected_results.md     # ssenari, source_ip, gözlənilən detection
├── baseline.md             # event sayı, ölçü, ölçmə müddəti, EPS, GB/day
├── small/                  # Modul B üçün ilk test dataset (~93 event)
│   ├── linux_auth.jsonl
│   ├── web_access.jsonl
│   └── firewall.jsonl
├── large/                  # böyük dataset (default ~130 000 event); repoda yoxdur — Large_Logs.rar-dan açılır və ya generatorla yaradılır
│   ├── linux_auth.jsonl
│   ├── web_access.jsonl
│   └── firewall.jsonl
├── Large_Logs.rar          # large/ dataset-in arxivi (açılmış ~36 MB)
└── live-generators/        # SOC Detection Lab canlı axın generatorları
    ├── linux-postfix/      # log_generator.py + log_streamer.py → Cribl TCP 9514
    ├── windows-iis/        # stream_windows_live.py → Cribl HTTP 10088
    └── palo-alto/          # generate_fw_logs.py → Cribl TCP 6514
```

## Format

- JSON Lines: hər sətir = 1 müstəqil JSON obyekt (array yoxdur).
- `timestamp`: ISO 8601 UTC, məs. `2026-11-07T10:00:00Z`.
- `source_type` dəqiq olaraq `linux_auth`, `web_access` və ya `firewall`; bütün IP sahələri `source_ip` adlanır.
- Məcburi field-lər hər event-də var; dəyər yoxdursa `null` (məs. web `url_query`).
- Raw loglarda maskalanmamış sintetik dəyərlər: `password_sample = "Secret123!"`, `url_query = "token=xyz123secret"`.

## Ssenarilər

Hər ssenari ayrıca `source_ip` (192.0.2.0/24) ilə hər iki dataset-də eyni vaxtlarda yerləşir. Detalları `expected_results.md`-dədir:

| Ssenari | source_ip |
| --- | --- |
| SSH Brute-Force | 192.0.2.10 |
| Suspicious Admin Login | 192.0.2.11 |
| Password Spraying — positive | 192.0.2.12 |
| Password Spraying — negative 1 (3 username) | 192.0.2.13 |
| Password Spraying — negative 2 (eyni username x5 → Brute-Force) | 192.0.2.14 |
| Repeated Failed Login (POST /login 401 x6) | 192.0.2.20 |
| Port Scanning | 192.0.2.30 |

Əlavə negative-lər: 192.0.2.21, .22 (web), 192.0.2.31, .32 (firewall).

Fon (noise) trafiki `198.51.100.0/24` və `203.0.113.0/24` aralığından gəlir və qaydalar üzrə heç bir alert yaratmır (generator özü `--verify` ilə bunu yoxlayır).

## Mövcud dataset ilə iş (tapşırıq bölmə 5)

Əvvəlki böyük dataset-lər dəyişdirilmir. `--append-to` yalnız ssenari event-lərini fayl sonuna əlavə edir; təkrar işə salma dublikat yaratmır. Əlavə edilmiş dataset üçün `--verify` yumşaq rejimdə işləyir: gözlənilən IP-lər aşkarlanmalı, negative IP-lər aşkarlanmamalıdır; köhnə datasetdəki digər IP-lər yalnız məlumat kimi göstərilir.

## Modul B ilə inteqrasiya ardıcıllığı

1. `small/` fayllarını Nilufər-ə təqdim et (20–50 event/mənbə + bütün positive/negative ssenarilər).
2. Nilufər faylları Cribl Stream-ə daxil edib parsing və field-ləri yoxlayır.
3. Qəbul və emal qaydaları işlədikdən sonra `large/` təqdim olunur.
4. Raw və processed loglar müqayisə olunur: detection itkisi və maskalama nəticələri yoxlanılır.

## Təhlükəsizlik qeydi

Dataset yalnız sintetik/lab məlumatlarından ibarətdir (RFC 5737 sənəd IP aralıqları). Real parol, token və ya real IP istifadə olunmur.

## Canlı axın generatorları (SOC Detection Lab)

`generate_logs.py` sabit test dataset-i yaradır. Yekun laboratoriyada (AWS + Palo Alto + Cribl + OpenSearch) isə hücum ssenariləri real infrastrukturun topologiyasına uyğunlaşdırılmış Python generatorları ilə **canlı axın** şəklində verilib:

| Generator | Mənbə | Cribl qəbul nöqtəsi | Müəllif |
| --- | --- | --- | --- |
| [`live-generators/linux-postfix/`](live-generators/linux-postfix/) | Linux Auth + Postfix Mail (syslog) | `linux_syslog` TCP 9514 | Aysel |
| [`live-generators/windows-iis/`](live-generators/windows-iis/) | IIS W3C + Windows Security (JSON) | `iis-logs` HTTP 10088 | Nilufər |
| [`live-generators/palo-alto/`](live-generators/palo-alto/) | Palo Alto NGFW TRAFFIC / THREAT (JSON) | `palo_alto_syslog` TCP 6514 | Həsənəli |

Ümumi icmal, event ID diapazonları və işə salma qaydası: [`live-generators/README.md`](live-generators/README.md). Canlı axının həcm göstəriciləri (baseline, EPS): [`../modul-d/benchmark-template.md`](../modul-d/benchmark-template.md).
