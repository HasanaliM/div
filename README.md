# Log Optimization Before SIEM — SOC Detection Lab

AWS-də qurulmuş SOC laboratoriyası. Dörd mənbənin (Palo Alto NGFW, Ubuntu/Postfix, Windows Server, IIS Web Server) logları SIEM-ə çatmazdan əvvəl Cribl Stream-də təmizlənir, maskalanır, vahid sxemə salınır və MITRE ATT&CK ilə zənginləşdirilir. Sonra OpenSearch-də hücumlar aşkarlanır və alert-lər Telegram-a göndərilir.

**Mənbələr → Cribl Stream → OpenSearch (`soc-logs`) → Alerting → Telegram**

## Problem və həll

- **Problem:** xam loglar həcmcə böyükdür və əsasən rutin səs-küydən ibarətdir: CRON, HTTP 200/304, servis hesabı girişləri, Cribl-ə log ötürmə trafiki. Hər mənbənin öz sahə adları var, bəzilərində açıq parol, token və ya kart nömrəsi olur. Bunları birbaşa SIEM-ə yazmaq indeksi şişirdir, axtarışı yavaşladır və korrelyasiyanı çətinləşdirir.
- **Həll:** Cribl mənbə ilə SIEM arasında emal qatı kimi işləyir. Lazımsız event-ləri `Drop` ilə kəsir, lazımsız field-ləri silir, həssas dəyərləri `Mask` edir və sahələri vahid sxemə gətirir (`source_ip`, `user`, `severity`, `action`, `asset_name`, `mitre_*`). Nəticədə SIEM-ə yalnız analitik dəyəri olan və korrelyasiyaya hazır hadisələr çatır.

## Arxitektura

```text
                     AWS us-east-1 · VPC 172.31.0.0/16
  Hücumçu                ┌──────────────────────────────┐
  185.220.101.45 ──────► │ Palo Alto PA-VM-PROD01       │  Untrust 172.31.202.0/24 · Trust 172.31.200.0/24
                         │ Security Policy + NAT        │
                         └──────┬───────────────┬───────┘
                                │               │
            Ubuntu + Postfix (rsyslog)     Windows Server + IIS
            ubuntu-mail-prod01             WIN-WEB-PROD01.corp.local
            172.31.200.78                  172.31.37.103
                │ TCP 9514                      │ HTTP 10088
                ▼                               ▼
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │ Cribl Stream (VM1 · 184.73.247.58)                                           │ ◄── Python generatorları (canlı axın):
  │ Sources: linux_syslog TCP 9514 · iis-logs HTTP 10088 · palo_alto_syslog 6514 │     log_streamer.py → 9514
  │ Routes → Pipelines: Parser/Regex → Drop → Mask → Rename → Eval (MITRE)       │     stream_windows_live.py → 10088
  │ Persistent Queue (disk)                                                      │     generate_fw_logs.py → 6514
  └───────────────────────────────────────┬──────────────────────────────────────┘
                                          │ HTTPS Bulk API :9200
                                          ▼
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │ OpenSearch (VM2 · 54.166.29.238) · indeks soc-logs                           │
  │ Dashboards :5601 (Discover / DQL) · Alerting: 14 monitor                     │
  └───────────────────────────────────────┬──────────────────────────────────────┘
                                          │ Notifications (webhook) → Telegram Bot API
                                          ▼
                             Telegram «SOC Alerts» kanalı
```

Ətraflı: [`modul-c/infrastructure.md`](modul-c/infrastructure.md) (AWS, Palo Alto, Windows izolyasiyası) və [`modul-b/README.md`](modul-b/README.md) (Cribl).

## Modullar

| Modul | Mövzu | Əsas məzmun |
|---|---|---|
| [**Modul A**](modul-a/) | Log generatorları | `generate_logs.py`: ilkin JSONL test dataset-i (small / large), `expected_results.md`, `baseline.md`; [`live-generators/`](modul-a/live-generators/): Linux/Postfix, Windows/IIS və Palo Alto canlı axın generatorları |
| [**Modul B**](modul-b/) | Cribl Stream emalı | Sources, Routes, 5 pipeline (`linux-auth-parser`, `postfix-mail-parser`, `pipe-iis-w3c`, `pipe-win-security`, `palo_alto_traffic`), vahid sxem, maskalama, həcm azalması |
| [**Modul C**](modul-c/) | Detection, SIEM və Palo Alto | AWS / PA-VM infrastrukturu, detection ssenariləri və MITRE xəritəsi, OpenSearch DQL sübutları, 14 Alerting monitoru, Telegram, ilkin detection təlimatı |
| [**Modul D**](modul-d/) | Delivery, etibarlılıq, benchmark | Metrikaların tərifi, delivery spesifikasiyası, Persistent Queue failover testi, benchmark nəticələri, TC-01…TC-08 |

## Komanda

| Üzv | Sahə |
|---|---|
| **Aysel** | Giriş və ümumi arxitektura; PA-VM-in qurulması (AWS VPC, subnet-lər, zonalar, Security Policy, NAT); Ubuntu/Postfix + rsyslog; Linux/Postfix sintetik logları; Cribl `linux_syslog`, 2 Route, 2 Pipeline; `event_id` + MITRE; 5 Linux/Postfix monitoru; Telegram bildirişləri |
| **Nilufər** | Windows Server/IIS + Security Group izolyasiyası; `stream_windows_live.py`; Cribl `iis-logs` (HTTP 10088), `pipe-iis-w3c`, `pipe-win-security`; 4 Windows/IIS monitoru |
| **Həsənəli** | Palo Alto logları: Traffic / Threat analizi; `generate_fw_logs.py` («Operation Red-Chain», IPS, DLP); Cribl `palo_alto_syslog` (6514), `FW` route, `palo_alto_traffic`, DLP Mask; 4 PA-FW monitoru |
| **Fəxri** | OpenSearch: `soc-logs` indeksi, Dashboards (Discover / DQL), Alerting və Notifications; Persistent Queue failover testi və Cribl performansı |

## Əsas nəticələr

| Göstərici | Nəticə |
|---|---|
| Hadisə sayının azalması (Cribl Routes, IN → OUT) | Palo Alto ~70.4% (12 saat: 75.75k → 22.40k) · Postfix 67.2% (1 gün) · IIS 57.7% (12 saat) · Linux Auth 41.7% (1 gün; ilkin testdə 79.5%) · Windows Security 16.2% (12 saat) |
| Bayt azalması (Simple Preview) | IIS −95.3% · Palo Alto −75.9% · Postfix −16.8% |
| Maskalama | IIS: `pass` / `password` / `token` → `***MASKED***`; Palo Alto: parol, JWT (`***JWT_MASKED***`), kart nömrəsi (`****-****-****-XXXX`), OpenSearch-də `MASKED` → 179 hits |
| Detection itkisi | Emaldan sonra hər hücum vektoru OpenSearch-də hit verir, səs-küy sorğuları 0 hit |
| Alerting | 14 monitor (5 Linux/Postfix, 4 Windows/IIS, 4 Palo Alto, 1 ümumi), alert-lər Telegram-a, 60 dəq throttling |
| Kill Chain | `source_ip: "185.220.101.45"` → 2,402 (15 dəq) · 3,249 (15 dəq) · 42,574 (3 saat) hit; korrelyasiya DQL ilə əl ilə aparılır |
| Etibarlılıq | OpenSearch dayandırılanda hadisələr Persistent Queue-da diskdə qalır, bərpada növbə 0-a boşalır, itki müşahidə olunmayıb |
| Cribl node | CPU load ≤ 0.08 (~4% / 2 vCPU), pik 76.43 EPS, 0 xəta |

> Göstəricilər fərqli zaman pəncərələrinə aiddir və toplanmır. Gecikmə (latency) ayrıca ölçülməyib.

## Tələblər → sübut

| Tələb | Sübut | Harada |
|---|---|---|
| Baseline: həcm və EPS | 3 mənbə, 12 saat: 157.55k hadisə / 57.43 MB (~115 MB/gün), orta 3.65 EPS, 15 dəqiqəlik pəncərədə ~23 EPS; ilkin dataset üçün `baseline.md` | [modul-d/benchmark-template.md](modul-d/benchmark-template.md), [modul-a/baseline.md](modul-a/baseline.md) |
| Emal qaydaları | Parser / Regex, Drop, Mask, Rename, Eval (field silmə, MITRE), Route ilə mənbəyə görə yönləndirmə | [modul-b/](modul-b/) |
| Konfiqurasiya ilə idarə | Qaydalar Cribl pipeline funksiyaları kimi qurulub (Regex və JS ifadələri), kod dəyişməyib | [modul-b/pipelines/](modul-b/pipelines/) |
| Detection itkisi yoxdur | 14 monitor; emaldan sonra hər vektor hit verir, səs-küy 0 hit | [modul-c/opensearch-evidence.md](modul-c/opensearch-evidence.md), [modul-c/alerting-and-notifications.md](modul-c/alerting-and-notifications.md) |
| SIEM-də axtarışla yoxlama | `soc-logs`, DQL: 16,478 · 4,716 · 4,848 · 15,204 · 9,194 · 268 · 157 · 166 · 246 hit; Kill Chain 42,574 | [modul-c/opensearch-evidence.md](modul-c/opensearch-evidence.md) |
| Etibarlılıq | Persistent Queue testi: OpenSearch dayandırılır, növbə diskdə toplanır, bərpada Out 12.13k / 9.35 MB, itki 0 | [modul-d/reliability-test-plan.md](modul-d/reliability-test-plan.md) |
| Benchmark | Hadisə azalması −16.2% … −70.4%, bayt −43.5% … −95.3%, CPU ~4%, 6.47 GB boş RAM; gecikmə ölçülməyib | [modul-d/benchmark-template.md](modul-d/benchmark-template.md), [modul-d/test-cases.md](modul-d/test-cases.md) |

Mənbə: final təqdimatdakı «Tələblər → sübut matrisi» slaydı.

## Sürətli başlanğıc

```bash
# İlkin JSONL dataset (Modul A)
cd modul-a && python3 generate_logs.py --profile small --out . && python3 generate_logs.py --verify small

# Canlı axın generatorları (Cribl ünvanı default olaraq 184.73.247.58)
cd modul-a/live-generators/linux-postfix && python3 log_streamer.py
cd modul-a/live-generators/windows-iis   && python3 stream_windows_live.py
cd modul-a/live-generators/palo-alto     && python3 generate_fw_logs.py --host 184.73.247.58 --port 6514 --eps 20
```

Tələb: Python 3.9+, əlavə paket lazım deyil. Ətraflı: [`modul-a/live-generators/README.md`](modul-a/live-generators/README.md).

## Repo strukturu

```text
.
├── README.md
├── docs/
│   ├── project-summary.md          # layihənin qısa xülasəsi
│   ├── report-map.md               # hesabat bölmələrinin repodakı yeri
│   └── presentation/
│       └── SOC_Detection_Lab.html  # final təqdimat (tək fayl, offline açılır)
├── modul-a/                        # log generatorları
│   ├── generate_logs.py, expected_results.md, baseline.md, small/, Large_Logs.rar
│   └── live-generators/
│       ├── linux-postfix/          # log_generator.py, log_streamer.py
│       ├── windows-iis/            # stream_windows_live.py
│       └── palo-alto/              # generate_fw_logs.py
├── modul-b/                        # Cribl Stream emalı
│   ├── README.md, sources-and-routes.md
│   ├── pipelines/                  # linux-postfix, pipe-iis-w3c, pipe-win-security, palo_alto_traffic
│   └── images/
├── modul-c/                        # detection, SIEM, Palo Alto
│   ├── README.md, infrastructure.md, detection-scenarios.md
│   ├── opensearch-evidence.md, alerting-and-notifications.md, raw-detection-counts.md
│   ├── monitors/                   # Alerting monitor JSON tərifləri
│   └── images/
└── modul-d/                        # delivery, etibarlılıq, benchmark
    ├── README.md, metrics-definition.md, delivery-specification.md
    ├── reliability-test-plan.md, benchmark-template.md, test-cases.md
    └── images/
```

## Sənədlər

- [`docs/project-summary.md`](docs/project-summary.md): layihənin bir səhifəlik xülasəsi.
- [`docs/report-map.md`](docs/report-map.md): komanda üzvlərinin texniki hesabatlarındakı hər bölmənin repoda hansı faylda olduğunu göstərir.
- [`docs/presentation/SOC_Detection_Lab.html`](docs/presentation/SOC_Detection_Lab.html): 43 slaydlıq final təqdimat. Faylı yükləyib brauzerdə açın; şəkillər və şriftlər faylın içindədir.

## Təhlükəsizlik qeydi

Dataset-lər və generatorlardakı parol, token, JWT və kart nömrələri sintetikdir və maskalama qaydalarını yoxlamaq üçün qəsdən açıq yazılıb. Sənədlərdəki IP ünvanları və AWS resurs identifikatorları laboratoriya mühitinə aiddir. Telegram bot token-i və kanal ID-si repoya daxil edilməyib.
