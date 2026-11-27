# Modul B — Cribl Stream: qəbul, marşrutlaşdırma və emal

**Məsul (ilkin plan):** Nilufər | **Giriş:** [Modul A](../modul-a/) (loglar) | **Çıxış:** [Modul C](../modul-c/) (detection), [Modul D](../modul-d/) (delivery, benchmark)

Cribl Stream mənbə ilə SIEM arasında **emal qatıdır**: lazımsız event-ləri `Drop` ilə kəsir, lazımsız field-ləri silir, həssas dəyərləri `Mask` edir, sahələri vahid sxemə (`source_ip`, `user`, `severity`, `action`, `asset_name`, `mitre_*`) gətirir və nəticəni OpenSearch-ə (`soc-logs`) ötürür. Bütün qaydalar Cribl pipeline funksiyaları (Regex, JavaScript ifadələri) kimi konfiqurasiya ilə qurulub, mənbə kodu dəyişdirilməyib. Yekun laboratoriyada hər mənbənin pipeline-ı həmin mənbəyə cavabdeh komanda üzvü tərəfindən qurulub.

## Arxitektura

```text
Ubuntu rsyslog / log_streamer.py ──TCP 9514──► linux_syslog ─────┬─► linux-auth-route   ──► linux-auth-parser   ─┐
                                                                 └─► postfix-mail-route ──► postfix-mail-parser ─┤
stream_windows_live.py ─────────HTTP 10088──► iis-logs ──────────┬─► route-windows-iis  ──► pipe-iis-w3c        ─┤
                                                                 └─► route-windows-sec  ──► pipe-win-security   ─┼─► elastic:opensearch ──► OpenSearch
generate_fw_logs.py ─────────────TCP 6514──► palo_alto_syslog ──────► FW                 ──► palo_alto_traffic   ─┘   (Persistent Queue)     soc-logs
heç bir route-a uyğun gəlməyən hadisələr ──► default ──► devnull
```

## Komponentlər və müəlliflər

| Mənbə | Source (port) | Route | Pipeline | Funksiya zənciri | Müəllif | Sənəd |
|---|---|---|---|---|---|---|
| Linux Auth | `linux_syslog` (TCP 9514) | `linux-auth-route` | `linux-auth-parser` | Regex Extract → Drop → Eval (Add/Update + Remove Fields) | Aysel | [linux-postfix.md](pipelines/linux-postfix.md) |
| Postfix Mail | `linux_syslog` (TCP 9514) | `postfix-mail-route` | `postfix-mail-parser` | Regex Extract → Drop → Eval (Add/Update + Remove Fields) | Aysel | [linux-postfix.md](pipelines/linux-postfix.md) |
| IIS Web Server (W3C) | `iis-logs` (HTTP 10088) | `route-windows-iis` | `pipe-iis-w3c` | Parser (17 sahə) → Drop → Mask → Rename → Eval (Keep 17 sahə) | Nilufər | [pipe-iis-w3c.md](pipelines/pipe-iis-w3c.md) |
| Windows Security | `iis-logs` (HTTP 10088) | `route-windows-sec` | `pipe-win-security` | Drop → Rename → Eval (MITRE + Remove Fields) | Nilufər | [pipe-win-security.md](pipelines/pipe-win-security.md) |
| Palo Alto NGFW | `palo_alto_syslog` (TCP 6514) | `FW` | `palo_alto_traffic` | Parser (JSON) → Drop → Mask (DLP) → Eval (Keep 20 sahə) | Həsənəli | [palo_alto_traffic.md](pipelines/palo_alto_traffic.md) |

Source və Route-ların konfiqurasiyası, filtrlər və marşrut statistikası: [sources-and-routes.md](sources-and-routes.md).

## Qəbul nöqtələri (Sources)

| Source | Tip / ünvan | Status | Göndərən |
|---|---|---|---|
| `linux_syslog` | Syslog, `0.0.0.0`, TCP/UDP 9514 | Live | Ubuntu rsyslog (`172.31.200.78`), `log_streamer.py` |
| `palo_alto_syslog` | Syslog, `0.0.0.0`, TCP/UDP 6514 | Live | `generate_fw_logs.py` (PA-VM-PROD01 simulyasiyası) |
| `iis-logs` | HTTP, `0.0.0.0:10088`, TLS deaktiv | Live | `stream_windows_live.py` (IIS W3C + Windows Security) |
| `in_syslog` | Syslog 9514 | Deaktiv | standart giriş; port konflikti olmasın deyə söndürülüb |
| standart HTTP | HTTP 10080 | Deaktiv | əvəzinə xüsusi `iis-logs` (10088) yaradılıb |

## Vahid sxem (OpenSearch `soc-logs`)

| Sahə | Təyinat | Necə doldurulur |
|---|---|---|
| `source_ip` | Hücumçu / müştəri IP-si — bütün mənbələr üzrə korrelyasiya açarı | Linux: Regex; Postfix: `sasl_ip \|\| reject_ip`; IIS: Rename `c_ip → source_ip`; Windows: Rename `IpAddress → source_ip`; PA: JSON sahəsi |
| `user` | İstifadəçi | Linux: `user \|\| sudo_user \|\| target_user`; Windows: Rename `TargetUserName → user`; PA: `CORP\` prefiksi silinir |
| `severity` | `low` / `medium` / `high` / `critical` | Eval (hadisə tipinə görə) |
| `action` | Nəticə | Linux/Postfix: `failure` / `success`; IIS: 403/404 → `deny`; Windows: 4625 → `deny`; PA: `allow` / `deny` / `reset-both` / `alert` |
| `category`, `log_type` | Təsnifat | Eval (`authentication`, `email`, `attack_*` …; `AUTH`, `MAIL`, `WEB`, `SECURITY`, `TRAFFIC` / `THREAT`) |
| `asset_name`, `os_platform`, `host` | Aktiv konteksti | Eval (`Ubuntu-Mail-Server`, `IIS-Web-Server`, `Windows-AD-Server` …; `ubuntu`, `windows`, `pan-os`) |
| `event_id` / `EventID` | Hadisə tipi | Linux/Postfix: Regex `event_id=(?<event_id>\d+)`; Windows və PA: mənbədə hazır gəlir |
| `mitre_technique_id`, `mitre_tactic` | MITRE ATT&CK | Eval (event ID-yə görə) |
| `cribl_pipe` | Hadisəni emal edən pipeline | Cribl avtomatik yazır |

## Həcm azalması (Cribl Routes, IN → OUT)

| Route | Pəncərə | IN | OUT | Azalma |
|---|---|---:|---:|---:|
| `FW` (Palo Alto) | 12 saat | 75.75k | 22.40k | ~70.4% |
| `FW` (Palo Alto) | 15 dəq | 16.83k | 4.95k | ~70.6% |
| `postfix-mail-route` | 1 gün, canlı axın | 26.51k | 8.69k | ≈67.2% |
| `postfix-mail-route` | ilkin test (Bash dəsti, 2 keçid) | 50.84k | 17.03k | ≈66.5% |
| `route-windows-iis` | 12 saat | 37.66k | 15.93k | 57.7% |
| `route-windows-iis` | 15 dəq | 2.04k | 827 | 59.5% |
| `linux-auth-route` | 1 gün, canlı axın | 24.18k | 14.09k | ≈41.7% |
| `linux-auth-route` | ilkin test (Bash dəsti, 2 keçid) | 40.43k | 8.29k | ≈79.5% |
| `route-windows-sec` | 12 saat | 9.49k | 7.95k | 16.2% |
| `route-windows-sec` | 15 dəq | 554 | 334 | 39.7% |

> Pəncərələr fərqlidir, rəqəmlər toplanmır. Bayt səviyyəsində dəyişiklik, baseline və resurs göstəriciləri: [`modul-d/benchmark-template.md`](../modul-d/benchmark-template.md).

## Həssas məlumatların maskalanması

| Mənbə | Funksiya | Sahələr | Qayda | OpenSearch-də nəticə |
|---|---|---|---|---|
| IIS W3C | `pipe-iis-w3c` → Mask (3-cü funksiya) | `cs_uri_query`, `_raw` | `/(pass\|password\|token)=([^&\s]+)/g` → `${g1}=***MASKED***` | `pass=***MASKED***` (EventID 4002) |
| Palo Alto | `palo_alto_traffic` → Mask (3-cü funksiya) | `_raw`, `url_or_payload`, `cs_uri_query` | 3 Regex: parol (`password` / `pwd` / `pass`) → `***MASKED***`, JWT (`eyJ…`) → `***JWT_MASKED***`, 16 rəqəmli kart → `****-****-****-XXXX` | `MASKED` sorğusu: 179 hits |
| Linux Auth / Postfix | tətbiq olunmayıb | — | sshd, sudo və Postfix jurnallara parol yazmır; `source_ip` və `user` korrelyasiya üçün qəsdən açıq saxlanılıb | — |

## Məlum qeydlər və tövsiyələr

1. **Palo Alto Mask — əvəzetmə ifadəsi.** Parol qaydasının əvəzetməsi `${1}=***MASKED***` kimi yazılıb; OpenSearch-də nəticə `dump_user=sa&1=***MASKED***` olur, yəni parametrin adı (`password`, `pwd`) itir və yerinə `1` yazılır. Cribl Mask funksiyasında tutma qrupları `g1`, `g2`, … adlanır. IIS pipeline-ındakı kimi `${g1}=***MASKED***` yazılarsa parametr adı saxlanılar. Gizli dəyər hər iki halda maskalanır.
2. **IIS Mask — `token`.** Hesabatdakı Şəkil 9.11-in təsvirində `token=eyJhbGciOiJIUzI1NiJ9` dəyəri maskalanmamış görünür. `g` bayrağı ilə yekun qaydanın `token` parametrini də maskaladığı yenidən yoxlanılmalıdır.
3. **`asset_name` uyğunsuzluğu.** Eyni Ubuntu serveri Linux/Postfix pipeline-larında `Ubuntu-Mail-Server`, `palo_alto_traffic`-də isə `Ubuntu-Postfix-Server` adlanır. Aktivə görə axtarış üçün adlar vahidləşdirilməlidir.
4. **Route bayt sayğacı.** `_raw` Eval-da silindiyi üçün Linux, Postfix və PA route-larında Bytes OUT `0.00 B` görünür. Bu, trafikin sıfır olması demək deyil. Bayt azalması Simple Preview ilə ölçülüb.
5. **`iis-logs` TLS.** HTTP qəbul nöqtəsində TLS laboratoriyada söndürülüb. Real mühitdə TLS aktivləşdirilməlidir.

## Mühəndislik dərsləri

- **Funksiya ardıcıllığı vacibdir.** Parser və Regex Extract həmişə Drop-dan əvvəl gəlməlidir: Linux-da Drop Regex-dən əvvəl olanda bütün hadisələr atılırdı (517 IN / 0 OUT), IIS-də isə `sc_status` hələ `undefined` idi. Mask Rename-dən, Rename isə Eval-dan əvvəl olmalıdır.
- **Tip uyğunsuzluğu.** Delimited parser bütün sahələri string kimi saxlayır, ona görə filtr `sc_status == '200'` şəklində yazılmalıdır.
- **`__inputId` protokol sonluğu ilə gəlir** (`syslog:linux_syslog:tcp`). Dəqiq bərabərlik işləmədi, `startsWith()` işlədi.
- **Sudo sətirləri** əsas Regex-ə uyğun gəlmirdi. Additional regex əlavə olunandan sonra 2004/2005 hadisələri parse olundu.
- **Əvvəl maskalama, sonra dekod.** `decodeURIComponent` Mask-dan sonra (Eval-da) tətbiq olunur. Bir sətirdə bir neçə gizli parametr varsa, Regex-də `g` bayrağı aktiv olmalıdır.
- **Dublikat sahələr.** İkinci Regex Extract eyni sahələri massiv kimi təkrar çıxarırdı; həmin blok silindi.

## Sənədlər

| Fayl | Məzmun |
|---|---|
| [sources-and-routes.md](sources-and-routes.md) | `linux_syslog`, `iis-logs`, `palo_alto_syslog`; Route filtrləri və marşrut statistikası |
| [pipelines/linux-postfix.md](pipelines/linux-postfix.md) | `linux-auth-parser`, `postfix-mail-parser`, data reduction, MITRE enrichment |
| [pipelines/pipe-iis-w3c.md](pipelines/pipe-iis-w3c.md) | IIS W3C pipeline-ı, Simple Preview, troubleshooting |
| [pipelines/pipe-win-security.md](pipelines/pipe-win-security.md) | Windows Security pipeline-ı, Simple Preview |
| [pipelines/palo_alto_traffic.md](pipelines/palo_alto_traffic.md) | Palo Alto pipeline-ı, DLP Mask, Simple Preview |
