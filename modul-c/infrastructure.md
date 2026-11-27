# İnfrastruktur: AWS, Palo Alto NGFW və Windows/IIS izolyasiyası

İlkin təlimata görə Palo Alto firewall-un qurulması Modul C-yə aiddir. Bu sənəd AWS şəbəkəsini, PA-VM konfiqurasiyasını və Windows/IIS serverinin izolyasiyasını iki hesabatdan birləşdirir.

## Server və xidmət inventarı

| Komponent | Ad / tip | IP | Rol |
|---|---|---|---|
| Palo Alto NGFW | `PA-VM-PROD01` (EC2: PaloAlto-NGFW), m5.xlarge, PAN-OS 11.2.16-h1 | Mgmt EIP `54.237.180.103` · Untrust `172.31.202.166` / EIP `18.207.40.227` · Trust `172.31.200.4` | Perimetr, seqmentasiya, NAT |
| Ubuntu / Postfix | `ubuntu-mail-prod01` (syslog host adı `mail-server`) | `172.31.200.78` (Trust) · EC2 public `18.206.111.206` | Linux auth + poçt serveri; rsyslog → Cribl TCP 9514 |
| Windows Server / IIS | `Windows_Server` · `WIN-WEB-PROD01.corp.local`, m7i-flex.large | Public `18.206.108.85` · daxili `172.31.37.103` | Hədəf veb tətbiq + Windows Security logları |
| Cribl Stream | `VM1-Cribl-Stream`, m7i-flex.large | `184.73.247.58` | Log emalı: TCP 9514, TCP 6514, HTTP 10088; UI 9000 |
| OpenSearch | `VM2-OpenSearch`, m7i-flex.large | `54.166.29.238` | `soc-logs` indeksi, Dashboards :5601, Bulk API :9200 |

Hamısı AWS `us-east-1`, VPC `172.31.0.0/16`.

## Hissə A — AWS VPC və Palo Alto NGFW

> **Mənbə:** «SOC Detection Lab — Linux Auth və Postfix Mail istiqaməti» texniki hesabatı (26.11.2026), müəllif: **Aysel**, bölmə 1.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 1. AWS və Palo Alto NGFW infrastrukturunun qurulması

Palo Alto Networks PA-VM AWS us-east-1 regionunda yerləşdirilib və VPC daxilində üç seqment arasında marşrutlaşdırıcı və təhlükəsizlik şlüzü rolunu yerinə yetirir: idarəetmə (Mgmt), xarici perimetr (Untrust) və qorunan daxili server seqmenti (Trust). Ubuntu/Postfix serveri Trust seqmentində yerləşir; onun xarici trafiki, o cümlədən Cribl-ə log göndərişi, firewall siyasətlərindən keçir.

#### 1.1. EC2 instance və əsas parametrlər

| Parametr | Dəyər |
|---|---|
| Instance adı / ID | PaloAlto-NGFW / `i-0940d7c7f1ac427a1` |
| AMI | PA-VM-AWS-11.2.16-h1-f1260463-68e1-4bfb-bf2e-075c2664c1d7 (`ami-06081a1426f574139`, AWS Marketplace) |
| PAN-OS | 11.2.16-h1 |
| Instance type | m5.xlarge (4 vCPU, HVM), vəziyyət: Running |
| Region / Availability Zone | us-east-1 (N. Virginia) / us-east-1a |
| VPC | `vpc-0b7bea7a93999d0ad` — 172.31.0.0/16 |
| Internet Gateway | `igw-07040c48c37e4c396` |
| Elastic IP — Management | 54.237.180.103 (`eipalloc-0fa352cf8597feff4`) → eth0 |
| Elastic IP — Untrust | 18.207.40.227 (`eipalloc-0d4083dcb6ec84a99`) → eth1 / ethernet1/1 |

#### 1.2. Subnet-lər və seqmentasiya

İdarəetmə, xarici və daxili trafik ayrı subnet-lərə bölünüb; bütün subnet-lər us-east-1a zonasındadır.

| Subnet | Subnet ID | IPv4 CIDR | Route Table | Təyinat |
|---|---|---|---|---|
| Mgmt-Subnet | `subnet-0b799d2e6eddbd915` | 172.31.201.0/24 | Public-PA-RT | PAN-OS web/SSH idarəetmə interfeysi (eth0) |
| Untrust-Subnet | `subnet-08ba47f3259f3f88f` | 172.31.202.0/24 | Public-PA-RT | Xarici internet perimetri (eth1 / ethernet1/1) |
| Trust-Subnet | `subnet-02fcf8f082b8c3442` | 172.31.200.0/24 | Trust-RT | Qorunan daxili server seqmenti (eth2 / ethernet1/2) |

#### 1.3. Network Interfaces və Source/Destination Check

| AWS ENI | PAN-OS port | ENI ID | Private IP | Public IP | Security Group | Src/Dst Check |
|---|---|---|---|---|---|---|
| eth0 (Mgmt) | management | `eni-0e5ec6112b93e3404` | 172.31.201.151 | 54.237.180.103 | PA-Mgmt-SG <br> sg-0081d38f774134f96 | Enabled |
| eth1 (Untrust) | ethernet1/1 | `eni-0323a652c52200a58` | 172.31.202.166 | 18.207.40.227 | PA-Untrust-SG <br> sg-0be73cf2e87b68588 | Disabled |
| eth2 (Trust) | ethernet1/2 | `eni-05518286b9c2b4671` | 172.31.200.4 | — | PA-Trust-SG <br> sg-073071b4d4ed1a607 | Disabled |

eth1 və eth2 üzərində Source/Destination Check söndürülüb: firewall təyinatı özü olmayan tranzit paketləri ötürür və AWS bu yoxlama aktiv olduqda belə paketləri atır. eth0 yalnız idarəetmə üçün istifadə olunduğundan yoxlama aktiv saxlanılıb.

#### 1.4. Route Tables, Internet Gateway və Security Groups

| Route Table | Assosiasiya | Marşrutlar və təyinat |
|---|---|---|
| Trust-RT <br> `rtb-0137f0c278cacd754` | Trust-Subnet (172.31.200.0/24) | `0.0.0.0/0` → `eni-05518286b9c2b4671` (Palo Alto eth2): Trust seqmentindən bütün xarici çıxış firewall-dan keçir. <br> `37.26.63.168/32` → `igw-07040c48c37e4c396`: inzibati idarəetmə ünvanı üçün ayrıca marşrut. |
| Public-PA-RT <br> `rtb-00392f0502e7dc5d7` | Mgmt-Subnet, Untrust-Subnet | Internet Gateway `igw-07040c48c37e4c396` üzərindən xarici rabitə. |

| Security Group | ID | İnterfeys | Qaydalar | Təyinat |
|---|---|---|---|---|
| PA-Mgmt-SG | `sg-0081d38f774134f96` | eth0 | 7 Inbound / 1 Outbound | HTTPS (443), SSH (22) və inzibati giriş |
| PA-Untrust-SG | `sg-0be73cf2e87b68588` | eth1 | 2 Inbound / 1 Outbound | Xarici perimetrə daxil olan web/xidmət portları |
| PA-Trust-SG | `sg-073071b4d4ed1a607` | eth2 | 1 Inbound / 1 Outbound | Trust seqmentindən firewall-a gələn trafik |

#### 1.5. PAN-OS Zones, Layer3 Interfaces və Virtual Router

| Obyekt | Konfiqurasiya |
|---|---|
| Zone: Trust | Layer3, interfeys ethernet1/2, vsys1, Packet Buffer Protection: Enabled |
| Zone: Untrust | Layer3, interfeys ethernet1/1, vsys1, Packet Buffer Protection: Enabled |
| ethernet1/1 | Layer3, Link: Up, DHCP Client (172.31.202.166), Zone: Untrust, Virtual Router: default, Untagged |
| ethernet1/2 | Layer3, Link: Up, DHCP Client (172.31.200.4), Zone: Trust, Virtual Router: default, Untagged |
| ethernet1/3 – 1/14 | İstifadə olunmur (not configured, down) |
| Virtual Router: default | ethernet1/1 və ethernet1/2 daxildir. RIP, OSPF, BGP və ECMP deaktivdir. |
| Static Route: Default-Route | Destination `0.0.0.0/0`, Interface ethernet1/1, Next Hop: ip-address `172.31.202.1` (Untrust subnet-inin AWS gateway-i), Metric 10 |

Dataplane interfeysləri IP ünvanını DHCP ilə alır; bu ünvanlar AWS ENI-lərin private IP-ləri ilə üst-üstə düşür, buna görə də PAN-OS və AWS marşrutlaşdırması eyni ünvan planına əsaslanır.

#### 1.6. Security Policies

Zonalararası trafik səkkiz qayda ilə idarə olunur. Hit Count dəyərləri 26.11.2026 tarixinə olan göstəricilərdir.

| # | Qayda | Source Zone (Address) | Destination Zone (Address) | Application / Service | Action | Log / Profile | Vəziyyət | Hit Count (26.11.2026) |
|---|---|---|---|---|---|---|---|---|
| 1 | Allow-Mail-Logs | Trust (any) | Untrust (any) | smtp, syslog | Allow | Start & End | Disabled | 223 |
| 2 | Allow-Cribl | Trust (any) | Untrust (any) | any | Allow | Cribl-Log-Forwarding | Enabled | 5 565 |
| 3 | Allow-Outbound-Ping | Trust (172.31.200.78) | Untrust (any) | ping | Allow | End | Enabled | 11 |
| 4 | Allow-Ubuntu-Web | Trust (172.31.200.78) | Untrust (any) | apt-get, dns, ssl, web-browsing | Allow | End | Enabled | 237 |
| 5 | Allow-Web-Access | Untrust (any) | Untrust (172.31.202.166) | web-browsing | Allow | End | Enabled | 1 052 |
| 6 | Allow-Logs-To-Cribl | Trust (172.31.200.78) | Untrust (184.73.247.58) | Application: any <br> Service: TCP-9514-Cribl | Allow | End | Enabled | 3 520 |
| 7 | intrazone-default | intrazone (any) | intrazone (any) | any | Deny | Override | Enabled | 14 714 |
| 8 | interzone-default | interzone (any) | interzone (any) | any | Deny | Default | Enabled | 1 703 |

![Şəkil 01](images/infra/pa-security-policies.png)

*Şəkil 01. Palo Alto NGFW — Yekun Security Policy dəsti və Hit Count göstəriciləri*

- Allow-Logs-To-Cribl — rsyslog forwarding üçün nəzərdə tutulmuş dar qayda: yalnız Ubuntu serverindən (172.31.200.78) Cribl ünvanına (184.73.247.58) icazə verir; Application `any`, Service isə xüsusi yaradılmış `TCP-9514-Cribl` obyekti ilə TCP 9514 portuna məhdudlaşdırılıb.

- Allow-Mail-Logs — source və destination üzrə `any` olan, smtp və syslog tətbiqlərinə icazə verən ilkin qaydadır. Əhatə dairəsi geniş olduğuna görə deaktiv edilib (Disabled); cədvəldəki 223 hit deaktiv edilməzdən əvvəlki trafikə aiddir.

- Allow-Outbound-Ping və Allow-Ubuntu-Web — mənbə ünvanı `any` əvəzinə 172.31.200.78 ilə məhdudlaşdırılıb; Ubuntu serveri üçün yalnız ping, apt-get, dns, ssl və web-browsing tətbiqlərinə icazə verilir.

- Allow-Cribl — Trust (any) → Untrust (any), Application və Service `any`, log forwarding profili `Cribl-Log-Forwarding`. Qayda geniş əhatəlidir və PAN-OS-un yuxarıdan aşağı qayda uyğunlaşdırma məntiqində daha dar qaydalardan (3, 4, 6) yuxarıda yerləşir. Bu səbəbdən cari siyasət dəsti tam Zero Trust modeli kimi təqdim olunmur.

- Allow-Web-Access — Untrust zonasından firewall-ın xarici ünvanına (172.31.202.166) web-browsing trafiki; Web-to-Windows-NAT qaydası ilə birlikdə işləyir.

- intrazone-default — Override edilərək Action `Allow`-dan `Deny`-a dəyişdirilib; interzone-default standart `Deny` ilə qalır. Beləliklə açıq icazə verilməyən trafik bloklanır.

#### 1.7. NAT Policies

| Qayda | Zone | Destination Interface | Original Packet | Source Translation | Destination Translation | Hit Count (26.11.2026) |
|---|---|---|---|---|---|---|
| Trust-to-Untrust-NAT | Trust → Untrust | ethernet1/1 | any → any (any) | dynamic-ip-and-port (ethernet1/1) | none | 10 682 |
| Web-to-Windows-NAT | Untrust → Untrust | ethernet1/1 | any → 172.31.202.166 (service-http) | dynamic-ip-and-port (ethernet1/1) | address: 18.206.108.85 | 873 |

Trust-to-Untrust-NAT daxili serverlərin çıxış trafikini ethernet1/1 ünvanına çevirir; AWS səviyyəsində bu ünvan Elastic IP 18.207.40.227 ilə əlaqələndirilib. mail-server-dən netcat ilə göndərilən test hadisələri Cribl Live Data-da `host: 18.207.40.227` dəyəri ilə görünüb — bu, trafikin firewall-ın Untrust Elastic IP-si üzərindən çıxdığı ilə uyğundur. Eyni səbəbdən Cribl Eval mərhələsində `host` sahəsi vahid aktiv adı ilə əvəz olunur (bax: 5.1.3). Web-to-Windows-NAT isə Untrust ünvanına gələn HTTP trafikini 18.206.108.85 ünvanına yönləndirir.

#### 1.8. Log Forwarding və TCP 9514

- Ubuntu serverindən Cribl Stream-ə log göndərişi TCP 9514 üzərindən aparılır; firewall-da bu trafik Allow-Logs-To-Cribl qaydası və `TCP-9514-Cribl` Service obyekti ilə müəyyən edilib.

- Cribl EC2 instance-ının Security Group-unda TCP 9514 üçün Inbound rule əlavə edilib.

- Security Policy qaydalarında sessiya loqlaması aktivdir (Allow-Mail-Logs üçün Log at Session Start & End, qalan icazə qaydaları üçün Session End). Allow-Cribl qaydasına `Cribl-Log-Forwarding` profili bağlanıb.

- Palo Alto traffic/threat loglarının Cribl-də ayrıca `palo_alto_syslog` Source (6514) və pipeline-lar vasitəsilə emalı və OpenSearch-ə inteqrasiyası komanda yoldaşım tərəfindən həyata keçirilib və bu hesabatın əhatə dairəsinə daxil deyil.

## Hissə B — EC2 mühiti, Windows/IIS izolyasiyası və trafik axını

> **Mənbə:** «SIEM / SOC İnfrastruktur və Telemetriya Modulu» texniki hesabatı (v7, 26.11.2026), müəllif: **Nilufər**, bölmə 1–3.  
> Bölmə nömrələri, “Şəkil” və “bax:” istinadları orijinal hesabata aiddir; bölmələrin repodakı yeri: [docs/report-map.md](../docs/report-map.md).

### 1. Bulud İnfrastrukturu (AWS EC2) və Serverlərin Hazırlanması

Layihənin bütün komponentləri AWS bulud mühitində (us-east-1 regionu) üç ayrı virtual maşın (EC2 instance) üzərində qurulmuşdur. Hər bir virtual maşın məlumatların toplanması, emalı, saxlanması və veb tətbiq xidmətlərinin təqdim edilməsi üçün konkret funksional rola malikdir:

| Virtual Maşın (Name) | Instance ID | Konfiqurasiya | İctimai IP Ünvanı | İnfrastrukturdakı Rolu |
|---|---|---|---|---|
| `VM1-Cribl-Stream` | `i-0a604161a2cd0e7bb` | `m7i-flex.large` | `184.73.247.58` | HTTP qəbul nöqtəsi (port 10088) üzərindən loqları qəbul edən, təmizləyən və normallaşdıran mərkəzi emal mühərriki |
| `VM2-OpenSearch` | `i-0f0cdb4434ef0a718` | `m7i-flex.large` | `54.166.29.238` | Emal olunmuş loqların indeksləndiyi (soc-logs) və vizualizasiya edildiyi SIEM platforması |
| `Windows_Server` | `i-00ce61c053e084795` | `m7i-flex.large` | `18.206.108.85` | Üzərində IIS Web Server qaldırılmış hədəf veb tətbiq və əməliyyat sistemi serveri |

![Şəkil 1.1](images/infra/aws-ec2-instances.png)

*Şəkil 1.1: AWS EC2 konsolunda hər üç virtual maşının (VM1-Cribl-Stream, VM2-OpenSearch, Windows_Server) aktiv (Running) vəziyyəti*

#### 1.1. Windows Server və IIS İzolyasiyası (AWS Security Group)

Windows_Server üzərində IIS Web Server rolu qaldırıldıqdan sonra serverin birbaşa internetdən gələn kənar sorğulara açıq qalmaması üçün AWS Security Group (Inbound Rules) səviyyəsində sərt şəbəkə məhdudiyyəti tətbiq edilmişdir:

- Veb Trafikinin Yalnız Firewall-a Məhdudlaşdırılması (TCP 80): HTTP (`port 80`) girişi yalnız Palo Alto Firewall-un çıxış IP ünvanına (`18.207.40.227/32`) icazə verəcək şəkildə konfiqurasiya edilmişdir. Bu yanaşma xarici istifadəçilərin və ya hücumçuların firewall-dan yan keçərək birbaşa IIS serverinə qoşulmasının qarşısını tam alır.

- İnzibati Giriş Məhdudiyyəti (TCP 3389): Serverə uzaqdan idarəetmə (RDP) yalnız administratorun təsdiqlənmiş statik IP ünvanı (`37.26.63.168/32`) üçün açılmışdır.

![Şəkil 1.2](images/infra/windows-sg-inbound-rules.png)

*Şəkil 1.2: Windows_Server üçün TCP 80 portunun yalnız Palo Alto Firewall IP-sinə (18.207.40.227/32) açıldığını göstərən AWS Inbound Rules*

### 2. Palo Alto NGFW (PA-VM) Şəbəkə və Təhlükəsizlik Konfiqurasiyaları

Şəbəkə səviyyəsində təhlükəsizlik nəzarətini və zona izolyasiyasını təmin etmək üçün Palo Alto Next-Generation Firewall (PA-VM) üzərində Layer 3 interfeysləri, təhlükəsizlik zonaları və trafik siyasətləri qurulmuşdur:

- Şəbəkə İnterfeysləri və Zonalar (Network -> Interfaces): Xarici internet trafiki üçün `ethernet1/1` interfeysi `Untrust` zonasına, daxili qorunan şəbəkə seqmenti üçün isə `ethernet1/2` interfeysi `Trust` zonasına təyin edilmişdir.

![Şəkil 2.1](images/infra/pa-interfaces.png)

*Şəkil 2.1: Palo Alto NGFW üzərində ethernet1/1 (Untrust) və ethernet1/2 (Trust) Layer 3 interfeyslərinin konfiqurasiyası*

- Allow-Web-Access Qaydası (Policies -> Security): Xarici (`Untrust`) mənbələrdən firewall-un veb interfeysinə (`172.31.202.166`) yönələn `web-browsing` sorğularına icazə verir və paketi daxili şəbəkədəki IIS veb serverə yönləndirir.

- Allow-Cribl Çıxış Qaydası: Daxili (`Trust`) seqmentdən çıxan telemetriya və HTTP loq axınlarının xarici seqmentdə yerləşən `VM1-Cribl-Stream` (`184.73.247.58`) serverinə çatmasına icazə verir.

- Default Bloklama Siyasətləri (intrazone-default / interzone-default): Yuxarıdakı icazə verilmiş qaydalara uyğun gəlməyən bütün digər icazəsiz trafik axınları firewall tərəfindən avtomatik olaraq bloklanır (`Deny`).

![Şəkil 2.2](images/infra/pa-policy-allow-web-cribl.png)

*Şəkil 2.2: Palo Alto NGFW Security Policy cədvəlində Allow-Web-Access və Allow-Cribl təhlükəsizlik qaydaları*

### 3. Trafik və Loq Axınının Məntiqi (Firewall, Windows/IIS və Cribl HTTP)

Hazırlanmış modulda istifadəçi sorğularının veb serverə çatdırılması ilə təhlükəsizlik loqlarının mərkəzi SIEM platformasına toplanması iki paralel axın müstəvisi (Data Plane və Telemetry Plane) üzərindən işləyir:

1. Şəbəkə Trafikinin Keçidi (Data Plane): İstifadəçi və ya hücumçu veb sayta müraciət etdikdə sorğu əvvəlcə Palo Alto Firewall-a (`172.31.202.166`) daxil olur. Firewall `Allow-Web-Access` qaydası ilə paketi yoxlayıb NAT/marşrutlaşdırma vasitəsilə `Windows_Server` (`18.207.40.227` çıxış IP-si üzərindən `TCP 80`) üzərindəki IIS serverə ötürür.

2. Windows və IIS Loqlarının HTTP Vasitəsilə Göndərilməsi (Telemetry Plane): Windows_Server daxilində toplanan IIS W3C veb loqları (`C:\inetpub\logs\LogFiles\W3SVC1\u_ex.log`) və əməliyyat sisteminin təhlükəsizlik hadisələri (`WinEventLog:Security`) `Allow-Cribl` qaydası ilə firewall-dan keçərək birbaşa `Cribl Stream`-də konfiqurasiya edilmiş yeganə qəbul nöqtəsinə — `iis-logs HTTP Endpoint` (`http://184.73.247.58:10088`) ünvanına ötürülür (`sourcetype: iis_w3c` və `sourcetype: win_security`).

| Axın Müstəvisi | Mənbə (Source) | Keçid Yolu / Protokol | Hədəf (Destination) | Cribl Pipeline / Sourcetype |
|---|---|---|---|---|
| Data Plane (Veb Trafiki) | Xarici İstifadəçi / Hücumçu | `PA-VM (172.31.202.166) -> TCP 80` | Windows_Server (IIS Web) | Veb tətbiq sorğularının icrası |
| Telemetry Plane (IIS & OS) | Windows_Server (W3C & WinSec) | `HTTP POST -> Port 10088 (iis-logs)` | `VM1-Cribl-Stream (184.73.247.58)` | `pipe-iis-w3c / pipe-win-security` |
