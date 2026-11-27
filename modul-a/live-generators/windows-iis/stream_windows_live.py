import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# Cribl Stream HTTP Bulk Endpoint
CRIBL_BULK_URL = "http://184.73.247.58:10088/cribl/_bulk"

# Lokal Yadda Saxlanılacaq Fayllar
IIS_LOG_FILE = "synthetic_iis_u_ex.log"
WINSEC_LOG_FILE = "synthetic_winsec.json"

# Windows Server Parametrləri
HOSTNAME = "WIN-WEB-PROD01.corp.local"
SERVER_IP = "172.31.37.103"
PUBLIC_IP = "18.206.108.85"
ATTACKER_IP = "185.220.101.45"

CLIENT_IPS = [
    "18.206.108.85", "54.172.44.19", "34.201.88.12", "52.91.14.205",
    "104.28.14.77", "172.68.54.12", "35.158.92.41", "13.53.110.89",
    "85.132.44.18", "188.253.210.14", "91.108.56.130", "195.154.122.10"
]

USER_AGENTS = [
    "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Safari/537.36",
    "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/131.0.0.0+Safari/537.36+Edg/131.0.0.0",
    "Mozilla/5.0+(Macintosh;+Intel+Mac+OS+X+14_6)+AppleWebKit/605.1.15+(KHTML,+like+Gecko)+Version/17.5+Safari/605.1.15",
    "Mozilla/5.0+(X11;+Linux+x86_64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/130.0.0.0+Safari/537.36"
]

NORMAL_ENDPOINTS = [
    ("GET", "/", "-", "200", "14520", 15),
    ("GET", "/", "-", "304", "142", 20),
    ("GET", "/assets/css/app.min.css", "v=3.1", "200", "48210", 12),
    ("GET", "/assets/js/bundle.min.js", "v=3.1", "200", "184320", 12),
    ("GET", "/assets/img/logo.png", "-", "200", "12400", 10),
    ("GET", "/api/v1/products", "page=1&limit=25", "200", "9430", 10),
    ("GET", "/api/v1/catalog", "cat=servers", "200", "11200", 8),
    ("POST", "/api/v1/auth/session", "-", "200", "640", 6),
]

BRUTEFORCE_PATHS = [
    "/admin", "/admin/login.php", "/.env", "/.env.backup", "/backup.zip",
    "/site_backup.tar.gz", "/web.config.bak", "/web.config.old", "/wp-login.php",
    "/phpmyadmin/", "/.git/config", "/api/v1/users/export", "/swagger/index.html",
    "/server-status", "/db_backup.sql", "/administrator/", "/manager/html",
    "/aspnet_client/system_web/", "/trace.axd", "/elmah.axd", "/portal/admin",
    "/internal/config.json", "/v1/debug", "/secret.txt", "/config.bak"
]

# (method, stem, query, status, sc_bytes, event_id, label)
SQLI_XSS_ATTACKS = [
    ("POST", "/login.asp", "user=admin'%20OR%201=1--&pass=SuperSecret2026!", "500", "2140", 4002, "IIS SQLi"),
    ("GET", "/search.aspx", "id=1%20UNION%20SELECT%20null,username,password%20FROM%20users--", "500", "3890", 4002, "IIS SQLi"),
    ("GET", "/api/v1/products", "id=10;EXEC%20xp_cmdshell('whoami')--", "403", "1233", 4002, "IIS SQLi"),
    ("GET", "/search.aspx", "q=<script>alert(1)</script>", "200", "14610", 4003, "IIS XSS"),
]


def init_local_files():
    if not os.path.exists(IIS_LOG_FILE):
        with open(IIS_LOG_FILE, "w", encoding="utf-8") as f:
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            f.write("#Software: Microsoft Internet Information Services 10.0\n")
            f.write("#Version: 1.0\n")
            f.write(f"#Date: {now_str}\n")
            f.write("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\n")


def save_events_locally(events):
    iis_lines = [e["_raw"] for e in events if e["sourcetype"] == "iis_w3c"]
    winsec_lines = [json.dumps(e) for e in events if e["sourcetype"] == "win_security"]

    if iis_lines:
        with open(IIS_LOG_FILE, "a", encoding="utf-8") as f:
            f.write("\n".join(iis_lines) + "\n")

    if winsec_lines:
        with open(WINSEC_LOG_FILE, "a", encoding="utf-8") as f:
            f.write("\n".join(winsec_lines) + "\n")


def make_iis_log(c_ip, method, stem, query, ua, referer, status, sc_bytes, event_id=4000):
    now = datetime.now(timezone.utc)
    d_str = now.strftime("%Y-%m-%d")
    t_str = now.strftime("%H:%M:%S")
    cs_bytes = random.randint(380, 1280)
    time_taken = random.randint(4, 190) if status != "500" else random.randint(900, 2600)
    raw = f"{d_str} {t_str} {SERVER_IP} {method} {stem} {query} 443 - {c_ip} {ua} {referer} {status} 0 0 {sc_bytes} {cs_bytes} {time_taken}"
    return {
        "_time": time.time(),
        "host": HOSTNAME,
        "source": "C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex.log",
        "sourcetype": "iis_w3c",
        "EventID": event_id,
        "_raw": raw
    }


def make_winsec_log(event_id, message, target_user="Administrator", ip=ATTACKER_IP, logon_type=None, status_code=None):
    payload = {
        "_time": time.time(),
        "host": HOSTNAME,
        "source": "WinEventLog:Security",
        "sourcetype": "win_security",
        "EventID": event_id,
        "TargetUserName": target_user,
        "IpAddress": ip,
        "Message": message
    }
    if logon_type:
        payload["LogonType"] = logon_type
    if status_code:
        payload["Status"] = status_code
    return payload


def send_to_cribl(events, scenario_tag):
    ndjson_payload = ("\n".join(json.dumps(e) for e in events) + "\n").encode("utf-8")
    req = urllib.request.Request(
        CRIBL_BULK_URL,
        data=ndjson_payload,
        headers={"Content-Type": "application/x-ndjson"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Status: {resp.status} | Göndərildi: {len(events):2d} event | {scenario_tag}")
    except urllib.error.HTTPError as e:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] [HTTP XƏTA] Kod: {e.code} - {e.reason}")
    except Exception as ex:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] [BAĞLANTI XƏTASI] Cribl-a qoşulmaq olmadı: {ex}")


def run_stream():
    init_local_files()
    print("=" * 72)
    print(f" WINDOWS STREAM BAŞLADI -> {CRIBL_BULK_URL}")
    print(" Mənbələr: Windows IIS (4000-4003) & Windows Security (4624, 4625, 4688, 4720)")
    print(" Dayandırmaq üçün: Ctrl + C")
    print("=" * 72)

    weights = [x[5] for x in NORMAL_ENDPOINTS]
    cycle = 0

    try:
        while True:
            cycle += 1
            batch = []
            scenario_tag = "Normal Trafik (IIS: 4000, WinSec: 4624)"

            # 1. Normal IIS Trafik (EventID: 4000)
            for _ in range(random.randint(4, 7)):
                ep = random.choices(NORMAL_ENDPOINTS, weights=weights, k=1)[0]
                batch.append(make_iis_log(
                    random.choice(CLIENT_IPS), ep[0], ep[1], ep[2],
                    random.choice(USER_AGENTS), f"https://{PUBLIC_IP}/", ep[3], ep[4],
                    event_id=4000
                ))

            # 2. Normal Windows Logon (EventID: 4624)
            batch.append(make_winsec_log(
                4624,
                "An account was successfully logged on.",
                target_user="svc_webpool",
                ip="172.31.10.5",
                logon_type="3"
            ))

            # 3. Hər 2-ci dövrdə və ya 45% ehtimalla Hücum Ssenarisi
            if cycle % 2 == 0 or random.random() < 0.45:
                attack_type = random.choice(["bruteforce", "sqli_xss", "winsec_bruteforce", "winsec_privesc"])

                if attack_type == "bruteforce":
                    for path in random.sample(BRUTEFORCE_PATHS, 22):
                        batch.append(make_iis_log(
                            ATTACKER_IP, "GET", path, "-", "Gobuster/3.6", "-", "404", "1383",
                            event_id=4001
                        ))
                    scenario_tag = "HÜCUM -> IIS Dir Brute-Force (22x EventID: 4001)"

                elif attack_type == "sqli_xss":
                    atk = random.choice(SQLI_XSS_ATTACKS)
                    batch.append(make_iis_log(
                        ATTACKER_IP, atk[0], atk[1], atk[2], "sqlmap/1.8.4", f"https://{PUBLIC_IP}/login.asp",
                        atk[3], atk[4], event_id=atk[5]
                    ))
                    scenario_tag = f"HÜCUM -> {atk[6]} (EventID: {atk[5]})"

                elif attack_type == "winsec_bruteforce":
                    for _ in range(6):
                        batch.append(make_winsec_log(
                            4625,
                            "An account failed to log on.",
                            target_user="Administrator",
                            ip=ATTACKER_IP,
                            logon_type="10",
                            status_code="0xC000006D"
                        ))
                    scenario_tag = "HÜCUM -> WinSec RDP/SMB Brute-Force (6x EventID: 4625)"

                elif attack_type == "winsec_privesc":
                    batch.append(make_winsec_log(
                        4688,
                        "A new process has been created: powershell.exe -enc SQBFAFgA",
                        target_user="Administrator",
                        ip=ATTACKER_IP
                    ))
                    batch.append(make_winsec_log(
                        4720,
                        "A user account was created: backdoor_admin",
                        target_user="backdoor_admin",
                        ip=ATTACKER_IP
                    ))
                    scenario_tag = "HÜCUM -> WinSec PowerShell & UserAdd (EventID: 4688, 4720)"

            save_events_locally(batch)
            send_to_cribl(batch, scenario_tag)
            time.sleep(2)

    except KeyboardInterrupt:
        print("\n[DAYANDIRILDI] Windows stream istifadəçi tərəfindən saxlanıldı.")
        sys.exit(0)


if __name__ == "__main__":
    run_stream()