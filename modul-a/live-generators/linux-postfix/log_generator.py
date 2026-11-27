import random
from datetime import datetime, timezone

HOST = "mail-server"

AUTH_NOISE = [
    "CRON[1567]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0) event_id=1001",
    "CRON[1567]: pam_unix(cron:session): session closed for user root event_id=1002",
    "systemd-logind[724]: New session '81' of user 'ubuntu' with class 'user' and type 'tty'. event_id=1003",
]

AUTH_ATTACKS = [
    "sshd[4120]: Failed password for invalid user admin from 185.220.101.45 port 54321 ssh2 event_id=2001",
    "sshd[4122]: Failed password for root from 91.240.118.172 port 39812 ssh2 event_id=2002",
    "sshd[4125]: Accepted password for ubuntu from 185.220.101.45 port 54329 ssh2 event_id=2003",
    "sudo[4130]:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/bin/bash event_id=2004",
    "sudo[4135]: pam_unix(sudo:auth): authentication failure; logname=ubuntu uid=1000 euid=0 tty=/dev/pts/0 ruser=ubuntu rhost=  user=ubuntu event_id=2005",
    "useradd[4140]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash event_id=2006",
    "usermod[4142]: add 'backdoor' to group 'sudo' event_id=2007",
]

MAIL_NOISE = [
    "postfix/smtpd[8810]: connect from unknown[192.168.1.55] event_id=3001",
    "postfix/smtpd[8810]: disconnect from unknown[192.168.1.55] ehlo=1 quit=1 commands=2 event_id=3002",
]

MAIL_EVENTS = [
    "postfix/smtpd[8821]: warning: unknown[45.155.205.93]: SASL LOGIN authentication failed: UGFzc3dvcmQ6 event_id=3101",
    "postfix/smtpd[8825]: NOQUEUE: reject: RCPT from unknown[103.145.13.42]: 554 5.7.1 <victim@external.com>: Relay access denied; from=<spam@evil.org> to=<victim@external.com> proto=ESMTP event_id=3102",
    "postfix/qmgr[1204]: 9F4A21C08E: from=<hr@company.local>, size=1420, nrcpt=1 (queue active) event_id=3103",
    "postfix/smtp[8830]: 9F4A21C08E: to=<employee@company.local>, relay=127.0.0.1[127.0.0.1]:10024, delay=0.45, status=sent (250 2.0.0 Ok) event_id=3104",
    "postfix/qmgr[1204]: 9F4A21C08E: removed event_id=3105",
]


def generate_batch():
    """Generates a batch of Syslog lines (ISO 8601) with event_id mixing normal traffic and security alerts."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    batch = []

    if random.random() < 0.4:
        batch.append(f"{now} {HOST} {random.choice(AUTH_NOISE)}")
    batch.append(f"{now} {HOST} {random.choice(AUTH_ATTACKS)}")

    if random.random() < 0.4:
        batch.append(f"{now} {HOST} {random.choice(MAIL_NOISE)}")
    batch.append(f"{now} {HOST} {random.choice(MAIL_EVENTS)}")

    return batch