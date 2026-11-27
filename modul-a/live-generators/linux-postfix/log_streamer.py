import socket
import time
from log_generator import generate_batch

CRIBL_HOST = "184.73.247.58"
CRIBL_PORT = 9514
INTERVAL_SECONDS = 1.5  # Sends a live batch every 1.5 seconds


def stream_logs():
    print(f"[*] Starting continuous Syslog stream to {CRIBL_HOST}:{CRIBL_PORT} ...")
    print("[*] Press Ctrl+C in terminal to stop.\n")
    total_sent = 0

    while True:
        try:
            with socket.create_connection((CRIBL_HOST, CRIBL_PORT), timeout=5) as sock:
                while True:
                    lines = generate_batch()
                    payload = "\n".join(lines) + "\n"
                    sock.sendall(payload.encode("utf-8"))
                    total_sent += len(lines)
                    print(f"[+] Sent {len(lines)} events (Total: {total_sent}) -> {lines[0][:75]}...")
                    time.sleep(INTERVAL_SECONDS)
        except (OSError, socket.error) as err:
            print(f"[!] Connection interrupted ({err}). Reconnecting in 3s...")
            time.sleep(3)
        except KeyboardInterrupt:
            print(f"\n[*] Stream stopped by user. Total events sent: {total_sent}")
            break


if __name__ == "__main__":
    stream_logs()