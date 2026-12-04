import re
import time
import logging
from collections import Counter
import requests

LOG_FILE = "/var/log/auth.log"
FAILED_LOG = "AGENT_22/detection_failed.log"
SUCCESS_LOG = "AGENT_22/detection_success.log"
POLL_SECONDS = 10

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3.1:8b"


def make_logger(name, filename):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fmt = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
        file_handler = logging.FileHandler(filename, mode="a")
        file_handler.setFormatter(fmt)
        screen_handler = logging.StreamHandler()
        screen_handler.setFormatter(fmt)
        logger.addHandler(file_handler)
        logger.addHandler(screen_handler)
    return logger


failed_logger = make_logger("failed", FAILED_LOG)
success_logger = make_logger("success", SUCCESS_LOG)


def analyze_auth_events(failed, success):
    lines = []
    for (ts, user, ip, attack_type), count in failed.items():
        lines.append(
            f"FAILED | {ts} | user={user} | ip={ip} | type={attack_type} | count={count}"
        )
    for (ts, user, ip), count in success.items():
        lines.append(f"SUCCESS | {ts} | user={user} | ip={ip} | count={count}")

    prompt = (
        "Analyze these new SSH auth events concisely (1-2 sentences). "
        "Note any suspicious activity or pattern and give one clear next step:\n"
        + "\n".join(lines)
    )

    resp = requests.post(
        OLLAMA_URL,
        json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False,
        },
        timeout=30,
    )
    resp.raise_for_status()
    return (resp.json().get("response") or "").strip()


def scan_log(seen_lines):
    failed = Counter()
    success = Counter()
    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line_id = line.rstrip("\n")
            if line_id in seen_lines:
                continue
            seen_lines.add(line_id)

            low = line.lower()
            if "failed password" in low:
                match = re.search(
                    r"^(\w{3}\s+\d+\s+[\d:]+).*for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)",
                    line,
                )
                if match:
                    ts, user, ip = match.group(1), match.group(2), match.group(3)
                    if "invalid user" in low:
                        attack_type = "invalid-user probe"
                    elif user == "root":
                        attack_type = "root login attempt"
                    else:
                        attack_type = "credential attempt"
                    failed[(ts, user, ip, attack_type)] += 1
            elif "accepted password" in low:
                match = re.search(
                    r"^(\w{3}\s+\d+\s+[\d:]+).*for (\S+) from (\d+\.\d+\.\d+\.\d+)",
                    line,
                )
                if match:
                    ts, user, ip = match.group(1), match.group(2), match.group(3)
                    success[(ts, user, ip)] += 1
    return failed, success


def run_forever():
    seen_lines = set()
    print(f"[auth-watcher] started - polling {LOG_FILE} every {POLL_SECONDS}s")
    while True:
        try:
            failed, success = scan_log(seen_lines)

            if failed:
                failed_logger.info(f"New failed logins: {sum(failed.values())}")
                for (ts, user, ip, attack_type), count in failed.items():
                    msg = f"{ts:<20}User: {user:<12}IP: {ip:<15}{attack_type:<20}Count: {count}"
                    if attack_type == "invalid-user probe":
                        failed_logger.warning(msg)
                    else:
                        failed_logger.info(msg)

            if success:
                success_logger.info(f"New successful logins: {sum(success.values())}")
                for (ts, user, ip), count in success.items():
                    msg = f"{ts:<20}User: {user:<12}IP: {ip:<15}Count: {count}"
                    success_logger.info(msg)

            if failed or success:
                try:
                    summary = analyze_auth_events(failed, success)
                    if summary:
                        failed_logger.info(f"AI summary: {summary}")
                except Exception as ai_err:
                    failed_logger.warning(f"AI summary skipped: {ai_err}")
        except Exception as e:
            print(f"[auth-watcher] error: {e}")

        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    run_forever()