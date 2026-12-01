import re
import logging
from collections import Counter

LOG_FILE = "/var/log/auth.log"
FAILED_LOG = "AGENT_22/detection_failed.log"
SUCCESS_LOG = "AGENT_22/detection_success.log"

def make_logger(name, filename):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    file_handler = logging.FileHandler(filename, mode='w')
    file_handler.setFormatter(fmt)
    screen_handler = logging.StreamHandler()
    screen_handler.setFormatter(fmt)
    logger.addHandler(file_handler)
    logger.addHandler(screen_handler)
    return logger

failed_logger = make_logger("failed", FAILED_LOG)
success_logger = make_logger("success", SUCCESS_LOG)

def scan_log():
    failed = Counter()
    success = Counter()
    with open(LOG_FILE) as f:
        for line in f:
            low = line.lower()
            if "failed password" in low:
                match = re.search(r'^(\w{3}\s+\d+\s+[\d:]+).*for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    time, user, ip = match.group(1), match.group(2), match.group(3)
                    if "invalid user" in low:
                        attack_type = "invalid-user probe"
                    elif user == "root":
                        attack_type = "root login attempt"
                    else:
                        attack_type = "credential attempt"
                    failed[(time, user, ip, attack_type)] += 1
            elif "accepted password" in low:
                match = re.search(r'^(\w{3}\s+\d+\s+[\d:]+).*for (\S+) from (\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    time, user, ip = match.group(1), match.group(2), match.group(3)
                    success[(time, user, ip)] += 1
    return failed, success

if __name__ == "__main__":
    failed, success = scan_log()

    failed_logger.info(f"Total failed logins: {sum(failed.values())}")
    for (time, user, ip, attack_type), count in failed.items():
        line = f"{time:<20}User: {user:<12}IP: {ip:<15}{attack_type:<20}Count: {count}"
        if attack_type == "invalid-user probe":
            failed_logger.warning(line)
        else:
            failed_logger.info(line)

    success_logger.info(f"Total successful logins: {sum(success.values())}")
    for (time, user, ip), count in success.items():
        line = f"{time:<20}User: {user:<12}IP: {ip:<15}Count: {count}"
        success_logger.info(line)