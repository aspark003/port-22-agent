"""eyes.py: watches SSH logins live and hands out clean events."""
import json
import re
import subprocess
from datetime import datetime

# ---- settings (all in one place) ----
CURSOR_FILE = "AGENT_22/logs/eyes.cursor"   # bookmark so restarts never miss or repeat
JOURNAL_CMD = [
    "journalctl", "-f",
    "-u", "ssh", "-t", "sshd",
    "-g", "Failed password|Accepted",
    "-o", "json",
    f"--cursor-file={CURSOR_FILE}",
]

# pulls result, method, user, IP and port out of the MESSAGE sentence
LOGIN_RE = re.compile(
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)


def parse(entry):
    """Turn one journal entry (dict) into a small clean event, or None."""
    match = LOGIN_RE.search(entry.get("MESSAGE", ""))
    if not match:
        return None
    micro = int(entry.get("__REALTIME_TIMESTAMP", "0"))
    return {
        "time": datetime.fromtimestamp(micro / 1_000_000).isoformat(),
        "pid": entry.get("_PID"),
        "result": "failed" if match["result"] == "Failed" else "success",
        "method": match["method"],     # password or publickey
        "user": match["user"],
        "ip": match["ip"],
        "port": int(match["port"]),     # the visitor's port, not yours
        "raw": entry.get("MESSAGE"),
    }


def watch():
    """Run journalctl forever and yield one clean event per login."""
    proc = subprocess.Popen(JOURNAL_CMD, stdout=subprocess.PIPE, text=True)
    for line in proc.stdout:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue                    # skip anything that isn't a full entry
        event = parse(entry)
        if event:
            yield event                 # hand it to whoever is calling (the body)


# ---- test this file by itself: python3 AGENT_22/eyes.py ----
if __name__ == "__main__":
    print("Eyes open. Watching SSH logins...")
    for event in watch():
        print(json.dumps(event, indent=4))
