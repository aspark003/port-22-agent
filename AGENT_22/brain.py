import asyncio
import json
import ollama
from eyes import JOURNALCTL, main
import pandas as pd

with open("attack_dict.json") as f:
    attack_data = json.load(f)

techniques = []
tech_names = ["NO MATCHING NAMES"]
tech_ids = ["NO MATCHING IDS"]

for obj in attack_data['objects']:
    if obj.get("type") != "attack-pattern":
        continue
    if obj.get("revoked") or obj.get("x_mitre_deprecated"):
        continue

    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            tech_id = ref.get("external_id")
            if "Linux" in obj.get("x_mitre_platforms", []) and "SSH" in obj.get("description", ""):
                techniques.append(f"{obj['name']} ({tech_id})")
                tech_names.append(obj["name"])
                tech_ids.append(tech_id)
print(techniques)


SYSTEM_RULES = f"""
role: You are a Tier 2 SOC analyst monitoring SSH on port 22.

input: The HOSTNAME, SYSLOG_TIMESTAMP, PRIORITY, MESSAGE field from an sshd log entry.

task: Classify the input as NORMAL, SUSPICIOUS OR ATTACK, and explain why.

rules: Choose ATTACK_TYPE and MITRE_ID only from this list:

{chr(10).join(techniques)}
If none fits, write "NO MATCHING NAMES" for ATTACK_TYPE. 
If none fits, write "NO MATCHING IDS" for MITRE_ID.
Copy HOSTNAME, SYSLOG_TIMESTAMP, PRIORITY, and MESSAGE exactly as given. Never change them.

output: Answer as a json format.
"""

ANSWER_SHAPE = {
    "type": "object",
    "properties": {
        "ATTACK_TYPE": {"type": "string", "enum": tech_names},
        "MITRE_ID": {"type": "string", "enum": tech_ids},
        "HOSTNAME": {"type": "string"},
        "SYSLOG_TIMESTAMP": {"type": "string"},
        "PRIORITY": {"type": "string"},
        "MESSAGE": {"type": "string"},
    },
    "required": ["ATTACK_TYPE", "MITRE_ID", "HOSTNAME", "SYSLOG_TIMESTAMP", "PRIORITY", "MESSAGE"],
}

print("Eyes and brain on. Watching......\n")


async def run() -> None:
    async for entry in main(JOURNALCTL):
        data = json.loads(entry)
        line = (
                              f"HOSTNAME:{data['HOSTNAME']}, "
                              f"SYSLOG_TIMESTAMP:{data['SYSLOG_TIMESTAMP']}, "
                              f"PRIORITY:{data['PRIORITY']}, "
                              f"MESSAGE:{data['MESSAGE']}")
        
        reply = ollama.chat(
            model="llama3.1:8b",
            messages=[
                        {"role": "system", "content": SYSTEM_RULES},
                        {"role": "user", "content": line},
            ],
            format=ANSWER_SHAPE,
            options={"temperature": 0},
        )
        print(reply["message"]["content"])
  


asyncio.run(run())