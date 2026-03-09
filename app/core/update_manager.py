import os
import json

RULE_FILE = "rules/detection_rules.json"
THREAT_FILE = "rules/threat_intel_ips.txt"

rules = []
threat_ips = set()


def load_rules():
    global rules

    if not os.path.exists(RULE_FILE):
        return

    with open(RULE_FILE) as f:
        rules = json.load(f)

    print(f"[+] Loaded {len(rules)} detection rules")


def load_threat_intel():
    global threat_ips

    if not os.path.exists(THREAT_FILE):
        return

    with open(THREAT_FILE) as f:
        for line in f:
            ip = line.strip()
            if ip:
                threat_ips.add(ip)

    print(f"[+] Loaded {len(threat_ips)} threat intelligence IPs")


def reload_all():

    print("[+] Reloading detection environment")

    load_rules()
    load_threat_intel()

    print("[+] Update complete")