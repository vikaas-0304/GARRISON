from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time
from app.database import db
from app.database.db import SessionLocal
from app.database.models import Alert
import os


THREAT_INTEL_FILE = "rules/threat_intel_ips.txt"

malicious_ips = set()

intel_alert_tracker = {}
INTEL_COOLDOWN = 60

def load_threat_intel():

    if not os.path.exists(THREAT_INTEL_FILE):
        return

    with open(THREAT_INTEL_FILE) as f:
        for line in f:
            ip = line.strip()
            if ip:
                malicious_ips.add(ip)

    print(f"[+] Loaded {len(malicious_ips)} threat intelligence IPs")


def detect_threat_intel(packet):

    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    # Ignore localhost traffic
    if src_ip.startswith("127.") or dst_ip.startswith("127."):
        return

    if src_ip in malicious_ips or dst_ip in malicious_ips:

        print(f"[CRITICAL] Threat intelligence match: {src_ip} -> {dst_ip}")

        db = SessionLocal()

        alert = Alert(
            rule_name="THREAT_INTEL_MATCH",
            detection_type="threat_intel",
            severity="CRITICAL",
            mitre_tactic="Command and Control",
            mitre_technique="Malicious Network Communication"
        )

        db.add(alert)
        db.commit()
        db.close()


port_scan_tracker = defaultdict(list)

SCAN_THRESHOLD = 10
SCAN_WINDOW = 5  # seconds
last_alert_time = {}
ALERT_COOLDOWN = 30  # seconds

def detect_port_scan(packet):

    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return

    src_ip = packet[IP].src
    dst_port = packet[TCP].dport

    now = time.time()

    port_scan_tracker[src_ip].append((dst_port, now))

    # remove old entries
    port_scan_tracker[src_ip] = [
        (p, t) for p, t in port_scan_tracker[src_ip]
        if now - t < SCAN_WINDOW
    ]

    unique_ports = {p for p, t in port_scan_tracker[src_ip]}

    if len(unique_ports) >= SCAN_THRESHOLD:

        if src_ip in last_alert_time:
            if time.time() - last_alert_time[src_ip] < ALERT_COOLDOWN:
                return

        last_alert_time[src_ip] = time.time()

        print(f"[ALERT] Possible port scan from {src_ip}")

        db = SessionLocal()

        alert = Alert(
            rule_name="PORT_SCAN_DETECTED",
            detection_type="network",
            severity="HIGH",
            mitre_tactic="Reconnaissance",
            mitre_technique="Active Scanning"
        )

        db.add(alert)
        db.commit()
        db.close()

def packet_handler(packet):

    if packet.haslayer(TCP) and packet[TCP].flags == "S":
        print(packet.summary())
        
    detect_port_scan(packet)
    detect_threat_intel(packet)

def start_network_monitor():

    print("[+] Network IDS started")

    load_threat_intel()

    sniff(
        iface="lo",
        prn=packet_handler,
        store=False
    )