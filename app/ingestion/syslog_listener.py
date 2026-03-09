import socket
import threading
from app.database.db import SessionLocal
from app.parsing.parser import parse_auth_log
from app.parsing.normalizer import normalize_event
from app.database.models import Log
from app.detection.rule_engine import evaluate_rules
import json
from app.detection.anomaly_engine import run_anomaly_detection


from app.core.config import settings
SYSLOG_PORT = settings.SYSLOG_PORT

def handle_syslog_message(message: str):
    db = SessionLocal()

    parsed = parse_auth_log(message)
    normalized = normalize_event(parsed)

    if not normalized:
        db.close()
        return

    db_log = Log(
        source=normalized["source"],
        timestamp=normalized["timestamp"],
        raw_message=message,
        normalized_message=json.dumps(normalized),
        severity=normalized["severity"]
    )

    db.add(db_log)
    db.commit()
    db.refresh(db_log)

    evaluate_rules(db, normalized, db_log.id)
    run_anomaly_detection(db, normalized, db_log.id)

    db.close()


def start_syslog_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SYSLOG_PORT))

    print(f"[+] Syslog server listening on UDP {SYSLOG_PORT}")

    while True:
        data, addr = sock.recvfrom(4096)
        message = data.decode("utf-8").strip()
        print(f"[SYSLOG RECEIVED] {addr} → {message}")
        handle_syslog_message(message)


def start_syslog_listener():
    thread = threading.Thread(target=start_syslog_server, daemon=True)
    thread.start()