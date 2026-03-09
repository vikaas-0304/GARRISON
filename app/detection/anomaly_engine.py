from collections import defaultdict
import time
from app.database.db import SessionLocal
from app.database.models import Alert

# tracking structures
failed_login_tracker = defaultdict(list)
event_frequency = defaultdict(int)

BRUTE_FORCE_THRESHOLD = 10
BRUTE_FORCE_WINDOW = 60


def detect_bruteforce(log):

    message = log.raw_message.lower()

    if "failed password" not in message:
        return

    src = log.source or "unknown"

    now = time.time()

    failed_login_tracker[src].append(now)

    failed_login_tracker[src] = [
        t for t in failed_login_tracker[src]
        if now - t < BRUTE_FORCE_WINDOW
    ]

    if len(failed_login_tracker[src]) >= BRUTE_FORCE_THRESHOLD:

        db = SessionLocal()

        alert = Alert(
            log_id=log.id,
            rule_name="SSH_BRUTE_FORCE",
            detection_type="anomaly",
            severity="HIGH",
            mitre_tactic="Credential Access",
            mitre_technique="Brute Force"
        )

        db.add(alert)
        db.commit()
        db.close()

        failed_login_tracker[src].clear()


def detect_rare_event(log):

    key = log.normalized_message

    event_frequency[key] += 1

    if event_frequency[key] == 1:

        db = SessionLocal()

        alert = Alert(
            log_id=log.id,
            rule_name="RARE_EVENT",
            detection_type="anomaly",
            severity="LOW",
            mitre_tactic="Discovery",
            mitre_technique="Unusual Activity"
        )

        db.add(alert)
        db.commit()
        db.close()


def run_anomaly_detection(log):

    detect_bruteforce(log)
    detect_rare_event(log)