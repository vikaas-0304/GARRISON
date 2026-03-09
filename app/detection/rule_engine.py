import json
import os
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.database.models import Log, Alert

RULE_FILE_PATH = "rules/default_rules.json"


class RuleManager:

    def __init__(self):
        self.rules = {}
        self.last_modified = None
        self.load_rules()

    def load_rules(self):
        if not os.path.exists(RULE_FILE_PATH):
            print("[!] Rule file not found")
            return

        modified_time = os.path.getmtime(RULE_FILE_PATH)

        if self.last_modified is None or modified_time != self.last_modified:
            with open(RULE_FILE_PATH, "r") as f:
                self.rules = json.load(f)
                self.last_modified = modified_time
                print("[+] Rules reloaded successfully")

    def get_rules(self):
        self.load_rules()
        return self.rules


rule_manager = RuleManager()


def evaluate_rules(db: Session, normalized_event: dict, db_log_id: int):

    rules = rule_manager.get_rules()

    for rule_name, rule in rules.items():

        if normalized_event["event_type"] != rule["event_type"]:
            continue

        source_ip = normalized_event.get("source_ip")
        if not source_ip:
            continue

        time_window = datetime.utcnow() - timedelta(
            minutes=rule["time_window_minutes"]
        )

        recent_failures = (
            db.query(Log)
            .filter(Log.normalized_message.contains(source_ip))
            .filter(Log.severity == "MEDIUM")
            .filter(Log.created_at >= time_window)
            .count()
        )

        if recent_failures >= rule["threshold"]:

            alert = Alert(
                log_id=db_log_id,
                rule_name=rule_name,
                detection_type="rule",
                severity=rule["severity"],
                mitre_tactic=rule["mitre_tactic"],
                mitre_technique=rule["mitre_technique"]
            )

            db.add(alert)
            db.commit()

            return {
                "alert_triggered": True,
                "rule": rule_name,
                "severity": rule["severity"]
            }

    return {"alert_triggered": False}