from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.database.models import Log
from app.parsing.parser import parse_auth_log
from app.parsing.normalizer import normalize_event
from app.detection.rule_engine import evaluate_rules
import json

router = APIRouter()


@router.post("/ingest")
def ingest_log(log_data: dict, db: Session = Depends(get_db)):

    raw_message = log_data.get("log")

    parsed = parse_auth_log(raw_message)
    normalized = normalize_event(parsed)

    if not normalized:
        return {"status": "ignored", "reason": "Not a valid auth log"}

    db_log = Log(
        source=normalized["source"],
        timestamp=normalized["timestamp"],
        raw_message=raw_message,
        normalized_message=json.dumps(normalized),
        severity=normalized["severity"]
    )

    db.add(db_log)
    db.commit()
    db.refresh(db_log)

    # Evaluate rules AFTER log is stored
    rule_result = evaluate_rules(db, normalized, db_log.id)

    response = {
        "status": "stored",
        "event_type": normalized["event_type"],
        "severity": normalized["severity"],
        "rule_evaluation": rule_result
    }

    return response