from fastapi import APIRouter, Request, Depends
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.database import db
from app.database.db import get_db
from app.database.models import Log, Alert, User
from app.core.security import verify_session_token, verify_password

import csv
import os
from datetime import datetime

router = APIRouter()


@router.post("/admin/clear-logs")
async def clear_logs(request: Request, db: Session = Depends(get_db)):

    form = await request.form()
    password = form.get("password")

    token = request.cookies.get("session_token")
    username = verify_session_token(token)

    if not username:
        return {"error": "Unauthorized"}

    user = db.query(User).filter(User.username == username).first()

    if not user or user.role != "admin":
        return {"error": "Admin only"}

    if not verify_password(password, user.password_hash):
        return {"error": "Invalid password"}

    logs = db.query(Log).order_by(Log.created_at.desc()).all()
    alerts = db.query(Alert).order_by(Alert.created_at.desc()).all()

    backup_dir = "backups"
    os.makedirs(backup_dir, exist_ok=True)

    file_path = f"{backup_dir}/vkz_soc_backup_{int(datetime.utcnow().timestamp())}.csv"

    with open(file_path, "w", newline="") as f:

        writer = csv.writer(f)

        # ---------------- LOGS ----------------
        writer.writerow(["===== LOGS ====="])
        writer.writerow([
            "id",
            "source",
            "timestamp",
            "raw_message",
            "severity",
            "created_at"
        ])

        for log in logs:
            writer.writerow([
                log.id,
                log.source,
                log.timestamp,
                log.raw_message,
                log.severity,
                log.created_at
            ])

        writer.writerow([])

        # ---------------- ALERTS ----------------
        writer.writerow(["===== ALERTS ====="])
        writer.writerow([
            "id",
            "log_id",
            "rule_name",
            "detection_type",
            "severity",
            "mitre_tactic",
            "mitre_technique",
            "created_at"
        ])

        for alert in alerts:
            writer.writerow([
                alert.id,
                alert.log_id,
                alert.rule_name,
                alert.detection_type,
                alert.severity,
                alert.mitre_tactic,
                alert.mitre_technique,
                alert.created_at
            ])

    # delete alerts first
    db.query(Alert).delete()

    # delete logs
    db.query(Log).delete()

    db.commit()

    return FileResponse(
        file_path,
        media_type="text/csv",
        filename="vkz_soc_backup.csv"
    )