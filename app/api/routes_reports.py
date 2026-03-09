from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.core.security import verify_session_token
from app.reporting.report_generator import generate_soc_report
from app.database.models import Log

import csv
import os
from datetime import datetime

router = APIRouter()


@router.get("/report")
def report(request: Request, days: str = "7", db: Session = Depends(get_db)):

    # 🔐 Verify session
    token = request.cookies.get("session_token")
    user = verify_session_token(token)

    if not user:
        return {"error": "Unauthorized"}

    # 📦 FULL LOG EXPORT MODE
    if days == "all":

        logs = db.query(Log).order_by(Log.created_at.desc()).all()

        file_path = f"reports/VKZ_All_Logs_{int(datetime.utcnow().timestamp())}.csv"

        if not os.path.exists("reports"):
            os.makedirs("reports")

        with open(file_path, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)

            writer.writerow([
                "Timestamp",
                "Source",
                "Event Type",
                "Severity",
                "Raw Message"
            ])

            for log in logs:
                writer.writerow([
                    log.created_at,
                    log.source,
                    log.event_type,
                    log.severity,
                    log.raw_message
                ])

        return FileResponse(
            file_path,
            media_type="text/csv",
            filename="VKZ_All_Logs.csv"
        )

    # 📄 NORMAL PDF REPORT MODE
    else:

        try:
            days_int = int(days)
        except ValueError:
            days_int = 7

        file_path = generate_soc_report(db, days_int)

        return FileResponse(
            file_path,
            media_type="application/pdf",
            filename="VKZ_SOC_Report.pdf"
        )