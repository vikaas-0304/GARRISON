from app.core.security import verify_session_token
from fastapi.responses import RedirectResponse
from fastapi import APIRouter, Request, Depends
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.database.models import Log, Alert, User
from fastapi.templating import Jinja2Templates

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(
    request: Request,
    db: Session = Depends(get_db)
):

    token = request.cookies.get("session_token")
    user = verify_session_token(token)

    if not user:
        return RedirectResponse(url="/login", status_code=302)  

    current_user = db.query(User).filter(User.username == user).first()
    
    if not current_user:
        return RedirectResponse(url="/login", status_code=302)  
    user_role = current_user.role
    severity_filter = request.query_params.get("severity")
    search_query = request.query_params.get("search")

    logs_query = db.query(Log)

    if severity_filter:
        logs_query = logs_query.filter(Log.severity == severity_filter)

    if search_query:
        logs_query = logs_query.filter(
            Log.raw_message.contains(search_query)
        )

    logs = logs_query.order_by(Log.created_at.desc()).limit(20).all()

    alerts = db.query(Alert).order_by(Alert.created_at.desc()).limit(10).all()

    total_logs = db.query(Log).count()
    total_alerts = db.query(Alert).count()
    high_alerts = db.query(Alert).filter(Alert.severity == "HIGH").count()

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "logs": logs,
            "alerts": alerts,
            "total_logs": total_logs,
            "total_alerts": total_alerts,
            "high_alerts": high_alerts,
            "severity_filter": severity_filter,
            "user": current_user,
            "search_query": search_query
        }
    )