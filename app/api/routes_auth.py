from app.core.security import create_session_token, SESSION_EXPIRY_SECONDS
from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.database.models import User
from app.core.security import hash_password, verify_password
from fastapi.templating import Jinja2Templates
from datetime import datetime, timedelta

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


MAX_FAILED_ATTEMPTS = 5
PERMANENT_BLOCK_LIMIT = 10
LOCK_TIME_MINUTES = 5


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@router.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):

    form = await request.form()
    username = form.get("username")
    password = form.get("password")

    user = db.query(User).filter(User.username == username).first()

    if not user:
        return RedirectResponse("/login?error=Invalid credentials", status_code=302)

    # 🚫 Permanent block check
    if user.is_blocked:
        return RedirectResponse("/login?error=Account permanently blocked", status_code=302)

    # ⏳ Temporary lock check
    if user.lock_until and user.lock_until > datetime.utcnow():
        return RedirectResponse("/login?error=Account temporarily locked", status_code=302)

    # 🔐 Password check
    if not verify_password(password, user.password_hash):

        user.failed_attempts += 1

        # Temporary lock
        if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
            user.lock_until = datetime.utcnow() + timedelta(minutes=LOCK_TIME_MINUTES)

        # Permanent block
        if user.failed_attempts >= PERMANENT_BLOCK_LIMIT:
            user.is_blocked = 1

        db.commit()

        return RedirectResponse("/login?error=Invalid credentials", status_code=302)

    # ✅ Successful login
    user.failed_attempts = 0
    user.lock_until = None
    db.commit()

    token = create_session_token(user.username)

    response = RedirectResponse("/dashboard", status_code=302)

    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        samesite="Lax",
        max_age=SESSION_EXPIRY_SECONDS
    )

    return response

@router.get("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("session_user")
    return response