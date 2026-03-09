from app.api.routes_reports import router as report_router
from app.ingestion.file_watcher import start_file_watcher
from app.api.routes_auth import router as auth_router
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from app.database.db import engine
from app.database import models
from app.api.routes_logs import router as log_router
from app.api.routes_dashboard import router as dashboard_router
from app.ingestion.syslog_listener import start_syslog_listener
from dotenv import load_dotenv
from app.ingestion.network_monitor import start_network_monitor
import threading
from app.api.routes_update import router as update_router
from app.ingestion.usb_monitor import scan_usb_logs
from app.api.routes_admin import router as admin_router

threading.Thread(target=start_network_monitor, daemon=True).start()
threading.Thread(target=scan_usb_logs, daemon=True).start()

load_dotenv()
app = FastAPI(title="GARRISON: Portable Log Analysis Tool")

app.include_router(auth_router)

app.include_router(report_router)

app.include_router(update_router)

app.include_router(admin_router)

models.Base.metadata.create_all(bind=engine)

start_syslog_listener()

start_file_watcher()

app.include_router(log_router)
app.include_router(dashboard_router)

app.mount("/static", StaticFiles(directory="app/static"), name="static")

templates = Jinja2Templates(directory="app/templates")


@app.get("/")
def home():
    return {"message": "Portable Log Analysis Tool Running"}