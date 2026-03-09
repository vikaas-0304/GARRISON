import os
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from app.database.db import SessionLocal
from app.parsing.parser import parse_auth_log
from app.parsing.normalizer import normalize_event
from app.database.models import Log
from app.detection.rule_engine import evaluate_rules
from app.core.config import settings
from app.detection.anomaly_engine import run_anomaly_detection

import json


class LogFileHandler(FileSystemEventHandler):

    def on_modified(self, event):
        if event.is_directory:
            return

        try:
            with open(event.src_path, "r") as f:
                lines = f.readlines()[-10:]  # read last 10 lines

            for line in lines:
                process_log_line(line.strip())

        except Exception as e:
            print(f"[Watcher Error] {e}")


def process_log_line(message: str):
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

    db.close()


def start_file_watcher():
    directory = settings.WATCH_DIRECTORY

    if not os.path.exists(directory):
        os.makedirs(directory)

    observer = Observer()
    event_handler = LogFileHandler()
    observer.schedule(event_handler, directory, recursive=False)
    observer.start()

    print(f"[+] Watching directory: {directory}")

    def keep_running():
        observer.join()

    thread = threading.Thread(target=keep_running, daemon=True)
    thread.start()

import os
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from app.database.db import SessionLocal
from app.parsing.parser import parse_auth_log
from app.parsing.normalizer import normalize_event
from app.database.models import Log
from app.detection.rule_engine import evaluate_rules
from app.core.config import settings

import json


class LogFileHandler(FileSystemEventHandler):

    def on_modified(self, event):
        if event.is_directory:
            return

        try:
            with open(event.src_path, "r") as f:
                lines = f.readlines()[-10:]  # read last 10 lines

            for line in lines:
                process_log_line(line.strip())

        except Exception as e:
            print(f"[Watcher Error] {e}")


def process_log_line(message: str):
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


def start_file_watcher():
    directory = settings.WATCH_DIRECTORY

    if not os.path.exists(directory):
        os.makedirs(directory)

    observer = Observer()
    event_handler = LogFileHandler()
    observer.schedule(event_handler, directory, recursive=False)
    observer.start()

    print(f"[+] Watching directory: {directory}")

    def keep_running():
        observer.join()

    thread = threading.Thread(target=keep_running, daemon=True)
    thread.start()