import os

class Settings:
    APP_NAME = "Portable Log Analysis Tool"
    SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", 1514))
    SESSION_EXPIRY = int(os.getenv("SESSION_EXPIRY", 3600))
    WATCH_DIRECTORY = os.getenv("WATCH_DIRECTORY", "./logs")
settings = Settings()