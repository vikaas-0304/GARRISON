from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from .db import Base


class Log(Base):
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String(255))
    timestamp = Column(String(100))
    raw_message = Column(Text)
    normalized_message = Column(Text)
    severity = Column(String(50), default="INFO")
    created_at = Column(DateTime, default=datetime.utcnow)

    alerts = relationship("Alert", back_populates="log")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    log_id = Column(Integer, ForeignKey("logs.id"))
    rule_name = Column(String(255))
    detection_type = Column(String(50))  # rule / anomaly
    severity = Column(String(50))
    mitre_tactic = Column(String(255))
    mitre_technique = Column(String(255))
    created_at = Column(DateTime, default=datetime.utcnow)

    log = relationship("Log", back_populates="alerts")

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, default="analyst")

    failed_attempts = Column(Integer, default=0)
    lock_until = Column(DateTime, nullable=True)
    is_blocked = Column(Integer, default=0)  # 0 = active, 1 = permanently blocked