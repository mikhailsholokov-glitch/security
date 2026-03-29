from sqlalchemy import Column, String, Integer, ForeignKey, DateTime
from sqlalchemy.orm import relationship
import datetime
from database import Base

class Scan(Base):
    __tablename__ = "scans"
    id = Column(String, primary_key=True, index=True)
    target = Column(String)
    platform = Column(String)
    status = Column(String, default="running")
    progress = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan", lazy="selectin")
    logs = relationship("Log", back_populates="scan", cascade="all, delete-orphan", lazy="selectin")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"), index=True)
    title = Column(String)
    severity = Column(String)
    description = Column(String)
    solution = Column(String)
    
    scan = relationship("Scan", back_populates="vulnerabilities")

class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"), index=True)
    message = Column(String)
    
    scan = relationship("Scan", back_populates="logs")
