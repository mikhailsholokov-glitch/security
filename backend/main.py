from fastapi import FastAPI, BackgroundTasks, Depends, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uuid
import asyncio
import os
import aiofiles
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from database import engine, Base, get_db
import models
from scanner import run_nmap_scan, run_source_scan, run_apk_scan
import json

app = FastAPI(title="SeQure Security Scanner API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup():
    for _ in range(15):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            print("Successfully connected to the database!")
            break
        except Exception as e:
            print("Database not ready yet, retrying in 2 seconds...")
            await asyncio.sleep(2)

class ScanRequest(BaseModel):
    target: str
    platform: str

@app.post("/api/scans/start")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    scan_id = str(uuid.uuid4())
    new_scan = models.Scan(id=scan_id, target=request.target, platform=request.platform, status="running", progress=0)
    db.add(new_scan)
    await db.commit()
    
    if request.platform == 'source_code':
        background_tasks.add_task(run_source_scan, scan_id, request.target)
    else:
        background_tasks.add_task(run_nmap_scan, scan_id)
        
    return {"scan_id": scan_id}

@app.post("/api/scans/upload-apk")
async def upload_apk(
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    file: UploadFile = File(...)
):
    # Validate file extension
    if not file.filename or not file.filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Only .apk files are accepted.")

    scan_id = str(uuid.uuid4())

    # Save the uploaded APK to a temp directory
    upload_dir = f"/tmp/apk_uploads/{scan_id}"
    os.makedirs(upload_dir, exist_ok=True)
    apk_path = os.path.join(upload_dir, file.filename)

    async with aiofiles.open(apk_path, "wb") as out_file:
        content = await file.read()
        await out_file.write(content)

    # Create the scan record
    new_scan = models.Scan(
        id=scan_id,
        target=file.filename,
        platform="android",
        status="running",
        progress=0
    )
    db.add(new_scan)
    await db.commit()

    background_tasks.add_task(run_apk_scan, scan_id, apk_path)
    return {"scan_id": scan_id}

@app.get("/api/scans/{scan_id}/status")
async def get_scan_status(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(models.Scan).where(models.Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        return {"error": "Not found"}
        
    v_list = [{"title": v.title, "severity": v.severity, "description": v.description, "solution": v.solution} for v in scan.vulnerabilities]
    l_list = [l.message for l in scan.logs]
    
    return {
        "id": scan.id,
        "status": scan.status,
        "target": scan.target,
        "platform": scan.platform,
        "progress": scan.progress,
        "vulnerabilities": v_list,
        "logs": l_list
    }

@app.get("/api/scans")
async def get_all_scans(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(models.Scan).order_by(models.Scan.created_at.desc()))
    scans = result.scalars().all()
    out = []
    for scan in scans:
        out.append({
            "id": scan.id,
            "status": scan.status,
            "target": scan.target,
            "platform": scan.platform,
            "progress": scan.progress,
            "vulnerabilities": [{"title": v.title, "severity": v.severity, "description": v.description, "solution": v.solution} for v in scan.vulnerabilities]
        })
    return out

@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(models.Scan).where(models.Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if scan:
        await db.delete(scan)
        await db.commit()
        return {"status": "deleted"}
    return {"error": "Not found"}
