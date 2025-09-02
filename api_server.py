from fastapi import FastAPI
from pydantic import BaseModel
from typing import Dict

app = FastAPI(title="IoMT Sentinel API")

device_scores: Dict[str, dict] = {}

class ScorePayload(BaseModel):
    mac_address: str
    pkt_sec: float
    bytes_sec: float
    dest_count: int
    avg_payload: float
    patch_status: str

@app.post("/score")
def receive_score(payload: ScorePayload):
    device_scores[payload.mac_address] = payload.dict()
    print(f"📥 Received score from {payload.mac_address}: {payload.dict()}")
    return {"status": "ok"}

@app.get("/dashboard")
def get_dashboard():
    return {"devices": device_scores}
