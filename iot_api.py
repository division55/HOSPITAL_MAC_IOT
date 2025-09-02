import pandas as pd
import joblib
from fastapi import FastAPI, Request, HTTPException
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
import uvicorn

# --- Configuration ---
ANOMALY_STD_DEV_FACTOR = 3.0
PROFILES_FILE = 'device_profiles.joblib'
REGISTRY_FILE = 'data/device_registry.csv'

# --- Global Data Store ---
DEVICE_DATA = {}

# --- Load Profiles and Registry ---
try:
    PROFILES = joblib.load(PROFILES_FILE)
    
    # <<<--- CHANGE #1: NORMALIZE THE REGISTRY ON LOAD ---
    # Load the CSV from the file
    registry_df = pd.read_csv(REGISTRY_FILE)
    # Create a normalized version of the MAC address for the index
    # This converts to lowercase and removes all hyphens/colons
    registry_df['normalized_mac'] = registry_df['mac_address'].str.lower().str.replace('[:-]', '', regex=True)
    # Set the index to the new normalized MAC
    DEVICE_REGISTRY = registry_df.set_index('normalized_mac').to_dict('index')
    # --- END OF CHANGE #1 ---
    
except FileNotFoundError:
    print("FATAL: Profiles or registry file not found.")
    print("Please run `generate_training_data.py` and `train_profiles.py` first.")
    exit()

# --- FastAPI App Setup ---
app = FastAPI()
templates = Jinja2Templates(directory="templates")

# Pydantic model for incoming data validation from your sniffer
class DeviceMetrics(BaseModel):
    mac_address: str
    pkt_sec: float
    bytes_sec: float
    dest_count: int
    avg_payload: float
    patch_status: str

# --- API Endpoints ---
@app.post("/score")
async def score_device_metrics(metrics: DeviceMetrics):
    """Receives metrics from the sniffer, scores for anomalies, and updates the global state."""
    
    # <<<--- CHANGE #2: NORMALIZE THE INCOMING MAC ADDRESS ---
    # Normalize the MAC from the sniffer to match the registry's format
    normalized_mac = metrics.mac_address.lower().replace(':', '').replace('-', '')
    # Use the original MAC for display purposes
    original_mac = metrics.mac_address
    # --- END OF CHANGE #2 ---

    # Perform the lookup using the normalized MAC
    device_info_from_registry = DEVICE_REGISTRY.get(normalized_mac, {})
    
    # 1. Anomaly Detection Logic
    anomaly_flag = "No"
    device_type = device_info_from_registry.get('device_type', 'unknown')
    profile = PROFILES.get(device_type)
    
    if profile:
        pkt_sec_threshold = profile['pkt_sec']['mean'] + (ANOMALY_STD_DEV_FACTOR * profile['pkt_sec']['std'])
        if metrics.pkt_sec > pkt_sec_threshold:
            anomaly_flag = "Yes"
            
        bytes_sec_threshold = profile['bytes_sec']['mean'] + (ANOMALY_STD_DEV_FACTOR * profile['bytes_sec']['std'])
        if metrics.bytes_sec > bytes_sec_threshold:
            anomaly_flag = "Yes"

    # 2. Update the global data store with the latest info
    DEVICE_DATA[original_mac] = {
        "mac_address": original_mac, # Store the original mac for display
        "pkt_sec": metrics.pkt_sec,
        "bytes_sec": metrics.bytes_sec,
        "dest_count": metrics.dest_count,
        "avg_payload": metrics.avg_payload,
        "patch_status": device_info_from_registry.get('patch_status', 'unknown'),
        "anomaly_flag": anomaly_flag,
        "device_type": device_type,
        "room_id": device_info_from_registry.get('room_id', 'lobby'),
        "position": device_info_from_registry.get('position', 1),
    }
    
    if anomaly_flag == "Yes":
        print(f"ALERT: Anomaly detected for {original_mac} ({device_type})")
        
    return {"status": "success", "mac_address": original_mac, "anomaly_detected": anomaly_flag}

@app.get("/api/data")
async def get_device_data():
    """Provides the raw device data as JSON for the front-end to fetch."""
    return DEVICE_DATA

@app.get("/dashboard")
async def get_dashboard(request: Request):
    """Serves the main dashboard page."""
    return templates.TemplateResponse("dashboard.html", {"request": request, "devices": DEVICE_DATA})