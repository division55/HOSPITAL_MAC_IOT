import requests
import pandas as pd
import time
import random
import sys

# --- Configuration ---
API_URL = "http://122.0.0.1:8000/score"
REGISTRY_FILE = 'data/device_registry.csv'
REPORTING_INTERVAL = 5 # seconds

def run_simulator():
    """Reads the device registry and sends simulated traffic data to the API."""
    print("🚀 Starting Fake Traffic Simulator...")
    
    try:
        # Load the list of "approved" devices
        registry_df = pd.read_csv(REGISTRY_FILE)
        if registry_df.empty:
            print("🚨 Error: Your device_registry.csv is empty. Add devices to simulate.")
            return
        print(f"✅ Found {len(registry_df)} devices to simulate in '{REGISTRY_FILE}'.")
    except FileNotFoundError:
        print(f"🚨 Error: Cannot find '{REGISTRY_FILE}'. Please create it first.")
        return

    while True:
        print("\n--- Sending new batch of simulated data ---")
        # Loop through each device in your registry
        for _, device in registry_df.iterrows():
            mac = device['mac_address']
            device_type = device['device_type']
            
            # Generate normal-looking baseline traffic
            pkt_sec = round(random.uniform(5.0, 20.0), 2)
            bytes_sec = round(pkt_sec * random.uniform(150, 600), 2)
            
            # --- Simulate an Anomaly (10% chance for each device each interval) ---
            is_anomaly = random.random() < 0.10 
            if is_anomaly:
                print(f"💥 Simulating ANOMALY for {device_type} ({mac})")
                # Make the data rate spike significantly
                bytes_sec *= random.uniform(5, 10)
            
            # Construct the payload, just like the real sniffer
            payload = {
                "mac_address": mac,
                "pkt_sec": pkt_sec,
                "bytes_sec": bytes_sec,
                "dest_count": random.randint(2, 5),
                "avg_payload": round(bytes_sec / pkt_sec if pkt_sec > 0 else 0, 2),
                "patch_status": device['patch_status']
            }

            try:
                response = requests.post(API_URL, json=payload, timeout=3)
                if response.status_code == 200:
                    print(f"  -> Sent data for {device_type} ({mac})")
                else:
                    print(f"  -> Error sending data for {mac}: Server returned {response.status_code}")
            except requests.exceptions.RequestException as e:
                print(f"🚨 CRITICAL: Could not connect to API at {API_URL}. Is the server running?")
                print("   Please start the API server in another terminal with: uvicorn iot_api:app --reload")
                sys.exit(1) # Exit if the server isn't running
                
        time.sleep(REPORTING_INTERVAL)

if __name__ == "__main__":
    run_simulator()