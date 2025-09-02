import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

# Configuration
NUM_RECORDS = 5000
OUTPUT_FILE = 'data/telemetry.csv'
REGISTRY_FILE = 'data/device_registry.csv'

# Define normal behavior profiles for different device types.
# Each tuple represents (mean, standard_deviation).
PROFILES = {
    'patient_monitor': {'pkt_sec': (5, 2), 'bytes_sec': (1500, 500), 'dest_count': (3, 1), 'avg_payload': (300, 50)},
    'infusion_pump': {'pkt_sec': (2, 1), 'bytes_sec': (200, 50), 'dest_count': (2, 1), 'avg_payload': (100, 20)},
    'xray_machine': {'pkt_sec': (0.5, 0.2), 'bytes_sec': (5000, 2000), 'dest_count': (2, 1), 'avg_payload': (10000, 4000)},
    'ventilator': {'pkt_sec': (40, 15), 'bytes_sec': (50000, 20000), 'dest_count': (4, 1), 'avg_payload': (80, 15)}
}

def generate_data():
    """Generates synthetic telemetry data based on device profiles."""
    try:
        registry = pd.read_csv(REGISTRY_FILE)
    except FileNotFoundError:
        print(f"Error: `{REGISTRY_FILE}` not found. Please create it first.")
        return

    device_list = registry.to_dict('records')
    telemetry_data = []
    start_time = datetime.now()

    print(f"Generating {NUM_RECORDS} telemetry records...")

    for i in range(NUM_RECORDS):
        # Pick a random device from the registry
        device = random.choice(device_list)
        mac = device['mac_address']
        dtype = device['device_type']
        
        # Get the behavior profile for the device type, or use a default
        profile = PROFILES.get(dtype, PROFILES['patient_monitor'])

        # Generate data with randomness based on the profile's mean and std dev
        pkt_sec = max(0, np.random.normal(*profile['pkt_sec']))
        bytes_sec = max(0, np.random.normal(*profile['bytes_sec']))
        dest_count = max(1, int(np.random.normal(*profile['dest_count'])))
        avg_payload = max(0, np.random.normal(*profile['avg_payload']))
        
        timestamp = start_time - timedelta(seconds=i*5)

        telemetry_data.append({
            'timestamp': timestamp.isoformat(),
            'mac_address': mac,
            'pkt_sec': round(pkt_sec, 2),
            'bytes_sec': round(bytes_sec, 2),
            'dest_count': dest_count,
            'avg_payload': round(avg_payload, 2)
        })

    # Create a DataFrame and save to CSV
    df = pd.DataFrame(telemetry_data)
    df.to_csv(OUTPUT_FILE, index=False)
    print(f"✅ Successfully generated and saved data to {OUTPUT_FILE}")

if __name__ == "__main__":
    generate_data()
