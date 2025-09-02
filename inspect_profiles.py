# inspect_profiles.py
import joblib

PROFILES_FILE = 'device_profiles.joblib'

try:
    profiles = joblib.load(PROFILES_FILE)
    print("--- Trained Device Profiles ---")
    for device_type, stats in profiles.items():
        print(f"\nDEVICE TYPE: {device_type}")
        print(f"  Packets/sec: mean={stats['pkt_sec']['mean']:.2f}, std={stats['pkt_sec']['std']:.2f}")
        print(f"  Bytes/sec:   mean={stats['bytes_sec']['mean']:.2f}, std={stats['bytes_sec']['std']:.2f}")
    print("-----------------------------")

except FileNotFoundError:
    print(f"Error: Could not find '{PROFILES_FILE}'. Did you run train_profiles.py?")