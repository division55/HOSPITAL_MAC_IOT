import pandas as pd
import joblib

# Configuration
TELEMETRY_FILE = 'data/telemetry.csv'
REGISTRY_FILE = 'data/device_registry.csv'
OUTPUT_PROFILES_FILE = 'device_profiles.joblib'

def train_and_save_profiles():
    """Trains statistical profiles from telemetry data and saves them."""
    print("Loading data for training...")
    try:
        telemetry_df = pd.read_csv(TELEMETRY_FILE)
        registry_df = pd.read_csv(REGISTRY_FILE)
    except FileNotFoundError as e:
        print(f"Error: Could not find data file. {e}")
        print("Please run `generate_training_data.py` first to create 'telemetry.csv'.")
        return

    # Merge the two dataframes to associate telemetry data with device types
    df = pd.merge(telemetry_df, registry_df, on='mac_address')
    
    # Define the specific metrics we want to create a profile for
    metrics_to_profile = ['pkt_sec', 'bytes_sec', 'dest_count', 'avg_payload']
    
    # Group the data by device type and calculate the mean and standard deviation for each metric
    # This creates a statistical baseline for "normal" behavior
    profiles = df.groupby('device_type')[metrics_to_profile].agg(['mean', 'std']).to_dict('index')
    
    # Restructure the dictionary to be more intuitive (e.g., profiles['patient_monitor']['pkt_sec']['mean'])
    device_profiles = {}
    for device_type, stats in profiles.items():
        device_profiles[device_type] = {
            metric: {'mean': stats[(metric, 'mean')], 'std': stats[(metric, 'std')]}
            for metric in metrics_to_profile
        }
    
    # Save the completed profiles dictionary to a file using joblib
    joblib.dump(device_profiles, OUTPUT_PROFILES_FILE)
    
    print(f"\n✅ Device profiles trained and saved to '{OUTPUT_PROFILES_FILE}'")
    
    # Display a sample of the created profile for verification
    if 'patient_monitor' in device_profiles:
        print("\n--- Sample Profile (patient_monitor) ---")
        print(device_profiles['patient_monitor'])
        print("--------------------------------------")

if __name__ == "__main__":
    train_and_save_profiles()
