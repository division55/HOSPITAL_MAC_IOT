import os
import joblib
from sklearn.ensemble import IsolationForest
import pandas as pd

PROFILES_DIR = os.path.join(os.path.dirname(__file__), 'profiles')

def train_profiles(telemetry_file):
    df = pd.read_csv(telemetry_file)
    for device_type in df['device_type'].unique():
        model = IsolationForest(contamination=0.05, random_state=42)
        subset = df[df['device_type'] == device_type][['metric']]
        model.fit(subset)
        os.makedirs(PROFILES_DIR, exist_ok=True)
        joblib.dump(model, os.path.join(PROFILES_DIR, f"{device_type}.joblib"))

def evaluate(device_type, value):
    path = os.path.join(PROFILES_DIR, f"{device_type}.joblib")
    if os.path.exists(path):
        model = joblib.load(path)
        pred = model.predict([[value]])
        # -1 is anomaly, 1 is normal
        return 'anomaly' if pred[0] == -1 else 'normal'
    return 'unknown'
