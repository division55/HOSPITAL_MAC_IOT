import pandas as pd
import os

DATA_FILE = os.path.join(os.path.dirname(__file__), '..', 'data', 'telemetry.csv')

def save_telemetry(df):
    df.to_csv(DATA_FILE, index=False)

def load_telemetry():
    if os.path.exists(DATA_FILE):
        return pd.read_csv(DATA_FILE)
    else:
        return pd.DataFrame()
