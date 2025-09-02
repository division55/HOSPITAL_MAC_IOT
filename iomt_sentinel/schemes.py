from pydantic import BaseModel

class DeviceTelemetry(BaseModel):
    mac_address: str
    device_type: str
    timestamp: str
    metric: float
