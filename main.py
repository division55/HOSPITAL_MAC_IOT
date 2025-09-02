import time
import socket
from collections import defaultdict
from threading import Thread
import requests
import pyshark
from fastapi import FastAPI
from pydantic import BaseModel
from typing import Dict

# ------------------------
# FastAPI setup
# ------------------------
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

# ------------------------
# Traffic monitor setup
# ------------------------
API_URL = "http://127.0.0.1:8000/score"
REPORTING_INTERVAL = 10      # seconds
VERBOSE_LOGGING = True

device_stats = defaultdict(lambda: {"pkt_count": 0, "byte_count": 0, "dests": set()})

# Determine local IP
try:
    local_ip = socket.gethostbyname(socket.gethostname())
except socket.gaierror:
    local_ip = "127.0.0.1"

# Auto-detect interface
import psutil
def get_active_interface():
    for iface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address == local_ip:
                return iface
    return None

NETWORK_INTERFACE = get_active_interface()
if NETWORK_INTERFACE is None:
    print("🚨 Could not auto-detect interface, using first PyShark interface.")
    NETWORK_INTERFACE = pyshark.LiveCapture().interfaces[0]

# ------------------------
# Packet processing
# ------------------------
def process_packet(packet):
    try:
        eth_src = packet.eth.src
        eth_dst = packet.eth.dst
        pkt_len = int(packet.length)

        stats = device_stats[eth_src]
        stats["pkt_count"] += 1
        stats["byte_count"] += pkt_len
        stats["dests"].add(eth_dst)

        if VERBOSE_LOGGING:
            proto = getattr(packet, "highest_layer", "UNKNOWN")
            src_ip = getattr(packet, "ip_src", "")
            dst_ip = getattr(packet, "ip_dst", "")
            print(f"[{proto}] SRC: {src_ip or eth_src} -> DST: {dst_ip or eth_dst} | Bytes: {pkt_len}")
    except AttributeError:
        pass

# ------------------------
# Reporting thread
# ------------------------
def report_to_api_periodically():
    global device_stats
    while True:
        time.sleep(REPORTING_INTERVAL)
        current_stats = device_stats
        device_stats = defaultdict(lambda: {"pkt_count": 0, "byte_count": 0, "dests": set()})

        if not current_stats:
            continue

        for mac, stats in current_stats.items():
            pkt_sec = round(stats["pkt_count"] / REPORTING_INTERVAL, 2)
            bytes_sec = round(stats["byte_count"] / REPORTING_INTERVAL, 2)
            dest_count = len(stats["dests"])
            avg_payload = round(stats["byte_count"] / stats["pkt_count"], 2) if stats["pkt_count"] > 0 else 0

            # Simple patch logic (demo)
            patch_status = "vulnerable" if bytes_sec > 500 else "patched"

            payload = {
                "mac_address": mac,
                "pkt_sec": pkt_sec,
                "bytes_sec": bytes_sec,
                "dest_count": dest_count,
                "avg_payload": avg_payload,
                "patch_status": patch_status
            }

            try:
                requests.post(API_URL, json=payload, timeout=3)
            except requests.exceptions.RequestException as e:
                print(f"🚨 ERROR reporting {mac}: {e}")

# ------------------------
# Run traffic monitor in background
# ------------------------
def start_sniffer():

    reporter_thread = Thread(target=report_to_api_periodically, daemon=True)
    reporter_thread.start()

    print(f"\n--- Monitoring on interface: {NETWORK_INTERFACE} ---")

    import asyncio
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    capture = pyshark.LiveCapture(interface=NETWORK_INTERFACE)
    capture.apply_on_packets(process_packet)

# ------------------------
# Start FastAPI + monitor together
# ------------------------
if __name__ == "__main__":
    sniffer_thread = Thread(target=start_sniffer, daemon=True)
    sniffer_thread.start()

    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
