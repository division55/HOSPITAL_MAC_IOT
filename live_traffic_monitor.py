import time
import requests
from collections import defaultdict
from threading import Thread
import pyshark
import socket

# --- Configuration ---
API_URL = "http://127.0.0.1:8000/score"  # FastAPI endpoint
REPORTING_INTERVAL = 10    # seconds
VERBOSE_LOGGING = True     # Set True to print each packet

# --- Global state ---
device_stats = defaultdict(lambda: {"pkt_count": 0, "byte_count": 0, "dests": set()})

# --- Get local IP ---
try:
    local_ip = socket.gethostbyname(socket.gethostname())
except socket.gaierror:
    local_ip = "127.0.0.1"
    print("🚨 WARNING: Could not determine local IP. Directional logging may be inaccurate.")

# --- Choose network interface ---
interfaces = pyshark.LiveCapture().interfaces
if not interfaces:
    print("🚨 No interfaces found. Make sure Npcap is installed.")
    exit(1)

NETWORK_INTERFACE = interfaces[0]
print(f"Monitoring interface: {NETWORK_INTERFACE}")

# --- Packet processing ---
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
        pass  # Skip packets missing fields

# --- Reporting thread ---
def report_to_api_periodically():
    global device_stats
    while True:
        time.sleep(REPORTING_INTERVAL)
        current_stats = device_stats
        device_stats = defaultdict(lambda: {"pkt_count": 0, "byte_count": 0, "dests": set()})

        if not current_stats:
            continue

        print(f"\n--- 📈 Reporting {len(current_stats)} devices to API ---")
        for mac, stats in current_stats.items():
            pkt_sec = round(stats["pkt_count"] / REPORTING_INTERVAL, 2)
            bytes_sec = round(stats["byte_count"] / REPORTING_INTERVAL, 2)
            dest_count = len(stats["dests"])
            avg_payload = round(stats["byte_count"] / stats["pkt_count"], 2) if stats["pkt_count"] > 0 else 0

            payload = {
                "mac_address": mac,
                "pkt_sec": pkt_sec,
                "bytes_sec": bytes_sec,
                "dest_count": dest_count,
                "avg_payload": avg_payload,
                "patch_status": "unknown"
            }

            try:
                requests.post(API_URL, json=payload, timeout=3)
                print(f"  -> Reported {mac}")
            except requests.exceptions.RequestException as e:
                print(f"  -> 🚨 ERROR reporting {mac}: {e}")

# --- Main ---
if __name__ == "__main__":
    print("--- IoMT Sentinel Monitor (Windows + PyShark) ---")
    print(f"Verbose logging: {'ON' if VERBOSE_LOGGING else 'OFF'}")

    reporter_thread = Thread(target=report_to_api_periodically, daemon=True)
    reporter_thread.start()

    print("\nStarting live capture...")
    capture = pyshark.LiveCapture(interface=NETWORK_INTERFACE)
    try:
        capture.apply_on_packets(process_packet)
    except KeyboardInterrupt:
        print("\nStopped by user.")


