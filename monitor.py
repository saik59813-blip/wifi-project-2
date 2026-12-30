import psutil
import time
from threading import Lock, Thread, Event

from database import get_devices, record_device_traffic, record_traffic

stop_event = Event()
monitor_thread = None
capture_thread = None
capture_lock = Lock()
device_lookup = {}
device_counters = {}
capture_status = {"state": "stopped", "message": "Traffic capture has not started."}


def _capture_packet(packet):
    from scapy.layers.inet import IP

    if IP not in packet:
        return
    ip_layer = packet[IP]
    packet_bytes = len(packet)
    with capture_lock:
        source_mac = device_lookup.get(ip_layer.src)
        destination_mac = device_lookup.get(ip_layer.dst)
        if source_mac:
            counters = device_counters.setdefault(source_mac, {
                "bytes_sent": 0, "bytes_recv": 0, "packets_sent": 0, "packets_recv": 0,
            })
            counters["bytes_sent"] += packet_bytes
            counters["packets_sent"] += 1
        if destination_mac:
            counters = device_counters.setdefault(destination_mac, {
                "bytes_sent": 0, "bytes_recv": 0, "packets_sent": 0, "packets_recv": 0,
            })
            counters["bytes_recv"] += packet_bytes
            counters["packets_recv"] += 1


def _capture_loop():
    global capture_status
    try:
        from scapy.all import sniff

        while not stop_event.is_set():
            sniff(prn=_capture_packet, store=False, filter="ip", timeout=1)
            with capture_lock:
                if not stop_event.is_set():
                    capture_status = {
                        "state": "running",
                        "message": "Counting IP packet sizes visible to this computer; payloads are not stored.",
                    }
    except Exception as exc:
        with capture_lock:
            if not stop_event.is_set():
                capture_status = {
                    "state": "unavailable",
                    "message": f"Per-device capture is unavailable: {exc}",
                }


def _flush_device_counters():
    devices = get_devices()
    with capture_lock:
        device_lookup.clear()
        device_lookup.update({device["ip"]: device["mac"] for device in devices})
        counters = device_counters.copy()
        device_counters.clear()
    device_by_mac = {device["mac"]: device for device in devices}
    samples = [
        {"mac": mac, "ip": device_by_mac[mac]["ip"], **values}
        for mac, values in counters.items()
        if mac in device_by_mac
    ]
    if samples:
        record_device_traffic(samples)


def collect_traffic(interface=None):
    counters = psutil.net_io_counters(pernic=True)
    if interface and interface in counters:
        return interface, counters[interface]
    return "all", psutil.net_io_counters()


def monitor_loop(interval=5):
    while not stop_event.is_set():
        interface, counters = collect_traffic()
        record_traffic(interface, counters)
        _flush_device_counters()
        time.sleep(interval)


def start_monitor(interval=5):
    global monitor_thread, capture_thread, capture_status
    if monitor_thread and monitor_thread.is_alive():
        return
    stop_event.clear()
    with capture_lock:
        capture_status = {"state": "starting", "message": "Starting passive IP metadata capture."}
    capture_thread = Thread(target=_capture_loop, daemon=True)
    capture_thread.start()
    monitor_thread = Thread(target=monitor_loop, args=(interval,), daemon=True)
    monitor_thread.start()


def stop_monitor():
    global capture_status
    stop_event.set()
    with capture_lock:
        capture_status = {"state": "stopped", "message": "Traffic monitoring is stopped."}


def get_capture_status():
    with capture_lock:
        return dict(capture_status)
