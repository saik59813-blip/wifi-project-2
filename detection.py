from datetime import datetime

from database import add_alert, add_event, get_devices, get_traffic, upsert_device

TRAFFIC_SPIKE_BYTES = 100 * 1024 * 1024


def analyze_devices(devices):
    for device in devices:
        upsert_device(device["mac"], device["ip"], device["hostname"])

    alerts = []
    for device in get_devices():
        if not device["known"]:
            message = f"Unknown device observed: {device['mac']} ({device['ip']})"
            add_alert("unknown_device", "high", message, device["mac"], device["ip"])
            add_event("unknown_device", message)
            alerts.append(message)
    return alerts


def analyze_traffic():
    rows = get_traffic(2)
    if len(rows) < 2:
        return []

    previous, current = rows
    sent_delta = max(0, current["bytes_sent"] - previous["bytes_sent"])
    recv_delta = max(0, current["bytes_recv"] - previous["bytes_recv"])

    alerts = []
    if sent_delta + recv_delta > TRAFFIC_SPIKE_BYTES:
        message = "Unusual traffic spike detected"
        details = f"Upload/download increase: {sent_delta}/{recv_delta} bytes"
        add_alert("traffic_spike", "medium", message, details=details)
        add_event("traffic_spike", message, details)
        alerts.append(message)
    return alerts
