# Wi-Fi Network Security Monitoring Tool

A Windows 11 compatible Flask dashboard for passive Wi-Fi device discovery and traffic monitoring on networks you own or are authorized to assess.

## Features

- Passive ARP cache device discovery
- IP, MAC, hostname, and known-device tracking
- Psutil network bandwidth and packet statistics
- Per-device upload/download estimates from visible IP packet metadata
- Dashboard bar and colorful pie-chart visualizations of observed usage by device
- Dedicated Data Usage Analytics page with hourly, weekly, monthly, and high-usage analysis
- Rule-based unknown-device and traffic-spike alerts
- SQLite activity history and reports
- Responsive dashboard

## Setup

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000.

For per-device charts on Windows, install Npcap with WinPcap API-compatible mode enabled. Packet capture may also require running the app with sufficient permissions. The dashboard reports when capture is unavailable.

## Responsible use

This tool reads the Windows ARP cache and local network interface counters. Per-device usage uses passive IP packet capture and records only packet sizes and direction, not packet payloads, credentials, or private communications. Windows packet capture may require Npcap and elevated permissions. Due to Wi-Fi access point isolation and switched networking, this computer usually cannot observe all unicast traffic between other clients; per-device figures are estimates of visible traffic, not authoritative router totals. Use only on networks you own or have explicit permission to monitor.

## Configuration

- Set devices as known using the **Mark known** action in the Devices table.
- The traffic spike threshold is 100 MB per monitoring interval and can be changed in `detection.py`.
- The monitor records interface totals every 5 seconds.
- The dashboard's per-device chart aggregates recorded observed upload and download bytes. Device discovery must identify a device's IP before its traffic can be attributed.
- Open **Data Usage Analytics** from the navigation for historical filters, hourly/weekly/monthly charts, peak periods, and an optional monthly plan estimate. Analytics only summarize records actually captured; missing samples are identified rather than treated as zero usage.
