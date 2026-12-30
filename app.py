from flask import Flask, render_template, jsonify, request, Response
import psutil
from datetime import date, datetime, time, timedelta

from database import (init_db, get_devices, get_alerts, get_events,
                      get_traffic, get_device_usage, get_device_usage_hourly,
                      set_device_known, update_alert_status)
from scanner import discover_devices
from detection import analyze_devices, analyze_traffic
from monitor import start_monitor, stop_monitor, get_capture_status

app = Flask(__name__)
init_db()


def dashboard_counts():
    devices = get_devices()
    alerts = get_alerts()
    open_alerts = [a for a in alerts if a["status"] == "open"]
    traffic = get_traffic(60)
    latest = traffic[-1] if traffic else None
    return {
        "total_devices": len(devices),
        "known_devices": sum(1 for d in devices if d["known"]),
        "unknown_devices": sum(1 for d in devices if not d["known"]),
        "open_alerts": len(open_alerts),
        "traffic": latest,
    }


@app.route("/")
def index():
    return render_template("index.html", counts=dashboard_counts(),
                           alerts=get_alerts(10), devices=get_devices(),
                           events=get_events(20))


@app.route("/devices")
def devices_page():
    return render_template("devices.html", devices=get_devices())


@app.route("/alerts")
def alerts_page():
    return render_template("alerts.html", alerts=get_alerts(100))


@app.route("/reports")
def reports_page():
    return render_template("reports.html", devices=get_devices(),
                           alerts=get_alerts(100), traffic=get_traffic(60),
                           events=get_events(100))


@app.route("/analytics")
def analytics_page():
    return render_template("analytics.html", devices=get_devices())


@app.post("/api/scan")
def api_scan():
    devices = discover_devices()
    analyze_devices(devices)
    analyze_traffic()
    return jsonify({"devices": devices, "counts": dashboard_counts()})


@app.get("/api/status")
def api_status():
    return jsonify(dashboard_counts())


@app.post("/api/devices/<mac>/known")
def mark_known(mac):
    set_device_known(mac, request.json.get("known", True) if request.is_json else True)
    return jsonify({"success": True})


@app.post("/api/alerts/<int:alert_id>/status")
def set_alert_status(alert_id):
    status = request.json.get("status", "open") if request.is_json else "open"
    update_alert_status(alert_id, status)
    return jsonify({"success": True})


@app.get("/api/traffic")
def api_traffic():
    return jsonify(get_traffic(60))


@app.get("/api/device-traffic")
def api_device_traffic():
    return jsonify({
        "devices": get_device_usage(),
        "capture": get_capture_status(),
    })


def _usage_rows(start_date, end_date, mac):
    start = datetime.combine(start_date, time.min).isoformat(timespec="seconds")
    end = datetime.combine(end_date + timedelta(days=1), time.min).isoformat(timespec="seconds")
    return get_device_usage_hourly(start, end, mac)


def _usage_totals(rows):
    totals = {}
    for row in rows:
        key = row["hour"][:10]
        bucket = totals.setdefault(key, {"bytes": 0, "samples": 0})
        bucket["bytes"] += row["bytes_sent"] + row["bytes_recv"]
        bucket["samples"] += row["sample_count"]
    return totals


def _date_series(totals, start_date, end_date):
    result = []
    current = start_date
    while current <= end_date:
        bucket = totals.get(current.isoformat())
        result.append({
            "date": current.isoformat(),
            "bytes": bucket["bytes"] if bucket else None,
            "samples": bucket["samples"] if bucket else 0,
        })
        current += timedelta(days=1)
    return result


def _filter_range(filter_name, today, start_value=None, end_value=None):
    if filter_name == "today":
        return today, today
    if filter_name == "yesterday":
        yesterday = today - timedelta(days=1)
        return yesterday, yesterday
    if filter_name == "last7":
        return today - timedelta(days=6), today
    if filter_name == "last30":
        return today - timedelta(days=29), today
    if filter_name == "this_month":
        return today.replace(day=1), today
    if filter_name == "custom":
        start = date.fromisoformat(start_value or "")
        end = date.fromisoformat(end_value or "")
        if end < start:
            raise ValueError("End date must be on or after the start date.")
        if (end - start).days > 365:
            raise ValueError("Custom date ranges are limited to 366 days.")
        return start, end
    raise ValueError("Choose a supported date filter.")


@app.get("/api/analytics/usage")
def api_usage_analytics():
    filter_name = request.args.get("filter", "today")
    try:
        today = date.today()
        start_date, end_date = _filter_range(
            filter_name, today, request.args.get("start"), request.args.get("end"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    mac = request.args.get("mac") or None
    known_macs = {device["mac"] for device in get_devices()}
    if mac and mac not in known_macs:
        return jsonify({"error": "Select a discovered device."}), 400

    selected_rows = _usage_rows(start_date, end_date, mac)
    selected_totals = _usage_totals(selected_rows)
    daily = _date_series(selected_totals, start_date, end_date)

    hourly = [{"hour": hour, "bytes": 0, "samples": 0, "dates": set()} for hour in range(24)]
    for row in selected_rows:
        hour = int(row["hour"][11:13])
        hourly[hour]["bytes"] += row["bytes_sent"] + row["bytes_recv"]
        hourly[hour]["samples"] += row["sample_count"]
        hourly[hour]["dates"].add(row["hour"][:10])
    for bucket in hourly:
        days_with_samples = len(bucket["dates"])
        bucket["days_with_samples"] = days_with_samples
        if not days_with_samples:
            bucket["bytes"] = None
        else:
            bucket["bytes"] /= days_with_samples
        del bucket["dates"]

    current_week_start = today - timedelta(days=today.weekday())
    current_month_start = today.replace(day=1)
    week_start = end_date - timedelta(days=end_date.weekday())
    month_start = end_date.replace(day=1)
    next_month_start = (month_start.replace(day=28) + timedelta(days=4)).replace(day=1)
    previous_month_end = month_start - timedelta(days=1)
    previous_month_start = previous_month_end.replace(day=1)

    current_day_totals = _usage_totals(_usage_rows(today, today, mac))
    current_week_totals = _usage_totals(_usage_rows(current_week_start, today, mac))
    current_month_totals = _usage_totals(_usage_rows(current_month_start, today, mac))
    weekly_rows = _usage_totals(_usage_rows(week_start, week_start + timedelta(days=6), mac))
    monthly_rows = _usage_totals(_usage_rows(month_start, next_month_start - timedelta(days=1), mac))
    previous_month_rows = _usage_totals(_usage_rows(previous_month_start, previous_month_end, mac))

    def summary_for(totals):
        used = sum(bucket["bytes"] for bucket in totals.values())
        active_days = sum(1 for bucket in totals.values() if bucket["samples"])
        return {
            "bytes": used,
            "active_days": active_days,
            "average_bytes": used / active_days if active_days else None,
        }

    peak_hour = max(hourly, key=lambda bucket: bucket["bytes"] or 0)
    hour_periods = {}
    for row in selected_rows:
        hour_key = row["hour"]
        bucket = hour_periods.setdefault(hour_key, {
            "hour": hour_key,
            "bytes": 0,
            "samples": 0,
        })
        bucket["bytes"] += row["bytes_sent"] + row["bytes_recv"]
        bucket["samples"] += row["sample_count"]

    try:
        threshold_mb = float(request.args.get("threshold_mb", "100"))
        if not 0 < threshold_mb <= 102400:
            raise ValueError
    except ValueError:
        return jsonify({"error": "Threshold must be between 0 and 102400 MB."}), 400
    threshold_bytes = int(threshold_mb * 1024 * 1024)
    peak_periods = sorted(hour_periods.values(), key=lambda bucket: bucket["bytes"], reverse=True)[:5]
    high_usage = [
        {**period, "threshold_bytes": threshold_bytes}
        for period in hour_periods.values()
        if period["bytes"] >= threshold_bytes
    ]
    device_info = {device["mac"]: device for device in get_devices()}
    device_totals = {}
    for row in selected_rows:
        usage = device_totals.setdefault(row["mac"], {
            "bytes_sent": 0, "bytes_recv": 0, "samples": 0,
        })
        usage["bytes_sent"] += row["bytes_sent"]
        usage["bytes_recv"] += row["bytes_recv"]
        usage["samples"] += row["sample_count"]
    devices = [
        {
            **device_info.get(device_mac, {"mac": device_mac, "ip": None, "hostname": None}),
            **usage,
        }
        for device_mac, usage in device_totals.items()
    ]
    devices.sort(key=lambda device: device["bytes_sent"] + device["bytes_recv"], reverse=True)

    previous_month_total = summary_for(previous_month_rows)["bytes"]
    monthly_total = summary_for(monthly_rows)["bytes"]
    return jsonify({
        "filter": filter_name,
        "start": start_date.isoformat(),
        "end": end_date.isoformat(),
        "threshold_mb": threshold_mb,
        "selected": {
            **summary_for(selected_totals),
            "peak_hour": peak_hour["hour"] if peak_hour["samples"] else None,
            "peak_hour_bytes": peak_hour["bytes"],
            "sample_count": sum(row["sample_count"] for row in selected_rows),
        },
        "cards": {
            "today": summary_for(current_day_totals),
            "week": summary_for(current_week_totals),
            "month": summary_for(current_month_totals),
            "average": summary_for(selected_totals)["average_bytes"],
            "peak_hour": peak_hour["hour"] if peak_hour["samples"] else None,
            "peak_hour_bytes": peak_hour["bytes"] if peak_hour["samples"] else None,
            "peak_hour_days": peak_hour["days_with_samples"] if peak_hour["samples"] else 0,
        },
        "hourly": hourly,
        "daily": daily,
        "weekly": _date_series(weekly_rows, week_start, week_start + timedelta(days=6)),
        "monthly": _date_series(monthly_rows, month_start, next_month_start - timedelta(days=1)),
        "monthly_comparison": {
            "month": month_start.strftime("%B %Y"),
            "bytes": monthly_total,
            "previous_month": previous_month_start.strftime("%B %Y"),
            "previous_bytes": previous_month_total,
            "has_previous_data": bool(previous_month_rows),
        },
        "devices": devices,
        "top_periods": peak_periods,
        "high_usage": high_usage,
        "has_data": bool(selected_rows),
        "capture": get_capture_status(),
    })


@app.get("/api/events")
def api_events():
    return jsonify(get_events(100))


@app.get("/api/alerts")
def api_alerts():
    return jsonify(get_alerts(100))


@app.get("/export/csv")
def export_csv():
    import csv
    import io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["MAC", "IP", "Hostname", "Known", "First seen", "Last seen"])
    for d in get_devices():
        writer.writerow([d["mac"], d["ip"], d["hostname"], d["known"], d["first_seen"], d["last_seen"]])
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=device-report.csv"})


if __name__ == "__main__":
    start_monitor(5)
    try:
        app.run(host="127.0.0.1", port=5000, debug=False)
    finally:
        stop_monitor()
