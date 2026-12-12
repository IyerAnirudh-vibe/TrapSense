from flask import Flask, jsonify, render_template, Response
from pathlib import Path
import csv
import io
import sqlite3
from collections import defaultdict

# Project layout:
# CyberTrap/
#   backend/app.py
#   dashboard/index.html
#   database/cybertrap.db
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "cybertrap.db"
DASHBOARD_PATH = PROJECT_ROOT / "dashboard"

app = Flask(__name__, template_folder=str(DASHBOARD_PATH))


def get_db_connection():
    """Open the existing CyberTrap SQLite database."""
    if not DATABASE_PATH.exists():
        raise FileNotFoundError(
            f"Database not found at {DATABASE_PATH}. "
            "Run the earlier database setup steps first."
        )
    connection = sqlite3.connect(str(DATABASE_PATH))
    connection.row_factory = sqlite3.Row
    return connection


def classify(command):
    """Return a simple behaviour category for a recorded command."""
    if not command:
        return "Unclassified"
    try:
        # Reuse the classifier already built earlier in the project.
        from detection.command_detector import classify_command
        result = classify_command(command)
        if isinstance(result, str) and result.strip():
            return result
        if isinstance(result, dict):
            return result.get("category") or result.get("label") or "Unclassified"
    except (ImportError, AttributeError, TypeError):
        pass

    first = command.strip().split()[0].lower()
    categories = {
        "System Discovery": {"whoami", "hostname", "uname", "uptime"},
        "File Enumeration": {"ls", "find", "cat", "less", "more", "pwd"},
        "User Discovery": {"id", "who", "w", "last"},
        "Network Reconnaissance": {"ifconfig", "ip", "netstat", "ss"},
        "Process Discovery": {"ps", "top", "htop"},
    }
    for category, commands in categories.items():
        if first in commands:
            return category
    return "Other"


def fetch_events(limit=None):
    connection = get_db_connection()
    try:
        sql = """
            SELECT id, event_type, timestamp, session, source_ip, username, command
            FROM security_events
            ORDER BY timestamp DESC, id DESC
        """
        params = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (int(limit),)
        rows = connection.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def build_profiles(events):
    profiles = {}
    for event in events:
        session_id = event.get("session")
        if not session_id:
            continue
        if session_id not in profiles:
            profiles[session_id] = {
                "session": session_id,
                "source_ip": event.get("source_ip") or "Unknown",
                "username": event.get("username") or "Unknown",
                "successful_logins": 0,
                "failed_logins": 0,
                "commands": [],
                "categories": {},
                "first_seen": event.get("timestamp"),
                "last_seen": event.get("timestamp"),
            }

        profile = profiles[session_id]
        timestamp = event.get("timestamp")
        if timestamp:
            seen_values = [v for v in (profile["first_seen"], timestamp) if v]
            profile["first_seen"] = min(seen_values)
            profile["last_seen"] = max(seen_values)

        # Fill in useful identity fields if an earlier row had blanks.
        if event.get("source_ip"):
            profile["source_ip"] = event["source_ip"]
        if event.get("username"):
            profile["username"] = event["username"]

        event_type = (event.get("event_type") or "").lower()
        if "login.success" in event_type:
            profile["successful_logins"] += 1
        elif "login.failed" in event_type:
            profile["failed_logins"] += 1

        command = event.get("command")
        if command:
            category = classify(command)
            profile["commands"].append({
                "command": command,
                "timestamp": timestamp,
                "category": category,
            })
            profile["categories"][category] = profile["categories"].get(category, 0) + 1

    result = list(profiles.values())
    result.sort(key=lambda item: item.get("last_seen") or "", reverse=True)
    for item in result:
        item["command_count"] = len(item["commands"])
        item["behaviour_categories"] = list(item["categories"].keys())
    return result


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "database": str(DATABASE_PATH)})


@app.route("/api/stats")
def stats():
    events = fetch_events()
    counts = defaultdict(int)
    for event in events:
        counts[event.get("event_type") or "unknown"] += 1

    success = sum(v for k, v in counts.items() if "login.success" in k.lower())
    failed = sum(v for k, v in counts.items() if "login.failed" in k.lower())
    commands = sum(v for k, v in counts.items() if "command.input" in k.lower())

    return jsonify({
        "total_events": len(events),
        "successful_logins": success,
        "failed_logins": failed,
        "commands": commands,
        "event_counts": dict(counts),
    })


@app.route("/api/events")
def events_api():
    return jsonify(fetch_events(limit=100))

@app.route('/api/alerts')
def get_alerts():
    connection = get_db_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, alert_type, severity, source_ip,
                   session, description, timestamp, status
            FROM alerts
            ORDER BY id DESC
        """)

        alerts = [dict(row) for row in cursor.fetchall()]

        return jsonify(alerts)

    finally:
        connection.close()
@app.route('/api/alerts/export/json')
def export_alerts_json():
    connection = get_db_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT id, alert_type, severity, source_ip,
                   session, description, timestamp, status
            FROM alerts
            ORDER BY id DESC
        """)

        alerts = [dict(row) for row in cursor.fetchall()]
        return jsonify(alerts)

    finally:
        connection.close()


@app.route('/api/alerts/export/csv')
def export_alerts_csv():
    connection = get_db_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT id, alert_type, severity, source_ip,
                   session, description, timestamp, status
            FROM alerts
            ORDER BY id DESC
        """)

        alerts = [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

    output = io.StringIO()
    fields = [
        "id", "alert_type", "severity", "source_ip",
        "session", "description", "timestamp", "status"
    ]

    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows(alerts)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=cybertrap_alerts.csv"
        }
    )
@app.route("/api/profiles")
def profiles_api():
    return jsonify(build_profiles(fetch_events()))


@app.route("/api/mitre")
def mitre_api():
    technique_map = {
        "whoami": ("T1033", "System Owner/User Discovery"),
        "hostname": ("T1082", "System Information Discovery"),
        "uname": ("T1082", "System Information Discovery"),
        "ls": ("T1083", "File and Directory Discovery"),
        "find": ("T1083", "File and Directory Discovery"),
        "cat": ("T1083", "File and Directory Discovery"),
        "ps": ("T1057", "Process Discovery"),
        "top": ("T1057", "Process Discovery"),
    }
    mapped = []
    for event in fetch_events():
        command = (event.get("command") or "").strip()
        if not command:
            continue
        first = command.split()[0].lower()
        if first in technique_map:
            technique_id, technique_name = technique_map[first]
            mapped.append({
                "timestamp": event.get("timestamp"),
                "session": event.get("session"),
                "source_ip": event.get("source_ip"),
                "command": command,
                "technique_id": technique_id,
                "technique_name": technique_name,
            })
    return jsonify(mapped)


@app.route("/api/export/csv")
def export_csv():
    rows = fetch_events()
    output = io.StringIO()
    fields = ["id", "event_type", "timestamp", "session", "source_ip", "username", "command"]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybertrap_events.csv"},
    )


@app.errorhandler(Exception)
def handle_error(error):
    # Keep the API response readable while allowing Flask to log the exception.
    app.logger.exception("CyberTrap dashboard error")
    if getattr(error, "code", None):
        status_code = error.code
    else:
        status_code = 500
    return jsonify({"error": str(error)}), status_code


if __name__ == "__main__":
    print(f"[CyberTrap] Database: {DATABASE_PATH}")
    print("[CyberTrap] Dashboard: http://127.0.0.1:5000/")
    app.run(host="127.0.0.1", port=5000, debug=False)
