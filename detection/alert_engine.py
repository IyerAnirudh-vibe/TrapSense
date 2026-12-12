
import sqlite3
from pathlib import Path
from detection.command_detector import classify_command

DB_PATH = Path(__file__).resolve().parent.parent / "database" / "cybertrap.db"

BRUTE_FORCE_THRESHOLD = 3

# Severity is an analytical priority, not proof of an attack.
CATEGORY_SEVERITY = {
    "System Discovery": "LOW",
    "File Enumeration": "LOW",
    "User Discovery": "MEDIUM",
    "Network Reconnaissance": "MEDIUM",
    "Process Discovery": "MEDIUM"
}


def save_alert(cursor, alert_type, severity, source_ip,
               session, description, timestamp, alert_key):

    cursor.execute("""
        INSERT INTO alerts (
            alert_type, severity, source_ip, session,
            description, timestamp, status, alert_key
        )
        VALUES (?, ?, ?, ?, ?, ?, 'NEW', ?)
        ON CONFLICT(alert_key) DO UPDATE SET
            description = excluded.description,
            timestamp = excluded.timestamp
    """, (
        alert_type, severity, source_ip, session,
        description, timestamp, alert_key
    ))


def detect_bruteforce(cursor):

    cursor.execute("""
        SELECT source_ip, COUNT(*), MIN(timestamp), MAX(timestamp)
        FROM security_events
        WHERE event_type = 'cowrie.login.failed'
          AND source_ip IS NOT NULL
        GROUP BY source_ip
        HAVING COUNT(*) >= ?
    """, (BRUTE_FORCE_THRESHOLD,))

    findings = cursor.fetchall()

    for source_ip, count, first_seen, last_seen in findings:

        description = (
            f"{count} failed login attempts detected from {source_ip}. "
            f"First seen: {first_seen}; last seen: {last_seen}."
        )

        save_alert(
            cursor,
            "Brute Force",
            "HIGH",
            source_ip,
            None,
            description,
            last_seen,
            f"bruteforce:{source_ip}"
        )

        print(f"[HIGH] Brute-force activity: {source_ip} ({count} failures)")


def detect_suspicious_commands(cursor):

    cursor.execute("""
        SELECT id, timestamp, session, source_ip, command
        FROM security_events
        WHERE event_type = 'cowrie.command.input'
          AND command IS NOT NULL
    """)

    events = cursor.fetchall()

    for event_id, timestamp, session, source_ip, command in events:

        category = classify_command(command)

        if not category:
            continue

        severity = CATEGORY_SEVERITY.get(category, "LOW")

        description = (
            f"Observed command: {command}. "
            f"Behaviour category: {category}."
        )

        save_alert(
            cursor,
            "Suspicious Command",
            severity,
            source_ip,
            session,
            description,
            timestamp,
            f"command:{event_id}"
        )

        print(f"[{severity}] {category}: {command} | IP: {source_ip}")


def run_alert_engine():

    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.cursor()

        print("\n===== CYBERTRAP ALERT ENGINE =====")

        detect_bruteforce(cursor)
        detect_suspicious_commands(cursor)

        connection.commit()

        cursor.execute("SELECT COUNT(*) FROM alerts")
        total = cursor.fetchone()[0]

        print("\nTotal alerts stored:", total)
        print("===== ALERT ANALYSIS COMPLETED =====")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    run_alert_engine()

