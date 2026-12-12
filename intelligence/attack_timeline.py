
import sqlite3
from collections import defaultdict
from datetime import datetime

DB_PATH = "/home/ani/CyberTrap/database/cybertrap.db"


def reconstruct_timeline():

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Retrieve events in chronological order
    cursor.execute("""
        SELECT event_type, timestamp, session,
               source_ip, username, command
        FROM security_events
        WHERE session IS NOT NULL
        ORDER BY timestamp ASC
    """)

    events = cursor.fetchall()
    connection.close()

    # Group events by session
    timelines = defaultdict(list)

    for event in events:
        event_type, timestamp, session, source_ip, username, command = event

        timelines[session].append({
            "event_type": event_type,
            "timestamp": timestamp,
            "source_ip": source_ip,
            "username": username,
            "command": command
        })

    print("\n===== CYBERTRAP ATTACK TIMELINE =====")

    if not timelines:
        print("No session events found.")

    # Display each session's timeline
    for session, session_events in timelines.items():

        print("\n================================")
        print("SESSION ID:", session)
        print("SOURCE IP:", session_events[0]["source_ip"])
        print("================================")

        for index, event in enumerate(session_events, start=1):

            timestamp = event["timestamp"]

            try:
                time_display = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                ).strftime("%Y-%m-%d %H:%M:%S")
            except (ValueError, AttributeError):
                time_display = timestamp

            event_type = event["event_type"]

            print(f"\nEvent {index}")
            print("Time:", time_display)

            if event_type == "cowrie.login.success":
                print("Activity: Successful SSH login")
                print("Username:", event["username"])

            elif event_type == "cowrie.login.failed":
                print("Activity: Failed SSH login")
                print("Username:", event["username"])

            elif event_type == "cowrie.command.input":
                print("Activity: Command executed")
                print("Command:", event["command"])

            else:
                print("Activity:", event_type)

    print("\n===== TIMELINE RECONSTRUCTION COMPLETED =====")


if __name__ == "__main__":
    reconstruct_timeline()
