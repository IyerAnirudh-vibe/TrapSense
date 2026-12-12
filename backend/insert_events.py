
import json
import sqlite3
import os

# File locations
JSON_FILE = os.path.expanduser(
    "~/CyberTrap/logs/collected_events.json"
)

DB_FILE = os.path.expanduser(
    "~/CyberTrap/database/cybertrap.db"
)

def insert_events():

    # Check whether the JSON file exists
    if not os.path.exists(JSON_FILE):
        print("Error: Collected events file not found!")
        return

    # Read collected events
    with open(JSON_FILE, "r") as file:
        events = json.load(file)

    # Connect to SQLite database
    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    inserted = 0

    for event in events:

        cursor.execute("""
            INSERT INTO security_events
            (event_type, timestamp, session, source_ip, username, command)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            event.get("event_type"),
            event.get("timestamp"),
            event.get("session"),
            event.get("source_ip"),
            event.get("username"),
            event.get("command")
        ))

        inserted += 1

    # Save database changes
    connection.commit()

    # Close connection
    connection.close()

    print("CyberTrap Database Insertion Completed!")
    print("Events inserted:", inserted)


if __name__ == "__main__":
    insert_events()
