
import sqlite3
from collections import defaultdict, Counter

DB_PATH = "/home/ani/CyberTrap/database/cybertrap.db"


def generate_profiles():

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Retrieve security events
    cursor.execute("""
        SELECT event_type, timestamp, session,
               source_ip, username, command
        FROM security_events
        WHERE session IS NOT NULL
        ORDER BY timestamp
    """)

    events = cursor.fetchall()
    connection.close()

    profiles = defaultdict(lambda: {
        "source_ip": None,
        "username": None,
        "successful_logins": 0,
        "failed_logins": 0,
        "commands": [],
        "first_seen": None,
        "last_seen": None,
        "categories": Counter()
    })

    # Build one profile for each session
    for event_type, timestamp, session, source_ip, username, command in events:

        profile = profiles[session]

        if source_ip:
            profile["source_ip"] = source_ip

        if username:
            profile["username"] = username

        if not profile["first_seen"]:
            profile["first_seen"] = timestamp

        profile["last_seen"] = timestamp

        if event_type == "cowrie.login.success":
            profile["successful_logins"] += 1

        elif event_type == "cowrie.login.failed":
            profile["failed_logins"] += 1

        elif event_type == "cowrie.command.input" and command:

            profile["commands"].append(command)

            command_name = command.strip().split()[0]

            # Reuse Day 11 classification logic
            from detection.command_detector import classify_command

            category = classify_command(command)

            if category:
                profile["categories"][category] += 1

    # Display session profiles
    print("\n===== CYBERTRAP ATTACKER BEHAVIOUR PROFILES =====")

    if not profiles:
        print("No session data found.")

    for session, profile in profiles.items():

        print("\n----------------------------------")
        print("Session ID:", session)
        print("Source IP:", profile["source_ip"])
        print("Username:", profile["username"])
        print("Successful logins:", profile["successful_logins"])
        print("Failed logins:", profile["failed_logins"])
        print("Commands executed:", len(profile["commands"]))
        print("First seen:", profile["first_seen"])
        print("Last seen:", profile["last_seen"])

        print("Command history:")
        for command in profile["commands"]:
            print(" -", command)

        print("Behaviour categories:")
        if profile["categories"]:
            for category, count in profile["categories"].items():
                print(" -", category, ":", count)
        else:
            print(" - No classified commands")

    print("\n===== PROFILING COMPLETED =====")


if __name__ == "__main__":
    generate_profiles()
