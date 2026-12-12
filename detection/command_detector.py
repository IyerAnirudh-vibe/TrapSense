
import sqlite3
from collections import defaultdict

DB_PATH = "/home/ani/CyberTrap/database/cybertrap.db"

COMMAND_PATTERNS = {
    "System Discovery": [
        "whoami", "hostname", "uname", "uptime"
    ],
    "File Enumeration": [
        "ls", "find", "cat", "less", "more"
    ],
    "User Discovery": [
        "id", "who", "w", "last"
    ],
    "Network Reconnaissance": [
        "ifconfig", "ip", "netstat", "ss"
    ],
    "Process Discovery": [
        "ps", "top", "htop"
    ]
}


def classify_command(command):

    if not command:
        return None

    command = command.strip()

    if not command:
        return None

    command_name = command.split()[0]

    for category, patterns in COMMAND_PATTERNS.items():
        if command_name in patterns:
            return category

    return None


def detect_commands():

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT session, source_ip, command
        FROM security_events
        WHERE event_type = 'cowrie.command.input'
    """)

    events = cursor.fetchall()
    connection.close()

    findings = defaultdict(list)

    print("\n===== CYBERTRAP COMMAND DETECTION =====")

    for session, source_ip, command in events:

        category = classify_command(command)

        if category:
            findings[category].append(command)

            print("\nPotentially suspicious activity")
            print("Source IP:", source_ip)
            print("Session:", session)
            print("Command:", command)
            print("Category:", category)

    print("\n===== CATEGORY SUMMARY =====")

    if not findings:
        print("No matching commands found.")

    for category, commands in findings.items():
        print(category, ":", len(commands), "commands")

    print("\n===== ANALYSIS COMPLETED =====")


if __name__ == "__main__":
    detect_commands()
