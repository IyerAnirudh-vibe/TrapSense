
import sqlite3

DB_PATH = "/home/ani/CyberTrap/database/cybertrap.db"

MITRE_MAPPINGS = {
    "whoami": {
        "id": "T1033",
        "name": "System Owner/User Discovery"
    },
    "hostname": {
        "id": "T1082",
        "name": "System Information Discovery"
    },
    "uname": {
        "id": "T1082",
        "name": "System Information Discovery"
    },
    "ls": {
        "id": "T1083",
        "name": "File and Directory Discovery"
    },
    "find": {
        "id": "T1083",
        "name": "File and Directory Discovery"
    },
    "cat": {
        "id": "T1083",
        "name": "File and Directory Discovery"
    },
    "ps": {
        "id": "T1057",
        "name": "Process Discovery"
    },
    "top": {
        "id": "T1057",
        "name": "Process Discovery"
    }
}


def map_mitre_techniques():

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT session, source_ip, command
        FROM security_events
        WHERE event_type = 'cowrie.command.input'
        AND command IS NOT NULL
        ORDER BY timestamp ASC
    """)

    events = cursor.fetchall()
    connection.close()

    print("\n===== CYBERTRAP MITRE ATT&CK MAPPING =====")

    mapped_count = 0

    for session, source_ip, command in events:

        command_name = command.strip().split()[0]

        technique = MITRE_MAPPINGS.get(command_name)

        if technique:

            mapped_count += 1

            print("\n--------------------------------")
            print("Session:", session)
            print("Source IP:", source_ip)
            print("Observed command:", command)
            print("MITRE ID:", technique["id"])
            print("Technique:", technique["name"])

    print("\n--------------------------------")
    print("Total mapped activities:", mapped_count)
    print("===== MITRE MAPPING COMPLETED =====")


if __name__ == "__main__":
    map_mitre_techniques()
