
import sqlite3
from collections import Counter

# Database location
DB_PATH = "/home/ani/CyberTrap/database/cybertrap.db"

# Detection threshold
THRESHOLD = 5

def detect_bruteforce():

    # Connect to CyberTrap database
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Retrieve failed login attempts
    cursor.execute("""
        SELECT source_ip
        FROM security_events
        WHERE event_type = 'cowrie.login.failed'
    """)

    failed_attempts = cursor.fetchall()

    connection.close()

    # Count failed attempts from each IP
    ip_counts = Counter(
        row[0] for row in failed_attempts
        if row[0] is not None
    )

    print("\n===== CYBERTRAP BRUTE-FORCE DETECTION =====")

    if not ip_counts:
        print("No failed login attempts found.")

    for ip, count in ip_counts.items():

        print("\nSource IP:", ip)
        print("Failed attempts:", count)

        if count >= THRESHOLD:
            print("ALERT: Potential brute-force activity detected!")
        else:
            print("Status: Below detection threshold.")

    print("\n===== DETECTION COMPLETED =====")


if __name__ == "__main__":
    detect_bruteforce()
