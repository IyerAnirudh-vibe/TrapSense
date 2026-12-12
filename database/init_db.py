import sqlite3
import os

# Database location
DB_PATH = os.path.expanduser(
    "~/CyberTrap/database/cybertrap.db"
)

# Connect to database
connection = sqlite3.connect(DB_PATH)

# Create a cursor
cursor = connection.cursor()

# Create security events table
cursor.execute("""
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT,
    timestamp TEXT,
    session TEXT,
    source_ip TEXT,
    username TEXT,
    command TEXT
)
""")

# Create alerts table
cursor.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    session TEXT,
    description TEXT,
    timestamp TEXT,
    status TEXT DEFAULT 'NEW',
    alert_key TEXT UNIQUE
)
""")


# Save changes
connection.commit()

# Close database connection
connection.close()

print("CyberTrap database created successfully!")
print("Table created: security_events")
print("Database location:", DB_PATH)
