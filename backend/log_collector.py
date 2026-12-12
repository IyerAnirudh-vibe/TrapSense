import json
import os

# Location of Cowrie's JSON log file
COWRIE_LOG = os.path.expanduser(
    "~/cowrie/var/log/cowrie/cowrie.json"
)

# CyberTrap output file
OUTPUT_FILE = os.path.expanduser(
    "~/CyberTrap/logs/collected_events.json"
)

def collect_events():

    collected_events = []
    if not os.path.exists(COWRIE_LOG):
        print("Error: Cowrie log file not found!")
        return

   
    with open(COWRIE_LOG, "r") as file:
        for line in file:

            try:
                event = json.loads(line)
                event_type = event.get("eventid", "")

                if event_type in [
                    "cowrie.login.success",
                    "cowrie.login.failed",
                    "cowrie.command.input"
                ]:

                    clean_event = {
                        "event_type": event_type,
                        "timestamp": event.get("timestamp"),
                        "session": event.get("session"),
                        "source_ip": event.get("src_ip"),
                        "username": event.get("username"),
                        "command": event.get("input")
                    }

                    collected_events.append(clean_event)

            except json.JSONDecodeError:
                continue

    with open(OUTPUT_FILE, "w") as output:
        json.dump(collected_events, output, indent=4)

    print("CyberTrap Log Collector Completed!")
    print("Total security events collected:", len(collected_events))
    print("Output saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    collect_events()
