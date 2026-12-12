
# TrapSense – System Architecture

TrapSense uses a modular architecture to collect, process, analyse and
visualise security events captured by the Cowrie SSH honeypot.

## Architecture Diagram

```mermaid
flowchart TD
    A["Controlled SSH Activity"] --> B["Cowrie Honeypot"]
    B --> C["Cowrie JSON Logs"]
    C --> D["Python Log Collector"]
    D --> E["SQLite Database"]
    E --> F["Detection and Intelligence Modules"]
    F --> G["Security Alerts"]
    E --> H["Flask Backend and REST API"]
    G --> H
    H --> I["SOC Dashboard"]
    H --> J["CSV / JSON Export"]
```

## Component Flow

1. Cowrie records SSH interactions in structured JSON logs.
2. The Python collector extracts relevant security events.
3. Events are inserted into the SQLite database.
4. Detection modules identify brute-force activity and suspicious commands.
5. Intelligence modules generate behaviour profiles, timelines and MITRE mappings.
6. The Flask backend exposes the stored information through API endpoints.
7. The dashboard presents events, profiles, statistics, mappings and alerts.
8. Alert records can be exported in CSV and JSON formats.

## Technology Stack

- Cowrie
- Python
- SQLite
- Flask
- HTML, CSS and JavaScript
- Chart.js
- MITRE ATT&CK
