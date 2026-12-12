# CyberTrap – Advanced Honeypot & Threat Intelligence System

**CyberTrap** is a Python-based cybersecurity project that uses the Cowrie SSH honeypot to capture simulated attacker activity, analyse suspicious behaviour, generate security alerts, and display findings through a Flask-based SOC dashboard.

## System Architecture

The complete system architecture, component descriptions and data flow are documented here:

[View TrapSense Architecture](docs/architecture.md)

The project demonstrates practical concepts used in Security Operations Centres (SOCs), including log analysis, threat detection, attacker behaviour profiling, and MITRE ATT&CK mapping.

## Project Objectives

- Deploy an SSH honeypot in an isolated local lab.
- Collect and analyse honeypot activity.
- Detect brute-force login attempts.
- Identify suspicious commands.
- Profile attacker behaviour.
- Reconstruct attack timelines.
- Map observed behaviour to MITRE ATT&CK techniques.
- Generate security alerts.
- Visualise security information through a web dashboard.
- Export alerts in CSV and JSON formats.

## Features

### 1. SSH Honeypot
Uses Cowrie to simulate an SSH environment and record activity from controlled test connections.

### 2. Log Collection and Analysis
Python scripts process structured Cowrie JSON logs and extract relevant security events.

### 3. Brute-Force Detection
Identifies repeated failed login attempts using a configurable threshold.

### 4. Suspicious Command Detection
Classifies commands into behavioural categories, including:
- System Discovery
- File Enumeration
- User Discovery
- Network Reconnaissance
- Process Discovery

### 5. Attacker Behaviour Profiling
Groups observed activity by session and source IP to build behavioural profiles.

### 6. Attack Timeline Reconstruction
Organises recorded events chronologically to help understand activity within a session.

### 7. MITRE ATT&CK Mapping
Maps selected observed commands to relevant MITRE ATT&CK techniques.

### 8. Security Alert Engine
Generates alerts with severity levels such as LOW, MEDIUM, and HIGH.

### 9. SOC Dashboard
A Flask-powered dashboard displays:
- Security statistics
- Recent security events
- Attacker profiles
- MITRE ATT&CK mappings
- Security alerts
- Visual charts

### 10. Alert Export
Supports CSV and JSON exports for further analysis and reporting.

## Technology Stack

| Technology | Purpose |
|---|---|
| Kali Linux | Development and testing environment |
| Cowrie | SSH honeypot |
| Python | Log processing and detection |
| SQLite | Event and alert storage |
| Flask | Backend API |
| HTML and CSS | Dashboard interface |
| JavaScript | Dashboard data handling |
| Chart.js | Data visualisation |
| MITRE ATT&CK | Threat behaviour classification |
| Git and GitHub | Version control |

## Project Structure

```text
CyberTrap/
├── backend/
│   ├── app.py
│   ├── log_collector.py
│   └── insert_events.py
├── dashboard/
│   └── index.html
├── database/
│   └── init_db.py
├── detection/
│   ├── alert_engine.py
│   ├── bruteforce_detector.py
│   └── command_detector.py
├── intelligence/
│   ├── behavior_profiler.py
│   ├── attack_timeline.py
│   └── mitre_mapper.py
├── logs/
├── notes/
├── reports/
├── tests/
├── .gitignore
└── README.md
```

## Installation and Execution

### Requirements
- Kali Linux or another compatible Linux environment
- Python 3
- Git
- Cowrie
- A Python virtual environment

### 1. Clone the repository

```bash
git clone https://github.com/IyerAnirudh-vibe/CyberTrap.git
cd CyberTrap
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

Install the Python packages required by the project:

```bash
pip install flask
```

Install any additional dependencies required by the project scripts.

### 4. Initialise the database

```bash
python3 database/init_db.py
```

### 5. Start the Flask dashboard

```bash
python3 -m backend.app
```

Open the dashboard at:

`http://127.0.0.1:5000`

**Note:** Cowrie must be installed and configured separately. Follow the official Cowrie documentation for its setup.

## Security Testing

CyberTrap was developed and tested using controlled local SSH connections.

Testing included:
- Simulated failed SSH login attempts.
- Controlled command execution in the Cowrie environment.
- Log collection and event insertion.
- Brute-force detection.
- Suspicious command classification.
- Alert generation.
- Duplicate alert prevention.
- Flask API endpoint verification.
- CSV and JSON export testing.

## API Endpoints

| Endpoint | Purpose |
|---|---|
| `/api/health` | Backend health check |
| `/api/stats` | Dashboard statistics |
| `/api/events` | Security events |
| `/api/profiles` | Attacker profiles |
| `/api/mitre` | MITRE mappings |
| `/api/alerts` | Security alerts |
| `/api/alerts/export/csv` | Export alerts as CSV |
| `/api/alerts/export/json` | Export alerts as JSON |

## Learning Outcomes

Through this project, I gained practical experience in:

- Linux and SSH security.
- Honeypot deployment and monitoring.
- Python automation and log analysis.
- SQLite database integration.
- Flask API development.
- Security event detection.
- Threat intelligence concepts.
- MITRE ATT&CK framework.
- SOC dashboard development.
- Git and GitHub workflows.

## Future Enhancements

- Integrate external IP reputation services.
- Add advanced alert filtering.
- Improve threat visualisation.
- Support automated report generation.
- Add additional detection rules.

## Disclaimer

CyberTrap is an educational cybersecurity project intended for authorised, controlled laboratory testing.

It should be deployed in an isolated environment. Do not expose the honeypot publicly without appropriate security controls. Do not use real credentials or collect unauthorised data.

## Author

Developed as a hands-on cybersecurity portfolio project to explore honeypot monitoring, threat detection, and SOC operations.
