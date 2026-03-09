# Portable Log Analysis Tool for Isolated Networks
### Project Documentation & Technical Analysis

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Existing Solutions](#2-existing-solutions)
3. [Difficulties in Existing Solutions](#3-difficulties-in-existing-solutions)
4. [Proposed Solution](#4-proposed-solution)
5. [Why Proposed Solution is Better](#5-why-proposed-solution-is-better)
6. [Full Project Idea & Architecture](#6-full-project-idea--architecture)
7. [Module-Wise Description](#7-module-wise-description)
8. [Features Implemented](#8-features-implemented)
9. [Results](#9-results)
10. [Conclusion](#10-conclusion)

---

## 1. Problem Statement

**Title:** Portable Log Analysis Tool for Isolated Networks

### Background

Continuous monitoring of systems and networks is critical for detecting, preventing, and responding to cybersecurity threats. A Security Operations Centre (SOC) provides near real-time situational awareness by continuously monitoring logs from all sources across an organisation.

However, modern enterprise environments often include **isolated or air-gapped networks** — segments intentionally disconnected from the internet or from each other for security, regulatory, or operational reasons. These include:

- Military or government networks
- Industrial control systems (ICS/SCADA)
- Hospital or financial institution internal networks
- Research and development labs

In such environments, central SIEM (Security Information and Event Management) platforms that rely on cloud connectivity become non-functional. Each isolated segment must be monitored **independently**, with logs optionally collected at a central location at scheduled intervals.

### The Need

The problem demands a **portable, self-contained, fully functional** log analysis tool that can:

- Be deployed on any isolated network with minimal dependencies
- Collect logs from diverse local sources
- Detect cyber security attacks using multiple detection strategies (TTPs, anomaly, heuristic, rule-based, behavioural)
- Operate entirely offline
- Be kept updated via simple, offline-compatible update mechanisms

---

## 2. Existing Solutions

Several enterprise-grade log monitoring and SIEM tools exist in the market today:

| Tool | Type | Key Capability |
|------|------|----------------|
| **Splunk** | Commercial SIEM | Enterprise log aggregation, ML-based detection |
| **IBM QRadar** | Commercial SIEM | Network flow analysis, threat intelligence |
| **Elastic SIEM (ELK Stack)** | Open Source | Kibana dashboards, Elasticsearch-backed |
| **Wazuh** | Open Source HIDS | Host-based intrusion detection, agent-based |
| **Graylog** | Open Source | Centralized log management |
| **OSSEC** | Open Source | Real-time log analysis, rule-based |
| **Microsoft Sentinel** | Cloud-native SIEM | Azure-integrated, ML-based analytics |

Most of these are either commercial with heavy licensing fees, or are cloud-dependent and require internet connectivity for optimal use.

---

## 3. Difficulties in Existing Solutions

### 3.1 Cloud & Internet Dependency
Tools like Microsoft Sentinel, Splunk Cloud, and IBM QRadar SaaS are fully cloud-based. They cannot function in an air-gapped or isolated network without internet access, making them fundamentally incompatible with isolated network monitoring requirements.

### 3.2 High Resource Requirements
Enterprise SIEM solutions like Splunk and QRadar demand significant hardware resources (high RAM, CPU, storage), making them impractical for portable deployment on lightweight field devices or edge nodes.

### 3.3 Complex Setup & Maintenance
Setting up ELK Stack or Wazuh typically requires specialized knowledge — Elasticsearch configuration, Logstash pipelines, Kibana tuning, and agent deployments. This is not practical for rapid, portable deployments in isolated environments.

### 3.4 Cost & Licensing
Commercial tools like Splunk are extremely expensive (licensing based on data ingestion volume). Open-source alternatives have a high operational overhead that effectively demands dedicated personnel.

### 3.5 No Portability
Existing solutions are designed to be deployed as permanent infrastructure. They are not designed to be picked up, moved to a new location, and re-deployed quickly — which is the core requirement for a portable isolated-network tool.

### 3.6 Poor Offline Update Mechanisms
Most tools update threat intelligence, signatures, and software via internet feeds. In an isolated network, these mechanisms fail entirely, leaving the tool running on stale data.

### 3.7 Lack of Multi-Source Collection for Isolated Environments
Standard tools assume centralized log sinks (e.g., SIEM agents sending data over the internet). They do not natively support local collection via USB, direct filesystem monitoring, or local-only Syslog listeners in a portable form factor.

---

## 4. Proposed Solution

The **Portable Log Analysis Tool** is a lightweight, self-contained, Python-based web application designed to run on any machine inside an isolated network. It provides full log collection, parsing, detection, alerting, and reporting capabilities — entirely offline.

### Core Design Principles

- **Zero External Dependency**: No cloud services, no internet required after initial setup.
- **Portable Deployment**: Single codebase, runs via `python run.py` on Windows, Linux, or macOS.
- **Multi-Source Ingestion**: Accepts logs from network interfaces, USB, Syslog, local files, and FTP.
- **Multi-Strategy Detection**: Combines rule-based, anomaly, MITRE ATT&CK-mapped, and threat intelligence detection.
- **Web-Based Interface**: Accessible via any browser on the local machine or local network.
- **Secure by Design**: JWT session tokens, bcrypt password hashing, and Role-Based Access Control.
- **Offline Update Mechanism**: Rules, TTP signatures, and threat intelligence feeds can be updated via local file replacement.

### Technology Stack

| Component | Technology |
|-----------|-----------|
| Backend Framework | FastAPI (async Python) |
| Web Server | Uvicorn |
| Database | SQLite via SQLAlchemy ORM |
| Frontend | HTML5, Vanilla CSS, Jinja2 Templates |
| Network Monitoring | Scapy (packet sniffing) |
| File Monitoring | Watchdog (filesystem events) |
| Security | Bcrypt (passwords), python-jose (JWT) |
| Reporting | ReportLab (PDF generation), CSV export |

---

## 5. Why Proposed Solution is Better

| Criterion | Existing Solutions | This Project |
|-----------|-------------------|--------------|
| **Offline Operation** | Mostly cloud-dependent | ✅ 100% offline capable |
| **Portability** | Heavy infrastructure | ✅ Single-command startup |
| **Setup Complexity** | High (agents, configs, pipelines) | ✅ Minimal (`pip install`, `python run.py`) |
| **Cost** | $$$$ (licensing) or high ops overhead | ✅ Free, open architecture |
| **Multi-Source Collection** | Agent-based, internet-dependent | ✅ Native USB, Syslog, File, Network |
| **Detection Strategies** | Usually rule-only or ML-only | ✅ Rule + Anomaly + MITRE TTP + Threat Intel |
| **Report Generation** | Requires cloud dashboards | ✅ Local PDF & CSV export |
| **Update Mechanism** | Internet feed updates | ✅ Local file-based rule/signature updates |
| **Platform Support** | Often Linux-only or cloud-only | ✅ Windows, Linux, macOS |
| **Access Control** | Enterprise-grade (complex) | ✅ JWT + RBAC, simple & effective |

The proposed tool fills a critical gap: a **self-contained, lightweight, multi-strategy cybersecurity log monitoring tool** specifically designed for environments where internet and cloud connectivity cannot be assumed.

---

## 6. Full Project Idea & Architecture

### Concept

The tool acts as a **portable SOC in a box**. It is deployed directly onto a machine inside the isolated network. All log sources within the network push or are polled for data. The tool processes, analyzes, and visualizes the data — presenting security personnel with actionable alerts and reports — all within the local environment.

### High-Level Architecture

```
+----------------------------+
|     LOG SOURCES            |
| [Network Traffic]          |
| [Syslog Devices]           |
| [USB Devices]              |
| [Local Log Files]          |
| [FTP Servers]              |
+----------------------------+
            |
            v
+----------------------------+
|   INGESTION LAYER          |
| network_monitor.py         |
| syslog_listener.py         |
| file_watcher.py            |
| usb_monitor.py             |
| ftp_collector.py           |
+----------------------------+
            |
            v
+----------------------------+
|  PARSING & NORMALIZATION   |
| parser.py                  |
| normalizer.py              |
+----------------------------+
            |
            v
+----------------------------+
|    DETECTION ENGINE        |
| rule_engine.py  (Rules)    |
| anomaly_engine.py (Stats)  |
| ttp_signatures.py (MITRE)  |
| network_monitor.py (IDS)   |
+----------------------------+
            |
            v
+----------------------------+
|      DATABASE LAYER        |
| SQLite (portable_logs.db)  |
| models: Log, Alert, User   |
+----------------------------+
            |
            v
+----------------------------+
|    API LAYER (FastAPI)     |
| routes_auth.py             |
| routes_dashboard.py        |
| routes_logs.py             |
| routes_alerts.py           |
| routes_reports.py          |
| routes_admin.py            |
| routes_update.py           |
+----------------------------+
            |
            v
+----------------------------+
|    WEB DASHBOARD (UI)      |
| Real-time log stream       |
| Alert dashboard            |
| Search & filter            |
| PDF/CSV report export      |
| Admin panel                |
+----------------------------+
```

---

## 7. Module-Wise Description

### Module 1: Ingestion Layer (`app/ingestion/`)

This is the data entry point of the system. It collects raw log data from all supported sources.

#### `network_monitor.py`
- Uses **Scapy** to sniff live TCP/IP network packets.
- Implements **Port Scan Detection**: tracks unique destination ports contacted by a single source IP within a configurable time window (default: 10 ports in 5 seconds).
- Implements **Threat Intelligence Matching**: compares source/destination IPs against a local threat intelligence feed (`rules/threat_intel_ips.txt`).
- Generates alerts with MITRE ATT&CK mappings:
  - Port Scan → `Reconnaissance / Active Scanning`
  - Threat Intel Match → `Command and Control / Malicious Network Communication`
- Uses cooldown mechanisms to prevent alert flooding.

#### `syslog_listener.py`
- Opens a UDP socket to listen for incoming **Syslog messages** (standard protocol RFC 3164/5424).
- Parses received syslog data and feeds it into the processing pipeline.
- Compatible with routers, switches, firewalls, and servers that transmit syslog.

#### `file_watcher.py`
- Uses the **Watchdog** library to monitor a directory for new or modified log files.
- Detects file creation and modification events in real-time.
- Reads newly written log lines and submits them for parsing.
- Useful for monitoring system logs (e.g., `/var/log/auth.log`, Windows Event Logs exported as text).

#### `usb_monitor.py`
- Scans for USB-attached storage devices.
- Reads log files or data present on USB drives and introduces them into the pipeline.
- Enables physical log collection from devices not connected to the network.

#### `ftp_collector.py`
- Connects to local FTP servers to retrieve log files.
- Supports scenarios where network devices dump logs to an FTP endpoint at regular intervals.

---

### Module 2: Parsing & Normalization (`app/parsing/`)

Raw logs come in many formats — syslog, Windows Event XML, plain text, CSV. This module standardizes them.

#### `parser.py`
- Applies format-specific regex patterns to extract structured fields from raw log strings.
- Recognizes common log formats: syslog, auth.log, Apache/Nginx access logs.
- Extracts: timestamp, hostname, process, source IP, event type, message body.

#### `normalizer.py`
- Takes parsed fields and enforces a **unified schema**.
- Assigns severity levels (CRITICAL, HIGH, MEDIUM, LOW, INFO).
- Produces a normalized dictionary ready for storage and detection.
- Enables the detection engine to operate on a consistent data model regardless of source.

---

### Module 3: Detection Engine (`app/detection/`)

The intelligence core of the tool. Multiple complementary detection strategies run against every normalized event.

#### `rule_engine.py`
- Loads detection rules from `rules/default_rules.json` — a JSON file of configurable rules.
- Rules specify: `event_type`, `time_window_minutes`, `threshold`, `severity`, `mitre_tactic`, `mitre_technique`.
- **Hot-reload**: Automatically detects rule file changes and reloads without restarting the server.
- Example rule: "If more than 5 failed SSH login events from the same IP in 10 minutes → Alert (MEDIUM, Credential Access)".
- Generates `Alert` database records linked to `mitre_tactic` and `mitre_technique`.

#### `anomaly_engine.py`
- Implements **statistical anomaly detection** without requiring a machine learning model.
- **Brute Force Detection**: Tracks failed login attempts per source. If ≥ 10 failures within 60 seconds → HIGH severity alert (`Credential Access / Brute Force`).
- **Rare Event Detection**: Flags any event seen for the first time (frequency = 1) as a low-severity discovery alert.
- In-memory tracking for real-time performance.

#### `ttp_signatures.py`
- Maps detected events to the **MITRE ATT&CK Framework** Tactics, Techniques, and Procedures.
- Provides a structured way to classify attacks by methodology (e.g., Lateral Movement, Exfiltration, Initial Access).
- Enables SOC analysts to understand the attacker's intent, not just the raw event.

---

### Module 4: Database Layer (`app/database/`)

Persistent storage powering the entire application.

#### `models.py`
Three primary entities:

- **`Log`**: Stores every ingested event.
  - Fields: `id`, `source`, `event_type`, `severity`, `raw_message`, `normalized_message`, `created_at`

- **`Alert`**: Records a triggered detection.
  - Fields: `id`, `log_id` (FK), `rule_name`, `detection_type`, `severity`, `mitre_tactic`, `mitre_technique`, `created_at`

- **`User`**: Manages authentication.
  - Fields: `id`, `username`, `hashed_password`, `role` (admin/analyst), `created_at`

#### `db.py`
- Manages SQLite connection using **SQLAlchemy**.
- Provides `SessionLocal` for database session management.
- `get_db()` dependency injected into all FastAPI routes.
- SQLite (`portable_logs.db`) ensures the entire database is a single file — trivially portable and backup-able.

---

### Module 5: API Layer (`app/api/`)

FastAPI routers exposing all application functionality as HTTP endpoints.

#### `routes_auth.py`
- `POST /login` — Authenticates user credentials, issues JWT session token as secure cookie.
- `GET /logout` — Clears session cookie.
- Passwords compared using **bcrypt** hashing.
- Sessions managed via **JWT** tokens (via `python-jose`).

#### `routes_dashboard.py`
- `GET /` — Renders the main web dashboard.
- Passes live statistics: total logs, total alerts, recent events, high-severity alerts.
- Protected via session token verification.

#### `routes_logs.py`
- `GET /api/logs` — Returns paginated list of log entries.
- Supports filtering by `severity`, `source`, `event_type`, and keyword search on `raw_message`.

#### `routes_alerts.py`
- `GET /api/alerts` — Returns all security alerts.
- Includes MITRE ATT&CK context for each alert.

#### `routes_reports.py`
- `GET /report?days=7` — Generates and downloads a **PDF SOC Report** for the specified time range.
- `GET /report?days=all` — Exports **all logs as CSV** for archival or external analysis.
- Reports are saved locally under `reports/`.

#### `routes_admin.py`
- User management: create, list, and delete analyst accounts.
- Role-based access: only `admin` role can access these endpoints.
- Provides the administrative interface for multi-user SOC team deployments.

#### `routes_update.py`
- Endpoint to trigger a manual reload of rules and threat intelligence feeds.
- Supports the offline update workflow: drop updated rule files on disk, trigger reload.

---

### Module 6: Core Utilities (`app/core/`)

#### `security.py`
- `verify_password()` — bcrypt-based password comparison.
- `hash_password()` — Generates secure hashed passwords for storage.
- `create_session_token()` — Issues signed JWT tokens.
- `verify_session_token()` — Validates and decodes incoming JWTs.

#### `config.py`
- Loads application configuration from `.env` file.
- Centralizes settings: `SECRET_KEY`, `DATABASE_URL`, `TOKEN_EXPIRY_HOURS`, `DEFAULT_ADMIN_PASSWORD`.

#### `update_manager.py`
- Manages software and signature update activities.
- Supports local-file-based update drops (no internet required).

---

### Module 7: Reporting (`app/reporting/`)

#### `report_generator.py`
- Uses **ReportLab** to generate structured PDF reports.
- **SOC Report** contents:
  - Summary statistics (total logs, total alerts, breakdown by severity)
  - Top alert rules triggered
  - MITRE ATT&CK technique distribution
  - Timeline of events
  - Flagged high/critical events with source and timestamp
- **CSV Export**: Full log data export for integration with external tools or archival.
- Reports are saved to `reports/` directory, downloadable via the web UI.

---

### Module 8: Web Dashboard (`app/templates/`)

The operator-facing interface.

#### Dashboard Features:
- **Live Log Stream** — Automatically updating table of recent log entries.
- **Alert Panel** — High/critical severity alert cards with MITRE context.
- **Statistics Cards** — Total logs ingested, total alerts, critical alert count.
- **Search & Filter** — Filter logs by severity, source, and keyword.
- **Report Controls** — One-click PDF report generation and CSV full export.
- **Admin Panel** — User management interface (admin role only).

#### Design:
- Premium dark-themed interface with smooth animations.
- Responsive layout built with Vanilla CSS and Jinja2 templates.
- No external CSS frameworks — fully self-contained for offline use.

---

### Module 9: Rules & Threat Intelligence (`rules/`)

Offline-updatable data files powering the detection engine.

- **`default_rules.json`** — Detection rules with event types, thresholds, time windows, and MITRE mappings.
- **`threat_intel_ips.txt`** — List of known malicious IP addresses for threat intelligence matching.

Both files can be updated by replacing them with newer versions — the system hot-reloads changes without requiring a restart.

---

## 8. Features Implemented

### Core Features

| Feature | Implementation |
|---------|---------------|
| **Multi-source Log Collection** | Network (Scapy), Syslog (UDP), File (Watchdog), USB, FTP |
| **Log Parsing & Normalization** | Regex-based multi-format parser with unified schema |
| **Rule-Based Detection** | JSON-configurable rules with threshold and time-window logic |
| **Anomaly Detection** | Brute-force detection, rare event flagging |
| **Network IDS** | Port scan detection, threat intelligence IP matching |
| **MITRE ATT&CK Mapping** | All alerts tagged with Tactic and Technique |
| **Web Dashboard** | FastAPI + Jinja2 rendered responsive web UI |
| **Authentication** | JWT session tokens + bcrypt password hashing |
| **Role-Based Access Control** | Admin and Analyst roles with permission separation |
| **PDF Report Generation** | ReportLab-based SOC incident reports |
| **CSV Full Log Export** | Complete log archive export |
| **Offline Operation** | Zero internet dependency after deployment |
| **Hot-Reload Rules** | Rules and threat intel reload without server restart |
| **Portable Database** | SQLite single-file database |
| **Multi-Platform** | Windows, Linux, macOS compatible |
| **Alert Management** | Alert dashboard with severity classification |

### Security Features

| Feature | Detail |
|---------|--------|
| Password Hashing | bcrypt with salt |
| Session Management | Signed JWT cookies |
| Route Protection | All routes verify session token |
| Admin-Only Routes | `/admin` endpoints gated by role check |
| Alert Cooldowns | Prevents alert flooding / DoS |

### Detection Capabilities

| Attack Type | Detection Method | Severity | MITRE Mapping |
|-------------|-----------------|----------|---------------|
| SSH Brute Force | Anomaly (failed login frequency) | HIGH | Credential Access / Brute Force |
| Port Scanning | Network IDS (unique port threshold) | HIGH | Reconnaissance / Active Scanning |
| Malicious IP Communication | Threat Intelligence feed | CRITICAL | Command and Control |
| Threshold Login Failures | Rule Engine | MEDIUM | Credential Access |
| Rare/First-time Events | Statistical anomaly | LOW | Discovery |

---

## 9. Results

### Functional Outcomes

The Portable Log Analysis Tool successfully satisfies all requirements of the problem statement:

1. **Portability Achieved**: The tool starts with a single command (`python run.py`) on any platform with Python installed. No external infrastructure is required. The entire state — configuration, database, rules — is contained in one project directory.

2. **Multi-Source Ingestion Working**: The system actively collects from network packets (Scapy), syslog (UDP listener), local file changes (Watchdog), USB, and FTP — covering all standard log delivery mechanisms used in isolated networks.

3. **Detection Engine Functional**: Multiple detection strategies run in parallel:
   - Rule engine successfully detects threshold-based attack patterns using hot-reloadable JSON rules.
   - Anomaly engine flags brute-force SSH attacks and rare events in real-time.
   - Network IDS detects port scans within seconds of activity.
   - Threat intelligence matching flags traffic to/from known malicious IPs instantly.

4. **MITRE ATT&CK Integration**: Every alert generated is tagged with the corresponding MITRE ATT&CK Tactic and Technique, providing structured and internationally-recognized attack classification.

5. **Web Dashboard Operational**: The browser-based dashboard renders live log streams, alert cards, severity statistics, and provides search/filter functionality — accessible to both technical and non-technical security personnel.

6. **Reports Generated**: PDF SOC reports and full CSV log exports are generated locally and available for download, supporting both incident response and regulatory compliance needs.

7. **Security Controls Active**: Authentication via JWT cookies and bcrypt passwords protects the tool. RBAC separates admin and analyst capabilities.

8. **Offline Update Mechanism**: Rules and threat intelligence can be updated by dropping new files — no internet connection or tool restart required.

### Key Metrics (Demonstrable)

| Metric | Value |
|--------|-------|
| Log sources supported | 5 (Network, Syslog, File, USB, FTP) |
| Detection strategies | 4 (Rule, Anomaly, Network IDS, Threat Intel) |
| MITRE techniques mapped | Port Scan, Brute Force, Rare Events, C2 traffic |
| Report formats | PDF, CSV |
| Authentication mechanisms | JWT + bcrypt |
| Database | SQLite (single portable file) |
| Startup time | < 5 seconds |
| Platforms supported | Windows, Linux, macOS |

---

## 10. Conclusion

The **Portable Log Analysis Tool for Isolated Networks** addresses a critical and underserved gap in cybersecurity operations. While enterprise SIEM platforms offer powerful capabilities, none of them are designed to be portable, resource-light, and fully functional in environments where internet access is unavailable or prohibited.

This project demonstrates that a comprehensive security monitoring solution can be built using lightweight, open-source technologies — FastAPI, SQLite, Scapy, Watchdog — that run efficiently on standard hardware without cloud dependencies.

The tool fulfills every key requirement of the problem statement:
- ✅ Portable across Windows, Linux, and macOS
- ✅ Multi-source log collection via Syslog, network, USB, FTP, file
- ✅ Multi-strategy detection: rule-based, anomaly, behavioural, threat intelligence
- ✅ MITRE ATT&CK-aligned alert classification
- ✅ Secure web dashboard with authentication and RBAC
- ✅ Fully offline — no internet dependency
- ✅ Offline-compatible update mechanism for rules and threat feeds
- ✅ PDF and CSV report export for compliance and incident response

The modular architecture ensures that each component (ingestion, detection, reporting) can be independently extended as the tool evolves. New log sources, detection rules, and threat intelligence feeds can be added without modifying core logic — enabling the tool to adapt to the specific infrastructure of any isolated network it is deployed in.

This project represents a practical, deployable cybersecurity solution suited for SOC operations in isolated, air-gapped, and resource-constrained environments.

---

*Project: Portable Log Analysis Tool for Isolated Networks*  
*Documentation Version: 2.0*  
*Date: March 2026*
