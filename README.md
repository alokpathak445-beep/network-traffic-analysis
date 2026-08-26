# Network Traffic Analysis Using Wireshark and Zeek (Simulation)

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0+-green.svg)](https://palletsprojects.com/p/flask/)
[![Security](https://img.shields.io/badge/Cybersecurity-SOC%20Simulation-red.svg)](#)
[![License](https://img.shields.io/badge/License-MIT-purple.svg)](#)

A comprehensive, beginner-friendly cybersecurity web application and Security Operations Center (SOC) dashboard that simulates the workflows of **Wireshark** (packet capture & deep frame inspection) and **Zeek** (network security monitoring & structured event logging).

> **IMPORTANT DISCLAIMER**: This project is an educational simulation. It **does NOT require Wireshark or Zeek installation**, nor does it perform live network sniffing or attacks. All packet captures and network logs are synthetically generated using private IP address ranges (`192.168.1.x`, `10.0.0.x`).

---

## 📋 Table of Contents
- [1. Project Objective](#1-project-objective)
- [2. Key Features](#2-key-features)
- [3. Technologies Used](#3-technologies-used)
- [4. System Requirements](#4-system-requirements)
- [5. Project Structure](#5-project-structure)
- [6. Installation & Quick Start](#6-installation--quick-start)
- [7. How Packet Simulation Works (Wireshark)](#7-how-packet-simulation-works-wireshark)
- [8. How Zeek Log Simulation Works](#8-how-zeek-log-simulation-works)
- [9. Rule-Based Threat Detection Engine](#9-rule-based-threat-detection-engine)
- [10. REST API Documentation](#10-rest-api-documentation)
- [11. Screenshots](#11-screenshots)
- [12. Limitations & Future Improvements](#12-limitations--future-improvements)
- [13. Conclusion](#13-conclusion)

---

## 1. Project Objective

In professional cybersecurity operations:
1. **Wireshark** is primarily utilized for interactive, packet-by-packet dissection, protocol reverse engineering, and low-level header inspection.
2. **Zeek (formerly Bro)** is utilized for high-throughput network security monitoring, translating raw packet streams into actionable, compact transaction logs (`conn.log`, `dns.log`, `http.log`).

This project bridges both concepts into a unified web application dashboard to help cybersecurity students, analysts, and instructors understand packet analysis, log correlation, and rule-based anomaly detection without needing complex lab setups or root privileges.

---

## 2. Key Features

- 🛡️ **Cyber SOC Dark-Themed Interface**: Responsive glassmorphism dashboard with real-time KPI metrics, incident badges, and status streams.
- 🦈 **Wireshark Simulation**:
  - Filter packets by protocol: **ALL**, **TCP**, **UDP**, **HTTP**, **DNS**, **ICMP**.
  - Instant client-side search by IP address, port, protocol, or payload string.
  - Interactive packet dissection inspector displaying Ethernet, IPv4, Transport (TCP/UDP/ICMP), and Application payload trees.
- 📜 **Zeek Log Simulation**:
  - Live inspection tabs for `conn.log` (connection flows), `dns.log` (domain resolutions & queries), and `http.log` (web requests & error codes).
- 🚨 **Rule-Based Threat & Anomaly Detection**:
  - Automated detection of Port Scanning, DNS Exfiltration/Tunneling, HTTP Web Attacks (Directory Traversal), Sensitive Port Access (Metasploit 4444, ADB 5555), ICMP Flood, and High Traffic Anomalies.
  - Actionable SOC analyst remediation guidelines for every alert.
- 📊 **Interactive Data Visualizations (Chart.js)**:
  - Protocol breakdown (Doughnut chart)
  - Traffic timeline packets/sec (Area chart)
  - Threat severity distribution (Bar chart)
  - Top source talker hosts (Horizontal bar chart)
- 📑 **Comprehensive Audit Reports**:
  - Dynamic JSON security audit generation (`reports/traffic_report.json`).
  - Direct JSON & CSV data export capabilities.
- 🛡️ **Robust Error Handling**:
  - Graceful fallback and error recovery if data files are missing or empty.

---

## 3. Technologies Used

- **Backend**: Python 3.9+, Flask
- **Frontend**: HTML5, CSS3 (Modern SOC Dark Theme), JavaScript (Vanilla ES6+)
- **Data Visualization**: Chart.js (via CDN)
- **Typography & Icons**: Google Fonts (Inter, Fira Code), Font Awesome 6.5
- **Data Formats**: JSON, Tab-Separated Values (TSV / Zeek format), CSV

---

## 4. System Requirements

- **Operating System**: Windows 10/11, macOS (Intel/Apple Silicon), or Linux
- **Python**: Python 3.8 or higher (`python3 --version`)
- **Web Browser**: Chrome, Firefox, Safari, Edge, or Brave
- **External Sniffers Required**: **None** (Wireshark/Zeek/libpcap NOT required)

---

## 5. Project Structure

```text
network_traffic_analyzer/
│
├── app.py                      # Flask web application & REST API routes
├── analyzer.py                 # Simulation loader, parsing engine, & threat detection
├── requirements.txt            # Python dependencies (Flask)
├── README.md                   # Complete documentation and setup guide
│
├── data/                       # Synthetic simulation data
│   ├── packets.json            # 50+ realistic packet captures (TCP, UDP, HTTP, DNS, ICMP)
│   ├── conn.log                # Zeek connection session log
│   ├── dns.log                 # Zeek DNS query transactions log
│   └── http.log                # Zeek HTTP web request/response log
│
├── templates/                  # Frontend HTML templates
│   ├── index.html              # Main SOC overview dashboard with Chart.js
│   ├── packets.html            # Wireshark packet dissection table with filters
│   ├── alerts.html             # Security threat center with severity filters
│   └── reports.html            # Threat audit report generator with export buttons
│
├── static/                     # Assets & frontend logic
│   ├── style.css               # SOC dark-themed CSS stylesheet
│   └── script.js               # Client-side filtering, chart rendering, & modal logic
│
└── reports/                    # Exported audit reports
    └── traffic_report.json     # Generated cybersecurity threat audit report
```

---

## 6. Installation & Quick Start

### Step 1: Clone or Navigate to the Project
```bash
cd network_traffic_analyzer
```

### Step 2: Set Up a Python Virtual Environment (Recommended)

**On macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

**On Windows (Command Prompt / PowerShell):**
```cmd
python -m venv venv
venv\Scripts\activate
```

### Step 3: Install Required Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Run the Flask Application
```bash
python app.py
```

### Step 5: Open in Your Browser
Visit [http://127.0.0.1:5000](http://127.0.0.1:5000) in any web browser.

---

## 7. How Packet Simulation Works (Wireshark)

The file `data/packets.json` contains realistic synthetic network packet captures. Each packet object defines:

| Field | Type | Description |
| :--- | :--- | :--- |
| `packet_id` | Integer | Sequential frame identifier |
| `timestamp` | String | Simulated ISO/UTC capture timestamp |
| `source_ip` | String | Source IPv4 host (e.g., `192.168.1.15`) |
| `destination_ip` | String | Destination IPv4 target (e.g., `10.0.0.5`) |
| `source_port` | Integer | Originating transport port (e.g., `49152`) |
| `destination_port`| Integer | Destination service port (e.g., `80`, `53`, `4444`) |
| `protocol` | String | Protocol name: `TCP`, `UDP`, `HTTP`, `DNS`, `ICMP` |
| `length` | Integer | Total frame length in bytes |
| `flags` | String | TCP transport flags (`SYN`, `ACK`, `PSH, ACK`, `FIN, ACK`) |
| `info` | String | Protocol-specific dissection summary |

When viewing the **Wireshark View** (`/packets`), clicking on any packet row opens the **Packet Details Inspector** showing the complete frame breakdown across Ethernet, IPv4, TCP/UDP, and Payload layers.

---

## 8. How Zeek Log Simulation Works

Zeek parses network traffic and records session logs in tab-separated format with standard `#fields` headers. This project simulates three core Zeek logs in `data/`:

1. **`conn.log`**: Tracks complete IP-to-IP connection lifecycles:
   - Includes timestamp, connection UID, source/dest IPs & ports, protocol, service, duration, transmitted byte counts, and connection state (`SF`, `S0`, `OTH`).
2. **`dns.log`**: Records DNS query transactions:
   - Includes client source IP, queried domain name, query type (`A`, `TXT`, `AAAA`), response code (`NOERROR`, `NXDOMAIN`), and resolved answer.
3. **`http.log`**: Records web application transactions:
   - Includes HTTP method (`GET`, `POST`), host, requested URI, status code (`200`, `403`, `404`, `500`), user agent, and response size.

---

## 9. Rule-Based Threat Detection Engine

The engine in `analyzer.py` inspects packet headers and log streams to detect anomalies:

| Rule Name | Severity | Detection Logic | Example Finding |
| :--- | :---: | :--- | :--- |
| **Port Scanning** | **HIGH** | Single host sending SYN packets across $\ge 5$ distinct destination ports in rapid succession | `192.168.1.105` probing ports 21, 22, 23, 25, 80, 443, 3306, 3389, 8080 |
| **Suspicious Ports** | **HIGH / MED** | Traffic targeting known security-sensitive ports (e.g., 4444 Metasploit payload, 5555 Android ADB) | `192.168.1.77` connecting to `10.0.0.99:4444` |
| **DNS Tunneling** | **HIGH** | High frequency of TXT queries or domains with exfiltration patterns (`tunnel`, `bad.actor`) | `192.168.1.120` requesting `exfil-chunk-01.tunnel.bad.actor` |
| **HTTP Web Attack** | **HIGH** | Repeated requests with 403/404/500 errors or directory traversal sequences (`../../etc/passwd`) | `192.168.1.140` attempting path traversal and admin exploration |
| **ICMP Flood** | **MEDIUM** | Burst of $\ge 5$ ICMP echo requests from a single source host in a short time window | `192.168.1.200` sending ping burst (9,000 bytes) |
| **High Traffic Volume**| **LOW** | Host transmitting disproportionate total data volume ($> 5,000$ bytes) | `192.168.1.50` sending 7,570 bytes of traffic |

---

## 10. REST API Documentation

The Flask application exposes RESTful JSON endpoints:

- `GET /api/packets` — Returns simulated packets.
  - *Query Params*: `?protocol=TCP`, `?search=192.168.1.15`
- `GET /api/alerts` — Returns detected security threat alerts.
  - *Query Params*: `?severity=HIGH`
- `GET /api/statistics` — Returns precalculated telemetry metrics and chart payloads.
- `GET /api/zeek` — Returns parsed Zeek log entries (`?type=conn|dns|http|all`).
- `POST /api/generate-report` — Dynamically generates and writes `reports/traffic_report.json`.
- `GET /api/download-report` — Downloads the JSON report file.
- `GET /api/export/<packets|alerts>` — Exports dataset as CSV or JSON (`?format=csv|json`).

---

## 11. Screenshots

### SOC Dashboard Overview
```text
+-------------------------------------------------------------------------+
| [NetShield SOC]  [2026-08-20 14:00:00 UTC]           [Inspect Packets]  |
|                                                                         |
| [ TOTAL: 52 ] [ TCP: 22 ] [ UDP: 8 ] [ DNS: 8 ] [ HTTP: 8 ] [ ALERTS: 7] |
|                                                                         |
| [ Protocol Chart (Doughnut) ]     [ Traffic Timeline (Packets/Sec) ]    |
| [ Threat Severity (Bar)     ]     [ Top Source Talker IPs (Bar)    ]    |
|                                                                         |
| > Zeek Log Stream (conn.log | dns.log | http.log)                       |
+-------------------------------------------------------------------------+
```

### Wireshark Simulation Table
```text
+-------------------------------------------------------------------------+
| Protocol Filter: [All] [TCP] [UDP] [HTTP] [DNS] [ICMP]  [Search IP: __] |
|                                                                         |
| No.  Time      Source        Destination   Proto  Length  Info          |
| 1    14:00:01  192.168.1.15  192.168.1.1   DNS    74 B    Query A ...   |
| 14   14:00:10  192.168.1.105 10.0.0.12     TCP    60 B    [SYN] -> 21   |
| 23   14:00:15  192.168.1.77  10.0.0.99     TCP    78 B    [PSH] -> 4444 |
| (Clicking row opens Interactive Packet Layer Dissector)                 |
+-------------------------------------------------------------------------+
```

---

## 12. Limitations & Future Improvements

### Current Limitations:
- Simulation data is pre-generated and synthetic (ideal for safe academic environments).
- Rule-based detection thresholds are static heuristics.

### Future Improvements:
- [ ] Drag-and-drop `.pcap` upload parser using `scapy` or `dpkt`.
- [ ] Integration with machine-learning anomaly detection algorithms (Isolation Forest / K-Means).
- [ ] Real-time WebSocket packet streaming simulation with adjustable packet rates.
- [ ] Export reports in formatted PDF with embedded threat intelligence charts.

---

## 13. Conclusion

This project serves as a standalone, secure, and intuitive platform for learning the fundamentals of network traffic analysis. By contrasting packet-level packet dissection (Wireshark) with event log aggregation (Zeek), users gain practical experience in identifying attack patterns, diagnosing protocol behaviors, and generating SOC incident reports.
