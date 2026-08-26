"""
Network Traffic Analyzer Engine
Simulates Wireshark packet inspection and Zeek network security log analysis.
Implements rule-based anomaly and threat detection for educational cybersecurity training.
"""

import json
import os
import io
import csv
from datetime import datetime
from collections import defaultdict, Counter

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")


def load_packets(file_path=None):
    """
    Safely load packet capture JSON data.
    Gracefully returns empty list if file is missing or corrupted.
    """
    if file_path is None:
        file_path = os.path.join(DATA_DIR, "packets.json")
    
    if not os.path.exists(file_path):
        return []
    
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
            return []
    except Exception as e:
        print(f"[ERROR] Failed to load packets: {e}")
        return []


def parse_zeek_tsv(file_path):
    """
    Generic parser for Zeek tab-separated log files (#fields header line).
    """
    if not os.path.exists(file_path):
        return []
    
    records = []
    field_names = None
    
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("#fields"):
                    parts = line.split("\t")
                    if len(parts) > 1:
                        field_names = parts[1:]
                    else:
                        field_names = line.split()[1:]
                    continue
                if line.startswith("#"):
                    continue
                
                # Data row
                parts = line.split("\t")
                if not field_names:
                    parts = line.split()
                
                if field_names and len(parts) == len(field_names):
                    record = {field_names[i]: parts[i] for i in range(len(parts))}
                    records.append(record)
                elif parts:
                    records.append({"raw": line, "columns": parts})
    except Exception as e:
        print(f"[ERROR] Failed to parse Zeek log {file_path}: {e}")
    
    return records


def load_conn_log(file_path=None):
    """
    Load and parse Zeek conn.log.
    """
    if file_path is None:
        file_path = os.path.join(DATA_DIR, "conn.log")
    
    raw_records = parse_zeek_tsv(file_path)
    structured = []
    for r in raw_records:
        if "id.orig_h" in r:
            structured.append({
                "timestamp": r.get("ts", "N/A"),
                "uid": r.get("uid", "-"),
                "source_ip": r.get("id.orig_h", "-"),
                "source_port": r.get("id.orig_p", "-"),
                "destination_ip": r.get("id.resp_h", "-"),
                "destination_port": r.get("id.resp_p", "-"),
                "protocol": r.get("proto", "-").upper(),
                "service": r.get("service", "-"),
                "duration": r.get("duration", "0.0"),
                "orig_bytes": r.get("orig_bytes", "0"),
                "resp_bytes": r.get("resp_bytes", "0"),
                "conn_state": r.get("conn_state", "-"),
                "history": r.get("history", "-")
            })
        elif "columns" in r and len(r["columns"]) >= 10:
            c = r["columns"]
            structured.append({
                "timestamp": c[0],
                "uid": c[1],
                "source_ip": c[2],
                "source_port": c[3],
                "destination_ip": c[4],
                "destination_port": c[5],
                "protocol": c[6].upper(),
                "service": c[7],
                "duration": c[8],
                "orig_bytes": c[9],
                "resp_bytes": c[10] if len(c) > 10 else "0",
                "conn_state": c[11] if len(c) > 11 else "-",
                "history": c[12] if len(c) > 12 else "-"
            })
    return structured


def load_dns_log(file_path=None):
    """
    Load and parse Zeek dns.log.
    """
    if file_path is None:
        file_path = os.path.join(DATA_DIR, "dns.log")
    
    raw_records = parse_zeek_tsv(file_path)
    structured = []
    for r in raw_records:
        if "id.orig_h" in r:
            structured.append({
                "timestamp": r.get("ts", "N/A"),
                "uid": r.get("uid", "-"),
                "source_ip": r.get("id.orig_h", "-"),
                "query": r.get("query", "-"),
                "qtype": r.get("qtype_name", r.get("qtype", "-")),
                "rcode": r.get("rcode_name", "-"),
                "response": r.get("answers", "-")
            })
        elif "columns" in r and len(r["columns"]) >= 9:
            c = r["columns"]
            structured.append({
                "timestamp": c[0],
                "uid": c[1],
                "source_ip": c[2],
                "query": c[8] if len(c) > 8 else "-",
                "qtype": c[10] if len(c) > 10 else "-",
                "rcode": c[11] if len(c) > 11 else "-",
                "response": c[12] if len(c) > 12 else "-"
            })
    return structured


def load_http_log(file_path=None):
    """
    Load and parse Zeek http.log.
    """
    if file_path is None:
        file_path = os.path.join(DATA_DIR, "http.log")
    
    raw_records = parse_zeek_tsv(file_path)
    structured = []
    for r in raw_records:
        if "id.orig_h" in r:
            structured.append({
                "timestamp": r.get("ts", "N/A"),
                "uid": r.get("uid", "-"),
                "source_ip": r.get("id.orig_h", "-"),
                "destination_ip": r.get("id.resp_h", "-"),
                "method": r.get("method", "-"),
                "host": r.get("host", "-"),
                "uri": r.get("uri", "-"),
                "status_code": r.get("status_code", "-"),
                "status_msg": r.get("status_msg", "-"),
                "user_agent": r.get("user_agent", "-")
            })
        elif "columns" in r and len(r["columns"]) >= 10:
            c = r["columns"]
            structured.append({
                "timestamp": c[0],
                "uid": c[1],
                "source_ip": c[2],
                "destination_ip": c[4],
                "method": c[7] if len(c) > 7 else "-",
                "host": c[8] if len(c) > 8 else "-",
                "uri": c[9] if len(c) > 9 else "-",
                "status_code": c[15] if len(c) > 15 else "-",
                "status_msg": c[16] if len(c) > 16 else "-",
                "user_agent": c[12] if len(c) > 12 else "-"
            })
    return structured


def detect_anomalies(packets=None, conn_logs=None, dns_logs=None, http_logs=None):
    """
    Rule-based Threat and Anomaly Detection Engine.
    Evaluates simulated packets and Zeek logs against cybersecurity detection rules.
    """
    if packets is None:
        packets = load_packets()
    if conn_logs is None:
        conn_logs = load_conn_log()
    if dns_logs is None:
        dns_logs = load_dns_log()
    if http_logs is None:
        http_logs = load_http_log()
    
    alerts = []
    alert_counter = 1001

    # -------------------------------------------------------------
    # Rule 1: Port Scanning Simulation
    # Condition: Same source IP querying 5 or more distinct standard destination service ports (SYN packets or low/service destination ports)
    # -------------------------------------------------------------
    ports_by_src = defaultdict(set)
    dest_by_src = defaultdict(set)
    first_seen_port_scan = {}
    
    for pkt in packets:
        src = pkt.get("source_ip")
        dst = pkt.get("destination_ip")
        dport = pkt.get("destination_port")
        flags = pkt.get("flags", "")
        ts = pkt.get("timestamp")
        # Only count outbound scan attempts (e.g. SYN flag or probe indicator)
        if src and dport and dport > 0 and ("SYN" in flags or "Probe" in pkt.get("info", "")):
            if "ACK" not in flags:  # pure SYN probe
                ports_by_src[src].add(dport)
                dest_by_src[src].add(dst)
                if src not in first_seen_port_scan:
                    first_seen_port_scan[src] = ts

    for src, ports in ports_by_src.items():
        if len(ports) >= 5:
            sorted_ports = sorted(list(ports))
            ports_str = ", ".join(map(str, sorted_ports[:8]))
            if len(sorted_ports) > 8:
                ports_str += f"... (+{len(sorted_ports) - 8} more)"
            
            target = next(iter(dest_by_src[src])) if dest_by_src[src] else "Multiple Targets"
            alerts.append({
                "alert_id": f"ALT-{alert_counter}",
                "timestamp": first_seen_port_scan.get(src, "2026-08-20 14:00:10"),
                "source_ip": src,
                "destination_ip": target,
                "alert_type": "Port Scanning Simulation",
                "severity": "HIGH",
                "description": f"Sequential multi-port scan detected from {src}. Targeted {len(ports)} distinct service ports: [{ports_str}].",
                "recommendation": "Isolate the host immediately, inspect endpoint processes for port scanners (e.g. Nmap/Masscan), and update perimeter firewall drop policies."
            })
            alert_counter += 1

    # -------------------------------------------------------------
    # Rule 2: Suspicious Port Connections
    # Condition: Traffic targeting ports 4444 (Metasploit/Shell), 5555 (ADB), 8080 (Alt-HTTP)
    # -------------------------------------------------------------
    flagged_port_events = set()
    suspicious_port_map = {
        4444: ("HIGH", "Metasploit / Reverse Shell Default Port (4444)", "Immediate endpoint forensics; isolate host and inspect active network sockets for unauthorized command shells."),
        5555: ("MEDIUM", "Android Debug Bridge (ADB) Exposed Port (5555)", "Disable remote ADB debugging on unauthorized endpoints and restrict port 5555 to internal secure subnets."),
        8080: ("LOW", "Non-Standard HTTP Admin / Proxy Port (8080)", "Verify legitimacy of web service running on port 8080 and enforce TLS encryption.")
    }

    for pkt in packets:
        dport = pkt.get("destination_port")
        sport = pkt.get("source_port")
        src = pkt.get("source_ip")
        dst = pkt.get("destination_ip")
        ts = pkt.get("timestamp")
        
        # Check outbound destination port to avoid duplicate reverse direction alerts
        if dport in suspicious_port_map and dport in [4444, 5555]:
            pair_key = (src, dst, dport)
            if pair_key not in flagged_port_events:
                flagged_port_events.add(pair_key)
                sev, title, rec = suspicious_port_map[dport]
                alerts.append({
                    "alert_id": f"ALT-{alert_counter}",
                    "timestamp": ts,
                    "source_ip": src,
                    "destination_ip": dst,
                    "alert_type": "Suspicious Port Access",
                    "severity": sev,
                    "description": f"Detected connection attempt on sensitive port {dport} ({title}). Packet Info: {pkt.get('info', 'N/A')}",
                    "recommendation": rec
                })
                alert_counter += 1

    # -------------------------------------------------------------
    # Rule 3: DNS Anomaly (Tunneling / High Frequency Queries)
    # Condition: Excessive queries (>4) or suspicious query patterns (TXT, exfil, bad.actor)
    # -------------------------------------------------------------
    dns_by_src = defaultdict(list)
    for pkt in packets:
        if pkt.get("protocol") == "DNS" and pkt.get("destination_port") == 53:
            dns_by_src[pkt.get("source_ip")].append(pkt)

    for src, q_list in dns_by_src.items():
        suspicious_queries = [p for p in q_list if "exfil" in p.get("info", "").lower() or "tunnel" in p.get("info", "").lower() or "bad.actor" in p.get("info", "").lower()]
        if len(suspicious_queries) >= 3 or len(q_list) >= 5:
            sample_query = suspicious_queries[0].get("info", "") if suspicious_queries else q_list[0].get("info", "")
            target_ip = q_list[0].get("destination_ip", "192.168.1.1")
            alerts.append({
                "alert_id": f"ALT-{alert_counter}",
                "timestamp": q_list[0].get("timestamp", "2026-08-20 14:00:25"),
                "source_ip": src,
                "destination_ip": target_ip,
                "alert_type": "DNS Anomaly / Tunneling",
                "severity": "HIGH" if suspicious_queries else "MEDIUM",
                "description": f"Abnormal DNS activity detected from {src} ({len(q_list)} queries). Pattern indicates potential data exfiltration or tunneling. Sample: '{sample_query}'.",
                "recommendation": "Sinkhole the query domain at the internal recursive DNS resolver, review host DNS cache, and investigate endpoint for DNS covert channel tools."
            })
            alert_counter += 1

    # -------------------------------------------------------------
    # Rule 4: HTTP Anomaly (Repeated 4xx/5xx or Directory Traversal)
    # Condition: Suspicious URIs or repeated client/server error status codes
    # Attributed to the client sending requests
    # -------------------------------------------------------------
    http_anomalies_by_src = defaultdict(list)
    for pkt in packets:
        info = pkt.get("info", "")
        # Only attribute to client initiating the HTTP request
        if pkt.get("protocol") == "HTTP" and ("GET " in info or "POST " in info):
            if any(err in info for err in ["passwd", "debug_exec", "setup.php", "wp-login", "../"]):
                http_anomalies_by_src[pkt.get("source_ip")].append(pkt)
    
    # Also verify from Zeek http.log client requests
    for h in http_logs:
        src = h.get("source_ip")
        status = str(h.get("status_code", ""))
        uri = h.get("uri", "")
        if status in ["403", "404", "500"] or "passwd" in uri or "setup" in uri or "debug" in uri:
            http_anomalies_by_src[src].append(h)

    for src, items in http_anomalies_by_src.items():
        if len(items) >= 2:
            target_ip = items[0].get("destination_ip", "10.0.0.5")
            alerts.append({
                "alert_id": f"ALT-{alert_counter}",
                "timestamp": items[0].get("timestamp", "2026-08-20 14:00:30"),
                "source_ip": src,
                "destination_ip": target_ip,
                "alert_type": "HTTP Web Attack Simulation",
                "severity": "HIGH",
                "description": f"Multiple anomalous HTTP probes ({len(items)} events) from {src}. Patterns detected: Directory Traversal (/etc/passwd), Admin Probing (/wp-login, /setup.php), and 500 error triggers.",
                "recommendation": "Configure WAF rules to drop directory traversal sequences, review web server error logs, and restrict administrative portals to authorized IPs."
            })
            alert_counter += 1

    # -------------------------------------------------------------
    # Rule 5: ICMP Flood / Anomaly
    # Condition: Abnormally high ICMP packet count (>= 5) in burst
    # -------------------------------------------------------------
    icmp_by_src = defaultdict(list)
    for pkt in packets:
        if pkt.get("protocol") == "ICMP" and "request" in pkt.get("info", "").lower():
            icmp_by_src[pkt.get("source_ip")].append(pkt)

    for src, icmp_pkts in icmp_by_src.items():
        if len(icmp_pkts) >= 5:
            target_ip = icmp_pkts[0].get("destination_ip", "10.0.0.1")
            total_len = sum(p.get("length", 0) for p in icmp_pkts)
            alerts.append({
                "alert_id": f"ALT-{alert_counter}",
                "timestamp": icmp_pkts[0].get("timestamp", "2026-08-20 14:00:35"),
                "source_ip": src,
                "destination_ip": target_ip,
                "alert_type": "ICMP Flood / Burst Anomaly",
                "severity": "MEDIUM",
                "description": f"High frequency ICMP echo request flood detected from {src} ({len(icmp_pkts)} packets, {total_len} bytes).",
                "recommendation": "Enforce ICMP rate limiting on perimeter switches, filter unauthenticated ping sweeps, and verify endpoint health."
            })
            alert_counter += 1

    # -------------------------------------------------------------
    # Rule 6: High Traffic Volume Anomaly
    # Condition: Source generating unusually high data volume (> 5000 bytes or high packet burst)
    # -------------------------------------------------------------
    bytes_by_src = defaultdict(int)
    pkts_by_src = defaultdict(list)
    for pkt in packets:
        src = pkt.get("source_ip")
        l = pkt.get("length", 0)
        bytes_by_src[src] += l
        pkts_by_src[src].append(pkt)

    for src, total_bytes in bytes_by_src.items():
        if total_bytes >= 5000 and src not in [a["source_ip"] for a in alerts if a["alert_type"] in ["ICMP Flood / Burst Anomaly", "Port Scanning Simulation"]]:
            dest_ip = pkts_by_src[src][0].get("destination_ip", "10.0.0.80")
            alerts.append({
                "alert_id": f"ALT-{alert_counter}",
                "timestamp": pkts_by_src[src][0].get("timestamp", "2026-08-20 14:00:40"),
                "source_ip": src,
                "destination_ip": dest_ip,
                "alert_type": "High Traffic Volume Anomaly",
                "severity": "LOW",
                "description": f"Source {src} generated an unusually large volume of simulated traffic ({total_bytes} bytes across {len(pkts_by_src[src])} packets).",
                "recommendation": "Audit host data transfer quotas, verify scheduled background data syncs, and investigate possible unauthorized bulk data transfers."
            })
            alert_counter += 1

    return alerts


def calculate_statistics(packets=None, alerts=None, conn_logs=None, dns_logs=None, http_logs=None):
    """
    Calculate real-time statistics for dashboard KPI cards and Chart.js graphs.
    """
    if packets is None:
        packets = load_packets()
    if conn_logs is None:
        conn_logs = load_conn_log()
    if dns_logs is None:
        dns_logs = load_dns_log()
    if http_logs is None:
        http_logs = load_http_log()
    if alerts is None:
        alerts = detect_anomalies(packets, conn_logs, dns_logs, http_logs)
    
    total_packets = len(packets)
    
    # Protocol distribution
    protocol_counts = Counter()
    for p in packets:
        proto = p.get("protocol", "OTHER").upper()
        protocol_counts[proto] += 1
    
    tcp_count = protocol_counts.get("TCP", 0)
    udp_count = protocol_counts.get("UDP", 0)
    dns_count = protocol_counts.get("DNS", 0)
    http_count = protocol_counts.get("HTTP", 0)
    icmp_count = protocol_counts.get("ICMP", 0)
    other_count = total_packets - (tcp_count + udp_count + dns_count + http_count + icmp_count)
    if other_count < 0:
        other_count = 0

    # Alert severity counts
    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        sev = a.get("severity", "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["LOW"] += 1
    
    # Traffic over time (bucketed by seconds or timestamps)
    time_series = defaultdict(int)
    for p in packets:
        ts = p.get("timestamp", "")
        if ts:
            time_part = ts.split(" ")[-1] if " " in ts else ts
            time_series[time_part] += 1
    
    sorted_time_labels = sorted(time_series.keys())
    traffic_timeline = {
        "labels": sorted_time_labels,
        "counts": [time_series[t] for t in sorted_time_labels]
    }

    # Top Source IPs
    src_ip_counts = Counter(p.get("source_ip", "Unknown") for p in packets if p.get("source_ip"))
    top_sources = [{"ip": ip, "count": count} for ip, count in src_ip_counts.most_common(6)]

    # Protocol Chart Data
    protocol_chart = {
        "labels": ["TCP", "UDP", "HTTP", "DNS", "ICMP"],
        "data": [tcp_count, udp_count, http_count, dns_count, icmp_count]
    }

    # Alert Severity Chart Data
    severity_chart = {
        "labels": ["HIGH", "MEDIUM", "LOW"],
        "data": [severity_counts["HIGH"], severity_counts["MEDIUM"], severity_counts["LOW"]]
    }

    return {
        "total_packets": total_packets,
        "tcp_packets": tcp_count,
        "udp_packets": udp_count,
        "dns_packets": dns_count,
        "http_packets": http_count,
        "icmp_packets": icmp_count,
        "other_packets": other_count,
        "total_alerts": len(alerts),
        "high_alerts": severity_counts["HIGH"],
        "medium_alerts": severity_counts["MEDIUM"],
        "low_alerts": severity_counts["LOW"],
        "protocol_chart": protocol_chart,
        "severity_chart": severity_chart,
        "traffic_timeline": traffic_timeline,
        "top_sources": top_sources,
        "zeek_stats": {
            "conn_count": len(conn_logs),
            "dns_count": len(dns_logs),
            "http_count": len(http_logs)
        }
    }


def generate_traffic_report(output_file=None):
    """
    Generate a comprehensive structured JSON security report.
    Saves to reports/traffic_report.json and returns dictionary.
    """
    if output_file is None:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        output_file = os.path.join(REPORTS_DIR, "traffic_report.json")
    
    packets = load_packets()
    conn_logs = load_conn_log()
    dns_logs = load_dns_log()
    http_logs = load_http_log()
    alerts = detect_anomalies(packets, conn_logs, dns_logs, http_logs)
    stats = calculate_statistics(packets, alerts, conn_logs, dns_logs, http_logs)

    report_data = {
        "report_id": f"REP-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "project_title": "Network Traffic Analysis Using Wireshark and Zeek (Simulation)",
        "simulation_disclaimer": "This report was generated from synthetic packet captures and simulated Zeek logs for educational cybersecurity demonstration.",
        "executive_summary": {
            "overall_status": "THREATS_DETECTED" if stats["total_alerts"] > 0 else "NORMAL",
            "total_packets_analyzed": stats["total_packets"],
            "total_threat_alerts": stats["total_alerts"],
            "critical_high_threats": stats["high_alerts"],
            "medium_threats": stats["medium_alerts"],
            "low_threats": stats["low_alerts"],
            "primary_concern": "Multiple high-severity anomalies detected including simulated port scanning, reverse shell socket connection, and web exploitation attempts."
        },
        "traffic_statistics": {
            "protocols": {
                "TCP": stats["tcp_packets"],
                "UDP": stats["udp_packets"],
                "HTTP": stats["http_packets"],
                "DNS": stats["dns_packets"],
                "ICMP": stats["icmp_packets"]
            },
            "zeek_log_counts": stats["zeek_stats"],
            "top_talker_ips": stats["top_sources"]
        },
        "detected_alerts": alerts,
        "security_recommendations": [
            {
                "category": "Perimeter & Firewall",
                "action": "Implement automated rate limiting and temporary IP blocklists for endpoints exhibiting sequential port scanning behavior."
            },
            {
                "category": "Host & Endpoint Security",
                "action": "Audit internal endpoints communicating on unauthorized high-risk ports (e.g. 4444 Metasploit payload, 5555 ADB debug)."
            },
            {
                "category": "DNS Defense",
                "action": "Enforce DNS inspection on internal resolvers to identify anomalous TXT record query volume and potential covert tunneling."
            },
            {
                "category": "Web Application Firewall (WAF)",
                "action": "Sanitize HTTP URI paths and filter directory traversal characters (../) and unauthorized administrative endpoint probes."
            },
            {
                "category": "ICMP Policy",
                "action": "Apply ICMP packet rate thresholds to mitigate potential ping flood and reconnaissance sweeps."
            }
        ]
    }

    try:
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)
        print(f"[SUCCESS] Report generated at {output_file}")
    except Exception as e:
        print(f"[ERROR] Failed to save report file: {e}")

    return report_data


def export_data_as_csv(data_type="packets"):
    """
    Helper to convert packets or alerts to CSV string.
    """
    output = io.StringIO()
    if data_type == "packets":
        packets = load_packets()
        if not packets:
            return ""
        fieldnames = ["packet_id", "timestamp", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "length", "flags", "info"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for p in packets:
            writer.writerow({k: p.get(k, "") for k in fieldnames})
    elif data_type == "alerts":
        alerts = detect_anomalies()
        if not alerts:
            return ""
        fieldnames = ["alert_id", "timestamp", "source_ip", "destination_ip", "alert_type", "severity", "description", "recommendation"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for a in alerts:
            writer.writerow({k: a.get(k, "") for k in fieldnames})
    return output.getvalue()


if __name__ == "__main__":
    print("Testing Analyzer Engine...")
    pkts = load_packets()
    print(f"Loaded {len(pkts)} packets.")
    alerts = detect_anomalies(pkts)
    print(f"Detected {len(alerts)} alerts:")
    for a in alerts:
        print(f" - [{a['severity']}] {a['alert_type']} ({a['source_ip']} -> {a['destination_ip']}): {a['description']}")
    stats = calculate_statistics(pkts, alerts)
    print(f"Statistics: Total={stats['total_packets']}, High Alerts={stats['high_alerts']}")
    rep = generate_traffic_report()
    print(f"Report ID: {rep['report_id']}")
