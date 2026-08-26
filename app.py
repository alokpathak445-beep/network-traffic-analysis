"""
Network Traffic Analysis Web Application (Flask Backend)
Simulates Wireshark packet capture analysis and Zeek network security monitoring.
"""

import os
import json
from flask import Flask, render_template, jsonify, request, send_file, Response
from analyzer import (
    load_packets,
    load_conn_log,
    load_dns_log,
    load_http_log,
    detect_anomalies,
    calculate_statistics,
    generate_traffic_report,
    export_data_as_csv,
    REPORTS_DIR
)

app = Flask(__name__)

# -------------------------------------------------------------
# Web Page Routes
# -------------------------------------------------------------

@app.route("/")
def index():
    """Main SOC Dashboard Page."""
    try:
        packets = load_packets()
        conn_logs = load_conn_log()
        dns_logs = load_dns_log()
        http_logs = load_http_log()
        alerts = detect_anomalies(packets, conn_logs, dns_logs, http_logs)
        stats = calculate_statistics(packets, alerts, conn_logs, dns_logs, http_logs)
        return render_template("index.html", stats=stats, alerts=alerts, packets=packets, conn_logs=conn_logs[:5], dns_logs=dns_logs[:5], http_logs=http_logs[:5])
    except Exception as e:
        app.logger.error(f"Error loading dashboard: {e}")
        return render_template("index.html", stats={}, alerts=[], packets=[], conn_logs=[], dns_logs=[], http_logs=[], error=str(e))


@app.route("/packets")
def packets_page():
    """Wireshark Simulation Page with packet filtering and search."""
    try:
        packets = load_packets()
        return render_template("packets.html", packets=packets)
    except Exception as e:
        app.logger.error(f"Error loading packets page: {e}")
        return render_template("packets.html", packets=[], error=str(e))


@app.route("/alerts")
def alerts_page():
    """Security Alerts & Anomaly Center Page."""
    try:
        packets = load_packets()
        conn_logs = load_conn_log()
        dns_logs = load_dns_log()
        http_logs = load_http_log()
        alerts = detect_anomalies(packets, conn_logs, dns_logs, http_logs)
        return render_template("alerts.html", alerts=alerts)
    except Exception as e:
        app.logger.error(f"Error loading alerts page: {e}")
        return render_template("alerts.html", alerts=[], error=str(e))


@app.route("/reports")
def reports_page():
    """Security Intelligence and Traffic Reports Page."""
    try:
        packets = load_packets()
        conn_logs = load_conn_log()
        dns_logs = load_dns_log()
        http_logs = load_http_log()
        alerts = detect_anomalies(packets, conn_logs, dns_logs, http_logs)
        stats = calculate_statistics(packets, alerts, conn_logs, dns_logs, http_logs)
        
        # Load existing report or generate if not exists
        report_file = os.path.join(REPORTS_DIR, "traffic_report.json")
        if os.path.exists(report_file):
            with open(report_file, "r", encoding="utf-8") as f:
                report_data = json.load(f)
        else:
            report_data = generate_traffic_report()
            
        return render_template("reports.html", stats=stats, alerts=alerts, report=report_data)
    except Exception as e:
        app.logger.error(f"Error loading reports page: {e}")
        return render_template("reports.html", stats={}, alerts=[], report={}, error=str(e))


# -------------------------------------------------------------
# REST API Endpoints
# -------------------------------------------------------------

@app.route("/api/packets", methods=["GET"])
def api_packets():
    """Return JSON list of simulated packets with optional filtering."""
    try:
        packets = load_packets()
        proto = request.args.get("protocol", "").strip().upper()
        search = request.args.get("search", "").strip().lower()
        
        if proto and proto != "ALL":
            packets = [p for p in packets if p.get("protocol", "").upper() == proto]
        
        if search:
            packets = [
                p for p in packets
                if search in p.get("source_ip", "").lower()
                or search in p.get("destination_ip", "").lower()
                or search in p.get("protocol", "").lower()
                or search in p.get("info", "").lower()
                or search in str(p.get("packet_id", "")).lower()
            ]
        
        return jsonify({
            "status": "success",
            "count": len(packets),
            "packets": packets
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    """Return JSON list of detected threat alerts."""
    try:
        alerts = detect_anomalies()
        severity = request.args.get("severity", "").strip().upper()
        if severity and severity != "ALL":
            alerts = [a for a in alerts if a.get("severity", "").upper() == severity]
            
        return jsonify({
            "status": "success",
            "count": len(alerts),
            "alerts": alerts
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/statistics", methods=["GET"])
def api_statistics():
    """Return JSON statistical analytics for dashboard charts."""
    try:
        stats = calculate_statistics()
        return jsonify({
            "status": "success",
            "data": stats
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/zeek", methods=["GET"])
def api_zeek():
    """Return JSON representation of Zeek simulation logs."""
    try:
        log_type = request.args.get("type", "all").lower()
        response = {}
        if log_type in ["all", "conn"]:
            response["conn_log"] = load_conn_log()
        if log_type in ["all", "dns"]:
            response["dns_log"] = load_dns_log()
        if log_type in ["all", "http"]:
            response["http_log"] = load_http_log()
            
        return jsonify({
            "status": "success",
            "data": response
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/generate-report", methods=["POST", "GET"])
def api_generate_report():
    """Regenerate and return traffic_report.json."""
    try:
        report = generate_traffic_report()
        return jsonify({
            "status": "success",
            "message": "Report successfully generated.",
            "report": report
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/download-report", methods=["GET"])
def download_report():
    """Download traffic_report.json as file attachment."""
    report_file = os.path.join(REPORTS_DIR, "traffic_report.json")
    if not os.path.exists(report_file):
        generate_traffic_report()
    return send_file(report_file, as_attachment=True, download_name="traffic_report.json", mimetype="application/json")


@app.route("/api/export/<data_type>", methods=["GET"])
def export_data(data_type):
    """Export packets or alerts as CSV or JSON file."""
    format_type = request.args.get("format", "csv").lower()
    
    if data_type not in ["packets", "alerts"]:
        return jsonify({"status": "error", "message": "Invalid export data type. Choose 'packets' or 'alerts'."}), 400
        
    if format_type == "json":
        if data_type == "packets":
            data = load_packets()
        else:
            data = detect_anomalies()
        return Response(
            json.dumps(data, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment;filename={data_type}_export.json"}
        )
    else:  # CSV format
        csv_data = export_data_as_csv(data_type)
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename={data_type}_export.csv"}
        )


# -------------------------------------------------------------
# Error Handlers
# -------------------------------------------------------------

@app.errorhandler(404)
def page_not_found(e):
    return render_template("index.html", error="404 - The requested resource or page was not found."), 404


@app.errorhandler(500)
def internal_server_error(e):
    return render_template("index.html", error="500 - An internal server error occurred while processing network data."), 500


if __name__ == "__main__":
    # Run Flask application on port 5000
    print("==================================================================")
    print(" Network Traffic Analysis Dashboard (Wireshark & Zeek Simulation)")
    print(" Running at: http://127.0.0.1:5000")
    print(" Press Ctrl+C to stop the server.")
    print("==================================================================")
    app.run(host="127.0.0.1", port=5000, debug=True)
