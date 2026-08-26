/**
 * Network Traffic Analyzer - Client-Side JavaScript Controller
 * Handles Chart.js visualization, real-time filtering, Wireshark packet dissection, and Report generation.
 */

document.addEventListener("DOMContentLoaded", () => {
    // 1. Initialize Real-Time Clock
    initLiveClock();

    // 2. Initialize Dashboard Charts if on Dashboard page
    if (document.getElementById("protocolChart") && window.DASHBOARD_STATS) {
        initDashboardCharts(window.DASHBOARD_STATS);
    }
});

/**
 * Update system clock display in top header
 */
function initLiveClock() {
    const clockEl = document.getElementById("clockDisplay");
    if (!clockEl) return;
    
    function update() {
        const now = new Date();
        const str = now.toISOString().replace("T", " ").substring(0, 19) + " UTC";
        clockEl.innerHTML = `<i class="fa-regular fa-clock"></i> <span>${str}</span>`;
    }
    update();
    setInterval(update, 1000);
}

/**
 * Initialize 4 Chart.js charts on the SOC Dashboard
 */
function initDashboardCharts(stats) {
    Chart.defaults.color = "#9ca3af";
    Chart.defaults.font.family = "'Inter', sans-serif";

    // 1. Protocol Distribution Chart (Doughnut)
    const protoCtx = document.getElementById("protocolChart");
    if (protoCtx) {
        const protoData = stats.protocol_chart || {
            labels: ["TCP", "UDP", "HTTP", "DNS", "ICMP"],
            data: [10, 5, 8, 12, 6]
        };

        new Chart(protoCtx, {
            type: "doughnut",
            data: {
                labels: protoData.labels,
                datasets: [{
                    data: protoData.data,
                    backgroundColor: [
                        "#38bdf8", // TCP (Blue)
                        "#a855f7", // UDP (Purple)
                        "#f59e0b", // HTTP (Amber)
                        "#10b981", // DNS (Emerald)
                        "#14b8a6"  // ICMP (Teal)
                    ],
                    borderColor: "#111827",
                    borderWidth: 3,
                    hoverOffset: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "right",
                        labels: { boxWidth: 12, padding: 14 }
                    }
                },
                cutout: "68%"
            }
        });
    }

    // 2. Traffic Timeline Chart (Area / Line)
    const timelineCtx = document.getElementById("timelineChart");
    if (timelineCtx) {
        const timelineData = stats.traffic_timeline || {
            labels: ["14:00:00", "14:00:10", "14:00:20", "14:00:30", "14:00:40"],
            counts: [4, 12, 8, 15, 7]
        };

        new Chart(timelineCtx, {
            type: "line",
            data: {
                labels: timelineData.labels,
                datasets: [{
                    label: "Packets / Sec",
                    data: timelineData.counts,
                    borderColor: "#00e5ff",
                    backgroundColor: "rgba(0, 229, 255, 0.12)",
                    borderWidth: 2.5,
                    fill: true,
                    tension: 0.35,
                    pointBackgroundColor: "#00e5ff",
                    pointRadius: 3,
                    pointHoverRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: {
                        grid: { color: "rgba(36, 48, 70, 0.4)" },
                        ticks: { font: { size: 10 } }
                    },
                    y: {
                        grid: { color: "rgba(36, 48, 70, 0.4)" },
                        ticks: { stepSize: 2 }
                    }
                }
            }
        });
    }

    // 3. Alert Severity Distribution (Bar)
    const sevCtx = document.getElementById("severityChart");
    if (sevCtx) {
        const sevData = stats.severity_chart || {
            labels: ["HIGH", "MEDIUM", "LOW"],
            data: [4, 2, 1]
        };

        new Chart(sevCtx, {
            type: "bar",
            data: {
                labels: sevData.labels,
                datasets: [{
                    label: "Alert Count",
                    data: sevData.data,
                    backgroundColor: [
                        "#ef4444", // High
                        "#f59e0b", // Med
                        "#10b981"  // Low
                    ],
                    borderRadius: 6,
                    borderSkipped: false
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: { grid: { display: false } },
                    y: {
                        grid: { color: "rgba(36, 48, 70, 0.4)" },
                        ticks: { stepSize: 1 }
                    }
                }
            }
        });
    }

    // 4. Top Source IP Talkers (Horizontal Bar)
    const srcCtx = document.getElementById("sourceIpChart");
    if (srcCtx) {
        const topSources = stats.top_sources || [];
        const labels = topSources.map(s => s.ip);
        const data = topSources.map(s => s.count);

        new Chart(srcCtx, {
            type: "bar",
            data: {
                labels: labels,
                datasets: [{
                    label: "Packets Generated",
                    data: data,
                    backgroundColor: "rgba(56, 189, 248, 0.65)",
                    borderColor: "#38bdf8",
                    borderWidth: 1,
                    borderRadius: 6
                }]
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: {
                        grid: { color: "rgba(36, 48, 70, 0.4)" },
                        ticks: { stepSize: 2 }
                    },
                    y: {
                        grid: { display: false },
                        ticks: { font: { family: "'Fira Code', monospace", size: 11 } }
                    }
                }
            }
        });
    }
}

/**
 * Zeek log tab switching
 */
function switchZeekTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
    document.querySelectorAll(".zeek-tab-content").forEach(content => content.classList.remove("active"));

    if (tabName === 'conn') {
        document.getElementById("zeekConnTab").classList.add("active");
    } else if (tabName === 'dns') {
        document.getElementById("zeekDnsTab").classList.add("active");
    } else if (tabName === 'http') {
        document.getElementById("zeekHttpTab").classList.add("active");
    }

    // Set active button
    if (event && event.target) {
        event.target.classList.add("active");
    }
}

/* ===================================================================
   Wireshark Packets Page Filtering & Dissection Modal
   =================================================================== */

let currentProtoFilter = "ALL";
let currentSearchTerm = "";

function filterPacketsByProto(proto, buttonEl) {
    currentProtoFilter = proto.toUpperCase();
    
    // Update active button state
    document.querySelectorAll(".filter-group .filter-btn").forEach(btn => btn.classList.remove("active"));
    if (buttonEl) {
        buttonEl.classList.add("active");
    }

    applyPacketFilters();
}

function handlePacketSearch() {
    const input = document.getElementById("packetSearchInput");
    if (!input) return;
    currentSearchTerm = input.value.trim().toLowerCase();
    applyPacketFilters();
}

function clearPacketSearch() {
    const input = document.getElementById("packetSearchInput");
    if (input) {
        input.value = "";
        currentSearchTerm = "";
        applyPacketFilters();
    }
}

function applyPacketFilters() {
    const rows = document.querySelectorAll("#packetsTableBody tr.packet-row");
    let visibleCount = 0;

    rows.forEach(row => {
        const proto = row.getAttribute("data-proto") || "";
        const src = (row.getAttribute("data-src") || "").toLowerCase();
        const dst = (row.getAttribute("data-dst") || "").toLowerCase();
        const info = (row.getAttribute("data-info") || "").toLowerCase();
        const pktId = (row.getAttribute("data-id") || "").toLowerCase();

        const matchesProto = (currentProtoFilter === "ALL" || proto === currentProtoFilter);
        const matchesSearch = (!currentSearchTerm || 
            src.includes(currentSearchTerm) || 
            dst.includes(currentSearchTerm) || 
            proto.toLowerCase().includes(currentSearchTerm) || 
            info.includes(currentSearchTerm) ||
            pktId.includes(currentSearchTerm)
        );

        if (matchesProto && matchesSearch) {
            row.style.display = "";
            visibleCount++;
        } else {
            row.style.display = "none";
        }
    });

    const countDisplay = document.getElementById("displayedPacketCount");
    if (countDisplay) {
        countDisplay.innerText = visibleCount;
    }
}

/**
 * Open Wireshark Packet Dissection Modal
 */
function openPacketModal(rowEl) {
    const modal = document.getElementById("packetModal");
    if (!modal) return;

    const pktId = rowEl.getAttribute("data-id");
    const proto = rowEl.getAttribute("data-proto");
    const src = rowEl.getAttribute("data-src");
    const dst = rowEl.getAttribute("data-dst");
    const sport = rowEl.getAttribute("data-sport");
    const dport = rowEl.getAttribute("data-dport");
    const len = rowEl.getAttribute("data-len");
    const flags = rowEl.getAttribute("data-flags") || "None";
    const time = rowEl.getAttribute("data-time");
    const info = rowEl.getAttribute("data-info");

    document.getElementById("modalPacketTitle").innerText = `Packet #${pktId} Dissection [${proto}]`;
    document.getElementById("modalPacketSub").innerText = `${src} ➔ ${dst} (${len} bytes)`;
    
    document.getElementById("layerPktId").innerText = pktId;
    document.getElementById("layerFrameLength").innerText = len;
    document.getElementById("layerLenBytes").innerText = len;
    document.getElementById("layerTime").innerText = time;
    
    document.getElementById("layerSrcIp").innerText = src;
    document.getElementById("layerDstIp").innerText = dst;
    document.getElementById("layerProtoName").innerText = proto;

    // Transport layer info
    const transportTitle = (proto === 'UDP' || proto === 'DNS') ? "User Datagram Protocol (UDP)" : (proto === 'ICMP' ? "Internet Control Message Protocol (ICMP)" : "Transmission Control Protocol (TCP)");
    document.getElementById("layerTransportName").innerText = transportTitle;
    document.getElementById("layerSrcPort").innerText = sport > 0 ? sport : "N/A (ICMP/Raw)";
    document.getElementById("layerDstPort").innerText = dport > 0 ? dport : "N/A (ICMP/Raw)";
    document.getElementById("layerFlags").innerText = flags;

    // Payload details
    let payloadExplanation = `Protocol: ${proto}\nSource: ${src}:${sport}\nDestination: ${dst}:${dport}\nLength: ${len} octets\nFlags: ${flags}\n\nSummary Info:\n${info}`;
    document.getElementById("layerPayloadText").innerText = payloadExplanation;

    modal.classList.add("active");
}

function closePacketModal(event) {
    if (event && event.target !== event.currentTarget && !event.target.classList.contains("modal-close")) {
        return;
    }
    const modal = document.getElementById("packetModal");
    if (modal) {
        modal.classList.remove("active");
    }
}

function toggleTreeNode(headerEl) {
    const node = headerEl.parentElement;
    if (node) {
        node.classList.toggle("collapsed");
    }
}

/* ===================================================================
   Alerts Page Filtering & Search
   =================================================================== */

let currentAlertSeverity = "ALL";
let currentAlertSearch = "";

function filterAlertsBySeverity(sev, buttonEl) {
    currentAlertSeverity = sev.toUpperCase();

    document.querySelectorAll(".toolbar-card .filter-btn").forEach(btn => btn.classList.remove("active"));
    if (buttonEl) {
        buttonEl.classList.add("active");
    }

    applyAlertFilters();
}

function handleAlertSearch() {
    const input = document.getElementById("alertSearchInput");
    if (!input) return;
    currentAlertSearch = input.value.trim().toLowerCase();
    applyAlertFilters();
}

function clearAlertSearch() {
    const input = document.getElementById("alertSearchInput");
    if (input) {
        input.value = "";
        currentAlertSearch = "";
        applyAlertFilters();
    }
}

function applyAlertFilters() {
    const rows = document.querySelectorAll("#alertsTableBody tr.alert-row");
    let visibleCount = 0;

    rows.forEach(row => {
        const sev = (row.getAttribute("data-sev") || "").toUpperCase();
        const text = (row.getAttribute("data-text") || "").toLowerCase();

        const matchesSev = (currentAlertSeverity === "ALL" || sev === currentAlertSeverity);
        const matchesSearch = (!currentAlertSearch || text.includes(currentAlertSearch));

        if (matchesSev && matchesSearch) {
            row.style.display = "";
            visibleCount++;
        } else {
            row.style.display = "none";
        }
    });

    const countDisplay = document.getElementById("displayedAlertCount");
    if (countDisplay) {
        countDisplay.innerText = visibleCount;
    }
}

/* ===================================================================
   Dynamic Report Generation Trigger
   =================================================================== */

function triggerGenerateReport() {
    const btn = document.getElementById("btnGenerateReport");
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Generating...';
    }

    fetch("/api/generate-report", {
        method: "POST"
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === "success" && data.report) {
            const rep = data.report;
            
            // Update preview fields
            if (document.getElementById("repIdDisplay")) {
                document.getElementById("repIdDisplay").innerText = rep.report_id;
            }
            if (document.getElementById("repTimeDisplay")) {
                document.getElementById("repTimeDisplay").innerText = rep.generated_at;
            }
            if (document.getElementById("jsonReportPreview")) {
                document.getElementById("jsonReportPreview").innerText = JSON.stringify(rep, null, 2);
            }
            
            // Show alert notification
            const notif = document.getElementById("reportNotification");
            if (notif) {
                notif.style.display = "flex";
                document.getElementById("reportNotificationText").innerText = `Successfully regenerated security audit report (${rep.report_id}).`;
            }
        }
    })
    .catch(err => {
        console.error("Failed to generate report:", err);
        alert("Failed to generate report: " + err);
    })
    .finally(() => {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> Generate Report';
        }
    });
}
