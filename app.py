
from flask import Flask, render_template_string, request, redirect, url_for, session
import sqlite3
import ipaddress
from datetime import datetime
import secrets
import hmac
import os

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
DB_NAME = "siem_logs.db"


# ================= DATABASE =================

def init_db():
    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT,
            source_ip TEXT,
            description TEXT,
            severity TEXT,
            timestamp TEXT
        )
    """)

    count = conn.execute(
        "SELECT COUNT(*) FROM security_logs"
    ).fetchone()[0]

    if count == 0:
        samples = [
            ("Normal Login", "192.168.1.10", "User login successful", "Low"),
            ("Failed Login", "192.168.1.15", "Multiple failed login attempts", "High"),
            ("Port Scan", "192.168.1.22", "Suspicious scanning activity", "High"),
            ("System Warning", "192.168.1.30", "Unusual system activity", "Medium"),
            ("Malware Alert", "192.168.1.45", "Malware detected in test event", "Critical"),
            ("Normal Login", "192.168.1.12", "Authorized user session", "Low")
        ]

        for item in samples:
            conn.execute("""
                INSERT INTO security_logs
                (event_type, source_ip, description, severity, timestamp)
                VALUES (?, ?, ?, ?, ?)
            """, (*item, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

    conn.commit()
    conn.close()


def get_logs():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row

    logs = conn.execute("""
        SELECT * FROM security_logs
        ORDER BY id DESC
    """).fetchall()

    conn.close()
    return logs


def detect_severity(event, description):
    text = (event + " " + description).lower()

    if any(word in text for word in [
        "malware", "unauthorized access", "privilege escalation"
    ]):
        return "Critical"

    if any(word in text for word in [
        "failed login", "suspicious", "port scan"
    ]):
        return "High"

    if any(word in text for word in [
        "warning", "unusual"
    ]):
        return "Medium"

    return "Low"


# ================= CSRF SECURITY =================

def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


# ================= HTML DASHBOARD =================

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>NEON SIEM | Security Operations Center</title>
<meta name="viewport" content="width=device-width, initial-scale=1">

<style>
:root {
    --sidebar: #09172c;
    --neon: #00e5ff;
    --green: #00d991;
    --royal: #174b91;
    --background: #f1f5fc;
    --text: #18365f;
    --muted: #74849c;
    --border: #dce5f1;
}

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: "Segoe UI", Arial, sans-serif;
    background: var(--background);
    color: var(--text);
}

/* SIDEBAR */

.sidebar {
    position: fixed;
    top: 0;
    left: 0;
    width: 255px;
    height: 100vh;
    background: var(--sidebar);
    padding: 22px 15px;
    overflow-y: auto;
    border-right: 1px solid #183653;
    z-index: 100;
}

.logo {
    text-align: center;
    color: var(--neon);
    font-size: 23px;
    font-weight: 800;
    letter-spacing: 2px;
    padding: 12px 0 25px;
}

.logo small {
    display: block;
    color: #91a8c4;
    font-size: 10px;
    letter-spacing: 3px;
    margin-top: 7px;
}

.menu-title {
    color: #6685a7;
    font-size: 10px;
    letter-spacing: 2px;
    margin: 23px 12px 10px;
}

.nav a {
    display: flex;
    align-items: center;
    gap: 11px;
    text-decoration: none;
    color: #b4c5da;
    padding: 13px 12px;
    margin: 5px 0;
    border-radius: 8px;
    font-size: 13px;
    transition: .25s;
    border-left: 3px solid transparent;
}

.nav a:hover {
    background: #142f4d;
    color: var(--neon);
    border-left-color: var(--neon);
}

.nav a.active {
    background: linear-gradient(90deg, #164c76, #102a47);
    color: #ffffff;
    border-left-color: var(--neon);
}

.sidebar-status {
    background: #102c2c;
    border: 1px solid #17664d;
    border-radius: 10px;
    padding: 14px;
    margin-top: 30px;
    color: var(--green);
    font-size: 11px;
    line-height: 2.2;
}

/* MAIN CONTENT */

.main {
    margin-left: 255px;
    min-height: 100vh;
    padding: 28px 32px;
    background: var(--background);
}

.topbar {
    background: #ffffff;
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 19px 23px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
    box-shadow: 0 4px 16px #18365f0b;
}

.topbar h2 {
    color: var(--royal);
    font-size: 21px;
}

.online {
    background: #e5f9f0;
    color: #128457;
    border: 1px solid #bcebd4;
    padding: 9px 14px;
    border-radius: 30px;
    font-size: 11px;
    font-weight: bold;
}

.page-heading {
    margin: 26px 0 23px;
}

.page-heading h1 {
    color: var(--royal);
    font-size: 27px;
    margin-bottom: 8px;
}

.page-heading p {
    color: var(--muted);
    font-size: 13px;
    line-height: 1.7;
}

.page-section {
    display: none;
    animation: appear .25s ease;
}

.page-section.active-page {
    display: block;
}

@keyframes appear {
    from { opacity: 0; transform: translateY(5px); }
    to { opacity: 1; transform: translateY(0); }
}

/* STATISTICS */

.stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 17px;
}

.card {
    background: #ffffff;
    padding: 22px;
    border: 1px solid var(--border);
    border-top: 4px solid #2484d8;
    border-radius: 12px;
    box-shadow: 0 4px 15px #17365f0c;
    transition: .2s;
}

.card:hover {
    transform: translateY(-3px);
}

.card.green { border-top-color: #16b879; }
.card.red { border-top-color: #ed5365; }
.card.orange { border-top-color: #eea33c; }

.card p {
    font-size: 12px;
    color: var(--muted);
}

.card h2 {
    font-size: 31px;
    color: var(--royal);
    margin: 13px 0 7px;
}

.card small {
    color: #159768;
    font-size: 11px;
}

/* PANELS */

.panel {
    background: #ffffff;
    padding: 23px;
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: 0 4px 15px #17365f0c;
}

.panel h3 {
    font-size: 17px;
    color: var(--royal);
    margin-bottom: 18px;
}

.panel p {
    color: var(--muted);
    font-size: 13px;
    line-height: 1.8;
}

.section-gap { margin-top: 22px; }

.grid-two {
    display: grid;
    grid-template-columns: 1.2fr 1fr;
    gap: 20px;
}

.feature {
    padding: 17px;
    margin: 12px 0;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: #f6f9fe;
}

.feature strong {
    color: #1763aa;
    font-size: 13px;
}

.feature p { margin-top: 6px; }

/* CHART */

.chart-row {
    display: flex;
    align-items: center;
    gap: 12px;
    margin: 19px 0;
    font-size: 12px;
}

.chart-label {
    width: 65px;
    color: #536b88;
}

.track {
    flex: 1;
    height: 11px;
    background: #e8edf5;
    border-radius: 20px;
    overflow: hidden;
}

.fill {
    height: 100%;
    border-radius: 20px;
}

.cyan { background: #199ed4; }
.green-fill { background: #16b879; }
.red-fill { background: #ed5365; }
.orange-fill { background: #eea33c; }

/* TABLES */

.table-wrap {
    width: 100%;
    overflow-x: auto;
}

table {
    width: 100%;
    min-width: 600px;
    border-collapse: collapse;
}

th, td {
    padding: 14px 12px;
    text-align: left;
    border-bottom: 1px solid #e8edf5;
    font-size: 12px;
}

th {
    background: #eaf1fc;
    color: #174b91;
    font-weight: 700;
}

td { color: #526781; }

tr:hover td { background: #f6f9fe; }

.badge {
    display: inline-block;
    padding: 6px 10px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: bold;
}

.Critical { background: #ffe4e8; color: #c32c48; }
.High { background: #fff0dc; color: #b66b13; }
.Medium { background: #fff6d9; color: #927100; }
.Low { background: #def7e9; color: #168453; }

/* FORMS */

.form-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 17px;
}

label {
    font-size: 12px;
    color: #526783;
}

input, select {
    display: block;
    width: 100%;
    padding: 13px;
    margin-top: 8px;
    border: 1px solid #cbd8e9;
    border-radius: 7px;
    background: #ffffff;
    color: #17365f;
    outline: none;
    font-family: inherit;
}

input:focus, select:focus {
    border-color: #2185ce;
    box-shadow: 0 0 0 3px #2185ce18;
}

button {
    background: linear-gradient(90deg, #174b91, #1687c7);
    color: #ffffff;
    border: none;
    padding: 13px 21px;
    border-radius: 7px;
    margin-top: 18px;
    cursor: pointer;
    font-weight: bold;
    font-size: 12px;
}

button:hover {
    box-shadow: 0 4px 14px #174b9140;
}

/* STATUS AND FOOTER */

.status-row {
    display: flex;
    justify-content: space-between;
    padding: 15px;
    background: #f5f9fe;
    border: 1px solid var(--border);
    border-radius: 8px;
    margin: 12px 0;
    font-size: 13px;
}

.status-good {
    color: #159768;
    font-weight: bold;
}

.footer {
    padding: 30px 10px;
    text-align: center;
    color: #8796aa;
    font-size: 11px;
}

/* RESPONSIVE */

@media(max-width: 1100px) {
    .stats { grid-template-columns: repeat(2, 1fr); }
}

@media(max-width: 750px) {
    .sidebar {
        position: relative;
        width: 100%;
        height: auto;
    }

    .main {
        margin-left: 0;
        padding: 18px;
    }

    .grid-two, .form-grid {
        grid-template-columns: 1fr;
    }
}

@media(max-width: 430px) {
    .stats { grid-template-columns: 1fr; }
    .topbar h2 { font-size: 17px; }
}

@media print {
    .sidebar, .topbar, button { display: none !important; }
    .main { margin: 0; }
}
</style>
</head>

<body>

<!-- LEFT SIDEBAR -->

<aside class="sidebar">

    <div class="logo">
        ◈ NEON SIEM
        <small>SECURITY OPERATIONS</small>
    </div>

    <div class="menu-title">MAIN MENU</div>

    <nav class="nav">
        <a href="#overview" data-page="overview">◈ Dashboard</a>
        <a href="#threats" data-page="threats">◉ Threat Intelligence</a>
        <a href="#network" data-page="network">⌘ Network Monitoring</a>
        <a href="#alerts" data-page="alerts">⚠ Security Alerts</a>
        <a href="#activity" data-page="activity">▤ Login Activity</a>
    </nav>

    <div class="menu-title">SECURITY MANAGEMENT</div>

    <nav class="nav">
        <a href="#incidents" data-page="incidents">◈ Incident Management</a>
        <a href="#events" data-page="events">▣ Event Logs</a>
        <a href="#reports" data-page="reports">▤ Reports & Analytics</a>
        <a href="#add-event" data-page="add-event">＋ Add Security Event</a>
    </nav>

    <div class="menu-title">SYSTEM</div>

    <nav class="nav">
        <a href="#system" data-page="system">⚙ System Status</a>
    </nav>

    <div class="sidebar-status">
        ● SYSTEM ONLINE<br>
        ● DATABASE CONNECTED<br>
        ● MONITORING ACTIVE
    </div>

</aside>


<!-- MAIN CONTENT -->

<main class="main">

    <header class="topbar">
        <h2>Security Operations Center</h2>
        <div class="online">● SYSTEM ACTIVE</div>
    </header>


    <!-- DASHBOARD -->

    <section class="page-section" id="overview">

        <div class="page-heading">
            <h1>Welcome to NEON SIEM</h1>
            <p>
                Advanced Security Information and Event Management Dashboard.
                Monitor and review security events from one place.
            </p>
        </div>

        <div class="stats">

            <div class="card">
                <p>Total Security Events</p>
                <h2>{{ total }}</h2>
                <small>● Recorded events</small>
            </div>

            <div class="card red">
                <p>Critical & High Alerts</p>
                <h2>{{ high }}</h2>
                <small>● Requires attention</small>
            </div>

            <div class="card orange">
                <p>Medium Risk Events</p>
                <h2>{{ medium }}</h2>
                <small>● Under observation</small>
            </div>

            <div class="card green">
                <p>Low Risk Events</p>
                <h2>{{ low }}</h2>
                <small>● Low priority</small>
            </div>

        </div>

        <div class="section-gap grid-two">

            <div class="panel">
                <h3>Security Overview</h3>

                <div class="feature">
                    <strong>THREAT DETECTION</strong>
                    <p>{{ high }} high or critical events recorded.</p>
                </div>

                <div class="feature">
                    <strong>EVENT MONITORING</strong>
                    <p>{{ total }} total security events stored.</p>
                </div>

                <div class="feature">
                    <strong>NETWORK SOURCES</strong>
                    <p>{{ sources }} unique IP addresses recorded.</p>
                </div>
            </div>

            <div class="panel">
                <h3>Threat Distribution</h3>

                {% for name, count, percent, color in chart %}
                <div class="chart-row">
                    <span class="chart-label">{{ name }}</span>
                    <div class="track">
                        <div class="fill {{ color }}" style="width:{{ percent }}%"></div>
                    </div>
                    <span>{{ count }}</span>
                </div>
                {% endfor %}

            </div>
        </div>

        <div class="section-gap panel">
            <h3>Recent Security Events</h3>

            <div class="table-wrap">
                <table>
                    <tr>
                        <th>ID</th>
                        <th>Event</th>
                        <th>Source IP</th>
                        <th>Severity</th>
                        <th>Timestamp</th>
                    </tr>

                    {% for log in recent %}
                    <tr>
                        <td>{{ log.id }}</td>
                        <td>{{ log.event_type }}</td>
                        <td>{{ log.source_ip }}</td>
                        <td>
                            <span class="badge {{ log.severity }}">{{ log.severity }}</span>
                        </td>
                        <td>{{ log.timestamp }}</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="5">No events available.</td></tr>
                    {% endfor %}
                </table>
            </div>
        </div>

    </section>


    <!-- THREAT INTELLIGENCE -->

    <section class="page-section" id="threats">

        <div class="page-heading">
            <h1>Threat Intelligence</h1>
            <p>Security threat classification and risk analysis.</p>
        </div>

        <div class="stats">
            <div class="card red">
                <p>Critical Threats</p>
                <h2>{{ critical }}</h2>
                <small>● Critical severity</small>
            </div>

            <div class="card orange">
                <p>High Threats</p>
                <h2>{{ high_only }}</h2>
                <small>● High severity</small>
            </div>

            <div class="card">
                <p>Medium Threats</p>
                <h2>{{ medium }}</h2>
                <small>● Medium severity</small>
            </div>

            <div class="card green">
                <p>Low Threats</p>
                <h2>{{ low }}</h2>
                <small>● Low severity</small>
            </div>
        </div>

        <div class="section-gap panel">
            <h3>Threat Analysis</h3>

            <div class="feature">
                <strong>CRITICAL THREAT ANALYSIS</strong>
                <p>{{ critical }} critical events require analyst review.</p>
            </div>

            <div class="feature">
                <strong>HIGH RISK ACTIVITY</strong>
                <p>{{ high_only }} high-severity events detected.</p>
            </div>

            <div class="feature">
                <strong>DETECTION METHOD</strong>
                <p>Rule-based classification using configured event names and descriptions.</p>
            </div>
        </div>

    </section>


    <!-- NETWORK MONITORING -->

    <section class="page-section" id="network">

        <div class="page-heading">
            <h1>Network Monitoring</h1>
            <p>Overview of recorded network-related security events.</p>
        </div>

        <div class="stats">
            <div class="card">
                <p>Unique Source IPs</p>
                <h2>{{ sources }}</h2>
                <small>● Recorded sources</small>
            </div>

            <div class="card green">
                <p>Normal Login Events</p>
                <h2>{{ successful }}</h2>
                <small>● Normal event records</small>
            </div>

            <div class="card red">
                <p>Failed Login Events</p>
                <h2>{{ failed }}</h2>
                <small>● Failed event records</small>
            </div>

            <div class="card orange">
                <p>Port Scan Events</p>
                <h2>{{ port_scans }}</h2>
                <small>● Recorded scan events</small>
            </div>
        </div>

        <div class="section-gap panel">
            <h3>Network Event Sources</h3>

            <div class="table-wrap">
                <table>
                    <tr>
                        <th>Source IP</th>
                        <th>Total Events</th>
                        <th>High / Critical Events</th>
                    </tr>

                    {% for source in network_sources %}
                    <tr>
                        <td>{{ source[0] }}</td>
                        <td>{{ source[1] }}</td>
                        <td>{{ source[2] }}</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="3">No network records available.</td></tr>
                    {% endfor %}
                </table>
            </div>

            <div class="feature">
                <strong>MONITORING MODE</strong>
                <p>Local demonstration using manually recorded events. This module does not capture live network packets.</p>
            </div>
        </div>

    </section>


    <!-- SECURITY ALERTS -->

    <section class="page-section" id="alerts">

        <div class="page-heading">
            <h1>Security Alerts</h1>
            <p>Review high-priority and critical security events.</p>
        </div>

        <div class="stats">
            <div class="card red">
                <p>Critical Alerts</p>
                <h2>{{ critical }}</h2>
                <small>● Critical priority</small>
            </div>

            <div class="card orange">
                <p>High Alerts</p>
                <h2>{{ high_only }}</h2>
                <small>● High priority</small>
            </div>
        </div>

        <div class="section-gap panel">
            <h3>Alert Records</h3>

            <div class="table-wrap">
                <table>
                    <tr>
                        <th>Alert ID</th>
                        <th>Event Type</th>
                        <th>Source IP</th>
                        <th>Description</th>
                        <th>Severity</th>
                        <th>Timestamp</th>
                    </tr>

                    {% for log in alerts %}
                    <tr>
                        <td>{{ log.id }}</td>
                        <td>{{ log.event_type }}</td>
                        <td>{{ log.source_ip }}</td>
                        <td>{{ log.description }}</td>
                        <td><span class="badge {{ log.severity }}">{{ log.severity }}</span></td>
                        <td>{{ log.timestamp }}</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="6">No security alerts available.</td></tr>
                    {% endfor %}
                </table>
            </div>
        </div>

    </section>


    <!-- LOGIN ACTIVITY -->

    <section class="page-section" id="activity">

        <div class="page-heading">
            <h1>Login Activity</h1>
            <p>Review recorded successful and failed login events.</p>
        </div>

        <div class="stats">
            <div class="card green">
                <p>Normal Login Events</p>
                <h2>{{ successful }}</h2>
                <small>● Recorded successful events</small>
            </div>

            <div class="card red">
                <p>Failed Login Events</p>
                <h2>{{ failed }}</h2>
                <small>● Recorded failed events</small>
            </div>
        </div>

        <div class="section-gap panel">
            <h3>Login Records</h3>

            <div class="table-wrap">
                <table>
                    <tr>
                        <th>ID</th>
                        <th>Event Type</th>
                        <th>Source IP</th>
                        <th>Description</th>
                        <th>Severity</th>
                        <th>Timestamp</th>
                    </tr>

                    {% for log in login_logs %}
                    <tr>
                        <td>{{ log.id }}</td>
                        <td>{{ log.event_type }}</td>
                        <td>{{ log.source_ip }}</td>
                        <td>{{ log.description }}</td>
                        <td><span class="badge {{ log.severity }}">{{ log.severity }}</span></td>
                        <td>{{ log.timestamp }}</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="6">No login records available.</td></tr>
                    {% endfor %}
                </table>
            </div>
        </div>

    </section>


    <!-- INCIDENT MANAGEMENT -->

    <section class="page-section" id="incidents">

        <div class="page-heading">
            <h1>Incident Management</h1>
            <p>Review security incidents requiring further investigation.</p>
        </div>

        <div class="stats">
            <div class="card red">
                <p>Critical Incidents</p>
                <h2>{{ critical }}</h2>
                <small>● Requires review</small>
            </div>

            <div class="card orange">
                <p>High Incidents</p>
                <h2>{{ high_only }}</h2>
                <small>● Requires attention</small>
            </div>
        </div>

        <div class="section-gap panel">
            <h3>Incident Records</h3>

            <div class="table-wrap">
                <table>
                    <tr>
                        <th>Incident ID</th>
                        <th>Event</th>
                        <th>Source IP</th>
                        <th>Severity</th>
                        <th>Review Status</th>
                        <th>Timestamp</th>
                    </tr>

                    {% for log in incidents %}
                    <tr>
                        <td>INC-{{ "%04d"|format(log.id) }}</td>
                        <td>{{ log.event_type }}</td>
                        <td>{{ log.source_ip }}</td>
                        <td><span class="badge {{ log.severity }}">{{ log.severity }}</span></td>
                        <td>Pending Review</td>
                        <td>{{ log.timestamp }}</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="6">No incidents recorded.</td></tr>
                    {% endfor %}
                </table>
            </div>

            <div class="feature">
                <strong>ANALYST INFORMATION</strong>
                <p>Incident records are generated from high and critical event classifications. Review status is demonstrative.</p>
            </div>
        </div>

    </section>


    <!-- EVENT LOGS -->

    <section class="page-section" id="events">

        <div class="page-heading">
            <h1>Security Event Logs</h1>
            <p>Search and inspect all stored security events.</p>
        </div>

        <div class="panel">
            <h3>Event Database</h3>

            <input type="text"
                   id="search"
                   placeholder="Search by event, IP, description or severity..."
                   onkeyup="filterLogs()">

            <div class="table-wrap">
                <table id="logTable">
                    <tr>
                        <th>ID</th>
                        <th>Event Type</th>
                        <th>Source IP</th>
                        <th>Description</th>
                        <th>Severity</th>
                        <th>Timestamp</th>
                    </tr>

                    {% for log in logs %}
                    <tr>
                        <td>{{ log.id }}</td>
                        <td>{{ log.event_type }}</td>
                        <td>{{ log.source_ip }}</td>
                        <td>{{ log.description }}</td>
                        <td><span class="badge {{ log.severity }}">{{ log.severity }}</span></td>
                        <td>{{ log.timestamp }}</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="6">No logs available.</td></tr>
                    {% endfor %}
                </table>
            </div>
        </div>

    </section>


    <!-- REPORTS AND ANALYTICS -->

    <section class="page-section" id="reports">

        <div class="page-heading">
            <h1>Reports & Analytics</h1>
            <p>Security event summary and reporting information.</p>
        </div>

        <div class="stats">
            <div class="card">
                <p>Total Events</p>
                <h2>{{ total }}</h2>
                <small>● All recorded events</small>
            </div>

            <div class="card red">
                <p>Critical Events</p>
                <h2>{{ critical }}</h2>
                <small>● Critical severity</small>
            </div>

            <div class="card orange">
                <p>High Events</p>
                <h2>{{ high_only }}</h2>
                <small>● High severity</small>
            </div>

            <div class="card green">
                <p>Normal Events</p>
                <h2>{{ low }}</h2>
                <small>● Low severity</small>
            </div>
        </div>

        <div class="section-gap panel">
            <h3>Security Report Summary</h3>

            <div class="feature">
                <strong>EVENT SUMMARY</strong>
                <p>Total recorded events: {{ total }}</p>
                <p>Critical events: {{ critical }}</p>
                <p>High events: {{ high_only }}</p>
                <p>Medium events: {{ medium }}</p>
                <p>Low events: {{ low }}</p>
                <p>Unique source IPs: {{ sources }}</p>
            </div>

            <button onclick="window.print()">Download / Print Report</button>
        </div>

    </section>


    <!-- ADD SECURITY EVENT -->

    <section class="page-section" id="add-event">

        <div class="page-heading">
            <h1>Add Security Event</h1>
            <p>Enter a security event for local demonstration and analysis.</p>
        </div>

        <div class="panel">
            <h3>New Event Registration</h3>

            <form method="POST" action="/add">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">

                <div class="form-grid">

                    <div>
                        <label>Event Type</label>
                        <select name="event_type" required>
                            <option value="Normal Login">Normal Login</option>
                            <option value="Failed Login">Failed Login</option>
                            <option value="Suspicious Activity">Suspicious Activity</option>
                            <option value="Port Scan">Port Scan</option>
                            <option value="Malware Alert">Malware Alert</option>
                            <option value="Unauthorized Access">Unauthorized Access</option>
                            <option value="System Warning">System Warning</option>
                        </select>
                    </div>

                    <div>
                        <label>Source IP Address</label>
                        <input type="text" name="source_ip" placeholder="192.168.1.10" required>
                    </div>

                    <div>
                        <label>Event Description</label>
                        <input type="text"
                               name="description"
                               maxlength="250"
                               placeholder="Enter event description"
                               required>
                    </div>

                </div>

                <button type="submit">+ Add Security Event</button>
            </form>
        </div>

    </section>


    <!-- SYSTEM STATUS -->

    <section class="page-section" id="system">

        <div class="page-heading">
            <h1>System Status</h1>
            <p>Application and database status information.</p>
        </div>

        <div class="panel">
            <h3>System Health Overview</h3>

            <div class="status-row">
                <span>Application Status</span>
                <span class="status-good">● Running</span>
            </div>

            <div class="status-row">
                <span>Database Status</span>
                <span class="status-good">● Connected</span>
            </div>

            <div class="status-row">
                <span>Detection Engine</span>
                <span class="status-good">● Active</span>
            </div>

            <div class="status-row">
                <span>Event Monitoring</span>
                <span class="status-good">● Available</span>
            </div>

            <div class="feature">
                <strong>APPLICATION INFORMATION</strong>
                <p>NEON SIEM - Local Flask demonstration application.</p>
                <p>Storage: SQLite database.</p>
                <p>Detection: Rule-based event classification.</p>
            </div>
        </div>

    </section>


    <footer class="footer">
        NEON SIEM | SECURITY OPERATIONS CENTER<br>
        CYBERSECURITY PROJECT 09
    </footer>

</main>


<!-- JAVASCRIPT NAVIGATION -->

<script>
function showPage(pageId) {
    const pages = document.querySelectorAll(".page-section");

    pages.forEach(page => {
        page.classList.remove("active-page");
    });

    const selected = document.getElementById(pageId);

    if (selected) {
        selected.classList.add("active-page");
    } else {
        document.getElementById("overview").classList.add("active-page");
        pageId = "overview";
    }

    document.querySelectorAll(".nav a").forEach(link => {
        link.classList.toggle("active", link.dataset.page === pageId);
    });

    window.scrollTo({
        top: 0,
        behavior: "smooth"
    });

    if (pageId === "events") {
        const search = document.getElementById("search");
        if (search) {
            search.value = "";
            filterLogs();
        }
    }
}

document.querySelectorAll(".nav a[data-page]").forEach(link => {
    link.addEventListener("click", function(event) {
        event.preventDefault();

        const pageId = this.dataset.page;
        showPage(pageId);
        history.replaceState(null, "", "#" + pageId);
    });
});

function filterLogs() {
    const search = document.getElementById("search");

    if (!search) return;

    const filter = search.value.toLowerCase();
    const table = document.getElementById("logTable");
    const rows = table.getElementsByTagName("tr");

    for (let i = 1; i < rows.length; i++) {
        const text = rows[i].innerText.toLowerCase();
        rows[i].style.display = text.includes(filter) ? "" : "none";
    }
}

const initialPage = window.location.hash.substring(1);

const validPages = [
    "overview",
    "threats",
    "network",
    "alerts",
    "activity",
    "incidents",
    "events",
    "reports",
    "add-event",
    "system"
];

showPage(validPages.includes(initialPage) ? initialPage : "overview");
</script>

</body>
</html>
"""


# ================= FLASK ROUTES =================

@app.route("/")
def dashboard():

    logs = get_logs()

    total = len(logs)

    critical = sum(
        1 for log in logs
        if log["severity"] == "Critical"
    )

    high_only = sum(
        1 for log in logs
        if log["severity"] == "High"
    )

    high = critical + high_only

    medium = sum(
        1 for log in logs
        if log["severity"] == "Medium"
    )

    low = sum(
        1 for log in logs
        if log["severity"] == "Low"
    )

    failed = sum(
        1 for log in logs
        if log["event_type"] == "Failed Login"
    )

    successful = sum(
        1 for log in logs
        if log["event_type"] == "Normal Login"
    )

    port_scans = sum(
        1 for log in logs
        if log["event_type"] == "Port Scan"
    )

    sources = len(set(
        log["source_ip"] for log in logs
    ))

    alerts = [
        log for log in logs
        if log["severity"] in ["Critical", "High"]
    ]

    incidents = alerts

    login_logs = [
        log for log in logs
        if log["event_type"] in ["Normal Login", "Failed Login"]
    ]

    network_sources = []

    source_ips = sorted(set(
        log["source_ip"] for log in logs
    ))

    for ip in source_ips:
        source_logs = [
            log for log in logs
            if log["source_ip"] == ip
        ]

        risky = sum(
            1 for log in source_logs
            if log["severity"] in ["High", "Critical"]
        )

        network_sources.append((
            ip,
            len(source_logs),
            risky
        ))

    recent = logs[:5]

    levels = [
        ("Critical", critical, "red-fill"),
        ("High", high_only, "orange-fill"),
        ("Medium", medium, "orange-fill"),
        ("Low", low, "green-fill")
    ]

    chart = [
        (
            name,
            count,
            round(count / total * 100) if total else 0,
            color
        )
        for name, count, color in levels
    ]

    return render_template_string(
        HTML,
        logs=logs,
        alerts=alerts,
        incidents=incidents,
        login_logs=login_logs,
        network_sources=network_sources,
        recent=recent,
        total=total,
        critical=critical,
        high=high,
        high_only=high_only,
        medium=medium,
        low=low,
        failed=failed,
        successful=successful,
        port_scans=port_scans,
        sources=sources,
        chart=chart
    )


@app.route("/add", methods=["POST"])
def add_event():

    submitted_token = request.form.get("csrf_token", "")
    expected_token = session.get("_csrf_token", "")

    if not expected_token or not hmac.compare_digest(
        submitted_token, expected_token
    ):
        return "Invalid or expired form token. Refresh the page and try again.", 400

    event = request.form.get("event_type", "").strip()
    ip = request.form.get("source_ip", "").strip()
    description = request.form.get("description", "").strip()

    allowed = [
        "Normal Login",
        "Failed Login",
        "Suspicious Activity",
        "Port Scan",
        "Malware Alert",
        "Unauthorized Access",
        "System Warning"
    ]

    if event not in allowed:
        return "Invalid event type", 400

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "Please enter a valid IP address", 400

    if not description or len(description) > 250:
        return "Please enter a valid description", 400

    severity = detect_severity(event, description)

    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        INSERT INTO security_logs
        (event_type, source_ip, description, severity, timestamp)
        VALUES (?, ?, ?, ?, ?)
    """, (
        event,
        ip,
        description,
        severity,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()

    return redirect(url_for("dashboard") + "#events")


# ================= RUN APPLICATION =================

init_db()

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
    