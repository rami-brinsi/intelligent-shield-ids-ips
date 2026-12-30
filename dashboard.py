

from flask import Flask, render_template_string, jsonify, request
import sqlite3
import ipaddress
import os
import secrets
from datetime import datetime, timezone
from functools import wraps

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "ids_logs.db")
ADMIN_TOKEN = os.environ.get("IDS_ADMIN_TOKEN")

if not ADMIN_TOKEN or len(ADMIN_TOKEN) < 32:
    raise RuntimeError("IDS_ADMIN_TOKEN doit contenir au moins 32 caractères.")


def db_connection():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def init_db():
    with db_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                attack_type TEXT,
                confidence REAL,
                action TEXT,
                interface TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                decision_at TEXT,
                chain_mode TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS decision_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                decision TEXT NOT NULL CHECK(decision IN ('maintain', 'unblock')),
                status TEXT NOT NULL DEFAULT 'PENDING',
                created_at TEXT NOT NULL,
                completed_at TEXT,
                result TEXT
            )
        """)


def validate_ip(value):
    try:
        addr = ipaddress.IPv4Address(value)
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
            raise ValueError
        return str(addr)
    except (ValueError, TypeError):
        raise ValueError("Adresse IPv4 non autorisée.")


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        supplied = request.headers.get("X-Admin-Token", "")
        if not secrets.compare_digest(supplied, ADMIN_TOKEN):
            return jsonify({"error": "Accès administrateur refusé."}), 403
        return fn(*args, **kwargs)
    return wrapper


def get_db_data():
    with db_connection() as conn:
        rows = conn.execute("""
            SELECT
                a.*,
                COALESCE(b.status, a.action) AS block_status
            FROM alerts a
            LEFT JOIN blocked_ips b ON b.ip = a.src_ip
            ORDER BY a.id DESC
            LIMIT 50
        """).fetchall()

    result = []
    for row in rows:
        item = dict(row)
        item["blocked"] = item["block_status"] in (
            "PENDING", "MAINTAINED"
        )
        result.append(item)

    return result


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IDS/IPS Pro Dashboard</title>

<style>
body {
    background:#121212;
    color:white;
    font-family:Segoe UI,sans-serif;
    margin:0;
}
.container {width:94%;margin:30px auto;}
h1 {color:#00ff88;text-align:center;}
.controls {
    display:flex;
    justify-content:center;
    gap:12px;
    flex-wrap:wrap;
    margin:20px 0;
}
button {
    padding:10px 14px;
    border:0;
    border-radius:6px;
    cursor:pointer;
    font-weight:bold;
}
#soundBtn {background:#087f5b;color:white;}
#notificationBtn {background:#245b9e;color:white;}
table {
    width:100%;
    border-collapse:collapse;
    margin-top:20px;
    background:#1e1e1e;
}
th,td {
    padding:10px;
    border:1px solid #333;
    text-align:left;
}
th {background:#333;color:#00ff88;}
.blocked {color:#ff6666;font-weight:bold;}
.normal {color:#00ff88;font-weight:bold;}
.action-buttons {display:flex;gap:6px;flex-wrap:wrap;}
.maintain {background:#b7791f;color:white;}
.unblock {background:#087f5b;color:white;}
#toast {
    display:none;
    position:fixed;
    top:20px;
    right:20px;
    width:320px;
    padding:18px;
    background:#292929;
    border-left:5px solid #ff4444;
    border-radius:8px;
    z-index:1000;
}
#status {text-align:center;color:#aaa;margin-top:10px;}
</style>

<script>
let lastSeenId = null;
let soundEnabled = false;
let audioContext = null;

function activateSound() {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return alert("Audio non disponible.");

    if (!audioContext) audioContext = new AudioCtx();

    audioContext.resume();
    soundEnabled = true;
    document.getElementById("soundBtn").textContent = "Son activé";
    playAlertSound();
}

function playAlertSound() {
    if (!soundEnabled || !audioContext) return;

    [900,1200,900].forEach((frequency,index) => {
        const oscillator = audioContext.createOscillator();
        const gain = audioContext.createGain();
        const start = audioContext.currentTime + index * 0.22;

        oscillator.type = "square";
        oscillator.frequency.value = frequency;
        gain.gain.setValueAtTime(0.08,start);
        gain.gain.exponentialRampToValueAtTime(0.001,start+0.15);

        oscillator.connect(gain);
        gain.connect(audioContext.destination);

        oscillator.start(start);
        oscillator.stop(start+0.16);
    });
}

function activateNotifications() {
    if (!("Notification" in window)) {
        return alert("Notifications non supportées.");
    }

    Notification.requestPermission().then(permission => {
        alert(permission === "granted"
            ? "Notifications activées !"
            : "Permission refusée.");
    });
}

function showToast(log) {
    const toast = document.getElementById("toast");

    toast.textContent =
        "Nouvelle alerte : " + (log.attack_type || "Inconnue") +
        " | Source : " + (log.src_ip || "N/A") +
        " | Destination : " + (log.dst_ip || "N/A");

    toast.style.display = "block";
    playAlertSound();

    if ("Notification" in window &&
        Notification.permission === "granted") {
        new Notification("Nouvelle alerte IDS/IPS", {
            body: "Attaque : " + log.attack_type +
                  " | Source : " + log.src_ip
        });
    }

    setTimeout(() => toast.style.display = "none", 6000);
}

function displayLogs(data) {
    const tbody = document.getElementById("logs-body");
    tbody.replaceChildren();

    data.forEach(log => {
        const row = document.createElement("tr");

        const values = [
            log.timestamp,
            log.src_ip,
            log.dst_ip,
            log.attack_type,
            (Number(log.confidence || 0) * 100).toFixed(1) + "%",
            log.action,
            log.block_status
        ];

        values.forEach((value,index) => {
            const cell = document.createElement("td");
            cell.textContent = value ?? "N/A";

            if (index === 6) {
                cell.className = log.blocked ? "blocked" : "normal";
            }

            row.appendChild(cell);
        });

        const actionCell = document.createElement("td");

        if (["PENDING","MAINTAINED"].includes(log.block_status)) {
            const buttons = document.createElement("div");
            buttons.className = "action-buttons";

            const maintain = document.createElement("button");
            maintain.textContent = "Maintenir";
            maintain.className = "maintain";
            maintain.onclick = () => decide(log.src_ip,"maintain");

            const unblock = document.createElement("button");
            unblock.textContent = "Débloquer";
            unblock.className = "unblock";
            unblock.onclick = () => decide(log.src_ip,"unblock");

            buttons.append(maintain,unblock);
            actionCell.appendChild(buttons);
        } else {
            actionCell.textContent = "—";
        }

        row.appendChild(actionCell);
        tbody.appendChild(row);
    });
}

async function decide(ip, decision) {
    const token = prompt("Clé administrateur :");
    if (!token) return;

    const confirmed = confirm(
        decision === "unblock"
        ? "Confirmer le déblocage de " + ip + " ?"
        : "Confirmer le maintien du blocage de " + ip + " ?"
    );

    if (!confirmed) return;

    try {
        const response = await fetch("/api/decision", {
            method:"POST",
            headers:{
                "Content-Type":"application/json",
                "X-Admin-Token":token
            },
            body:JSON.stringify({ip,decision})
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Erreur");
        }

        alert(result.message);
        refreshData();

    } catch(error) {
        alert("Décision non envoyée : " + error.message);
    }
}

async function refreshData() {
    try {
        const response = await fetch("/api/logs");

        if (!response.ok) throw new Error();

        const data = await response.json();
        displayLogs(data);

        if (data.length) {
            const maxId = Math.max(...data.map(log => Number(log.id)));

            if (lastSeenId !== null) {
                data.filter(log => Number(log.id) > lastSeenId)
                    .sort((a,b) => Number(a.id)-Number(b.id))
                    .forEach(showToast);
            }

            if (lastSeenId === null || maxId > lastSeenId) {
                lastSeenId = maxId;
            }
        }

        document.getElementById("status").textContent =
            "Surveillance active — actualisation toutes les 3 secondes";

    } catch(error) {
        document.getElementById("status").textContent =
            "Erreur de récupération des alertes.";
    }
}

window.addEventListener("load", () => {
    refreshData();
    setInterval(refreshData,3000);
});
</script>
</head>

<body>
<div class="container">
<h1>IDS/IPS Pro Dashboard</h1>

<div class="controls">
<button id="soundBtn" onclick="activateSound()">Activer le son</button>
<button id="notificationBtn" onclick="activateNotifications()">
Notifications bureau
</button>
</div>

<div id="toast"></div>

<p id="status">Surveillance en cours...</p>

<table>
<thead>
<tr>
<th>Heure</th>
<th>Source</th>
<th>Destination</th>
<th>Type d'attaque</th>
<th>Confiance</th>
<th>Action IDS</th>
<th>Statut IPS</th>
<th>Décision</th>
</tr>
</thead>
<tbody id="logs-body"></tbody>
</table>
</div>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/api/logs")
def api_logs():
    return jsonify(get_db_data())


@app.route("/api/decision", methods=["POST"])
@admin_required
def api_decision():
    data = request.get_json(silent=True) or {}

    try:
        ip = validate_ip(data.get("ip", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    decision = data.get("decision")

    if decision not in ("maintain", "unblock"):
        return jsonify({"error": "Décision invalide."}), 400

    with db_connection() as conn:
        row = conn.execute("""
            SELECT status FROM blocked_ips WHERE ip=?
        """, (ip,)).fetchone()

        if row is None or row["status"] not in ("PENDING", "MAINTAINED"):
            return jsonify({
                "error": "Aucun blocage actif pour cette IP."
            }), 404

        existing = conn.execute("""
            SELECT id FROM decision_requests
            WHERE ip=? AND status='PENDING'
            LIMIT 1
        """, (ip,)).fetchone()

        if existing:
            return jsonify({
                "error": "Une décision est déjà en attente pour cette IP."
            }), 409

        conn.execute("""
            INSERT INTO decision_requests
            (ip, decision, status, created_at)
            VALUES (?, ?, 'PENDING', ?)
        """, (
            ip,
            decision,
            datetime.now(timezone.utc).isoformat()
        ))

    return jsonify({
        "message": "Décision envoyée à l'IPS. En attente de traitement."
    })


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
