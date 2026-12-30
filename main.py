
#!/usr/bin/env python3
"""
IDS/IPS IoT - XGBoost multiclasses (7 classes)

Artefacts :
  ./ids_multiclass_model/ids_model_xgb.pkl
  ./ids_multiclass_model/label_encoder.pkl
  ./ids_multiclass_model/feature_names.pkl

Le modèle doit être entraîné sur les 77 features brutes, sans StandardScaler.
Mode par défaut : monitor.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, sniff


BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "ids_multiclass_model"
MODEL_FILE = MODEL_DIR / "ids_model_xgb.pkl"
ENCODER_FILE = MODEL_DIR / "label_encoder.pkl"
FEATURES_FILE = MODEL_DIR / "feature_names.pkl"

LOG_FILE = BASE_DIR / "ids_alerts.jsonl"
DB_FILE = BASE_DIR / "ids_logs.db"

IPTABLES_CHAIN_INPUT = "IDSIPS_INPUT"
IPTABLES_CHAIN_FORWARD = "IDSIPS_FORWARD"

EXPECTED_CLASSES = {
    "Botnet ARES",
    "Brute Force",
    "Dos/DDos",
    "Infiltration",
    "Normal",
    "PortScan",
    "Web Attack",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_float(value: Any) -> float:
    try:
        value = float(value)
        return value if np.isfinite(value) else 0.0
    except (TypeError, ValueError):
        return 0.0


class FlowTracker:
    """Construit les statistiques des flux réseau."""

    def __init__(self, timeout: float = 30.0,
                 active_idle_threshold: float = 1.0):
        self.timeout = float(timeout)
        self.active_idle_threshold_us = active_idle_threshold * 1_000_000
        self.flows: dict[tuple, dict[str, Any]] = {}

    @staticmethod
    def _endpoint(pkt):
        if TCP in pkt:
            port = int(pkt[TCP].sport)
        elif UDP in pkt:
            port = int(pkt[UDP].sport)
        else:
            port = 0
        return pkt[IP].src, port

    @staticmethod
    def _packet_length(pkt):
        try:
            return int(pkt[IP].len)
        except (TypeError, ValueError):
            return len(pkt[IP])

    @staticmethod
    def _header_length(pkt):
        ip_hlen = int(pkt[IP].ihl or 5) * 4
        if TCP in pkt:
            trans_hlen = int(pkt[TCP].dataofs or 5) * 4
        elif UDP in pkt or ICMP in pkt:
            trans_hlen = 8
        else:
            trans_hlen = 0
        return ip_hlen + trans_hlen

    @staticmethod
    def _payload_length(pkt):
        try:
            return len(bytes(pkt[IP].payload.payload))
        except Exception:
            return 0

    def _key_and_direction(self, pkt):
        proto = int(pkt[IP].proto)
        src = self._endpoint(pkt)

        if TCP in pkt:
            dst_port = int(pkt[TCP].dport)
        elif UDP in pkt:
            dst_port = int(pkt[UDP].dport)
        else:
            dst_port = 0

        dst = (pkt[IP].dst, dst_port)
        left, right = sorted((src, dst))
        return (proto, left, right), src, dst

    def update(self, pkt, timestamp: float | None = None):
        if IP not in pkt:
            return None

        # Preserve the live clock; offline replays can supply capture timestamps.
        now = time.monotonic() if timestamp is None else float(timestamp)

        expired = [
            key for key, flow in self.flows.items()
            if now - flow["last_seen"] > self.timeout
        ]
        for key in expired:
            del self.flows[key]

        key, src, dst = self._key_and_direction(pkt)
        flow = self.flows.get(key)

        if flow is None:
            flow = {
                "start": now,
                "last_seen": now,
                "fwd_src": src,
                "fwd_dst": dst,
                "source_port": int(src[1]),
                "destination_port": int(dst[1]),
                "protocol": int(pkt[IP].proto),
                "fwd_lengths": [],
                "bwd_lengths": [],
                "all_lengths": [],
                "fwd_iats": [],
                "bwd_iats": [],
                "all_iats": [],
                "last_fwd": None,
                "last_bwd": None,
                "fwd_packets": 0,
                "bwd_packets": 0,
                "fwd_bytes": 0,
                "bwd_bytes": 0,
                "fwd_header": 0,
                "bwd_header": 0,
                "fwd_psh": 0,
                "bwd_psh": 0,
                "fwd_urg": 0,
                "bwd_urg": 0,
                "fin": 0,
                "syn": 0,
                "rst": 0,
                "psh": 0,
                "ack": 0,
                "urg": 0,
                "cwe": 0,
                "ece": 0,
                "init_win_fwd": 0,
                "init_win_bwd": 0,
                "act_data_fwd": 0,
                "active_periods": [],
                "idle_periods": [],
                "active_start": now,
                "previous_packet_time": now,
                "alerted": False,
            }
            self.flows[key] = flow

        is_fwd = src == flow["fwd_src"] and dst == flow["fwd_dst"]
        length = self._packet_length(pkt)
        header_len = self._header_length(pkt)

        previous = flow["previous_packet_time"]
        gap_us = max(0.0, (now - previous) * 1_000_000)

        if flow["fwd_packets"] + flow["bwd_packets"] > 0:
            flow["all_iats"].append(gap_us)

            if gap_us > self.active_idle_threshold_us:
                active_us = max(
                    0.0, (previous - flow["active_start"]) * 1_000_000
                )
                if active_us > 0:
                    flow["active_periods"].append(active_us)

                flow["idle_periods"].append(gap_us)
                flow["active_start"] = now

        flow["previous_packet_time"] = now
        flow["last_seen"] = now
        flow["all_lengths"].append(length)

        if is_fwd:
            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += length
            flow["fwd_lengths"].append(length)
            flow["fwd_header"] += header_len

            if flow["last_fwd"] is not None:
                flow["fwd_iats"].append(
                    max(0.0, (now - flow["last_fwd"]) * 1_000_000)
                )

            flow["last_fwd"] = now

            if self._payload_length(pkt) > 0:
                flow["act_data_fwd"] += 1

            if TCP in pkt and flow["init_win_fwd"] == 0:
                flow["init_win_fwd"] = int(pkt[TCP].window)

        else:
            flow["bwd_packets"] += 1
            flow["bwd_bytes"] += length
            flow["bwd_lengths"].append(length)
            flow["bwd_header"] += header_len

            if flow["last_bwd"] is not None:
                flow["bwd_iats"].append(
                    max(0.0, (now - flow["last_bwd"]) * 1_000_000)
                )

            flow["last_bwd"] = now

            if TCP in pkt and flow["init_win_bwd"] == 0:
                flow["init_win_bwd"] = int(pkt[TCP].window)

        if TCP in pkt:
            flags = int(pkt[TCP].flags)
            flow["fin"] += int(bool(flags & 0x01))
            flow["syn"] += int(bool(flags & 0x02))
            flow["rst"] += int(bool(flags & 0x04))
            flow["psh"] += int(bool(flags & 0x08))
            flow["ack"] += int(bool(flags & 0x10))
            flow["urg"] += int(bool(flags & 0x20))
            flow["ece"] += int(bool(flags & 0x40))
            flow["cwe"] += int(bool(flags & 0x80))

            if is_fwd:
                flow["fwd_psh"] += int(bool(flags & 0x08))
                flow["fwd_urg"] += int(bool(flags & 0x20))
            else:
                flow["bwd_psh"] += int(bool(flags & 0x08))
                flow["bwd_urg"] += int(bool(flags & 0x20))

        return key

    @staticmethod
    def _stats(values):
        if not values:
            return 0.0, 0.0, 0.0, 0.0

        arr = np.asarray(values, dtype=np.float64)
        return (
            float(np.max(arr)),
            float(np.min(arr)),
            float(np.mean(arr)),
            float(np.std(arr)),
        )

    @staticmethod
    def _period_stats(values):
        if not values:
            return 0.0, 0.0, 0.0, 0.0

        arr = np.asarray(values, dtype=np.float64)
        return (
            float(np.mean(arr)),
            float(np.std(arr)),
            float(np.max(arr)),
            float(np.min(arr)),
        )

    def get_features(self, key):
        flow = self.flows.get(key)
        if flow is None:
            return None

        duration_us = max(
            0.0, (flow["last_seen"] - flow["start"]) * 1_000_000
        )

        fwd = flow["fwd_lengths"]
        bwd = flow["bwd_lengths"]
        all_lengths = flow["all_lengths"]

        fwd_iat = flow["fwd_iats"]
        bwd_iat = flow["bwd_iats"]
        all_iat = flow["all_iats"]

        fwd_max, fwd_min, fwd_mean, fwd_std = self._stats(fwd)
        bwd_max, bwd_min, bwd_mean, bwd_std = self._stats(bwd)
        pkt_max, pkt_min, pkt_mean, pkt_std = self._stats(all_lengths)

        _, _, flow_iat_mean, flow_iat_std = self._stats(all_iat)
        flow_iat_max = max(all_iat) if all_iat else 0.0
        flow_iat_min = min(all_iat) if all_iat else 0.0

        _, _, fwd_iat_mean, fwd_iat_std = self._stats(fwd_iat)
        _, _, bwd_iat_mean, bwd_iat_std = self._stats(bwd_iat)

        total_packets = flow["fwd_packets"] + flow["bwd_packets"]
        total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]

        active_mean, active_std, active_max, active_min = (
            self._period_stats(flow["active_periods"])
        )
        idle_mean, idle_std, idle_max, idle_min = (
            self._period_stats(flow["idle_periods"])
        )

        return {
            "Source Port": flow["source_port"],
            "Destination Port": flow["destination_port"],
            "Protocol": flow["protocol"],
            "Flow Duration": duration_us,
            "Total Fwd Packets": flow["fwd_packets"],
            "Total Backward Packets": flow["bwd_packets"],
            "Total Length of Fwd Packets": flow["fwd_bytes"],
            "Total Length of Bwd Packets": flow["bwd_bytes"],
            "Fwd Packet Length Max": fwd_max,
            "Fwd Packet Length Min": fwd_min,
            "Fwd Packet Length Mean": fwd_mean,
            "Fwd Packet Length Std": fwd_std,
            "Bwd Packet Length Max": bwd_max,
            "Bwd Packet Length Min": bwd_min,
            "Bwd Packet Length Mean": bwd_mean,
            "Bwd Packet Length Std": bwd_std,
            "Flow Bytess": total_bytes,
            "Flow Packetss": total_packets,
            "Flow IAT Mean": flow_iat_mean,
            "Flow IAT Std": flow_iat_std,
            "Flow IAT Max": flow_iat_max,
            "Flow IAT Min": flow_iat_min,
            "Fwd IAT Total": sum(fwd_iat),
            "Fwd IAT Mean": fwd_iat_mean,
            "Fwd IAT Std": fwd_iat_std,
            "Fwd IAT Max": max(fwd_iat) if fwd_iat else 0.0,
            "Fwd IAT Min": min(fwd_iat) if fwd_iat else 0.0,
            "Bwd IAT Total": sum(bwd_iat),
            "Bwd IAT Mean": bwd_iat_mean,
            "Bwd IAT Std": bwd_iat_std,
            "Bwd IAT Max": max(bwd_iat) if bwd_iat else 0.0,
            "Bwd IAT Min": min(bwd_iat) if bwd_iat else 0.0,
            "Fwd PSH Flags": flow["fwd_psh"],
            "Bwd PSH Flags": flow["bwd_psh"],
            "Fwd URG Flags": flow["fwd_urg"],
            "Bwd URG Flags": flow["bwd_urg"],
            "Fwd Header Length": flow["fwd_header"],
            "Bwd Header Length": flow["bwd_header"],
            "Fwd Packetss": flow["fwd_packets"],
            "Bwd Packetss": flow["bwd_packets"],
            "Min Packet Length": pkt_min,
            "Max Packet Length": pkt_max,
            "Packet Length Mean": pkt_mean,
            "Packet Length Std": pkt_std,
            "Packet Length Variance": (
                float(np.var(all_lengths)) if all_lengths else 0.0
            ),
            "FIN Flag Count": flow["fin"],
            "SYN Flag Count": flow["syn"],
            "RST Flag Count": flow["rst"],
            "PSH Flag Count": flow["psh"],
            "ACK Flag Count": flow["ack"],
            "URG Flag Count": flow["urg"],
            "CWE Flag Count": flow["cwe"],
            "ECE Flag Count": flow["ece"],
            "Down Up Ratio": flow["bwd_bytes"] / max(flow["fwd_bytes"], 1),
            "Average Packet Size": total_bytes / max(total_packets, 1),
            "Avg Fwd Segment Size": (
                flow["fwd_bytes"] / max(flow["fwd_packets"], 1)
            ),
            "Avg Bwd Segment Size": (
                flow["bwd_bytes"] / max(flow["bwd_packets"], 1)
            ),
            "Fwd Avg Bytes Bulk": 0.0,
            "Fwd Avg Packets Bulk": 0.0,
            "Fwd Avg Bulk Rate": 0.0,
            "Bwd Avg Bytes Bulk": 0.0,
            "Bwd Avg Packets Bulk": 0.0,
            "Bwd Avg Bulk Rate": 0.0,
            "Subflow Fwd Packets": flow["fwd_packets"],
            "Subflow Fwd Bytes": flow["fwd_bytes"],
            "Subflow Bwd Packets": flow["bwd_packets"],
            "Subflow Bwd Bytes": flow["bwd_bytes"],
            "Init_Win_bytes_forward": flow["init_win_fwd"],
            "Init_Win_bytes_backward": flow["init_win_bwd"],
            "act_data_pkt_fwd": flow["act_data_fwd"],
            "min_seg_size_forward": min(fwd) if fwd else 0.0,
            "Active Mean": active_mean,
            "Active Std": active_std,
            "Active Max": active_max,
            "Active Min": active_min,
            "Idle Mean": idle_mean,
            "Idle Std": idle_std,
            "Idle Max": idle_max,
            "Idle Min": idle_min,
        }


class EventLogger:
    def __init__(self):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(
            DB_FILE, timeout=10, check_same_thread=False
        )
        self.db.execute("PRAGMA busy_timeout = 10000")

        self.db.execute("""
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
        self.db.commit()

    def write(self, event: dict):
        line = json.dumps(event, ensure_ascii=False)

        with self.lock:
            with LOG_FILE.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

            self.db.execute(
                """
                INSERT INTO alerts
                (timestamp, src_ip, dst_ip, attack_type,
                 confidence, action, interface)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["timestamp"],
                    event["src_ip"],
                    event["dst_ip"],
                    event["attack_type"],
                    event["confidence"],
                    event["action"],
                    event["interface"],
                ),
            )
            self.db.commit()

        print("[EVENT] " + line)

    def close(self):
        with self.lock:
            self.db.close()


class IPTablesIPS:
    ACTIVE_STATUSES = ("PENDING", "MAINTAINED")

    def __init__(
        self,
        mode: str,
        chain_mode: str,
        block_seconds: int,
        whitelist: list[str],
    ):
        self.enabled = mode == "prevent"
        self.chain_mode = chain_mode
        self.block_seconds = max(1, int(block_seconds))

        self.whitelist = []
        for item in whitelist:
            try:
                self.whitelist.append(
                    ipaddress.ip_network(item, strict=False)
                )
            except ValueError as exc:
                raise ValueError(
                    f"Entrée whitelist invalide : {item}"
                ) from exc

        self.lock = threading.RLock()
        self.ready = False

        self.db = sqlite3.connect(
            DB_FILE, timeout=10, check_same_thread=False
        )
        self.db.execute("PRAGMA busy_timeout = 10000")

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                decision_at TEXT,
                chain_mode TEXT NOT NULL
            )
        """)

        self.db.execute("""
            CREATE TABLE IF NOT EXISTS block_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                decision TEXT NOT NULL,
                decision_at TEXT NOT NULL,
                details TEXT
            )
        """)

        # File d'attente partagée avec dashboard.py.
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS decision_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                decision TEXT NOT NULL
                    CHECK(decision IN ('maintain', 'unblock')),
                status TEXT NOT NULL DEFAULT 'PENDING',
                created_at TEXT NOT NULL,
                completed_at TEXT,
                result TEXT
            )
        """)

        # Une requête interrompue par un arrêt précédent peut être reprise.
        self.db.execute("""
            UPDATE decision_requests
            SET status='PENDING'
            WHERE status='PROCESSING'
        """)

        self.db.commit()

    def _run(self, args: list[str], check: bool = True):
        return subprocess.run(
            ["iptables"] + args,
            check=check,
            capture_output=True,
            text=True,
        )

    @staticmethod
    def _chains_for_mode(mode: str):
        if mode == "INPUT":
            return [(IPTABLES_CHAIN_INPUT, "INPUT")]

        if mode == "FORWARD":
            return [(IPTABLES_CHAIN_FORWARD, "FORWARD")]

        if mode == "BOTH":
            return [
                (IPTABLES_CHAIN_INPUT, "INPUT"),
                (IPTABLES_CHAIN_FORWARD, "FORWARD"),
            ]

        raise ValueError(f"Mode de chaîne invalide : {mode}")

    def _ensure_chain(self, chain: str, builtin: str):
        self._run(["-N", chain], check=False)

        result = self._run(
            ["-C", builtin, "-j", chain],
            check=False,
        )

        if result.returncode != 0:
            self._run(["-I", builtin, "1", "-j", chain])

    def _ensure_mode_chains(self, mode: str):
        for chain, builtin in self._chains_for_mode(mode):
            self._ensure_chain(chain, builtin)

    def _add_ip_rules(self, ip: str, mode: str):
        added = []

        try:
            for chain, _ in self._chains_for_mode(mode):
                exists = self._run(
                    ["-C", chain, "-s", ip, "-j", "DROP"],
                    check=False,
                )

                if exists.returncode != 0:
                    self._run(
                        ["-I", chain, "1", "-s", ip, "-j", "DROP"]
                    )
                    added.append(chain)

        except Exception:
            for chain in added:
                self._run(
                    ["-D", chain, "-s", ip, "-j", "DROP"],
                    check=False,
                )
            raise

    def _remove_ip_rules(self, ip: str, mode: str):
        """Retire les règles uniquement des chaînes concernées."""
        for chain, _ in self._chains_for_mode(mode):
            while True:
                result = self._run(
                    ["-D", chain, "-s", ip, "-j", "DROP"],
                    check=False,
                )
                if result.returncode != 0:
                    break

    def _is_whitelisted(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)

            if addr.version != 4:
                return True

            if (
                addr.is_loopback
                or addr.is_multicast
                or addr.is_unspecified
            ):
                return True

            return any(addr in network for network in self.whitelist)

        except ValueError:
            return True

    def setup(self):
        if not self.enabled:
            print(
                "[IPS] Mode monitor : aucune règle iptables ne sera ajoutée."
            )
            return

        if os.geteuid() != 0:
            raise RuntimeError(
                "Le mode prevent doit être lancé avec sudo/root."
            )

        with self.lock:
            self._ensure_mode_chains(self.chain_mode)

            rows = self.db.execute(
                """
                SELECT ip, chain_mode
                FROM blocked_ips
                WHERE status IN ('PENDING', 'MAINTAINED')
                """
            ).fetchall()

            for ip, saved_mode in rows:
                self._ensure_mode_chains(saved_mode)
                self._add_ip_rules(ip, saved_mode)

            self.ready = True

        print(
            f"[IPS] Chaînes prêtes : {self.chain_mode}. "
            "Les blocages actifs sont conservés."
        )

    def block(self, ip: str):
        if not self.enabled:
            return "MONITOR_ONLY"

        if not self.ready:
            return "IPS_NOT_READY"

        if self._is_whitelisted(ip):
            return "WHITELISTED"

        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            return "INVALID_IP"

        with self.lock:
            existing = self.db.execute(
                "SELECT status, chain_mode FROM blocked_ips WHERE ip=?",
                (ip,),
            ).fetchone()

            if existing and existing[0] in self.ACTIVE_STATUSES:
                self._ensure_mode_chains(existing[1])
                self._add_ip_rules(ip, existing[1])
                return "ALREADY_BLOCKED"

            try:
                self._ensure_mode_chains(self.chain_mode)
                self._add_ip_rules(ip, self.chain_mode)

                now = utc_now()

                self.db.execute(
                    """
                    INSERT INTO blocked_ips
                    (ip, status, created_at, decision_at, chain_mode)
                    VALUES (?, 'PENDING', ?, NULL, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        status='PENDING',
                        created_at=excluded.created_at,
                        decision_at=NULL,
                        chain_mode=excluded.chain_mode
                    """,
                    (ip, now, self.chain_mode),
                )

                self.db.execute(
                    """
                    INSERT INTO block_decisions
                    (ip, decision, decision_at, details)
                    VALUES (?, 'BLOCKED_PENDING', ?, ?)
                    """,
                    (
                        ip,
                        now,
                        "Blocage automatique après détection IDS",
                    ),
                )

                self.db.commit()

            except Exception as exc:
                self.db.rollback()

                try:
                    self._remove_ip_rules(ip, self.chain_mode)
                except Exception:
                    pass

                print(f"[IPS] Échec du blocage de {ip}: {exc}")
                return "BLOCK_FAILED"

        print(f"[IPS] IP {ip} bloquée ; décision administrateur en attente.")
        return "BLOCKED"

    def maintain(self, ip: str):
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            return "INVALID_IP"

        with self.lock:
            row = self.db.execute(
                """
                SELECT status, chain_mode
                FROM blocked_ips
                WHERE ip=?
                """,
                (ip,),
            ).fetchone()

            if not row or row[0] not in self.ACTIVE_STATUSES:
                return "NOT_BLOCKED"

            try:
                self._ensure_mode_chains(row[1])
                self._add_ip_rules(ip, row[1])

                now = utc_now()

                self.db.execute(
                    """
                    UPDATE blocked_ips
                    SET status='MAINTAINED', decision_at=?
                    WHERE ip=?
                    """,
                    (now, ip),
                )

                self.db.execute(
                    """
                    INSERT INTO block_decisions
                    (ip, decision, decision_at, details)
                    VALUES (?, 'MAINTAINED', ?, ?)
                    """,
                    (
                        ip,
                        now,
                        "Décision administrateur : maintenir le blocage",
                    ),
                )

                self.db.commit()

            except Exception as exc:
                self.db.rollback()
                print(f"[IPS] Impossible de maintenir {ip}: {exc}")
                return "DECISION_FAILED"

        print(f"[IPS] Blocage de {ip} maintenu.")
        return "MAINTAINED"

    def unblock(self, ip: str):
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            return "INVALID_IP"

        with self.lock:
            row = self.db.execute(
                """
                SELECT status, chain_mode
                FROM blocked_ips
                WHERE ip=?
                """,
                (ip,),
            ).fetchone()

            if not row or row[0] not in self.ACTIVE_STATUSES:
                return "NOT_BLOCKED"

            saved_mode = row[1]

            try:
                self._remove_ip_rules(ip, saved_mode)

                now = utc_now()

                self.db.execute(
                    """
                    UPDATE blocked_ips
                    SET status='UNBLOCKED', decision_at=?
                    WHERE ip=?
                    """,
                    (now, ip),
                )

                self.db.execute(
                    """
                    INSERT INTO block_decisions
                    (ip, decision, decision_at, details)
                    VALUES (?, 'UNBLOCKED', ?, ?)
                    """,
                    (
                        ip,
                        now,
                        "Décision administrateur : débloquer l'adresse IP",
                    ),
                )

                self.db.commit()

            except Exception as exc:
                self.db.rollback()
                print(f"[IPS] Impossible de débloquer {ip}: {exc}")
                return "DECISION_FAILED"

        print(f"[IPS] IP {ip} débloquée.")
        return "UNBLOCKED"

    def process_admin_decisions(self):
        """
        Récupère une demande du dashboard et l'applique.
        Une demande est marquée PROCESSING avant son traitement.
        """
        if not self.enabled or not self.ready:
            return

        request = None

        with self.lock:
            try:
                self.db.execute("BEGIN IMMEDIATE")

                request = self.db.execute(
                    """
                    SELECT id, ip, decision
                    FROM decision_requests
                    WHERE status='PENDING'
                    ORDER BY id ASC
                    LIMIT 1
                    """
                ).fetchone()

                if request is None:
                    self.db.commit()
                    return

                request_id, ip, decision = request

                cursor = self.db.execute(
                    """
                    UPDATE decision_requests
                    SET status='PROCESSING'
                    WHERE id=? AND status='PENDING'
                    """,
                    (request_id,),
                )

                if cursor.rowcount != 1:
                    self.db.rollback()
                    return

                self.db.commit()

            except Exception as exc:
                self.db.rollback()
                print(f"[IPS] Erreur lecture décision dashboard : {exc}")
                return

        # Ne pas garder le verrou pendant l'appel à maintain/unblock.
        if decision == "maintain":
            result = self.maintain(ip)
        elif decision == "unblock":
            result = self.unblock(ip)
        else:
            result = "INVALID_DECISION"

        final_status = (
            "DONE"
            if result in ("MAINTAINED", "UNBLOCKED")
            else "FAILED"
        )

        with self.lock:
            try:
                self.db.execute(
                    """
                    UPDATE decision_requests
                    SET status=?, completed_at=?, result=?
                    WHERE id=?
                    """,
                    (final_status, utc_now(), result, request_id),
                )
                self.db.commit()

            except Exception as exc:
                self.db.rollback()
                print(
                    "[IPS] Impossible de mettre à jour la demande "
                    f"{request_id}: {exc}"
                )

        print(
            f"[DASHBOARD] Demande #{request_id} : "
            f"{decision} {ip} -> {result}"
        )

    def cleanup(self):
        # Les règles actives ne sont pas supprimées à l'arrêt.
        with self.lock:
            if self.db is not None:
                self.db.close()
                self.db = None
            self.ready = False


class ProfessionalIDS:
    def __init__(
        self,
        interface: str,
        mode: str,
        threshold: float,
        min_packets: int,
        predict_every: int,
        flow_timeout: float,
        block_seconds: int,
        block_chain: str,
        whitelist: list[str],
    ):
        print("[IDS] Chargement des artefacts multiclasses...")

        for path in (MODEL_FILE, ENCODER_FILE, FEATURES_FILE):
            if not path.is_file():
                raise FileNotFoundError(
                    f"Fichier requis introuvable : {path}"
                )

        self.model = joblib.load(MODEL_FILE)
        self.encoder = joblib.load(ENCODER_FILE)
        self.feature_names = list(joblib.load(FEATURES_FILE))

        if len(self.feature_names) != 77:
            raise ValueError(
                f"77 features attendues; trouvé : {len(self.feature_names)}"
            )

        if len(set(self.feature_names)) != 77:
            raise ValueError(
                "feature_names.pkl contient des noms dupliqués."
            )

        if not hasattr(self.model, "predict_proba"):
            raise TypeError("Le modèle doit fournir predict_proba().")

        self.classes = [str(value) for value in self.encoder.classes_]

        if set(self.classes) != EXPECTED_CLASSES:
            raise ValueError(
                "Les classes du LabelEncoder ne correspondent pas aux "
                f"7 classes attendues : {self.classes}"
            )

        model_classes = getattr(self.model, "classes_", None)

        if model_classes is None:
            raise ValueError("Le modèle ne fournit pas model.classes_.")

        if set(map(int, model_classes)) != set(range(len(self.classes))):
            raise ValueError(
                "Classes modèle incompatibles avec le LabelEncoder : "
                f"{model_classes}"
            )

        self.normal_label = "Normal"
        self.normal_code = int(
            self.encoder.transform([self.normal_label])[0]
        )

        self.interface = interface
        self.mode = mode
        self.threshold = float(threshold)
        self.min_packets = max(2, int(min_packets))
        self.predict_every = max(1, int(predict_every))

        self.tracker = FlowTracker(timeout=flow_timeout)
        self.logger = EventLogger()

        self.ips = IPTablesIPS(
            mode,
            block_chain,
            block_seconds,
            whitelist,
        )
        self.ips.setup()

        self.stop_event = threading.Event()
        self.decision_thread = None

        print("[IDS] Modèle multiclasses chargé.")
        print(f"[IDS] Classes : {', '.join(self.classes)}")
        print(f"[IDS] Features : {len(self.feature_names)}")
        print(f"[IDS] Classe normale : {self.normal_label}")
        print(
            f"[IDS] Interface : {self.interface} | "
            f"Mode : {self.mode} | Seuil : {self.threshold:.2f}"
        )

    def predict_flow(self, key):
        raw = self.tracker.get_features(key)

        if raw is None:
            return None

        row = {
            name: safe_float(raw.get(name, 0.0))
            for name in self.feature_names
        }

        frame = pd.DataFrame(
            [row],
            columns=self.feature_names,
        )

        frame = frame.replace(
            [np.inf, -np.inf],
            np.nan,
        ).fillna(0.0)

        probabilities = self.model.predict_proba(frame)[0]
        model_codes = list(map(int, self.model.classes_))

        best_position = int(np.argmax(probabilities))
        predicted_code = model_codes[best_position]
        confidence = float(probabilities[best_position])

        label = str(
            self.encoder.inverse_transform([predicted_code])[0]
        )

        is_attack = (
            label != self.normal_label
            and confidence >= self.threshold
        )

        return is_attack, label, confidence

    def packet_callback(self, pkt, timestamp: float | None = None):
        if IP not in pkt:
            return

        key = self.tracker.update(pkt, timestamp=timestamp)

        if key is None:
            return

        flow = self.tracker.flows.get(key)

        if flow is None:
            return

        packet_count = flow["fwd_packets"] + flow["bwd_packets"]

        if packet_count < self.min_packets:
            return

        if packet_count % self.predict_every != 0:
            return

        if flow.get("alerted", False):
            return

        result = self.predict_flow(key)

        if result is None:
            return

        is_attack, ml_label, confidence = result

        print(
            f"[DEBUG] {flow['fwd_src'][0]} -> {flow['fwd_dst'][0]} "
            f"| Classe : {ml_label} "
            f"| Confiance : {confidence:.2%} "
            f"| Paquets : {packet_count}"
        )

        if not is_attack:
            return

        attack_name = ml_label
        src_ip = flow["fwd_src"][0]
        dst_ip = flow["fwd_dst"][0]

        print(f"[ALERT] {attack_name} détecté depuis {src_ip}")

        action = self.ips.block(src_ip)
        flow["alerted"] = True

        event = {
            "timestamp": utc_now(),
            "event_type": "ids_ips_alert",
            "rule": "XGBOOST_MULTICLASS",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "attack_type": attack_name,
            "ml_label": ml_label,
            "confidence": round(confidence, 6),
            "threshold": self.threshold,
            "action": action,
            "mode": self.mode,
            "interface": self.interface,
            "flow_packets": packet_count,
            "flow_duration_us": round(
                (flow["last_seen"] - flow["start"]) * 1_000_000,
                2,
            ),
        }

        self.logger.write(event)

    def decision_worker(self):
        """Surveille les demandes envoyées par le dashboard."""
        print("[IPS] Worker des décisions administrateur démarré.")

        while not self.stop_event.is_set():
            try:
                self.ips.process_admin_decisions()
            except Exception as exc:
                print(f"[IPS] Erreur worker décisions : {exc}")

            self.stop_event.wait(1.0)

        print("[IPS] Worker des décisions administrateur arrêté.")

    def start(self):
        print(
            f"[IDS] Capture démarrée sur {self.interface}. "
            "Ctrl+C pour arrêter."
        )

        # Le worker est utile uniquement en mode prevent.
        if self.mode == "prevent":
            self.decision_thread = threading.Thread(
                target=self.decision_worker,
                name="admin-decision-worker",
                daemon=True,
            )
            self.decision_thread.start()

        try:
            sniff(
                iface=self.interface,
                filter="ip",
                prn=self.packet_callback,
                store=False,
                stop_filter=lambda _: self.stop_event.is_set(),
            )

        except PermissionError as exc:
            raise RuntimeError(
                "Permission refusée : lance avec sudo."
            ) from exc

        finally:
            self.stop_event.set()

            if (
                self.decision_thread is not None
                and self.decision_thread.is_alive()
            ):
                self.decision_thread.join(timeout=3)

            self.ips.cleanup()
            self.logger.close()

            print("[IDS] Arrêt terminé.")

    def stop(self, *_):
        self.stop_event.set()


def parse_args():
    parser = argparse.ArgumentParser(
        description="IDS/IPS IoT - XGBoost Multiclasses"
    )

    parser.add_argument(
        "--interface",
        default="eth0",
        help="Interface réseau",
    )

    parser.add_argument(
        "--mode",
        choices=["monitor", "prevent"],
        default="monitor",
        help="monitor observe seulement; prevent active le blocage",
    )

    parser.add_argument(
        "--threshold",
        type=float,
        default=0.85,
        help="Seuil minimal de confiance",
    )

    parser.add_argument(
        "--min-packets",
        type=int,
        default=5,
        help="Nombre minimal de paquets avant prédiction",
    )

    parser.add_argument(
        "--predict-every",
        type=int,
        default=5,
        help="Prédire tous les N paquets",
    )

    parser.add_argument(
        "--flow-timeout",
        type=float,
        default=30.0,
        help="Expiration d'un flux en secondes",
    )

    parser.add_argument(
        "--block-seconds",
        type=int,
        default=300,
        help="Ancien paramètre conservé pour compatibilité",
    )

    parser.add_argument(
        "--block-chain",
        choices=["INPUT", "FORWARD", "BOTH"],
        default="FORWARD",
        help="Chaîne protégée par iptables",
    )

    parser.add_argument(
        "--whitelist",
        action="append",
        default=[],
        help="Adresse IP ou réseau CIDR à exclure du blocage",
    )

    return parser.parse_args()


def main():
    args = parse_args()

    if not 0.0 <= args.threshold <= 1.0:
        raise SystemExit("--threshold doit être entre 0 et 1.")

    if args.min_packets < 2 or args.predict_every < 1:
        raise SystemExit(
            "--min-packets >= 2 et --predict-every >= 1."
        )

    if args.flow_timeout <= 0:
        raise SystemExit("--flow-timeout doit être positif.")

    if args.mode == "prevent" and os.geteuid() != 0:
        raise SystemExit("Mode prevent nécessite sudo.")

    app = ProfessionalIDS(
        interface=args.interface,
        mode=args.mode,
        threshold=args.threshold,
        min_packets=args.min_packets,
        predict_every=args.predict_every,
        flow_timeout=args.flow_timeout,
        block_seconds=args.block_seconds,
        block_chain=args.block_chain,
        whitelist=args.whitelist,
    )

    signal.signal(signal.SIGINT, app.stop)
    signal.signal(signal.SIGTERM, app.stop)

    app.start()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"[ERREUR] {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
