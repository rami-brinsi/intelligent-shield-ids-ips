#!/usr/bin/env python3
"""Enregistre les 77 features du trafic du labo dans lab_data/<run>.csv"""
import argparse

import joblib
import pandas as pd
from scapy.all import IP, sniff

from main import FlowTracker, safe_float, BASE_DIR, FEATURES_FILE


def parse():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--interface", default="eth0")
    ap.add_argument("--duration", type=int, default=150)
    ap.add_argument("--min-packets", type=int, default=10)
    ap.add_argument("--every", type=int, default=10)
    ap.add_argument("--max-snapshots", type=int, default=30)
    return ap.parse_args()


def main():
    a = parse()
    feats = list(joblib.load(FEATURES_FILE))
    tracker = FlowTracker(timeout=30.0)
    rows = []

    def on_packet(pkt):
        if IP not in pkt:
            return
        key = tracker.update(pkt)
        if key is None:
            return
        flow = tracker.flows.get(key)
        n = flow["fwd_packets"] + flow["bwd_packets"]
        if n < a.min_packets or n % a.every != 0:
            return
        if flow.get("snaps", 0) >= a.max_snapshots:
            return
        flow["snaps"] = flow.get("snaps", 0) + 1
        raw = tracker.get_features(key)
        row = {f: safe_float(raw.get(f, 0.0)) for f in feats}
        row.update({"_flow": f"{a.run}|{key}", "_n": n,
                    "label": a.label, "run": a.run})
        rows.append(row)

    print(f"[COLLECTE] {a.run} | label={a.label} | {a.duration}s sur {a.interface}")
    sniff(iface=a.interface, filter="ip", prn=on_packet,
          store=False, timeout=a.duration)

    out_dir = BASE_DIR / "lab_data"
    out_dir.mkdir(exist_ok=True)
    df = pd.DataFrame(rows)
    df.to_csv(out_dir / f"{a.run}.csv", index=False)
    nflows = df["_flow"].nunique() if len(df) else 0
    print(f"[COLLECTE] {len(df)} lignes, {nflows} flux -> lab_data/{a.run}.csv")


if __name__ == "__main__":
    main()