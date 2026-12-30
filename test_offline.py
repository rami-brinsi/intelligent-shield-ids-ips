#!/usr/bin/env python3
"""Passively classify a local PCAP. No traffic is sent; no firewall changes."""
import argparse
from pathlib import Path
from datetime import datetime, timezone
from scapy.utils import PcapReader
import main

def main_test():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("offline_results"))
    parser.add_argument("--threshold", type=float, default=0.90)
    parser.add_argument("--min-packets", type=int, default=10)
    parser.add_argument("--predict-every", type=int, default=10)
    parser.add_argument("--flow-timeout", type=float, default=30.0)
    args = parser.parse_args()
    if not args.pcap.is_file():
        parser.error("The input PCAP does not exist.")
    if not (0 <= args.threshold <= 1 and args.min_packets >= 2
            and args.predict_every >= 1 and args.flow_timeout > 0):
        parser.error("Invalid classifier parameters.")
    run = args.output_dir / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    run.mkdir(parents=True, exist_ok=False)
    # The replay never overwrites live logs or a prior run.
    main.LOG_FILE = run / "ids_alerts.jsonl"
    main.DB_FILE = run / "ids_logs.db"
    app = main.ProfessionalIDS(
        interface="offline", mode="monitor", threshold=args.threshold,
        min_packets=args.min_packets, predict_every=args.predict_every,
        flow_timeout=args.flow_timeout, block_seconds=0,
        block_chain="FORWARD", whitelist=[])
    try:
        with PcapReader(str(args.pcap)) as packets:
            last_timestamp = float("-inf")
            for packet in packets:
                # Preserve capture timing, with nondecreasing time for reordered packets.
                last_timestamp = max(last_timestamp, float(packet.time))
                app.packet_callback(packet, timestamp=last_timestamp)
    finally:
        app.ips.cleanup()
        app.logger.close()
    print(f"Offline results: {run}")

if __name__ == "__main__":
    main_test()
