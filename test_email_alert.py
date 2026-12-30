import os
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

shared_dir = Path(os.getenv("IDS_SHARED_DIR", str(Path(__file__).resolve().parent / "relay_outbox"))).expanduser()
shared_dir.mkdir(parents=True, exist_ok=True)

alert = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "event_type": "TEST_EMAIL",
    "attack_type": "TEST_ALERT",
    "src_ip": "192.168.10.50",
    "dst_ip": "192.168.20.10",
    "confidence": 0.99,
    "action": "TEST_ONLY",
    "mode": "test",
    "interface": "br0"
}

raw = json.dumps(alert, sort_keys=True)
event_id = hashlib.sha256(raw.encode()).hexdigest()
alert["event_id"] = event_id

destination = shared_dir / f"{event_id}.json"
destination.write_text(
    json.dumps(alert, indent=2),
    encoding="utf-8"
)

print("[TEST] Alerte de test créée.")
