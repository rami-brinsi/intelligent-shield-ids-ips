import json
import time
import hashlib
import os
from pathlib import Path

# Fichiers du projet
SOURCE_FILE = Path(os.getenv("IDS_ALERT_LOG", str(Path(__file__).resolve().parent / "ids_alerts.jsonl"))).expanduser()

SHARED_DIR = Path(os.getenv("IDS_SHARED_DIR", str(Path(__file__).resolve().parent / "relay_outbox"))).expanduser()

STATE_FILE = Path(os.getenv("IDS_RELAY_STATE", str(Path(__file__).resolve().parent / "relay_state.txt"))).expanduser()

POLL_INTERVAL = 1


def initialize():
    if not SOURCE_FILE.exists():
        raise FileNotFoundError(f"Fichier introuvable : {SOURCE_FILE}")

    SHARED_DIR.mkdir(parents=True, exist_ok=True)

    # Premier lancement : ignorer les anciennes alertes.
    if not STATE_FILE.exists():
        STATE_FILE.write_text(
            str(SOURCE_FILE.stat().st_size),
            encoding="utf-8"
        )

    print("[RELAY] Initialisation terminée.")
    print(f"[RELAY] Source : {SOURCE_FILE}")
    print(f"[RELAY] Destination : {SHARED_DIR}")


def transfer_alert(alert, raw_line):
    # Identifiant stable pour éviter les doublons.
    event_id = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()

    alert["event_id"] = event_id

    destination = SHARED_DIR / f"{event_id}.json"

    if destination.exists():
        return

    temporary = SHARED_DIR / f"{event_id}.tmp"

    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(alert, file, ensure_ascii=False, indent=2)
        file.flush()
        os.fsync(file.fileno())

    # Publication atomique du fichier pour Windows.
    os.replace(temporary, destination)

    print(
        f"[RELAY] Alerte transférée : "
        f"{alert.get('attack_type', 'Inconnue')} | "
        f"{alert.get('src_ip', 'Inconnue')} | "
        f"{alert.get('action', 'Inconnue')}"
    )


def monitor():
    initialize()

    offset = int(STATE_FILE.read_text(encoding="utf-8").strip())

    print("[RELAY] Surveillance démarrée. Ctrl+C pour arrêter.")

    while True:
        try:
            current_size = SOURCE_FILE.stat().st_size

            # Gestion d'une éventuelle remise à zéro du fichier.
            if current_size < offset:
                offset = 0

            with open(SOURCE_FILE, "rb") as file:
                file.seek(offset)

                while True:
                    line_start = file.tell()
                    raw = file.readline()

                    if not raw:
                        break

                    # Attendre la fin d'une ligne incomplète.
                    if not raw.endswith(b"\n"):
                        break

                    try:
                        raw_line = raw.decode("utf-8").strip()
                        if not raw_line:
                            offset = file.tell()
                            continue

                        alert = json.loads(raw_line)

                        if not isinstance(alert, dict):
                            raise ValueError("Alerte JSON invalide")

                        transfer_alert(alert, raw_line)

                        offset = file.tell()
                        STATE_FILE.write_text(str(offset), encoding="utf-8")

                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                        print(f"[RELAY] Ligne invalide à {line_start}: {exc}")
                        # Ne pas bloquer indéfiniment sur une ligne invalide.
                        offset = file.tell()
                        STATE_FILE.write_text(str(offset), encoding="utf-8")

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\n[RELAY] Arrêt demandé.")
            break

        except Exception as exc:
            print(f"[RELAY] Erreur : {exc}")
            time.sleep(3)


if __name__ == "__main__":
    monitor()
