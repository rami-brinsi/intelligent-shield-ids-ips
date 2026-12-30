# Setup and reproducibility

## 1. Environment

Use Python 3.11 or 3.12 in an isolated virtual environment; the live prevention component is Linux-specific. From the repository root:

```bash
python -m venv .venv
```

Activate the environment (Linux/macOS: `source .venv/bin/activate`; Windows PowerShell: `.venv\Scripts\Activate.ps1`), then:

```bash
python -m pip install -r requirements.txt
```

The requirements pin scikit-learn 1.6.1 and XGBoost 3.4.1 based on version metadata observed in the supplied serialized artifacts. Other dependency versions were not recorded. The exact original environment has not been reproduced. Pickle compatibility depends on versions: load only model artifacts from a trusted source. Training is not run on installation.

## 2. Configuration

- `IDS_ADMIN_TOKEN`: set a private, random administrator token of at least 32 characters in your shell environment before starting the dashboard; do not use or publish the example placeholder. The source reads environment variables; it does **not** automatically load `.env`.
- `IDS_SHARED_DIR`: optional path for the JSON notification relay (default: `relay_outbox/`).
- `IDS_ALERT_LOG`: optional path read by the relay (default: repository-root `ids_alerts.jsonl`).
- `IDS_RELAY_STATE`: optional relay position file (default: repository-root `relay_state.txt`).

The engine writes `ids_logs.db` and `ids_alerts.jsonl` in the repository root by default. Database records, local secrets, PCAP captures, output and relay files are excluded by `.gitignore`.

## 3. Passive offline replay

The offline runner reads an existing PCAP, uses capture timestamps for flow timing, records results in a new timestamped output directory, and operates only in monitor mode. It never transmits packets or modifies firewall rules.

```bash
python test_offline.py --pcap /path/to/your_authorized_capture.pcap
```

The original fixture generator creates synthetic local PCAP files without sending traffic. These are illustrative fixtures, not benchmark data. A flow must meet the configured packet-count condition before inference; short fixture flows may not produce a classification.

## 4. Local dashboard

After setting a private `IDS_ADMIN_TOKEN` environment variable, start:

```bash
python dashboard.py
```

Open `http://127.0.0.1:5000` on the same machine. The dashboard initializes its empty database tables if the engine has not started yet. The default live database is independent from the offline runner's timestamped output database. The dashboard is for local laboratory use only: do not expose it publicly.

## 5. Research reproducibility

- The three files in `ids_multiclass_model/` form the original XGBoost model, label encoder and ordered feature list.
- The original Colab export `mini_projet.py` references public CSVs and a user-supplied lab-data archive under `/content/`. Provide your own permitted datasets and adjust the paths for your environment. The original training export is not a standalone local training CLI.
- The diagnostic scripts expect labelled CSVs under `lab_data/` (normal_* and dos_* as applicable), which were not supplied in the archive.
- The original GNS3 topology needs local virtual-machine templates and interfaces. VM images are not redistributed.
- Use live capture and prevention only in a disposable, authorized Linux lab. Prevention changes firewall state; the engine intentionally preserves active blocks when stopped.
- The JSON alert relay is included. The Windows SMTP sender documented in the PDF was not in the supplied code archive and is not included. Wazuh is a proposed integration, not an implemented feature.

## 6. Package validation and changes

The source scripts and trained model bundle retain their original root-relative layout. The release includes the exact supplied English report (replacing the French report), privacy-edited media and English documentation.

Packaging corrections: incomplete offline runner repaired; offline capture timestamps preserved; feature file and diagnostic script paths made independent of the working directory; dashboard database initialization completed; relay paths configurable; secret placeholder made nonfunctional; local files excluded from Git.

Python syntax, GNS3 JSON, archive integrity, media readability, referenced-file paths and SQLite schema compatibility were checked. The full classifier, Flask server, and GNS3 lab have not been re-executed in this packaging environment. No research data, model artifacts or reported results were modified.
