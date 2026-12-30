# Intelligent Shield — ML-based Intrusion Detection and Prevention

**ISET’Com · Supervised academic project · 2026–2027**

Intelligent Shield combines flow-based machine learning with real-time network monitoring and operator-controlled intrusion prevention. Developed for a virtualized IoT network, it uses Scapy for traffic analysis, an adapted XGBoost model for classification, and Flask for alert supervision.

**Authors:** Imen Kadri and [Rami Brinsi](https://github.com/rami-brinsi)  
**Supervisor:** Ms. Imene Ben Chaabane

[Technical report (English, PDF)](docs/Intelligent_Shield_Report.pdf) · [Setup guide](docs/SETUP.md) · [Dashboard demonstration](docs/media/Intelligent_Shield_Dashboard_Demo.mp4) · [Email-alert demonstration](docs/media/Intelligent_Shield_Email_Alert.mp4)

![Intelligent Shield laboratory dashboard](docs/media/dashboard.jpg)

## System architecture

```mermaid
flowchart LR
    A[Network traffic] --> B[Scapy flow tracking]
    B --> C[77 flow features]
    C --> D[XGBoost classifier]
    D --> E{Detection decision}
    E --> F[Monitor mode]
    E --> G[Prevention policy]
    F --> H[SQLite and JSONL logs]
    G --> H
    H --> I[Flask dashboard]
    H --> J[JSON alert relay]
    I -. Administrator decisions .-> G
```

The supervised classifier distinguishes seven traffic classes. The IDS monitors flows and records events; the IPS supports conditional blocking in an authorized, isolated Linux laboratory. The Flask dashboard displays events and queues administrator decisions.

## Evaluation

| Evaluation | Result | Scope |
|---|---:|---|
| Cleaned IDS2025 corpus | 57,224 flows | Retained from 91,830 observations |
| LightGBM, five-fold development CV | 95.91% macro F1 | Seven classes |
| LightGBM, reference test | 95.61% macro F1 | Retrospective, reused test |
| Adapted XGBoost, local DoS | 29/30 detected (96.67%) | Reserved laboratory session |
| Adapted XGBoost, normal traffic | 0/120 false positives | Reserved normal session |

These results are documented in Chapter 3 of the [English technical report](docs/Intelligent_Shield_Report.pdf). Offline LightGBM classification and the adapted XGBoost laboratory engine are separate evaluations. The figures do not establish production performance.

## Repository structure

```text
.
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── main.py                     # Flow tracking, inference, logging, prevention
├── dashboard.py                # Flask supervision and operator decisions
├── relay_alerts.py             # JSON notification export
├── collect_lab_data.py         # Laboratory flow-feature collection
├── mini_projet.py              # Original Colab XGBoost training export
├── mini_projet.gns3            # Network topology
├── ids_multiclass_model/
│   ├── feature_names.pkl
│   ├── ids_model_xgb.pkl
│   └── label_encoder.pkl
├── test_offline.py             # Passive replay of a supplied PCAP
├── generate_test_pcaps.py      # Original offline fixture generator
├── test_detection.py           # Labelled DoS CSV evaluation
├── test_false_positive.py      # Labelled normal CSV evaluation
├── compare_dos_normal.py       # Feature comparison
├── diagnostic_dos.py           # DoS diagnostics
├── inspect_top_features.py     # Feature inspection
├── test_email_alert.py         # Test-only JSON notification fixture
└── docs/
    ├── Intelligent_Shield_Report.pdf
    ├── SETUP.md
    └── media/
        ├── dashboard.jpg
        ├── email.jpg
        ├── Intelligent_Shield_Dashboard_Demo.mp4
        └── Intelligent_Shield_Email_Alert.mp4
```

## Quick start

Follow the [setup guide](docs/SETUP.md) to install the dependencies, set the private administrator token and examine an existing, authorized PCAP using passive replay. Start in monitor mode. The original GNS3 topology requires local VM templates and adapters.

The included artifacts are the trained XGBoost lab bundle. Raw datasets, private VM images and the separate Windows SMTP sender are not included. The LightGBM evaluation is described in the report, not provided as a separate runnable model.

## Privacy and responsible use

Use only captures and network environments you own or are authorized to monitor. The recordings included here omit the original credential sequence and personal mail inbox. Never commit real credentials, private traffic captures or alert logs.

## Credits

Imen Kadri and Rami Brinsi — ISET’Com, Tunisia. The report and code retain both contributors’ authorship. No new license is asserted by this packaging.
