# Data

- `real/messages.csv`: 19,033 messages with `label` (1 = reported scam), `scam_type`, `india` (sent to an Indian number) and `split` (train / dev / test). Built by `scripts/build_real_dataset.py` from the *Fishing for Smishing* dataset (ACM IMC 2025, CC BY 4.0) and the SMS Spam Collection (CC BY 4.0). Near-duplicates share a split.
- `real/indian_alerts.csv`: 88 legitimate bank and UPI alerts in real Indian formats, from the test files of four open-source SMS parsers. Each row lists its source project and licence (MIT or Apache-2.0). `raw` is the text as published; `text` has links, numbers and dates replaced with tags.
- `real/baseline_v1.json`: version 1 of FraudLens (synthetic training data) scored on the same test split.
- `metrics.json`, `threshold.json`: written by `scripts/train.py`.
- `registry_sample.csv`: four **fictional** entities so the tests run offline. Build `registry.csv` from SEBI's public lists with `scripts/load_registry.py`.
- `known_broker_domains.txt`: official domains, used only to spot look-alike links.
