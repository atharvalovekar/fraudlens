# FraudLens

[![CI](https://github.com/atharvalovekar/fraudlens/actions/workflows/ci.yml/badge.svg)](https://github.com/atharvalovekar/fraudlens/actions/workflows/ci.yml)

**Paste a suspicious SMS or WhatsApp message. FraudLens marks the scam tricks in the message itself and says what to do next.**

Live: **https://atharvalovekar.github.io/fraudlens/** (runs in your browser; the message is never sent anywhere)

Python 3.12 · scikit-learn · FastAPI · plain JavaScript · GitHub Pages

## What it checks

| Check | How |
|---|---|
| Scam lures | 24 rules: account or KYC threats, electricity disconnection, parcel and delivery fees, prizes and reward points, fines and tolls, job offers, "Hi Mum, new number", OTP requests, plus the original investment-tip rules (guaranteed returns, VIP groups, fees to withdraw). A guard skips warnings and disclaimers, and the bank's own "Not you? Call 1800..." line. |
| Links | Look-alike broker domains, `.apk` downloads, link shorteners, risky domain endings, Telegram and WhatsApp invites |
| UPI handles | Warns only when the message asks you to pay into an ordinary handle; recognises SEBI's `@valid` format for registered intermediaries |
| SEBI register | Checks `INA`/`INH`/`INZ` numbers and fuzzy-matches a claimed adviser's name |
| Text model | TF-IDF on words and character n-grams, logistic regression, trained on real reported scams |
| Bank alerts | A masked account number, a completed-transaction word and no link or request reads as a routine alert and is capped at low risk |

## Results

Measured once on the held-out test split (messages near-duplicates of which never appear in training): **2,961 real reported scam texts and 902 ordinary texts.** The score threshold (45) was picked on the dev split.

| | Scams caught | Ordinary texts flagged |
|---|---|---|
| Version 1 (rules + model trained on synthetic data) | 35.3% | 49.9% |
| Rules only (v2) | 52.2% | 0.55% |
| Text model only | 96.6% | 3.1% |
| **FraudLens v2 (rules + model)** | **92.0%** | **0.67%** (6 of 902) |

- Scams sent to Indian numbers: **97.3%** caught (391 of 402).
- Real-format Indian bank alerts: **11 of 88** flagged (12.5%), scored leave-one-source-out so each group was checked by a model that never saw it. Without the alerts in training, 29 of 88 were flagged.
- The browser version gives exactly the same score as the Python code on all 4,039 messages checked (`web/test/parity.test.js`, run in CI).

All numbers come from `backend/data/metrics.json`, written by `scripts/train.py`.

## Limits

- **Old ordinary texts.** The legitimate messages are 2011 personal texts from the UK and Singapore, not Indian office, delivery or OTP messages, so real-life false alarms will be higher than 0.67%.
- **Bank alerts are the hard case.** Scammers copy real alerts word for word. The bank-alert check was written while reading the 88 alerts, so 12.5% is, if anything, optimistic.
- **Label noise.** A few "scam" texts in the public set look like genuine alerts (for example FASTag toll receipts).
- **Links were removed** from the public scam texts, so the look-alike link checks are tested by unit tests, not by the dataset.
- **"Wrong number" openers** ("Hi, is this Priya?") are mostly missed (30%).
- **English only.** The SEBI register in the repo is a 4-row fictional sample; load the real lists with `scripts/load_registry.py`.

It shows warning signs, not a verdict. If you have lost money, call **1930** or report at cybercrime.gov.in. Report fraud texts on Sanchar Saathi (Chakshu).

## Run it

```bash
cd backend
pip install -r requirements.txt
python scripts/train.py          # trains, scores the test split, writes data/metrics.json
python scripts/export_web.py     # writes web/data/ for the browser app
pytest -q
cd ../web && node --test test/*.test.js
cd ../backend && uvicorn fraudlens.api:app   # web app at http://localhost:8000, API under /api
```

Rebuild the dataset from the original sources: `python scripts/build_real_dataset.py <final_dataset_output.csv> <sms.tsv>`.

Docker: `docker build -t fraudlens . && docker run -p 8000:8000 fraudlens`.

API: `POST /api/check {"text": "...", "claimed_name": "optional"}` returns `{score, level, reasons[], reassurances[], model_probability, next_steps[]}`; also `POST /api/registry/lookup` and `GET /api/health`.

## Layout

```
backend/fraudlens/   rules.py urls.py upi.py registry.py normalise.py model.py scoring.py api.py
backend/scripts/     build_real_dataset.py train.py export_web.py load_registry.py
backend/data/real/   messages.csv (train/dev/test) indian_alerts.csv baseline_v1.json
web/                 fraudlens.js (browser port) app.js index.html style.css test/
```

## Data and credits

- **Reported scam texts:** Agarwal, Papasavva, Suarez-Tangil and Vasek, *Fishing for Smishing*, ACM Internet Measurement Conference 2025, [dataset](https://github.com/reportsmishing/smishing-dataset-imc25), CC BY 4.0. English rows only, duplicates removed: 14,589 messages, 1,987 sent to Indian numbers. The authors replaced links, numbers and names with tags.
- **Ordinary texts:** Almeida, Gómez Hidalgo and Yamakami, *SMS Spam Collection*, 2011, UCI Machine Learning Repository, CC BY 4.0. 4,444 "ham" messages, anonymised the same way.
- **Indian bank alerts (88):** test examples from [transaction-sms-parser](https://github.com/saurabhgupta050890/transaction-sms-parser) (MIT), [omoi-sms-parser](https://github.com/abhirajsinha/omoi-sms-parser) (MIT), [Spendr](https://github.com/Gopesh456/Spendr-1.0) (MIT) and [Expense_tracker](https://github.com/allwin-antony/Expense_tracker) (Apache-2.0). Each row keeps its source and licence in `indian_alerts.csv`.

Changes to the datasets: filtering, de-duplication, the same tag replacement on all sources, and a hash-based 60/20/20 split.

## Licence

Code: MIT. Data files keep their original licences (above).
