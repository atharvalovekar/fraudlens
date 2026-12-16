# FraudLens

[![CI](https://github.com/atharvalovekar/fraudlens/actions/workflows/ci.yml/badge.svg)](https://github.com/atharvalovekar/fraudlens/actions/workflows/ci.yml)

Python 3.12 · FastAPI · scikit-learn · Docker

**Check an investment tip, ad, trading app or UPI handle before you pay.**

Indians reported ₹22,495 crore lost to cyber fraud in 2025, and investment fraud made up about 76% of the losses (I4C data, as reported by Scroll and ThePrint). Most of it starts with a WhatsApp or Telegram "tip", a fake trading app or a request to pay a personal UPI handle. SEBI Check confirms whether a UPI handle or bank account belongs to a registered intermediary, but nothing free looks at the *whole* message a person actually receives.

FraudLens takes that message and returns a 0–100 risk score with plain-English reasons and next steps.

## What it checks

| Check | How |
|---|---|
| Scam language | 10 rule families (guaranteed returns, unrealistic rates, insider/operator tips, guaranteed IPO allotment, private VIP groups, urgency, fees to withdraw, unofficial apps, celebrity endorsement, "SEBI approved" claims), with a negation guard so warnings and disclaimers ("no one can guarantee returns") are not flagged |
| Links | Look-alike broker domains (edit distance against official domains), `.apk` downloads, link shorteners, risky TLDs, Telegram/WhatsApp invites |
| UPI handles | Flags ordinary personal handles; recognises SEBI's `@valid` format for registered intermediaries and tells you to confirm it on SEBI Check |
| SEBI register | Validates `INA`/`INH`/`INZ` registration numbers and fuzzy-matches the claimed adviser or firm name against SEBI's public intermediary lists |
| Text model | TF-IDF (word + character n-grams) and logistic regression, blended with the rules |

## Results (synthetic data only)

`scripts/train.py` holds out 10 of 36 message templates, so the model is scored on wordings it never saw.

| Method | Precision | Recall | F1 |
|---|---|---|---|
| Text model alone | 0.82 | 0.89 | 0.85 |
| Rules alone | 1.00 | 1.00 | 1.00 |
| Combined (score ≥ 30) | 0.83 | 1.00 | 0.91 |

These numbers describe separation on synthetic messages. The rules were written against the same templates, so the rules-only score is optimistic. **They are not a measure of real-world accuracy**; that needs a labelled set of real messages, which this repo does not have.

## Run it

```bash
cd backend
pip install -r requirements.txt
python scripts/gen_synthetic.py && python scripts/train.py
uvicorn fraudlens.api:app --reload
# open http://localhost:8000
```

Or with Docker: `docker build -t fraudlens . && docker run -p 8000:8000 fraudlens`.

Tests: `cd backend && pytest -q`. CI runs them on every push.

### Using SEBI's real register

The repo ships a 4-row **fictional** sample register so tests run offline. Download the intermediary lists from SEBI's website and run `python scripts/load_registry.py <files>` to build `data/registry.csv`, which FraudLens then uses automatically.

## API

- `POST /api/check` `{ "text": "...", "claimed_name": "optional" }` → `{ score, level, reasons[], reassurances[], model_probability, next_steps[] }`
- `POST /api/registry/lookup` `{ "name": "..." }`
- `GET /api/health`

## Layout

```
backend/fraudlens/  rules.py  urls.py  upi.py  registry.py  model.py  scoring.py  api.py
backend/scripts/    gen_synthetic.py  train.py  load_registry.py
backend/tests/      pytest suite
frontend/           static page served by FastAPI
```

## Limits

- Warning signs, not a verdict. A clean result does not prove an offer is safe.
- Synthetic training data; no real victims' messages were used.
- English only for now. Hindi and Hinglish rules are the next step.

If you've lost money, call **1930** or report at cybercrime.gov.in.
