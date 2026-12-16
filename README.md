# 🛡️ SOC AI Triage Console

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-App-red)
![ML](https://img.shields.io/badge/ML-IsolationForest%20%7C%20RandomForest-orange)

A real-time SOC alert triage console: stream Windows event logs through a
detection pipeline (rules + unsupervised ML + UEBA + correlation), work a
persistent alert queue, and let analyst triage decisions train a feedback
model that improves future prioritization.

**Live demo:** https://soc-ai-alert-triage-amanoyed.streamlit.app/

---

## How it works

```
EVTX / CSV ──► Parse ──► Detection ──► UEBA ──► Correlation ──► Scoring ──► Triage Queue
  │                        │              │           │              │
  │                        │              │           │              └─► SQLite (persistent)
  │                        │              │           └─► per-IP chains, bursts
  │                        │              └─► behavioral baselines per IP
  │                        └─► ① rules ② Isolation Forest ③ statistical baseline
  └─► watch folder (live) / demo simulator / file upload
```

**Detection, honestly.** The anomaly model is an Isolation Forest trained
*only* on benign baseline activity — it learns what "normal" looks like and
scores deviation. No labels, no label leakage, contamination 0.05, scores
calibrated on the baseline's own distribution (85 ≈ stranger than 99% of
normal). A transparent rules layer and a z-score/p95/p99 statistical layer
fuse with it. Analysts' true/false-positive decisions train a separate
RandomForest that adjusts prioritization (±8) — the only supervised model
here, and its labels are real analyst decisions.

---

## Quickstart

```bash
git clone https://github.com/amannoyed/soc-ai-alert-triage.git
cd soc-ai-alert-triage
pip install -r requirements.txt

# Headless regression suite (20 checks, ~30s)
python scripts/smoke_test.py

# Launch the console
streamlit run app/streamlit_app.py
```

Generate the benign training baseline (synthetic demo data, documented):

```bash
python scripts/generate_baseline.py --n 2000   # → data/baseline_benign.csv
```

## Using it

| Tab | What it does |
|---|---|
| 🔴 Live Monitor | Stream the demo attack simulator **(labeled SIMULATED)** or point the watch folder at real `.evtx`/`.csv` logs; events flow through the pipeline into the queue |
| 🔧 Scenario Simulator | Describe a *raw* event (event ID, hour, IP, failed count…) — the pipeline derives the category and scores it |
| 📂 Log Investigation | Upload an `.evtx`; full pipeline: investigation report, correlation, MITRE, timeline, IOCs |
| 📊 Threat Intel | AbuseIPDB lookup (needs `ABUSEIPDB_API_KEY` in secrets/env) |
| 📋 Triage Queue | Persistent SQLite queue: investigate → confirm threat / false positive / suppress; decisions train the feedback model |
| 📜 Detection Library | Sigma rules as source of truth + first-pass SPL/KQL translations, FP notes, test cases |

## Project structure

```
app/streamlit_app.py      analyst console
src/
  soc_pipeline.py         orchestration (parse → score → queue)
  log_parser.py           EVTX parsing, real SystemTime, honest counts
  features.py             observable-only feature vectors (no label leakage)
  anomaly_model.py        IsolationForest on benign baselines
  detection_engine.py     rules + anomaly + statistical baseline fusion
  ueba_engine.py          per-IP behavioral profiles & anomaly detectors
  correlation_engine.py   per-IP burst / slow-bf / chain detection
  scoring_engine.py       weighted fusion + explainable overrides
  investigation_engine.py analyst-style reasoning & recommendations
  timeline_engine.py      MITRE-stage attack timeline
  mitre.py                single source of truth for ATT&CK mappings
  triage_store.py         SQLite alert queue + analyst workflow
  feedback_model.py       RandomForest on analyst TP/FP decisions
  ingest.py               watch-folder tailing (.csv/.evtx)
  simulator.py            explicitly-synthetic demo attack scenarios
  predict.py              AbuseIPDB intel lookups
  detection_library.py    load the Sigma detection library
  ir_report.py            NIST IR report export (technical + exec summary)
scripts/
  smoke_test.py           headless regression suite (20 checks)
  generate_baseline.py    synthetic benign baseline generator
  validate_detections.py  test the Sigma library (6/6 pass)
  calibrate.py            score the pipeline on a labelled corpus
data/baseline_benign.csv documented synthetic benign training data
data/calibration_corpus.json labelled synthetic corpus (10 cases, TEST-NET IPs)
detections/*.yml          Sigma rules + first-pass SPL/KQL translations
logs/UACME_59_Sysmon.evtx real Sysmon capture (UACMe test) for testing
```

## Honest limitations

- The benign baseline is **synthetic demo data** — replace it with your own
  historical logs for production use (`scripts/generate_baseline.py`
  documents the schema).
- The feedback model cold-starts: it needs ≥20 analyst triage decisions
  before training.
- "Real time" = poll-based streaming into a console, not a production SIEM.
- Threat intel needs an AbuseIPDB key; without one, IPs are reported
  clean-by-default and the UI says so.
- On Streamlit Cloud, the SQLite queue and learned profiles are ephemeral
  (they regenerate); run locally or attach storage for persistence.
- Calibration (2026-10-27, `scripts/calibrate.py` on a 10-case synthetic
  corpus): 10/10 correct, 0 over-triaged, 0 under-triaged — after the
  chain-fix round: raw-dict labels normalized to EVENT_ID_MAP (the raw
  path previously skipped the normalization the EVTX path applies), a
  verdict-level floor (a High/Critical chain or distributed alert always
  reaches an analyst, final >= 35, regardless of the per-event blend),
  slow-brute-force window 10 min → 60 min, distributed window 2 min →
  15 min counting failed-auth labels only, and two new chain detectors
  (off-hours privilege → scheduled task; suspicious process →
  scheduled task). Daytime privilege → task is deliberately NOT flagged
  (routine admin work). Residual gap, stated plainly: attacks slower
  than the 60-min / wider than the 15-min windows still evade, and the
  corpus is synthetic — these numbers measure the harness, not
  production accuracy.

## Why this design

Most portfolio "AI SOC" projects train a classifier on labels that are a
function of the input category — the model "detects" what it was told.
This project was rebuilt to avoid that: unsupervised anomaly detection on
behavioral baselines, per-entity correlation with evidence-based
confidence, no fabricated events on parse failure, and a supervised model
whose labels are genuine analyst decisions. Every shortcut the old version
took is documented in the git history, not hidden.

---

## Security & responsible use

- This is a portfolio project. The demo simulator is labeled **SIMULATED** and the bundled training baseline is synthetic data — neither is real telemetry.
- Point the watch folder or log upload only at logs you are authorized to analyze. Do not commit real logs, credentials, or API keys; `ABUSEIPDB_API_KEY` belongs in Streamlit secrets or an environment variable.
- Scores are decision support for an analyst, not verdicts. The anomaly model measures deviation from a benign baseline and can be wrong in both directions — confirm before acting on an alert.
