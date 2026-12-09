# UniShield — Evaluation

> Current behavior: Historical measurements below are not release acceptance evidence. The current primary goal is the deployable application; see release-readiness.md for executed and pending checks.
> See [installation](installation.md) and [administration](administration.md) for supported operation.

Four scripts produce every number reported for UniShield. Each writes JSON
and Markdown to `reports/` and records the machine it ran on;
`scripts/run_demo.py` runs them all.

| Question | Script | Report |
|---|---|---|
| Does each labelled scenario raise the right classes? | `run_demo.py` (step 2) | `demo_detection.json` |
| How do rules, statistics and ML compare? | `evaluate_models.py` | `model_evaluation.md` |
| Is it fast enough? | `benchmark_pipeline.py` | `benchmark.md` |
| How long from window end to an alert in the API? | `replay_stream.py` | `realtime_verdict.md` |
| Is it passive? | `verify_passive_mode.py` | `passive_mode_verification.md` |
| How does it do on real traffic, and does site tuning help? | `evaluate_public_datasets.py --site-tuning` | `public_dataset_evaluation.md` |

## 1. Scenario detection

Each of the 11 scenarios ([dataset.md](dataset.md)) runs through the default
pipeline and the raised classes are compared with the expected ones. A
scenario passes when every expected class is raised and no other rule class
is (STATISTICAL_ANOMALY is allowed because it names no technique). The
integration tests check seeds 1–5 for each scenario; the demo uses seed 11.
Result on the development machine: 11/11.

## 2. Detection approaches

**Unit of evaluation.** Each analysed 10 s window (sliding every 5 s). A
window is an attack window if it holds at least one attack-labelled flow.

**Data and splits.** 220 runs of the generator (11 scenarios × 20 seeds),
split by run into train / calibration / test (60/20/20, stratified by
scenario type) so overlapping windows never cross sets.

**Approaches**, all scored on the same test windows:

| Approach | A window is flagged when |
|---|---|
| rules | a rule detector raised or suppressed (re-alert) a class in it |
| rules + statistics | as above, or the robust-z / online Isolation Forest detectors raised an alert (the default `rules` mode) |
| random forest / XGBoost | calibrated P(attack) ≥ 0.9 |
| Isolation Forest | its anomaly score, isotonically calibrated on labels, ≥ 0.9 |
| hybrid | rules, or random forest ≥ 0.9 (what `hybrid` mode reports) |

**Metrics.** Precision, recall, F1, false-positive rate, PR-AUC and ROC-AUC
(scores where the approach has one), per-class recall, a random-forest
confusion matrix over attack windows, and episode metrics: an episode is a
run's attack windows of one class, split at gaps over 300 s; it is detected
if any of its windows is flagged, and its **detection delay** is the time
from the close of its first window containing attack traffic to the close of
the first flagged window (traffic time).

**Calibration.** Brier score and expected calibration error (10 bins)
before and after isotonic calibration.

**Ablations.** Random forest retrained without each feature group (volume,
scan, beaconing, exfiltration, DNS, TLS), and **leave-one-attack-out**:
trained and calibrated without one attack class, how much of that class it
still flags.

**Headline results** (`reports/model_evaluation.md`, 13 scenarios × 20
seeds): window F1 rules 0.720, rules + statistics 0.751, random forest 0.922,
XGBoost 0.914, hybrid 0.925; every approach except the Isolation Forest
detected all 56 test episodes,
with a median delay of 0 s (beaconing needs up to ~9 minutes of check-ins
before the rules fire). Rules had no false positives on test windows. The
leave-one-attack-out table shows the supervised model does not recognise
unseen classes except scans, SYN floods and spam sending.

**How to read it.** Window recall penalises evidence-accumulating detectors
(a beacon window holds one small check-in), so episode recall and delay
matter more for beaconing and exfiltration. Supervised scores are optimistic
because train and test share the generator.

## 3. Performance

`benchmark_pipeline.py`: a deterministic workload of ~20,000 records (dense
benign traffic plus floods, scan, DGA, tunnel, exfiltration and a beacon),
the default detectors, alerts written to in-memory SQLite; one warm-up run,
then 5 measured runs with mean / median / SD / min / max of throughput,
window-processing P95, alert latency after window close (stored −
window closed), peak RSS and CPU. Targets: ≥ 1,000 records/s and P95 alert
latency < 2 s after the window closes, in every run. A separate measurement
covers the PCAP path (scapy parsing + sessionization + detection).

Result on the development machine (re-measured 2026-10-31 on the final code): 23,696 records/s mean (min 21,776);
alert-latency P95 63.5 ms mean (max 73.5); PCAP path 3,856 packets/s.
`pytest -m performance` checks the same targets on smaller workloads.

## 4. Real-time verification

`replay_stream.py` replays an ~8-minute mixed scenario at 20× real time
through the real pipeline (5 runs) while the real API is polled every 0.1 s
through an in-process client. Per alert it measures the window-close delay
(window end in replayed time → window closed), processing (closed → stored),
API visibility (stored → first returned) and end to end (window end →
visible). Result: median end to end 97.9 ms of wall time, max 175 ms, all 27
alerts seen. In traffic time an alert follows its activity by at most one
window length plus the close delay; evidence-accumulating detectors take
longer by design.

## 5. Passive operation

`verify_passive_mode.py` parses every module for network, capture, process
and crypto capabilities, allowing them only in the analyst-side transport
(`unishield/export/transport.py`, every allowed line listed in the report).
It runs every input format and all scenarios (with sample threat
intelligence loaded) under a tripwire that refuses every socket operation,
the API with loopback allowed for the event loop, and the export/notification
outputs against loopback receivers with only policy-permitted destinations
allowed for the transport. Three probes must be refused: a monitored-network
destination at config load, at send time and at socket level with the
policy check bypassed. Result: no static findings and no unexpected runtime
attempts (see the report for the counts).

## 6. Real traffic (CTU-13, CIC-IDS2017)

`evaluate_public_datasets.py` runs the default pipeline (rules mode) over
labelled public captures and scores:

- **host level** — attack hosts (CTU-13: the infected host, i.e. source of
  From-Botnet and destination of To-Botnet flows; CIC-IDS2017: both ends of
  every attack flow) named in an alert at or after their first attack flow;
  alerts naming an attack host, or flood alerts whose destination is a target
  of attack traffic; other hosts named; time from first attack flow to first
  alert;
- **window level** — as in section 2; less informative on a busy network,
  where almost every window contains some alert;
- **models** — the synthetic-trained random forest on the real windows, and
  leave-one-file-out random forests;
- **site tuning** (`--site-tuning`) — learning mode without an asset
  inventory, with attack-labelled flows removed from the learning traffic:
  CTU-13 learns from the other four scenarios (leave one out), CIC-IDS2017
  learns once from Monday (attack-free) and is tested on the attack days. A
  file never influences its own thresholds.
- **asset inventory** (`--assets-only`, adds columns to an existing report)
  — default and tuned runs with `configs/evaluation/<dataset>_assets.yaml`.

Results: default rules flag 18/23 CIC-IDS2017 and 8/15 CTU-13 attack hosts at
host-level precision 0.07–0.34 and at most 0.05. Tuning on CIC-IDS2017's Monday
raises precision to 0.76–1.00 on five of seven days with almost all hosts
kept (botnet and web-attack days lost); tuning on CTU-13 background traffic
loses 7 of 8 detected hosts. The report lists the misses' causes and the
learned thresholds.

## Reproducibility

Seeds are fixed in every script; the dataset manifest records the CSV's
SHA-256 and the model metadata records it again. Timing results depend on
the machine and its load.
