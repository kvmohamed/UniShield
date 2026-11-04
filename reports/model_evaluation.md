# UniShield — Model Evaluation

Generated 2026-11-02 04:41 UTC by `scripts/evaluate_models.py`.

## Data

- Dataset: `windows_synthetic.csv` (SHA-256 `0eb65863ce408ba1…`)
- Source: seeded generator, 13 scenarios × 20 seeds
- Split by run (train / calibration / test never share a run): 12022 / 3876 / 3878 windows, of which 2577 / 902 / 897 contain attack traffic.
- Model alert threshold: calibrated P(attack) ≥ 0.9.

A window is an attack window if it contains at least one attack-labelled flow.
Window-level recall therefore penalises detectors that need several windows of
evidence (beaconing, exfiltration baselines); episode recall and delay show
whether, and how quickly, each attack episode was reported at all.

## Window-level and episode-level results (test split)

| Approach | Precision | Recall | F1 | FPR | PR-AUC | Episodes detected | Median delay (s) | Max delay (s) |
|---|---|---|---|---|---|---|---|---|
| rules | 1.000 | 0.563 | 0.720 | 0.000 | 0.664 | 56/56 | 0.000 | 550.000 |
| rules_statistical | 1.000 | 0.601 | 0.751 | 0.000 | 0.693 | 56/56 | 0.000 | 550.000 |
| random_forest | 0.985 | 0.867 | 0.922 | 0.004 | 0.980 | 56/56 | 0.000 | 35.000 |
| xgboost | 0.997 | 0.843 | 0.914 | 0.001 | 0.990 | 56/56 | 0.000 | 30.000 |
| isolation_forest | 0.000 | 0.000 | 0.000 | 0.000 | 0.585 | 0/56 | – | – |
| hybrid | 0.985 | 0.872 | 0.925 | 0.004 | 0.981 | 56/56 | 0.000 | 35.000 |

Approaches:

- **rules** — rule detectors only
- **rules_statistical** — default `rules` mode: rules + robust-z + online Isolation Forest
- **random_forest** — supervised, calibrated P(attack) ≥ threshold
- **xgboost** — supervised, calibrated P(attack) ≥ threshold
- **isolation_forest** — unsupervised (benign-only training), score calibrated on labels
- **hybrid** — rules OR random forest (what `hybrid` mode reports)

## Window recall by attack class

| Approach | BRUTE_FORCE | C2_BEACONING | DATA_EXFILTRATION | DGA_DETECTED | DNS_TUNNELLING | ENCRYPTED_SESSION_ANOMALY | HOST_SCAN | PORT_SCAN | SPAM_ACTIVITY | SYN_FLOOD | UDP_FLOOD |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | 0.929 | 0.306 | 0.387 | 0.812 | 1.000 | 1.000 | 1.000 | 0.875 | 0.859 | 1.000 | 1.000 |
| rules_statistical | 0.929 | 0.306 | 0.595 | 0.812 | 1.000 | 1.000 | 1.000 | 0.875 | 0.859 | 1.000 | 1.000 |
| random_forest | 1.000 | 0.691 | 1.000 | 1.000 | 1.000 | 0.906 | 1.000 | 1.000 | 0.993 | 1.000 | 1.000 |
| xgboost | 1.000 | 0.621 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| isolation_forest | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| hybrid | 1.000 | 0.691 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |

## Calibration (test split)

Brier score and expected calibration error (10 bins) of the attack probability.
Raw Isolation Forest scores are not probabilities, so only the calibrated values are shown.

| Model | Brier before | ECE before | Brier after | ECE after |
|---|---|---|---|---|
| random_forest | 0.024 | 0.033 | 0.021 | 0.005 |
| xgboost | 0.016 | 0.017 | 0.015 | 0.005 |
| isolation_forest | – | – | 0.121 | 0.017 |

## Feature-group ablation (random forest)

| Variant | Precision | Recall | F1 | FPR | PR-AUC |
|---|---|---|---|---|---|
| all_features | 0.985 | 0.867 | 0.922 | 0.004 | 0.980 |
| without_volume | 0.997 | 0.727 | 0.841 | 0.001 | 0.958 |
| without_scan | 0.996 | 0.785 | 0.878 | 0.001 | 0.984 |
| without_beaconing | 0.989 | 0.770 | 0.866 | 0.003 | 0.974 |
| without_exfiltration | 0.997 | 0.775 | 0.872 | 0.001 | 0.981 |
| without_dns | 0.997 | 0.768 | 0.868 | 0.001 | 0.980 |
| without_tls | 0.996 | 0.776 | 0.872 | 0.001 | 0.976 |

## Leave-one-attack-out (random forest)

Trained and calibrated without one attack class; share of that class's test windows
still scored as attacks. This measures generalisation to attack types the model
has not seen, which is what matters for novel threats.

| Held-out class | Test windows | Flagged as attack | Benign FPR |
|---|---|---|---|
| BRUTE_FORCE | 85 | 0.000 | 0.002 |
| C2_BEACONING | 372 | 0.000 | 0.000 |
| DATA_EXFILTRATION | 163 | 0.000 | 0.002 |
| DGA_DETECTED | 16 | 0.000 | 0.006 |
| DNS_TUNNELLING | 16 | 0.000 | 0.002 |
| ENCRYPTED_SESSION_ANOMALY | 32 | 0.000 | 0.001 |
| HOST_SCAN | 12 | 1.000 | 0.006 |
| PORT_SCAN | 32 | 1.000 | 0.001 |
| SPAM_ACTIVITY | 149 | 0.993 | 0.001 |
| SYN_FLOOD | 8 | 1.000 | 0.001 |
| UDP_FLOOD | 12 | 0.000 | 0.002 |

## Random forest class confusion (attack windows of the test split)

- BRUTE_FORCE → BRUTE_FORCE: 85
- C2_BEACONING → C2_BEACONING: 287, BENIGN: 85
- DATA_EXFILTRATION → DATA_EXFILTRATION: 163
- DGA_DETECTED → DGA_DETECTED: 16
- DNS_TUNNELLING → DNS_TUNNELLING: 16
- ENCRYPTED_SESSION_ANOMALY → ENCRYPTED_SESSION_ANOMALY: 31, BENIGN: 1
- HOST_SCAN → HOST_SCAN: 12
- PORT_SCAN → PORT_SCAN: 32
- SPAM_ACTIVITY → SPAM_ACTIVITY: 148, BENIGN: 1
- SYN_FLOOD → SYN_FLOOD: 8
- UDP_FLOOD → UDP_FLOOD: 12

## Most important features (random forest, impurity based)

- `connection_rate` — 0.0405
- `total_flows` — 0.0389
- `peak_flows_per_second` — 0.0369
- `flows_per_second` — 0.0361
- `dest_ip_entropy` — 0.0284
- `burst_connections` — 0.0275
- `total_outbound_bytes` — 0.0271
- `max_query_length` — 0.0267
- `syn_count` — 0.0265
- `syn_target_attempts` — 0.0258
- `total_packets` — 0.0251
- `max_pair_upload` — 0.0237
- `source_ip_entropy` — 0.0223
- `tls_outdated_count` — 0.0215
- `packets_per_second` — 0.0214

## Limitations

- The data is produced by UniShield's own seeded generator. Train and test come from the same generator, so supervised scores are optimistic; the leave-one-attack-out table is a better guide to behaviour on unfamiliar attacks.
- On real traffic the synthetic-trained models score about chance (ROC-AUC 0.53 on CTU-13, 0.56 on CIC-IDS2017; `reports/public_dataset_evaluation.md`).
- Probabilities are calibrated on the calibration split of the same distribution and may be miscalibrated on other networks.
