# Dynamic-Multi-Client-Functional-Encryption-for-Privacy-Preserving-IoT-Analytics

# LU-DMCFE: Dynamic Multi-Client Functional Encryption for Privacy-Preserving IoT Analytics

Course project for Cryptography (BITS F463), BITS Pilani, Dubai Campus.
Submitted to Dr. Raja Muthalagu.

**Team:** Dolphin Bulani (2024A7PS0219U), Anushri Anand (2024A7PS0336U), Siya Attarde (2024A7PS0324U)

## Overview

LU-DMCFE (Localized-Update Dynamic Multi-Client Functional Encryption) is a cluster-based
multi-client inner-product functional encryption scheme for IoT analytics. Devices encrypt their
own readings, and an analyst learns only an authorized weighted sum. Zero-sum masks are shared
only inside a small cluster (about 32 devices) and refreshed every epoch with a key ratchet, so a
join, leave, revocation or migration affects one cluster and not the whole population.

This repository contains a reference prototype of the design and a churn benchmark.
The full report is in `docs/report.pdf`.

## What the prototype demonstrates

- DMCFE-IP encryption, key shares, combination and decryption over BLS12-381 (real pairing math)
- Pairwise seeds from X25519 triple-DH, PRF-derived zero-sum masks, per-cluster epochs and hash ratchet
- Join, leave/revoke and migrate, with operation counters
- Two-tier aggregation: edges add pairwise masks mod 2^64, so the cloud sees only the grand total
- A revoked device's forged ciphertext is rejected
- A churn benchmark of membership-change cost against roster size

## Setup and run

Requires Python 3.9 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 lu_dmcfe_sim.py
```

The script prints a correctness demo (steady state, join, revoke, ratchet, migrate), then runs
the churn benchmark and writes `results/churn_benchmark.png` and `results/churn_results.json`.
It takes under a minute. Every correctness check must print PASS.

## Real versus simplified

| Component | Status |
|---|---|
| BLS12-381 pairing arithmetic, DMCFE-IP Enc / KeyShare / Combine / Dec | Real (py_ecc) |
| X25519 triple-DH, HMAC-based PRF masks, epochs, ratchet | Real |
| Tier-2 masking mod 2^64, baby-step giant-step recovery | Real |
| Hash to group | Simplified: hash to scalar times generator (insecure). RFC 9380 in a production version |
| Discrete-log range | Reduced to about 2^17 (design target is 2^31) |
| KMA signatures, certificates, function tokens, link encryption | Not implemented |
| Constrained-hardware timing (Cortex-M4 class) | Not measured |

This is a proof of design, not a secure or production implementation.

## Results

Operation counts are exact. Wall times are from one run in pure Python and show scaling shape only.

| Roster size | Join: devices touched | Join: X25519 ops | Join: ms | Leave: X25519 ops | Leave: ms |
|---|---|---|---|---|---|
| 8 | 9 | 48 | 2.5 | 0 | 0.1 |
| 16 | 17 | 96 | 5.0 | 0 | 0.4 |
| 32 | 33 | 192 | 10.2 | 0 | 1.5 |
| 64 | 65 | 384 | 24.6 | 0 | 5.8 |
| 128 | 129 | 768 | 63.2 | 0 | 26.8 |
| 256 | 257 | 1536 | 180.1 | 0 | 104.6 |

![Churn benchmark](results/churn_benchmark.png)

Update cost depends on the cluster size m, not on the total number of devices n, and a leave
needs no public-key operations. For clusters of equal size, LU-DMCFE does not touch fewer
devices than a cluster-wide identity rotation such as TSA-IPFE. Its claimed advantages are no
public-key work on leave, revocation at the next roster publication, constant key state and no
central authority on the update path.

## Limitations

- An edge learns its own cluster's partial sum for every authorized function
- A cluster slot needs a ciphertext from every roster member
- The security argument is informal and needs a full hybrid proof
- No baselines (flat DMCFE, TSA-IPFE, puncturable IPFE) are implemented yet
- No timing on constrained hardware yet

## Repository contents

- `lu_dmcfe_sim.py`: prototype and benchmark
- `results/`: benchmark graph and raw results
- `docs/report.pdf`: Phase 1 and 2 report

## References

Key works: Chotard et al., Decentralized Multi-Client Functional Encryption for Inner Product (ASIACRYPT 2018);
Yang and Peng, TSA-IPFE (IEEE IoT Journal, 2025); Bonawitz et al., Practical Secure Aggregation (CCS 2017).
Full list in the report.

