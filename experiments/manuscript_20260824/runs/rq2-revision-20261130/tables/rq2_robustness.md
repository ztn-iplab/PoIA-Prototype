# RQ2 Robustness

## Paired Attack Outcomes

| Scenario | Attempts | Baseline successes | PoIA successes | PoIA ASR |
|---|---:|---:|---:|---:|
| Confused-deputy workflow | 200 | 200 | 0 | 0.000% |
| Multi-step operation abuse | 200 | 200 | 0 | 0.000% |
| Relay with semantic change | 200 | 200 | 0 | 0.000% |
| Replay attempt | 200 | 200 | 0 | 0.000% |
| Request tampering | 200 | 200 | 0 | 0.000% |
| Session hijacking / misuse | 200 | 200 | 0 | 0.000% |
| Token or proof reuse | 200 | 200 | 0 | 0.000% |

## Robustness Classes

| Attack class | Attempts | Accepted | ASR | Dominant reason | Median latency (ms) |
|---|---:|---:|---:|---|---:|
| Concurrent nonce race | 200 | 0 | 0.000% | proof_consumed | 4.597119 |
| Concurrent proof permutation | 200 | 0 | 0.000% | scope_mismatch | 0.238440 |
| Context substitution | 800 | 0 | 0.000% | rp_mismatch | 0.197521 |
| Cross-session / endpoint reuse | 400 | 0 | 0.000% | context_mismatch | 0.203850 |
| Immediate and delayed replay | 600 | 0 | 0.000% | proof_consumed | 0.350100 |
| Post-proof workflow mutation | 200 | 0 | 0.000% | scope_mismatch | 0.238087 |
