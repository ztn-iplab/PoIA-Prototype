| Theory | Lemma | Kind | Result | Steps | Time (s) | Heuristic | Induction | Reuse |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Core (earlier work) | protocol_executable | exists-trace | verified | 9 | 1.23 | default |  |  |
| Core (earlier work) | no_execution_without_matching_intent | all-traces | verified | 7 | 0.73 | default |  |  |
| Core (earlier work) | nonce_freshness | all-traces | verified | 3 | 0.7 | default |  |  |
| Core (earlier work) | replay_resistance | all-traces | verified | 10 | 0.66 | default |  |  |
| Core (earlier work) | intent_non_transferability | all-traces | verified | 14 | 0.7 | default |  |  |
| Core (earlier work) | context_confinement | all-traces | verified | 5 | 0.85 | default |  |  |
| Core (earlier work) | session_compromise_does_not_imply_execution | all-traces | verified | 8 | 0.76 | default |  |  |
| Core (earlier work) | action_substitution_impossibility | all-traces | verified | 5 | 0.68 | default |  |  |
| Referent-State Integrity | legacy_executable | exists-trace | verified | 13 | 2.28 | default |  |  |
| Referent-State Integrity | rsi_executable | exists-trace | verified | 16 | 1.84 | default |  |  |
| Referent-State Integrity | legacy_vulnerable_to_referent_substitution | exists-trace | verified | 15 | 1.51 | default |  |  |
| Referent-State Integrity | rsi_accept_uses_committed_version | all-traces | verified | 12 | 1.05 | default |  | yes |
| Referent-State Integrity | superseded_version_never_read | all-traces | verified | 74 | 1.88 | default | yes | yes |
| Referent-State Integrity | rsi_prevents_referent_substitution | all-traces | verified | 2 | 0.79 | default |  |  |
| k-of-n Confinement | k1_executable | exists-trace | verified | 4 | 0.28 | default |  |  |
| k-of-n Confinement | k2_executable | exists-trace | verified | 6 | 0.3 | default |  |  |
| k-of-n Confinement | k1_vulnerable_to_single_root_compromise | exists-trace | verified | 7 | 0.31 | default |  |  |
| k-of-n Confinement | k2_resists_single_root_compromise | all-traces | verified | 9 | 0.29 | default |  |  |
| k-of-n Confinement | k2_never_signs_substituted_value | all-traces | verified | 7 | 0.28 | default |  |  |
| Full-lifecycle composition | pipeline_executable | exists-trace | verified | 16 | 5.79 | default |  |  |
| Full-lifecycle composition | full_lifecycle_non_reconstitution | all-traces | verified | 17 | 0.45 | default |  |  |
| Full-lifecycle composition | weak_pipeline_vulnerable_to_single_compromise | exists-trace | verified | 8 | 0.56 | default |  |  |
| Composition, two actions | pipeline_executable | exists-trace | verified | 16 | 49.71 | default |  |  |
| Composition, two actions | full_lifecycle_non_reconstitution | all-traces | verified | 18 | 0.5 | default |  |  |
| Composition, two actions | combined_adversary_reachable | exists-trace | verified | 16 | 105.3 | default |  |  |
| Composition, two actions, agreement removed | pipeline_executable | exists-trace | verified | 16 | 7.01 | default |  |  |
| Composition, two actions, agreement removed | full_lifecycle_non_reconstitution | all-traces | falsified | 16 | 2.4 | default |  |  |
| Composition, two actions, agreement removed | noagree_attack_shape | exists-trace | verified | 16 | 1.88 | default |  |  |
| Composition, one action, re-check removed | pipeline_executable | exists-trace | verified | 16 | 5.05 | default |  |  |
| Composition, one action, re-check removed | full_lifecycle_non_reconstitution | all-traces | falsified | 16 | 5.48 | default |  |  |
| Composition, one action, re-check removed | norsi_attack_shape | exists-trace | verified | 32 | 102.1 | default |  |  |
| Composition, three actions | pipeline_executable | exists-trace | verified | 16 | 80.77 | default |  |  |
| Composition, three actions | full_lifecycle_non_reconstitution | all-traces | falsified | 16 | 8.84 | default |  |  |
| Composition, two actions, fresh mutation, agreement removed | pipeline_executable | exists-trace | verified | 16 | 6.96 | default |  |  |
| Composition, two actions, fresh mutation, agreement removed | full_lifecycle_non_reconstitution | all-traces | verified | 15 | 0.45 | default |  |  |
| Atomic referent binding | executable | exists-trace | verified | 10 | 5.66 | default |  |  |
| Atomic referent binding | single_execution | all-traces | verified | 23 | 0.83 | default | yes |  |
| Atomic referent binding | resource_origin | all-traces | verified | 30 | 0.97 | oracle (goal ranking) | yes | yes |
| Atomic referent binding | version_origin | all-traces | verified | 30 | 0.98 | oracle (goal ranking) | yes | yes |
| Atomic referent binding | key_secrecy | all-traces | verified | 5 | 0.81 | oracle (goal ranking) | yes | yes |
| Atomic referent binding | approval_origin | all-traces | verified | 5 | 0.81 | oracle (goal ranking) |  | yes |
| Atomic referent binding | signature_origin | all-traces | verified | 12 | 0.92 | oracle (goal ranking) | yes | yes |
| Atomic referent binding | causal_authorization | all-traces | verified | 6 | 0.91 | oracle (goal ranking) | yes |  |
| Atomic referent binding | retired_version_not_read | all-traces | verified | 31 | 0.97 | oracle (goal ranking) | yes | yes |
| Atomic referent binding | no_execution_after_version_change | all-traces | verified | 3 | 0.62 | oracle (goal ranking) | yes |  |
| Atomic binding, signature check removed | causal_authorization | all-traces | falsified | 78 | 2.74 | default |  |  |
| Atomic binding, live-version guard removed | no_execution_after_version_change | all-traces | falsified | 113 | 2.87 | default |  |  |
