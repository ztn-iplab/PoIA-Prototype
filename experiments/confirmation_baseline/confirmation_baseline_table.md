## Part 1: request corpus (accepted attacks out of trials)

| Attack | Kind | Field changed | Dynamic linking | PoIA | Baseline reason | PoIA reason |
| --- | --- | --- | --- | --- | --- | --- |
| replay | lifecycle |  | 0/200 | 0/200 | confirmation_consumed | proof_consumed |
| relay_scope_change | substitution (by construction) | amount | 0/200 | 0/200 | confirmed_field_mismatch | scope_mismatch |
| missing_proof | lifecycle |  | 0/200 | 0/200 | confirmation_missing | proof_missing |
| tamper_scope | substitution (by construction) | amount | 0/200 | 0/200 | confirmed_field_mismatch | scope_mismatch |
| cross_action_reuse | substitution (by construction) | action | 0/200 | 0/200 | confirmed_field_mismatch | action_mismatch |
| delegation_change | substitution (by construction) | on_behalf_of | 200/200 | 0/200 |  | delegation_mismatch |
| post_proof_mutation | substitution (by construction) | amount | 0/200 | 0/200 | confirmed_field_mismatch | scope_mismatch |
| immediate_replay | lifecycle |  | 0/200 | 0/200 | confirmation_consumed | proof_consumed |
| delayed_replay | lifecycle |  | 0/200 | 0/200 | confirmation_consumed | proof_consumed |
| expired_replay | lifecycle |  | 0/200 | 0/200 | confirmation_consumed | proof_consumed |
| other_session | substitution (by construction) | session | 200/200 | 0/200 |  | context_mismatch |
| other_endpoint | substitution (by construction) | endpoint | 200/200 | 0/200 |  | context_mismatch |
| other_rp | substitution (by construction) | relying party (origin) | 0/200 | 0/200 | confirmed_field_mismatch | rp_mismatch |
| other_tenant | substitution (by construction) | tenant | 200/200 | 0/200 |  | scope_mismatch |
| other_device | substitution (by construction) | requesting device | 200/200 | 0/200 |  | context_mismatch |
| other_workflow | substitution (by construction) | workflow | 200/200 | 0/200 |  | workflow_mismatch |
| swap_intents | lifecycle |  | 0/200 | 0/200 | confirmed_field_mismatch | scope_mismatch |
| consume_twice | lifecycle |  | 0/200 | 0/200 | confirmation_consumed | proof_consumed |

## Part 2: lifecycle on the transfer path

| Case | Arm | Trials | Outcome | Reason | Attacker account shown for approval |
| --- | --- | --- | --- | --- | --- |
| honest | dynamic_linking | 100 | paid approved account 100 |  | 0 |
| honest | dynamic_linking_with_payee_recheck | 100 | paid approved account 100 |  | 0 |
| honest | poia | 100 | paid approved account 100 |  | 0 |
| benign_update | dynamic_linking | 100 | paid approved account 100 |  | 0 |
| benign_update | dynamic_linking_with_payee_recheck | 100 | paid approved account 100 |  | 0 |
| benign_update | poia | 100 | paid approved account 100 |  | 0 |
| rewrite_after | dynamic_linking | 100 | paid attacker 100 |  | 0 |
| rewrite_after | dynamic_linking_with_payee_recheck | 100 | refused execution 100 | payee_changed_since_display 100 | 0 |
| rewrite_after | poia | 100 | refused execution 100 | referent_state_mismatch 100 | 0 |
| rewrite_after_bumped | dynamic_linking | 100 | paid attacker 100 |  | 0 |
| rewrite_after_bumped | dynamic_linking_with_payee_recheck | 100 | refused execution 100 | payee_changed_since_display 100 | 0 |
| rewrite_after_bumped | poia | 100 | refused execution 100 | referent_version_mismatch 100 | 0 |
| signed_edit_after | dynamic_linking | 100 | paid an account not approved 100 |  | 0 |
| signed_edit_after | dynamic_linking_with_payee_recheck | 100 | refused execution 100 | payee_changed_since_display 100 | 0 |
| signed_edit_after | poia | 100 | refused execution 100 | referent_version_mismatch 100 | 0 |
| rewrite_before | dynamic_linking | 100 | paid attacker 100 |  | 100 |
| rewrite_before | dynamic_linking_with_payee_recheck | 100 | paid attacker 100 |  | 100 |
| rewrite_before | poia | 100 | refused before display 100 | commitment_root_disagreement 100 | 0 |
