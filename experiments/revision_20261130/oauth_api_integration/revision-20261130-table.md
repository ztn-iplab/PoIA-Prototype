# OAuth/API Integration: `revision-20261130`

| Mode | Scenario | Accepted | State transitions | Correct | False accept | False reject | Median ms | P95 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| oauth_only | exact_request | 200/200 | 200 | 200/200 | 0 | 0 | 3.9806 | 5.1401 |
| oauth_only | cross_action_substitution | 200/200 | 200 | 200/200 | 0 | 0 | 3.8054 | 4.4749 |
| oauth_only | target_object_substitution | 200/200 | 200 | 200/200 | 0 | 0 | 3.8819 | 5.1281 |
| oauth_only | scope_parameter_substitution | 200/200 | 200 | 200/200 | 0 | 0 | 3.9248 | 5.8887 |
| oauth_plus_poia | exact_request | 200/200 | 200 | 200/200 | 0 | 0 | 5.1311 | 7.0299 |
| oauth_plus_poia | cross_action_substitution | 0/200 | 0 | 200/200 | 0 | 0 | 2.7023 | 3.8082 |
| oauth_plus_poia | target_object_substitution | 0/200 | 0 | 200/200 | 0 | 0 | 2.3673 | 3.0620 |
| oauth_plus_poia | scope_parameter_substitution | 0/200 | 0 | 200/200 | 0 | 0 | 2.3172 | 3.2681 |
