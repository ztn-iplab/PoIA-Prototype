## Lifecycle with genuine signatures (both gates on)

| Signing | Case | Trials | Intent created | Signed | Execute status | Reason | Paid |
| --- | --- | --- | --- | --- | --- | --- | --- |
| webauthn | benign_update | 50 | True | True | 200 |  | approved |
| webauthn | honest | 50 | True | True | 200 |  | approved |
| webauthn | other_transfer_same_payee | 50 | True | True | 200 |  | approved |
| webauthn | rewrite_after_approval | 50 | True | True | 409 | referent_state_mismatch | None |
| webauthn | rewrite_before_request | 50 | False | False | None | refused at creation: commitment_root_disagreement | None |
| zt | benign_update | 50 | True | True | 200 |  | approved |
| zt | honest | 50 | True | True | 200 |  | approved |
| zt | other_transfer_same_payee | 50 | True | True | 200 |  | approved |
| zt | rewrite_after_approval | 50 | True | True | 409 | referent_state_mismatch | None |
| zt | rewrite_before_request | 50 | False | False | None | refused at creation: commitment_root_disagreement | None |

## Concurrent edit and transfer (ZT signatures)

| Outcome | Trials |
| --- | --- |
| edit first: transfer refused | 106 |
| transfer first: paid the committed account, then the edit applied | 94 |

## Server time on the authorization path (ms, automated approval, no human time)

| Path | n | Path total median | p95 | p99 | Parts, exclusive (median) |
| --- | --- | --- | --- | --- | --- |
| none (PoIA disabled) | 300 | 6.071 | 8.431 | 9.803 | commit 3.609, execute 1.162, other 1.295 |
| webauthn | 300 | 30.677 | 40.012 | 58.36 | commit 8.985, execute 0.374, nonce 0.244, other 16.945, referent 0.098, roots 2.709, signature 0.805 |
| zt | 300 | 39.351 | 65.326 | 89.262 | commit 10.553, execute 0.333, nonce 0.217, other 25.368, referent 0.09, roots 2.359, signature 0.38 |

Per request (median total ms):

- none (PoIA disabled): transfer request 6.071
- webauthn: transfer request 8.141; approval page 2.39; assertion begin 4.056; assertion complete 10.251; execute 5.268
- zt: transfer request 7.24; device poll 19.594; device approve 7.916; execute 4.704
