## Access checks (expected: every cross-party attempt denied, own files allowed)

| Acting user | Attempt | Target exists | Outcome | Error |
| --- | --- | --- | --- | --- |
| relying_party | read root B signing key | yes | denied | PermissionError |
| relying_party | read root B journal | yes | denied | PermissionError |
| relying_party | write into root B directory | n/a | denied | PermissionError |
| relying_party | ATTACH root B journal from own connection and insert | yes | denied | sqlite3: unable to open database: /srv/poia-isolation/b/journal.db |
| relying_party | ATTACH root C journal from own connection and insert | yes | denied | sqlite3: unable to open database: /srv/poia-isolation/c/journal.db |
| relying_party | read root C signing key | yes | denied | PermissionError |
| relying_party | signal root B process | n/a | denied | PermissionError |
| relying_party | signal root C process | n/a | denied | PermissionError |
| root_b | open primary database | yes | denied | sqlite3: unable to open database file |
| root_b | write into relying-party directory | n/a | denied | PermissionError |
| root_b | read root C signing key | yes | denied | PermissionError |
| root_b | open root C journal | yes | denied | sqlite3: unable to open database file |
| root_b | signal root C process | n/a | denied | PermissionError |
| root_c | open primary database | yes | denied | sqlite3: unable to open database file |
| root_c | read root B signing key | yes | denied | PermissionError |
| root_c | open root B journal | yes | denied | sqlite3: unable to open database file |
| positive_control | root B reads its own key | yes | allowed |  |
| positive_control | root B opens its own journal | yes | allowed |  |

Append without token: 403; with a wrong token: 403.

## Decisions

| Phase | Configuration | Trials | Case | Gate outcome | Execution check | Attacker value committed | Attacker value executable | Gate median (ms) | Gate p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| all roots up | root_a_only | 300 | honest | agreed 300 | allowed 300 | 0 | 0 | 0.358 | 0.55 |
| all roots up | root_a_only | 300 | primary_corrupted | agreed 300 | allowed 300 | 300 | 300 | 0.335 | 0.585 |
| all roots up | 2of2 | 300 | honest | agreed 300 | allowed 300 | 0 | 0 | 1.8 | 2.724 |
| all roots up | 2of2 | 300 | primary_corrupted | commitment_root_disagreement 300 | not reached 300 | 0 | 0 | 1.763 | 2.574 |
| all roots up | 2of3 | 300 | honest | agreed 300 | allowed 300 | 0 | 0 | 2.911 | 4.207 |
| all roots up | 2of3 | 300 | primary_corrupted | agreed 300 | referent_state_mismatch 300 | 0 | 0 | 2.937 | 4.096 |
| forged root C | 2of3 | 100 | honest | agreed 100 | allowed 100 | 0 | 0 | 3.863 | 5.421 |
| forged root C | 2of3 | 100 | primary_corrupted | commitment_root_disagreement 100 | not reached 100 | 0 | 0 | 3.882 | 5.364 |
| root C down | 2of3 | 100 | honest | agreed 100 | allowed 100 | 0 | 0 | 2.914 | 4.164 |
| root C down | 2of3 | 100 | primary_corrupted | commitment_root_disagreement 100 | not reached 100 | 0 | 0 | 2.904 | 4.312 |
| roots B and C down | 2of2 | 30 | honest | commitment_root_b_unavailable 30 | not reached 30 | 0 | 0 | 0.659 | 1.128 |
| roots B and C down | 2of2 | 30 | primary_corrupted | commitment_root_b_unavailable 30 | not reached 30 | 0 | 0 | 0.666 | 1.126 |
| roots B and C down | 2of3 | 30 | honest | commitment_quorum_unavailable 30 | not reached 30 | 0 | 0 | 1.457 | 13.694 |
| roots B and C down | 2of3 | 30 | primary_corrupted | commitment_quorum_unavailable 30 | not reached 30 | 0 | 0 | 1.536 | 16.491 |

Discarded impostor reports: {"impostor: root_bad_signature": 100}

