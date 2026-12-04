# Canonicalization: property-based and differential tests

5000 generated inputs per property, seeded. Python Unicode 13.0.0; ICU Unicode 17.0.

| Property | Description | Examples | Checks | Failures |
|---|---|---:|---:|---:|
| D1 | Four JCS serializers agree (ours, rfc8785, Rundgren Python, Erdtman JS) | 5000 | 8013 | 0 |
| D2 | Our NFC+JCS equals ICU NFC + Erdtman JCS, across Unicode 13 and 17; the only allowed difference is a documented stricter rejection by ours | 5000 | 5000 | 0 |
| P1 | Idempotence: re-encoding parsed canonical bytes gives the same bytes | 5000 | 2745 | 0 |
| P2 | Equivalent encodings collapse: key order, NFD text, JSON whitespace/escapes | 5307 | 8013 | 0 |
| P3 | Different values stay different (one leaf changed, incl. confusables; null vs absent) | 5142 | 4682 | 0 |
| P4 | Duplicate keys in JSON text are rejected (also when equal only after NFC) | 5152 | 2684 | 0 |
| P5 | Money: one form per amount; malformed or over-precise spellings rejected | 5000 | 45058 | 0 |
