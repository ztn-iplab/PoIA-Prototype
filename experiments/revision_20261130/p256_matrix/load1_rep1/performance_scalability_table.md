# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 1 | 20384.3 | 0.0003 | 0.0041 | 0.0000 | 0.0045 | 0.0095 | 0.0095 | 0.0184 |
| PoIA with WebAuthn | 1 | 3557.9 | 0.0017 | 0.0534 | 0.0471 | 0.1218 | 0.2297 | 5500.2297 | 5500.3521 |
| PoIA with ZT-Authenticator | 1 | 3787.8 | 0.0017 | 0.0542 | 0.0429 | 0.1233 | 0.2253 | 3400.2253 | 3400.2569 |
