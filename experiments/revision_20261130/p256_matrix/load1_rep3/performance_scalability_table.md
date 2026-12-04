# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 1 | 17832.8 | 0.0007 | 0.0059 | 0.0000 | 0.0061 | 0.0141 | 0.0141 | 0.0201 |
| PoIA with WebAuthn | 1 | 3544.7 | 0.0016 | 0.0534 | 0.0475 | 0.1220 | 0.2305 | 5500.2305 | 5500.3435 |
| PoIA with ZT-Authenticator | 1 | 3539.5 | 0.0016 | 0.0547 | 0.0433 | 0.1245 | 0.2313 | 3400.2313 | 3400.3314 |
