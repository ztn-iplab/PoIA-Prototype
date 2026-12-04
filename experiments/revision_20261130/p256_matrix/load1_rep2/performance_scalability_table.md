# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 1 | 16854.4 | 0.0007 | 0.0061 | 0.0000 | 0.0059 | 0.0143 | 0.0143 | 0.0207 |
| PoIA with WebAuthn | 1 | 3547.7 | 0.0016 | 0.0537 | 0.0476 | 0.1224 | 0.2314 | 5500.2314 | 5500.3424 |
| PoIA with ZT-Authenticator | 1 | 3661.2 | 0.0016 | 0.0545 | 0.0430 | 0.1235 | 0.2260 | 3400.2260 | 3400.3013 |
