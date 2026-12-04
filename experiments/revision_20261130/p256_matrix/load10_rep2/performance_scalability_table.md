# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 10 | 22401.5 | 0.0003 | 0.0034 | 0.0000 | 0.0038 | 0.0085 | 0.0085 | 0.0289 |
| PoIA with WebAuthn | 10 | 3290.9 | 0.0028 | 0.0693 | 0.3048 | 0.4326 | 0.8958 | 5500.8958 | 5503.1879 |
| PoIA with ZT-Authenticator | 10 | 3456.7 | 0.0028 | 0.0709 | 0.4263 | 0.5648 | 1.1369 | 3401.1369 | 3403.8955 |
