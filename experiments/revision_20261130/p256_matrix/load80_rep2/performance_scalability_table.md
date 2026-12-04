# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 80 | 29353.7 | 0.0003 | 0.0032 | 0.0000 | 0.0037 | 0.0079 | 0.0079 | 0.0300 |
| PoIA with WebAuthn | 80 | 3450.7 | 0.0027 | 0.0698 | 0.3621 | 0.5025 | 1.0560 | 5501.0560 | 5531.7087 |
| PoIA with ZT-Authenticator | 80 | 3578.4 | 0.0025 | 0.0668 | 0.3571 | 0.4923 | 1.0710 | 3401.0710 | 3441.2620 |
