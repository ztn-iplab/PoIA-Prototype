# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 200 | 31634.9 | 0.0003 | 0.0030 | 0.0000 | 0.0036 | 0.0075 | 0.0075 | 0.0226 |
| PoIA with WebAuthn | 200 | 3304.2 | 0.0028 | 0.0712 | 0.4073 | 0.5493 | 1.1721 | 5501.1721 | 5523.6277 |
| PoIA with ZT-Authenticator | 200 | 3379.8 | 0.0028 | 0.0709 | 0.3788 | 0.5173 | 1.0871 | 3401.0871 | 3425.3334 |
