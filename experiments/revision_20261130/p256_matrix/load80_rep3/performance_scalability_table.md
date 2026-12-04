# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 80 | 39469.9 | 0.0003 | 0.0029 | 0.0000 | 0.0035 | 0.0074 | 0.0074 | 0.0132 |
| PoIA with WebAuthn | 80 | 3627.9 | 0.0024 | 0.0666 | 0.4099 | 0.5478 | 1.3341 | 5501.3341 | 5546.8173 |
| PoIA with ZT-Authenticator | 80 | 3315.6 | 0.0028 | 0.0718 | 0.3848 | 0.5402 | 1.2003 | 3401.2003 | 3451.5483 |
