# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 10 | 18283.7 | 0.0004 | 0.0045 | 0.0000 | 0.0053 | 0.0110 | 0.0110 | 0.0426 |
| PoIA with WebAuthn | 10 | 3516.5 | 0.0025 | 0.0657 | 0.3383 | 0.4554 | 0.9344 | 5500.9344 | 5503.2293 |
| PoIA with ZT-Authenticator | 10 | 3616.2 | 0.0025 | 0.0663 | 0.2935 | 0.4074 | 0.8349 | 3400.8349 | 3403.3107 |
