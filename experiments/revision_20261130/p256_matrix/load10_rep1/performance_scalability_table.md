# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 10 | 21613.3 | 0.0003 | 0.0038 | 0.0000 | 0.0047 | 0.0095 | 0.0095 | 0.0283 |
| PoIA with WebAuthn | 10 | 3044.8 | 0.0030 | 0.0727 | 0.3214 | 0.4485 | 0.9219 | 5500.9219 | 5503.2029 |
| PoIA with ZT-Authenticator | 10 | 3529.4 | 0.0025 | 0.0673 | 0.3201 | 0.4310 | 0.8876 | 3400.8876 | 3403.3806 |
