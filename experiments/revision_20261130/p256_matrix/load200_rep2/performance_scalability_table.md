# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 200 | 29472.8 | 0.0003 | 0.0033 | 0.0000 | 0.0039 | 0.0084 | 0.0084 | 0.0238 |
| PoIA with WebAuthn | 200 | 3257.2 | 0.0025 | 0.0686 | 0.7354 | 1.1230 | 8.4192 | 5508.4192 | 5589.0835 |
| PoIA with ZT-Authenticator | 200 | 3544.9 | 0.0026 | 0.0694 | 0.3728 | 0.4868 | 1.0247 | 3401.0247 | 3420.3123 |
