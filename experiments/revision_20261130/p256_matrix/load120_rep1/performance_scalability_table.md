# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 120 | 30319.5 | 0.0003 | 0.0031 | 0.0000 | 0.0037 | 0.0077 | 0.0077 | 0.0247 |
| PoIA with WebAuthn | 120 | 3152.2 | 0.0027 | 0.0723 | 0.7112 | 1.2181 | 8.2856 | 5508.2856 | 5605.4371 |
| PoIA with ZT-Authenticator | 120 | 3291.9 | 0.0026 | 0.0713 | 0.4310 | 0.6126 | 1.9113 | 3401.9113 | 3489.0270 |
