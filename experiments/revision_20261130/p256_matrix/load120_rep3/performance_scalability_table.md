# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 120 | 26356.7 | 0.0003 | 0.0031 | 0.0000 | 0.0037 | 0.0077 | 0.0077 | 0.0260 |
| PoIA with WebAuthn | 120 | 3375.4 | 0.0027 | 0.0691 | 0.3694 | 0.5028 | 1.0648 | 5501.0648 | 5536.2650 |
| PoIA with ZT-Authenticator | 120 | 3368.5 | 0.0027 | 0.0704 | 0.3654 | 0.5034 | 1.0748 | 3401.0748 | 3437.6768 |
