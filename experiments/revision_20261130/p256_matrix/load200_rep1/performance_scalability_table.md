# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 200 | 30106.0 | 0.0003 | 0.0030 | 0.0000 | 0.0037 | 0.0077 | 0.0077 | 0.0225 |
| PoIA with WebAuthn | 200 | 3349.4 | 0.0026 | 0.0680 | 0.3907 | 0.5077 | 1.1321 | 5501.1321 | 5530.5519 |
| PoIA with ZT-Authenticator | 200 | 3743.0 | 0.0025 | 0.0684 | 0.3676 | 0.4671 | 1.0042 | 3401.0042 | 3420.5208 |
