# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 120 | 30808.9 | 0.0003 | 0.0031 | 0.0000 | 0.0037 | 0.0077 | 0.0077 | 0.0255 |
| PoIA with WebAuthn | 120 | 3129.7 | 0.0028 | 0.0722 | 0.4343 | 0.6258 | 1.5559 | 5501.5559 | 5577.3988 |
| PoIA with ZT-Authenticator | 120 | 3691.6 | 0.0026 | 0.0679 | 0.3034 | 0.4200 | 0.8388 | 3400.8388 | 3408.6914 |
