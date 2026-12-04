# PoIA Performance and Scalability

Server-side throughput excludes modeled human approval delay. End-to-end latency includes the modeled delay.

| Configuration | Users | Throughput (ops/s) | Intent Construct Median (ms) | Canonicalize Median (ms) | Sign Median (ms) | Verify Median (ms) | Server Median (ms) | End-to-End Median (ms) | End-to-End P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline session authorization | 80 | 30707.2 | 0.0003 | 0.0030 | 0.0000 | 0.0036 | 0.0075 | 0.0075 | 0.0240 |
| PoIA with WebAuthn | 80 | 3440.0 | 0.0027 | 0.0691 | 0.4485 | 0.6269 | 1.8879 | 5501.8879 | 5551.4013 |
| PoIA with ZT-Authenticator | 80 | 3509.3 | 0.0027 | 0.0683 | 0.3129 | 0.4404 | 0.8836 | 3400.8836 | 3415.5770 |
