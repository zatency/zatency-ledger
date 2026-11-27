# Zatency Ledger

**Cryptographic SHA-256 Hash-Chained WORM Audit & AI Compliance Vault.**

Captures immutable decision traces, policy verdicts, and PII redaction receipts across `Zatency Shield`, `Zatency Flow`, and `Zatency Graph`—providing cryptographic tamper detection and instant compliance exports for **SOC 2, HIPAA, GDPR, RBI, and EU AI Act** audits.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Zatency](https://img.shields.io/badge/Engineered%20by-Zatency-0f172a.svg)](https://zatency.com)

---

## Architecture Overview

```text
                       ┌──────────────────────────────────────┐
                       │  Shield / Flow / Graph / Edge        │
                       │  POST /v1/events  (Decision Trace)   │
                       └──────────────────┬───────────────────┘
                                          │
                                          ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                       Zatency Ledger Cryptographic Engine                       │
│                                                                                 │
│  1. Tenant Chain Partitioner   ──► Isolates append-only sequence per tenant_id  │
│  2. SHA-256 Hash Linker        ──► Binds record_hash to prev_hash + payload     │
│  3. WORM Persistence Sink      ──► Appends immutable JSONL records to disk      │
│  4. Compliance Verifier/Export ──► Audits chain integrity & exports by framework│
└─────────────────────────────────────────────────────────────────────────────────┘
```

## Quickstart (30 Seconds)

```bash
git clone https://github.com/zatency/zatency-ledger.git
cd zatency-ledger
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
python -m pytest -v
uvicorn src.main:app --host 0.0.0.0 --port 8085
```

## Open-Core vs. Enterprise Edition

| Capability | Community Edition (Apache 2.0) | Zatency Ledger Enterprise |
| :--- | :---: | :---: |
| Tenant-partitioned SHA-256 hash-chained WORM audit log | ✅ | ✅ |
| Real-time cryptographic chain verification (`GET /v1/verify`) | ✅ | ✅ |
| Framework-filtered JSON compliance exports (`SOC2`, `EU_AI_ACT`) | ✅ | ✅ |
| S3 Object Lock / Azure Immutable Blob WORM storage sink | Roadmap | ✅ |
| Hardware KMS / HSM detached Ed25519 digital signatures | — | ✅ |
| Automated SIEM / Splunk / Microsoft Sentinel streaming | — | ✅ |

👉 **[Schedule an Architecture Session at zatency.com](https://zatency.com/contact)**

## License
Licensed under the [Apache License 2.0](LICENSE).
