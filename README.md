# zatency-ledger — Cryptographic SHA-256 Hash-Chained WORM AI Compliance Vault

**Tenant-Partitioned Immutable Audit Ledger, Cryptographic SHA-256 Hash-Chaining, Real-Time Tamper Detection, and Regulatory Evidence Exports for SOC 2 Type II, HIPAA, GDPR, DPDP, PCI-DSS, RBI, and EU AI Act (Article 12) Audits.**

[![Zatency Platform](https://img.shields.io/badge/Zatency-Platform_v4.2-0F172A?style=flat-square&logo=googlechrome&logoColor=white)](https://zatency.com)
[![Port](https://img.shields.io/badge/Default_Port-8085-2563EB?style=flat-square&logo=fastapi&logoColor=white)](#api-reference)
[![License](https://img.shields.io/badge/License-Apache_2.0-22C55E?style=flat-square&logo=apache&logoColor=white)](https://www.apache.org/licenses/LICENSE-2.0)
[![Integrity](https://img.shields.io/badge/Integrity-SHA256_WORM_Chain-7C3AED?style=flat-square&logo=letsencrypt&logoColor=white)](#execution-lifecycle--architecture)
[![Python](https://img.shields.io/badge/Python-3.11_plus-3776AB?style=flat-square&logo=python&logoColor=white)](#quickstart)

---

## Sections
- [Overview](#overview)
- [Execution Lifecycle & Architecture](#execution-lifecycle--architecture)
- [Core Capabilities](#core-capabilities)
- [Cryptographic Integrity & Compliance Benchmarks](#cryptographic-integrity--compliance-benchmarks)
- [Quickstart](#quickstart)
- [API Reference](#api-reference)
- [Configuration](#configuration)
- [Security & Observability](#security--observability)
- [Open-Core vs. Enterprise Edition](#open-core-vs-enterprise-edition)
- [Ecosystem Integration](#ecosystem-integration)

---

## Overview

**`zatency-ledger`** is the immutable governance, cryptographic audit, and regulatory compliance vault of the **[Zatency Platform](https://github.com/zatency)**. Mutable application logs fail enterprise InfoSec and regulatory audits because model decisions, PII redaction events, and human approvals can be silently altered or deleted after an incident.

Engineered for **single-tenant private VPCs (AWS, Microsoft Azure, Google Cloud)** and **physically air-gapped environments**, `zatency-ledger` seals every decision trace from **[`zatency-shield`](https://github.com/zatency/zatency-shield)** (`:8080`), **[`zatency-flow`](https://github.com/zatency/zatency-flow)** (`:8082`), **[`zatency-graph`](https://github.com/zatency/zatency-graph)** (`:8081`), and **[`zatency-edge`](https://github.com/zatency/zatency-edge)** (`:8787`) into a tenant-partitioned, append-only Write-Once-Read-Many (WORM) SHA-256 hash chain with deterministic tamper detection and framework-specific evidence exports.

---

## Execution Lifecycle & Architecture

`zatency-ledger` runs on default port **`:8085`**, sealing incoming decision traces into tenant-isolated SHA-256 hash chains and serving real-time cryptographic verification and compliance exports:

```mermaid
sequenceDiagram
    autonumber
    participant Caller as shield / flow / graph / edge
    participant Ledger as zatency-ledger (:8085)
    participant WORM as Append-Only WORM Storage
    participant Auditor as SIEM / Compliance Auditor

    Caller->>+Ledger: POST /v1/events (tenant_id, service, decision_trace, framework)
    Ledger->>Ledger: Constant-time auth (zlk-...) & canonical JSON serialization
    Ledger->>+WORM: Lock tenant partition & fetch latest prev_hash + seq_id
    WORM-->>-Ledger: prev_hash + sequence_index
    Ledger->>Ledger: Compute record_hash = SHA-256(prev_hash + canonical_payload)
    Ledger->>+WORM: Append immutable WORM record (fsync)
    WORM-->>-Ledger: Storage commit receipt
    Ledger-->>-Caller: 201 Created (record_hash, prev_hash, sequence_index)

    opt Regulatory Audit & Tamper Verification
        Auditor->>+Ledger: GET /v1/verify/{tenant_id} or GET /v1/export/{tenant_id}
        Ledger->>+WORM: Stream tenant hash chain from genesis block
        WORM-->>-Ledger: Ordered WORM ledger records
        Ledger->>Ledger: Recompute SHA-256 chain links & filter by compliance framework
        Ledger-->>-Auditor: 200 OK (Chain validity proof / signed evidence bundle)
    end
```

---

## Core Capabilities

- **Tenant-Partitioned SHA-256 Hash Chaining:** Binds every `record_hash` cryptographically to the preceding `prev_hash` and canonical event payload within an isolated `tenant_id` sequence—any post-hoc edit or deletion immediately breaks the chain.
- **Append-Only WORM Persistence:** Writes immutable, newline-delimited JSONL records with synchronous disk durability (`fsync`), preventing silent log rotation or tampering.
- **Deterministic Chain Verification (`GET /v1/verify/{tenant_id}`):** Recomputes every SHA-256 link from the genesis block (`0000...`) in milliseconds, identifying the exact `sequence_index` and `record_hash` if tampering is detected.
- **Framework-Filtered Regulatory Exports (`GET /v1/export/{tenant_id}`):** Generates structured audit evidence bundles filtered by **`SOC2`**, **`HIPAA`**, **`GDPR`**, **`DPDP`**, **`PCI_DSS`**, **`RBI`**, or **`EU_AI_ACT`** (Article 12 record-keeping).
- **Zero-Config Local Sandbox:** Boots immediately out-of-the-box with ephemeral/local WORM storage and zero external database dependencies for offline CI/CD compliance testing.

---

## Cryptographic Integrity & Compliance Benchmarks

| Audit & Governance Mechanism | Cryptographic Primitive | Typical Latency | Regulatory & Security Guarantee |
| :--- | :--- | :---: | :--- |
| **Canonical Event Sealing** | `SHA-256(prev_hash + canonical_json)` | **< 1.8 ms** | Tamper-evident lineage for every LLM decision |
| **Tenant Chain Isolation** | Per-`tenant_id` lock & genesis root | **Zero cross-talk** | Strict cryptographic separation across tenants |
| **Full Chain Verification** | Sequential SHA-256 link recomputation | **~12 ms / 10k events** | Mathematical proof of zero post-hoc alteration |
| **Compliance Evidence Export** | Framework-tagged JSON audit bundle | **< 15 ms** | Ready for **SOC 2, HIPAA, RBI & EU AI Act** auditors |

---

## Quickstart

### Option 1: Run with Docker (Recommended)

```bash
git clone https://github.com/zatency/zatency-ledger.git
cd zatency-ledger

docker build -t zatency-ledger .

# 1. Local Sandbox Mode (zero external dependencies)
docker run -p 8085:8085 zatency-ledger

# 2. Persistent WORM Volume Mode
docker run -p 8085:8085 \
  -v /var/lib/zatency-ledger:/data/worm \
  -e WORM_STORAGE_DIR="/data/worm" \
  -e LEDGER_GATEWAY_KEY="zlk-your-secret-gateway-key" \
  zatency-ledger
```

### Option 2: Run from Source

```bash
git clone https://github.com/zatency/zatency-ledger.git
cd zatency-ledger

python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

ruff check src tests
python -m pytest -v

uvicorn src.main:app --host 0.0.0.0 --port 8085
```

---

## API Reference

All `/v1/*` endpoints support constant-time Bearer token authentication (`Authorization: Bearer zlk-...`) when `LEDGER_GATEWAY_KEY` is configured and expose Prometheus telemetry at `GET /metrics`.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/v1/events` | Appends a decision trace or policy receipt to a tenant's SHA-256 hash-chained WORM ledger. |
| `GET` | `/v1/verify/{tenant_id}` | Verifies the full cryptographic SHA-256 hash chain from genesis and reports any tampered sequence index. |
| `GET` | `/v1/export/{tenant_id}` | Exports immutable audit records filtered by `?framework=` (`SOC2`, `HIPAA`, `GDPR`, `RBI`, `EU_AI_ACT`). |
| `GET` | `/health` | Service liveness probe (`200 OK` JSON). |
| `GET` | `/ready` | Readiness probe verifying WORM storage directory writability and active tenant chains. |
| `GET` | `/metrics` | Prometheus OpenMetrics endpoint (`zatency_ledger_events_sealed_total`, `zatency_ledger_verifications_total`). |

### 1. Seal a Cryptographic Decision Receipt (`POST /v1/events`)

```bash
curl -X POST http://localhost:8085/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "acme-finserv",
    "source_service": "zatency-shield",
    "event_type": "INFERENCE_DECISION",
    "frameworks": ["SOC2", "RBI", "EU_AI_ACT"],
    "actor_id": "svc-kyc-agent",
    "payload": {
      "request_id": "req-5d28dd5a",
      "model": "Qwen/Qwen2.5-7B-Instruct",
      "pii_entities_redacted": 2,
      "policy_verdict": "ALLOWED"
    }
  }'
```

### 2. Verify Chain Integrity (`GET /v1/verify/{tenant_id}`)

```bash
curl -X GET http://localhost:8085/v1/verify/acme-finserv
```

### 3. Export Regulatory Evidence (`GET /v1/export/{tenant_id}`)

```bash
curl -X GET "http://localhost:8085/v1/export/acme-finserv?framework=EU_AI_ACT"
```

---

## Configuration

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `BIND_HOST` | `0.0.0.0` | Network interface bind address. |
| `BIND_PORT` | `8085` | HTTP server listen port. |
| `WORM_STORAGE_DIR` | `./data/worm` | Directory path for append-only tenant JSONL WORM ledger files. |
| `LEDGER_GATEWAY_KEY` | *(empty — open local mode)* | Constant-time Bearer token (`zlk-...`) enforced on `/v1/*` endpoints. |
| `FSYNC_ON_WRITE` | `true` | Forces synchronous OS disk flush (`os.fsync`) after every appended ledger block. |

---

## Security & Observability

- **Container & Transport Hardening:** Runs as a non-root container user (`zatency`), enforces constant-time API key comparison (`hmac.compare_digest`), and injects `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` on all responses.
- **Health & Readiness Probes:** Exposes `GET /health` (liveness check) and `GET /ready` (WORM storage write-access probe) for Kubernetes (`EKS` / `AKS` / `GKE`).
- **Prometheus Telemetry:** Exposes `GET /metrics` (`zatency_ledger_events_sealed_total`, `zatency_ledger_verifications_total`, `zatency_ledger_tamper_alerts_total`) for real-time security and compliance monitoring.

---

## Open-Core vs. Enterprise Edition

| Capability | Community Edition (Apache 2.0) | Zatency Ledger Enterprise |
| :--- | :---: | :---: |
| Tenant-partitioned SHA-256 hash-chained WORM audit log | ✅ | ✅ |
| Real-time cryptographic chain verification (`GET /v1/verify`) | ✅ | ✅ |
| Framework-filtered JSON compliance exports (`SOC2`, `EU_AI_ACT`) | ✅ | ✅ |
| S3 Object Lock / Azure Immutable Blob WORM storage sink | Roadmap | ✅ |
| Hardware KMS / HSM detached Ed25519 digital signatures | — | ✅ |
| Automated SIEM / Splunk / Microsoft Sentinel streaming | — | ✅ |

> **Enterprise Deployment:** Evaluating S3 Object Lock WORM storage, HSM Ed25519 signing, or automated SIEM streaming? [Schedule an Architecture Session](https://zatency.com/contact) or review the [System Architecture Blueprint](https://zatency.com/architecture).

---

## Ecosystem Integration

- **Zero-Trust Gateway Receipts:** Seals PII redaction counts, prompt-injection blocks, and routing verdicts streamed from **[`zatency-shield`](https://github.com/zatency/zatency-shield)** (`:8080`) and **[`zatency-edge`](https://github.com/zatency/zatency-edge)** (`:8787`).
- **Agent & HITL Audit Trail:** Records deterministic FSM transitions, human approval sign-offs, and Saga rollbacks from **[`zatency-flow`](https://github.com/zatency/zatency-flow)** (`:8082`).
- **Retrieval & Evaluation Provenance:** Preserves RBAC document access traces from **[`zatency-graph`](https://github.com/zatency/zatency-graph)** (`:8081`) and release gate attestations from **[`zatency-eval`](https://github.com/zatency/zatency-eval)** (`:8086`).

---

## License

Licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).
