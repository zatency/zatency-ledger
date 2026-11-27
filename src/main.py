import time
import uuid

from fastapi import Depends, FastAPI, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest

from .auth import verify_ledger_auth
from .config import settings
from .ledger import WormAuditLedger
from .models import AuditEventRequest, ChainVerificationResponse, SealedAuditRecord

app = FastAPI(
    title="Zatency Ledger",
    version=settings.version,
    description="Cryptographic SHA-256 hash-chained WORM AI governance & compliance vault.",
)

ledger = WormAuditLedger()

EVENTS_SEALED = Counter(
    "zatency_ledger_events_sealed_total", "Total immutable audit records sealed", ["framework"]
)


@app.middleware("http")
async def tracing_and_security_headers(request: Request, call_next):
    req_id = request.headers.get("X-Request-ID") or f"zl-req-{uuid.uuid4().hex[:10]}"
    t0 = time.perf_counter()
    response: Response = await call_next(request)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Response-Time-Ms"] = str(elapsed_ms)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health")
async def health() -> dict:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.version,
        "worm_persistence": "jsonl_file" if settings.worm_file_path else "memory_sandbox",
    }


@app.get("/ready")
async def readiness() -> dict:
    return {"status": "ready"}


@app.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post(
    "/v1/events",
    response_model=SealedAuditRecord,
    dependencies=[Depends(verify_ledger_auth)],
)
async def seal_audit_event(payload: AuditEventRequest) -> SealedAuditRecord:
    sealed = ledger.append(payload)
    EVENTS_SEALED.labels(framework=sealed.policy_framework).inc()
    return sealed


@app.get(
    "/v1/verify/{tenant_id}",
    response_model=ChainVerificationResponse,
    dependencies=[Depends(verify_ledger_auth)],
)
async def verify_tenant_chain(tenant_id: str) -> ChainVerificationResponse:
    return ledger.verify_chain(tenant_id)


@app.get(
    "/v1/export/{tenant_id}",
    response_model=list[SealedAuditRecord],
    dependencies=[Depends(verify_ledger_auth)],
)
async def export_compliance_bundle(
    tenant_id: str, framework: str | None = None
) -> list[SealedAuditRecord]:
    return ledger.export_records(tenant_id, framework=framework)
