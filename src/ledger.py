import hashlib
import json
import time
import uuid
from collections import defaultdict
from pathlib import Path

from .config import settings
from .models import AuditEventRequest, ChainVerificationResponse, SealedAuditRecord

GENESIS_HASH = "0" * 64


def _compute_record_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class WormAuditLedger:
    """Append-only SHA-256 hash-chained WORM ledger partitioned per tenant."""

    def __init__(self) -> None:
        self._chains: dict[str, list[SealedAuditRecord]] = defaultdict(list)

    def append(self, req: AuditEventRequest) -> SealedAuditRecord:
        chain = self._chains[req.tenant_id]
        seq = len(chain) + 1
        prev_hash = chain[-1].record_hash if chain else GENESIS_HASH
        event_id = f"zl-{uuid.uuid4().hex[:12]}"
        recorded_at_ms = int(time.time() * 1000)

        hashable_body = {
            "sequence": seq,
            "event_id": event_id,
            "recorded_at_ms": recorded_at_ms,
            "tenant_id": req.tenant_id,
            "source_service": req.source_service,
            "actor_id": req.actor_id,
            "action": req.action,
            "policy_framework": req.policy_framework,
            "model_used": req.model_used,
            "prompt_sha256": req.prompt_sha256,
            "response_sha256": req.response_sha256,
            "decision": req.decision,
            "metadata": req.metadata,
            "prev_hash": prev_hash,
        }
        record_hash = _compute_record_hash(hashable_body)
        sealed = SealedAuditRecord(**hashable_body, record_hash=record_hash)
        chain.append(sealed)

        if settings.worm_file_path:
            path = Path(settings.worm_file_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(sealed.model_dump_json() + "\n")

        return sealed

    def verify_chain(self, tenant_id: str) -> ChainVerificationResponse:
        chain = self._chains.get(tenant_id, [])
        if not chain:
            return ChainVerificationResponse(
                tenant_id=tenant_id,
                intact=True,
                records_verified=0,
                head_hash=GENESIS_HASH,
            )

        expected_prev = GENESIS_HASH
        for rec in chain:
            if rec.prev_hash != expected_prev:
                return ChainVerificationResponse(
                    tenant_id=tenant_id,
                    intact=False,
                    records_verified=rec.sequence - 1,
                    head_hash=expected_prev,
                    corrupted_sequence=rec.sequence,
                    reason="prev_hash linkage mismatch",
                )

            recomputed = _compute_record_hash(
                rec.model_dump(exclude={"record_hash"})
            )
            if recomputed != rec.record_hash:
                return ChainVerificationResponse(
                    tenant_id=tenant_id,
                    intact=False,
                    records_verified=rec.sequence - 1,
                    head_hash=expected_prev,
                    corrupted_sequence=rec.sequence,
                    reason="record_hash payload tampering detected",
                )
            expected_prev = rec.record_hash

        return ChainVerificationResponse(
            tenant_id=tenant_id,
            intact=True,
            records_verified=len(chain),
            head_hash=expected_prev,
        )

    def export_records(
        self, tenant_id: str, framework: str | None = None
    ) -> list[SealedAuditRecord]:
        chain = self._chains.get(tenant_id, [])
        if not framework:
            return list(chain)
        target = framework.upper()
        return [r for r in chain if r.policy_framework.upper() == target]
