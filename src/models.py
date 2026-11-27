from typing import Any

from pydantic import BaseModel, Field


class AuditEventRequest(BaseModel):
    tenant_id: str = Field(default="default", min_length=1)
    source_service: str = Field(..., min_length=1, description="e.g., zatency-shield, zatency-flow")
    actor_id: str = Field(..., min_length=1)
    action: str = Field(..., min_length=1, description="e.g., INFERENCE_ALLOWED, PII_REDACTED")
    policy_framework: str = Field(default="SOC2", description="SOC2 | HIPAA | GDPR | EU_AI_ACT | RBI")
    model_used: str = Field(default="zatency-slm-8b")
    prompt_sha256: str = Field(..., min_length=8)
    response_sha256: str = Field(..., min_length=8)
    decision: str = Field(default="ALLOW")
    metadata: dict[str, Any] = Field(default_factory=dict)


class SealedAuditRecord(BaseModel):
    sequence: int
    event_id: str
    recorded_at_ms: int
    tenant_id: str
    source_service: str
    actor_id: str
    action: str
    policy_framework: str
    model_used: str
    prompt_sha256: str
    response_sha256: str
    decision: str
    metadata: dict[str, Any]
    prev_hash: str
    record_hash: str


class ChainVerificationResponse(BaseModel):
    tenant_id: str
    intact: bool
    records_verified: int
    head_hash: str
    corrupted_sequence: int | None = None
    reason: str | None = None
