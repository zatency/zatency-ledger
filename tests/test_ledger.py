from fastapi.testclient import TestClient

from src.main import app, ledger

client = TestClient(app)


def test_health_and_readiness() -> None:
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 200


def test_hash_chain_sealing_and_tamper_detection() -> None:
    for idx in range(3):
        res = client.post(
            "/v1/events",
            json={
                "tenant_id": "bank-eu",
                "source_service": "zatency-shield",
                "actor_id": f"svc-agent-{idx}",
                "action": "PII_REDACTED",
                "policy_framework": "EU_AI_ACT",
                "prompt_sha256": f"aaaa1111{idx}",
                "response_sha256": f"bbbb2222{idx}",
            },
        )
        assert res.status_code == 200

    ok_verify = client.get("/v1/verify/bank-eu").json()
    assert ok_verify["intact"] is True
    assert ok_verify["records_verified"] == 3

    # Simulate storage tampering on the second record (sequence 2)
    second_record = next(r for r in ledger._chains["bank-eu"] if r.sequence == 2)
    second_record.decision = "TAMPERED_BYPASS"

    bad_verify = client.get("/v1/verify/bank-eu").json()
    assert bad_verify["intact"] is False
    assert bad_verify["corrupted_sequence"] == 2
