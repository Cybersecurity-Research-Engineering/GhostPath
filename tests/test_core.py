import hashlib

import pytest

from ghostpath.cli import analyze


def evidence(evidence_id, content="captured permission grant", include_content=True):
    record = {
        "evidence_id": evidence_id,
        "source": "cloud-audit://account/123/events/456",
        "observed_at": "2026-12-15T08:00:00Z",
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
    }
    if include_content:
        record["content"] = content
    return record


def graph(content_verified=True):
    return {
        "nodes": [
            {"id": "user:alice", "kind": "human", "label": "Alice"},
            {"id": "role:reader", "kind": "role", "label": "Read-only role"},
            {"id": "resource:secret-store", "kind": "cloud_resource", "label": "Secret store"},
        ],
        "edges": [
            {"from": "user:alice", "to": "role:reader", "permission": "assume_role", "evidence_ref": "ev-1"},
            {"from": "role:reader", "to": "resource:secret-store", "permission": "read_secret", "evidence_ref": "ev-2"},
        ],
        "evidence": [
            evidence("ev-1", "user may assume role", content_verified),
            evidence("ev-2", "role has read secret permission", content_verified),
        ],
    }


def test_explicit_permission_path_requires_and_reports_verified_evidence():
    result = analyze(graph(), "user:alice", ["resource:secret-store"])
    assert len(result["candidate_paths"]) == 1
    path = result["candidate_paths"][0]
    assert path["evidence_complete"] is True
    assert path["evidence_references_present"] is True
    assert path["interpretation"] == "modeled_permission_path_not_proof_of_compromise"
    assert result["network_activity"] is False
    assert result["summary"]["content_verified_evidence"] == 2


def test_digest_only_evidence_is_present_but_not_content_verified():
    result = analyze(graph(content_verified=False), "user:alice", ["resource:secret-store"])
    assert result["candidate_paths"][0]["evidence_references_present"] is True
    assert result["candidate_paths"][0]["evidence_complete"] is False
    assert result["evidence"][0]["integrity"] == "digest_declared_not_content_verified"


def test_tampered_evidence_content_is_rejected():
    data = graph()
    data["evidence"][0]["content"] = "changed after hashing"
    with pytest.raises(ValueError, match="does not match SHA-256"):
        analyze(data, "user:alice", ["resource:secret-store"])


def test_unknown_evidence_reference_is_rejected():
    data = graph()
    data["edges"][0]["evidence_ref"] = "missing-evidence"
    with pytest.raises(ValueError, match="unknown evidence_id"):
        analyze(data, "user:alice", ["resource:secret-store"])


def test_missing_evidence_registry_does_not_accept_string_references():
    data = graph()
    del data["evidence"]
    with pytest.raises(ValueError, match="unknown evidence_id"):
        analyze(data, "user:alice", ["resource:secret-store"])


def test_duplicate_evidence_identifiers_are_rejected():
    data = graph()
    data["evidence"].append(dict(data["evidence"][0]))
    with pytest.raises(ValueError, match="duplicate evidence_id"):
        analyze(data, "user:alice", ["resource:secret-store"])


def test_cycle_does_not_loop_forever():
    data = graph()
    data["nodes"].append({"id": "role:operator"})
    data["evidence"].append(evidence("ev-3", "operator role is linked"))
    data["edges"].extend([
        {"from": "role:reader", "to": "role:operator", "permission": "member_of", "evidence_ref": "ev-3"},
        {"from": "role:operator", "to": "role:reader", "permission": "member_of", "evidence_ref": "ev-3"},
    ])
    result = analyze(data, "user:alice", ["resource:secret-store"])
    assert len(result["candidate_paths"]) == 1


def test_depth_is_bounded():
    with pytest.raises(ValueError, match="max_depth"):
        analyze(graph(), "user:alice", ["resource:secret-store"], max_depth=33)


def test_rejects_duplicate_targets():
    with pytest.raises(ValueError, match="duplicate targets"):
        analyze(graph(), "user:alice", ["resource:secret-store", "resource:secret-store"])


def test_reports_bounded_search_truncation(monkeypatch):
    import ghostpath.cli as cli

    data = {
        "nodes": [{"id": "root"}, {"id": "a"}, {"id": "b"}, {"id": "target"}],
        "edges": [
            {"from": "root", "to": "a", "permission": "read", "evidence_ref": "ev-1"},
            {"from": "root", "to": "b", "permission": "read", "evidence_ref": "ev-1"},
            {"from": "b", "to": "target", "permission": "read", "evidence_ref": "ev-1"},
        ],
        "evidence": [evidence("ev-1")],
    }
    monkeypatch.setattr(cli, "MAX_EXPANSIONS", 1)
    result = analyze(data, "root", ["target"], max_depth=2)
    assert result["truncated"] is True


def test_rejects_invalid_evidence_reference_type():
    data = graph()
    data["edges"][0]["evidence_ref"] = []
    with pytest.raises(ValueError, match="must be non-empty text"):
        analyze(data, "user:alice", ["resource:secret-store"])


def test_rejects_bad_evidence_timestamp():
    data = graph()
    data["evidence"][0]["observed_at"] = "2026-12-15T08:00:00"
    with pytest.raises(ValueError, match="include a timezone"):
        analyze(data, "user:alice", ["resource:secret-store"])


def test_evidence_content_is_not_copied_to_the_result():
    data = graph()
    result = analyze(data, "user:alice", ["resource:secret-store"])
    serialized = str(result)
    assert "user may assume role" not in serialized
    assert "role has read secret permission" not in serialized


def test_output_is_deterministic():
    assert analyze(graph(), "user:alice", ["resource:secret-store"]) == analyze(
        graph(), "user:alice", ["resource:secret-store"]
    )
