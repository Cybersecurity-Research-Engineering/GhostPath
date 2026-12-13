import pytest
from ghostpath.cli import analyze

def test_explicit_permission_path_is_explained():
 g={"nodes":[{"id":"user"},{"id":"role"},{"id":"secret"}],"edges":[{"from":"user","to":"role","permission":"assume_role","evidence_ref":"ev1"},{"from":"role","to":"secret","permission":"read_secret","evidence_ref":"ev2"}]}
 r=analyze(g,"user",["secret"])
 assert len(r["candidate_paths"])==1
 assert r["candidate_paths"][0]["evidence_complete"] is True
 assert r["network_activity"] is False

def test_unknown_edge_endpoint_rejected():
 with pytest.raises(ValueError):analyze({"nodes":[{"id":"a"}],"edges":[{"from":"a","to":"b","permission":"x"}]},"a",["a"])

def test_cycle_does_not_loop_forever():
 g={"nodes":[{"id":"a"},{"id":"b"}],"edges":[{"from":"a","to":"b","permission":"x"},{"from":"b","to":"a","permission":"y"}]}
 assert analyze(g,"a",["b"])["candidate_paths"]

def test_depth_is_bounded():
 with pytest.raises(ValueError):analyze({"nodes":[{"id":"a"}],"edges":[]},"a",["a"],max_depth=33)


def test_rejects_duplicate_targets():
    with pytest.raises(ValueError):
        analyze({"nodes": [{"id": "a"}], "edges": []}, "a", ["a", "a"])

def test_reports_bounded_search_truncation():
    from ghostpath.cli import MAX_EXPANSIONS
    nodes = [{"id": "root"}] + [{"id": f"n{i}"} for i in range(MAX_EXPANSIONS + 2)]
    edges = [{"from": "root", "to": f"n{i}", "permission": "read"} for i in range(MAX_EXPANSIONS + 2)]
    result = analyze({"nodes": nodes, "edges": edges}, "root", ["n0"], max_depth=2)
    assert result["truncated"] is True

def test_rejects_invalid_evidence_reference_type():
    graph = {"nodes": [{"id": "a"}, {"id": "b"}], "edges": [{"from": "a", "to": "b", "permission": "read", "evidence_ref": []}]}
    with pytest.raises(ValueError):
        analyze(graph, "a", ["b"])
