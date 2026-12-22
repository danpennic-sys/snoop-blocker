import copy, sys, unittest
sys.path.insert(0, "analyst")
from provenance_analyzer import analyze

def rec(i, parents=(), **kw):
    p = {"source": "scout", "parents": list(parents),
         "captured_at": "2026-09-26T00:00:00Z", "capability_version": "v1"}
    p.update(kw); return {"identity": i, "content_hash": "ab"*32, "provenance": p}

class T(unittest.TestCase):
    def test_valid_positive_control(self):
        r = analyze([rec("a"), rec("b", ["a"])])
        self.assertEqual(r["findings"], []); self.assertEqual(r["counts"]["cycles"], 0)
    def test_gap_is_finding_not_reject(self):
        r = analyze([rec("b", ["missing"])])
        self.assertEqual(r["counts"]["gaps"], 1)
        self.assertEqual(r["findings"][0]["disposition"], "finding")
    def test_cycle_detected(self):
        r = analyze([rec("a", ["b"]), rec("b", ["a"])])
        self.assertGreaterEqual(r["counts"]["cycles"], 1)
    def test_malformed_schema_rejected_source_preserved(self):
        bad = {"identity": "x", "content_hash": "cd"*32, "provenance": {"parents": "a"}}
        orig = copy.deepcopy([bad]); r = analyze([bad])
        self.assertEqual(r["counts"]["malformed_rejected"], 1)
        self.assertEqual([bad], orig)
    def test_unknown_field_requires_admission(self):
        r = analyze([rec("a", extra="nope")])
        self.assertEqual(r["counts"]["malformed_rejected"], 1)
    def test_deterministic_and_immutable(self):
        data = [rec("b", ["a"]), rec("a")]; orig = copy.deepcopy(data)
        self.assertEqual(analyze(data), analyze(list(reversed(data))))
        self.assertEqual(data, orig)
if __name__ == "__main__": unittest.main()
