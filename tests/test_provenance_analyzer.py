import copy, json, os, sys, tempfile, unittest
sys.path.insert(0, "analyst")
from provenance_analyzer import analyze, main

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
class RedTeam(unittest.TestCase):
    def test_duplicate_identity_excluded_order_independent(self):
        data = [rec("a", source="one"), rec("a", ["missing"], source="two"),
                rec("b", ["a"])]
        r = analyze(data)
        self.assertEqual(r, analyze(list(reversed(data))))
        self.assertNotIn("a", r["normalized"])
        self.assertIn("duplicate_identity", [f["kind"] for f in r["findings"]])
        self.assertEqual(r["counts"]["gaps"], 1)  # b's parent a excluded
    def test_duplicate_malformed_and_valid_no_cycle_evasion(self):
        bad = {"identity": "a", "content_hash": "x", "provenance": {"parents": "bad"}}
        data = [rec("a", ["b"]), rec("b", ["a"]), bad]
        self.assertEqual(analyze(data), analyze(list(reversed(data))))
        self.assertEqual(analyze(data)["counts"]["cycles"], 0)
    def test_duplicate_after_identity_strip(self):
        r = analyze([rec("a"), rec(" a ")])
        self.assertEqual(r["normalized"], {})
        self.assertEqual(r["counts"]["malformed_rejected"], 1)
    def test_nonstring_unhashable_identity_rejected_not_crash(self):
        for ident in (["a"], {"a": 1}, 1, True, 1.0, b"a", "   "):
            r = analyze([rec(ident), rec("ok")])
            self.assertEqual(list(r["normalized"]), ["ok"], ident)
            self.assertEqual(r["counts"]["malformed_rejected"], 1, ident)
    def test_whitespace_identity_matches_parent(self):
        r = analyze([rec(" a "), rec("b", ["a"])])
        self.assertEqual(r["findings"], []); self.assertIn("a", r["normalized"])
    def test_deep_chain_and_deep_cycle_no_recursion(self):
        n = 5000
        chain = [rec(f"n{i}", [f"n{i+1}"] if i + 1 < n else []) for i in range(n)]
        self.assertEqual(analyze(chain)["counts"]["cycles"], 0)
        chain[-1] = rec(f"n{n-1}", ["n0"])
        self.assertEqual(analyze(chain)["counts"]["cycles"], 1)
    def test_self_loop_cycle(self):
        self.assertEqual(analyze([rec("a", ["a"])])["counts"]["cycles"], 1)
    def test_parent_of_malformed_or_duplicate_is_gap(self):
        bad = {"identity": "x", "content_hash": "h", "provenance": {"parents": "bad"}}
        r = analyze([rec("b", ["x"]), bad])
        self.assertEqual(r["counts"]["gaps"], 1)
    def test_chain_entry_types_and_reserved_keys_rejected(self):
        for chain in ([{"n": 1}], [{"flag": True}], [{"nested": {"x": "y"}}],
                      [{"s": None}], [{1: "x", "a": "y"}], [{" a": "x", "a": "y"}],
                      [{"admission": "approved"}], [{"Admission": "approved"}],
                      [{"disposition": "admit"}]):
            r = analyze([rec("a", chain=chain)])
            self.assertEqual(r["counts"]["malformed_rejected"], 1, chain)
            self.assertEqual(r["normalized"], {}, chain)
        ok = analyze([rec("a", chain=[{"step": "sealed", "actor": "scout"}])])
        self.assertEqual(ok["findings"], [])
    def test_captured_at_capability_wrong_types_rejected(self):
        for kw in ({"captured_at": 123}, {"captured_at": ["t"]},
                   {"capability_version": 1}, {"capability_version": True}):
            r = analyze([rec("a", **kw)])
            self.assertEqual(r["counts"]["malformed_rejected"], 1, kw)
        r = analyze([rec("a", captured_at=None, capability_version="")])
        self.assertEqual(r["counts"]["gaps"], 2)  # missing stays a gap
    def test_mixed_type_unknown_provenance_keys_no_crash(self):
        r = analyze([{"identity": "a", "content_hash": "h",
                      "provenance": {"source": "s", 1: "x", "zz": "y"}}])
        self.assertEqual(r["counts"]["malformed_rejected"], 1)
    def test_records_not_a_list_rejected_not_crash(self):
        for bad in (None, "ab", {"identity": "a"}, 42):
            r = analyze(bad)
            self.assertEqual(r["counts"]["malformed_rejected"], 1, bad)
            self.assertEqual(r["normalized"], {})
    def test_missing_content_hash_is_gap(self):
        r = analyze([{"identity": "a", "provenance": rec("a")["provenance"]}])
        self.assertEqual(r["counts"]["gaps"], 1)
        self.assertEqual(r["findings"][0]["disposition"], "finding")
    def test_no_admission_creep_or_derived_confusion(self):
        r = analyze([dict(rec("a"), admission="approved", disposition="admit"),
                     rec("b", ["missing"])])
        self.assertFalse(r["admission_changed"])
        self.assertTrue(all(f["disposition"] in ("finding", "reject")
                            for f in r["findings"]))
        self.assertNotIn("admission", json.dumps(r["normalized"]))
    def test_path_traversal_identity_is_inert_string(self):
        r = analyze([rec("../../etc/passwd"), rec("b", ["../../etc/passwd"])])
        self.assertEqual(r["findings"], [])
    def test_report_mutation_does_not_mutate_source(self):
        data = [rec("a", chain=[{"k": "v"}])]; orig = copy.deepcopy(data)
        r = analyze(data)
        r["normalized"]["a"]["parents"].append("evil")
        r["normalized"]["a"]["chain"][0]["k"] = "evil"
        self.assertEqual(data, orig)
    def test_deterministic_under_shuffle_with_duplicates_and_gaps(self):
        data = [rec("b", ["missing"]), rec("a"), rec("a", source="two"),
                {"identity": "x", "content_hash": "h", "provenance": {}}]
        self.assertEqual(analyze(data), analyze(list(reversed(data))))
    def test_cli_refuses_to_overwrite_input_via_aliases(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "records.json")
            payload = json.dumps([rec("a")])
            with open(src, "w") as f: f.write(payload)
            link = os.path.join(td, "link.json"); os.symlink(src, link)
            hard = os.path.join(td, "hard.json"); os.link(src, hard)
            dotdot = os.path.join(td, "sub", "..", "records.json")
            for out in (src, link, hard, dotdot):
                self.assertEqual(main(["x", src, out]), 2, out)
                with open(src) as f: self.assertEqual(f.read(), payload)
    def test_cli_valid_run_preserves_input_and_bad_json_fails(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "records.json")
            out = os.path.join(td, "report.json")
            payload = json.dumps([rec("a")])
            with open(src, "w") as f: f.write(payload)
            self.assertEqual(main(["x", src, out]), 0)
            with open(src) as f: self.assertEqual(f.read(), payload)
            with open(out) as f: self.assertEqual(json.load(f)["counts"]["gaps"], 0)
            self.assertEqual(sorted(os.listdir(td)), ["records.json", "report.json"])
            with open(src, "w") as f: f.write("{nope")
            self.assertEqual(main(["x", src, out]), 2)
            self.assertEqual(main(["x", os.path.join(td, "absent.json"), out]), 2)

if __name__ == "__main__": unittest.main()
