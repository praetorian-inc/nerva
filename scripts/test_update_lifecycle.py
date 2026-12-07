import contextlib
import copy
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import update_lifecycle as updater


POLICY = {"vendor_url": "https://vendor.example/support", "eol_label": "Security Support"}


def feed(product="fedora", **release_changes):
    release = {"name": "38", "releaseDate": "2023-04-18", "eolFrom": "2024-05-21",
               "eoasFrom": "2023-12-01", "eoesFrom": "2028-01-01"}
    release.update(release_changes)
    return {"schema_version": "1.2.1", "result": {
        "name": product, "labels": {"eol": "Security Support"}, "releases": [release]}}


class LifecycleRefreshTests(unittest.TestCase):
    def test_selects_security_support_not_feature_or_paid_support(self):
        product = updater.normalize_product("fedora", POLICY, feed())
        self.assertEqual(product["releases"]["38"], "2024-05-21")
        self.assertEqual(product["source"], updater.API + "fedora")

    def test_preserves_unknown_cutoff_without_inventing_a_date(self):
        product = updater.normalize_product("fedora", POLICY, feed(eolFrom=None))
        self.assertIsNone(product["releases"]["38"])

    def test_rejects_bad_or_boolean_dates(self):
        for value in [True, False, "2024-02-30", "2024-5-21", "", 123]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                updater.normalize_product("fedora", POLICY, feed(eolFrom=value))

    def test_rejects_date_before_release(self):
        with self.assertRaisesRegex(ValueError, "before release"):
            updater.normalize_product("fedora", POLICY, feed(eolFrom="2000-01-01"))

    def test_rejects_semantic_schema_and_identity_changes(self):
        payloads = [feed(), feed(), feed()]
        payloads[0]["schema_version"] = "2.0.0"
        payloads[1]["result"]["name"] = "ubuntu"
        payloads[2]["result"]["labels"]["eol"] = "Paid Extended Support"
        for payload in payloads:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                updater.normalize_product("fedora", POLICY, payload)

    def test_rejects_empty_or_duplicate_releases(self):
        for releases in [[], [feed()["result"]["releases"][0]] * 2]:
            payload = feed()
            payload["result"]["releases"] = releases
            with self.assertRaises(ValueError):
                updater.normalize_product("fedora", POLICY, payload)

    def test_windows_uses_latest_service_pack_without_collapsing_r2(self):
        releases = {"2003": "2007-04-10", "2003-sp2": "2015-07-14",
                    "2008": "2011-07-12", "2008-r2-sp1": "2020-01-14"}
        result = updater.windows_release_families(releases)
        self.assertEqual(result["2003"], "2015-07-14")
        self.assertEqual(result["2003-r2"], result["2003"])
        self.assertEqual(result["2008"], "2011-07-12")
        self.assertEqual(result["2008-r2"], "2020-01-14")

    def test_explicit_r2_lifecycle_is_not_overwritten_by_alias(self):
        result = updater.windows_release_families({"2003": "2015-07-14", "2003-r2": None})
        self.assertIsNone(result["2003-r2"])

    def test_windows_unknown_service_pack_prevents_eol_verdict(self):
        result = updater.windows_release_families({"2003": "2007-04-10", "2003-sp2": None})
        self.assertIsNone(result["2003"])

    def test_unchanged_data_keeps_original_timestamp(self):
        old = updater.refresh({"fedora": POLICY}, None, lambda _: feed(), "2026-01-01T00:00:00Z")
        same = updater.refresh({"fedora": POLICY}, old, lambda _: feed(), "2026-01-08T00:00:00Z")
        self.assertEqual(same, old)

    def test_date_change_updates_timestamp(self):
        old = updater.refresh({"fedora": POLICY}, None, lambda _: feed(), "2026-01-01T00:00:00Z")
        new = updater.refresh({"fedora": POLICY}, old, lambda _: feed(eolFrom="2024-06-01"), "2026-01-08T00:00:00Z")
        self.assertEqual(new["refreshed_at"], "2026-01-08T00:00:00Z")
        self.assertEqual(new["products"]["fedora"]["releases"]["38"], "2024-06-01")

    def test_rejects_disappearing_release_or_date(self):
        old = updater.refresh({"fedora": POLICY}, None, lambda _: feed())
        for changes in [{"name": "39"}, {"eolFrom": None}]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                updater.refresh({"fedora": POLICY}, old, lambda _: feed(**changes))

    def test_rejects_disappearing_product(self):
        old = updater.refresh({"fedora": POLICY}, None, lambda _: feed())
        with self.assertRaisesRegex(ValueError, "remove product"):
            updater.refresh({}, old, lambda _: feed())

    def test_failed_download_keeps_existing_file_byte_identical(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.json"
            old = updater.refresh({"fedora": POLICY}, None, lambda _: feed())
            updater.write_snapshot(output, old)
            original = output.read_bytes()
            sources = Path(directory) / "sources.json"
            sources.write_text(json.dumps({"fedora": POLICY}))
            with patch.object(updater, "SOURCES", sources), patch.object(updater, "fetch_json", side_effect=OSError("offline")), patch("sys.argv", ["update_lifecycle.py", "--output", str(output)]):
                with self.assertRaises(OSError):
                    updater.main()
            self.assertEqual(output.read_bytes(), original)

    def test_failed_atomic_replace_keeps_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.json"
            output.write_text("known good\n")
            with patch.object(updater.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    updater.write_snapshot(output, {"new": "data"})
            self.assertEqual(output.read_text(), "known good\n")
            self.assertEqual(list(Path(directory).iterdir()), [output])

    def test_new_releases_are_discovered_without_code_changes(self):
        old = updater.refresh({"fedora": POLICY}, None, lambda _: feed())
        payload = feed()
        extra = copy.deepcopy(payload["result"]["releases"][0])
        extra["name"] = "39"
        payload["result"]["releases"].append(extra)
        new = updater.refresh({"fedora": POLICY}, old, lambda _: payload)
        self.assertIn("39", new["products"]["fedora"]["releases"])


class ApplyArtifactTests(unittest.TestCase):
    SECOND_POLICY = {"vendor_url": "https://ubuntu.example/release-cycle", "eol_label": "Maintenance & Security Support"}

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp, self._n = Path(td.name), 0

    def next_dir(self):
        self._n += 1
        d = self.tmp / f"c{self._n}"
        d.mkdir()
        return d

    def product(self, name="fedora", policy=None, releases=None, **overrides):
        p = policy or POLICY
        return {"source": updater.API + name, "vendor_url": p["vendor_url"], "support": p["eol_label"],
                "releases": dict(releases) if releases is not None else {"38": "2024-06-01"}, **overrides}

    def snap(self, products=None, refreshed_at="2026-01-08T00:00:00Z", schema_version=2):
        return {"schema_version": schema_version, "refreshed_at": refreshed_at,
                "products": {"fedora": self.product()} if products is None else products}

    def baseline(self, products=None):
        return self.snap({"fedora": self.product(releases={"38": "2024-05-21"})} if products is None else products, "2026-01-01T00:00:00Z")

    def write_art(self, root, payload, subdir="artifact"):
        art = root / subdir
        art.mkdir(parents=True, exist_ok=True)
        raw = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        (art / "lifecycle.json").write_bytes(raw)
        return art

    def assert_canonical(self, output, expected):
        written = output.read_bytes()
        self.assertEqual(written, (json.dumps(expected, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        st = os.lstat(output)
        self.assertTrue(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o644)

    def assert_rejected(self, payload, pattern, sources=None, previous=None, artifact_dir=None):
        root, prev = self.next_dir(), self.baseline() if previous is None else previous
        output = root / "snapshot.json"
        updater.write_snapshot(output, prev)
        original = output.read_bytes()
        art = artifact_dir if artifact_dir is not None else self.write_art(root, payload)
        with self.assertRaisesRegex(ValueError, pattern):
            updater.apply_artifact(art, sources or {"fedora": POLICY}, prev, output)
        self.assertEqual(output.read_bytes(), original)
        self.assertEqual([p for p in root.iterdir() if p.name.endswith(".tmp")], [])

    def run_cli(self, art, output):
        return subprocess.run(
            [sys.executable, "-I", str(updater.ROOT / "scripts/update_lifecycle.py"), "--apply-artifact", str(art), "--output", str(output)],
            capture_output=True, text=True, check=False,
        )

    def test_cli_apply_artifact_end_to_end(self):
        sources = json.loads(updater.SOURCES.read_text(encoding="utf-8"))
        base = json.loads(updater.SNAPSHOT.read_text(encoding="utf-8"))
        updated = copy.deepcopy(base)
        updated["refreshed_at"] = "2026-01-15T12:34:56Z"
        updated["products"]["fedora"]["releases"]["999"] = "2026-12-31"
        reordered = {
            "products": {k: {f: updated["products"][k][f] for f in ("releases", "vendor_url", "support", "source")}
                         for k in reversed(sorted(updated["products"]))},
            "refreshed_at": updated["refreshed_at"], "schema_version": 2,
        }
        escaped = (json.dumps(reordered, separators=(",", ":"), sort_keys=False)
                   .replace('"fedora":', r'"\u0066edora":', 1)
                   .replace('"Security Support"', r'"Security\u0020Support"', 1)
                   .replace('"2026-12-31"', r'"\u0032026-12-31"', 1))
        self.assertTrue(all(t in escaped for t in (r"\u0066edora", r"Security\u0020Support", r"\u0032026-12-31")))

        root = self.next_dir()
        out_dir = root / "out"
        out_dir.mkdir()
        output = out_dir / "lifecycle.json"
        updater.write_snapshot(output, base)
        os.chmod(output, 0o600)
        art = self.write_art(root, escaped.encode("utf-8"))
        os.chmod(art / "lifecycle.json", 0o600)

        proc = self.run_cli(art, output)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn(f"Applied lifecycle artifact for {len(sources)} products.", proc.stdout)
        self.assert_canonical(output, updated)
        self.assertNotIn(rb"\u", output.read_bytes())
        self.assertEqual(list(out_dir.iterdir()), [output])

        fresh = copy.deepcopy(base)
        fresh["refreshed_at"] = "2026-01-15T12:34:56.123456789-05:00"
        fresh["products"]["fedora"]["releases"]["999"] = None
        fresh_out = self.next_dir() / "nested/lifecycle.json"
        self.assertEqual(self.run_cli(self.write_art(fresh_out.parent.parent, fresh), fresh_out).returncode, 0)
        self.assert_canonical(fresh_out, fresh)
        self.assertIsNone(json.loads(fresh_out.read_text(encoding="utf-8"))["products"]["fedora"]["releases"]["999"])

        before = output.read_bytes()
        self.assertNotEqual(self.run_cli(self.write_art(root, b'{"schema_version": 1}', "bad"), output).returncode, 0)
        self.assertEqual(output.read_bytes(), before)

    def test_apply_artifact_offline_and_valid_timestamps(self):
        root, sources = self.next_dir(), {"fedora": POLICY}
        sources_path = root / "sources.json"
        sources_path.write_text(json.dumps(sources), encoding="utf-8")
        output = root / "snapshot.json"
        updater.write_snapshot(output, self.baseline())
        os.chmod(output, 0o600)
        expected = self.snap({"fedora": self.product(releases={"38": "2024-06-01", "39": None})})
        minified = (
            '{"products":{"\\u0066edora":{"releases":{"39":null,"38":"\\u0032024-06-01"},'
            '"vendor_url":"https://vendor.example/support","support":"Security\\u0020Support",'
            '"source":"https://endoflife.date/api/v1/products/fedora"}},"refreshed_at":"2026-01-08T00:00:00Z","schema_version":2}'
        )
        art, stdout = self.write_art(root, minified.encode("utf-8")), io.StringIO()
        with (patch.object(updater, "SOURCES", sources_path),
              patch.object(updater, "urlopen", side_effect=AssertionError("network forbidden")) as m_open,
              patch.object(updater, "fetch_json", side_effect=AssertionError("fetch forbidden")) as m_fetch,
              patch("sys.argv", ["update_lifecycle.py", "--apply-artifact", str(art), "--output", str(output)]),
              contextlib.redirect_stdout(stdout)):
            updater.main()
            self.assertEqual(stdout.getvalue().strip(), "Applied lifecycle artifact for 1 products.")
            self.assert_canonical(output, expected)
            for ts in ("2026-01-08T00:00:00Z", "2026-01-08T00:00:00+00:00", "2026-01-08T00:00:00-05:00",
                       "2026-01-08T00:00:00.1Z", "2026-01-08T00:00:00.123456789-05:00"):
                with self.subTest(refreshed_at=ts):
                    d, snap = self.next_dir(), self.snap({"fedora": self.product(releases={"38": "2024-06-01", "39": None})}, ts)
                    out = d / "new/lifecycle.json"
                    self.assertEqual(updater.apply_artifact(self.write_art(d, snap), sources, None, out), snap)
                    self.assert_canonical(out, snap)
            m_open.assert_not_called()
            m_fetch.assert_not_called()

    def test_rejects_invalid_artifact_dir_and_file_shapes(self):
        raw = json.dumps(self.snap()).encode("utf-8")
        def build(d, kind):
            art = d / "artifact"
            if kind == "symlink_dir":
                os.symlink(self.write_art(d, raw, "real"), art)
            elif kind == "missing_dir":
                return d / "missing"
            elif kind == "empty_dir":
                art.mkdir()
            elif kind in ("extra_file", "hidden_file"):
                art = self.write_art(d, raw)
                (art / ("extra.txt" if kind == "extra_file" else ".hidden")).write_text("x", encoding="utf-8")
            else:
                art.mkdir()
                f = art / "lifecycle.json"
                if kind == "live_symlink":
                    (d / "ext.json").write_bytes(raw)
                    os.symlink(d / "ext.json", f)
                elif kind == "dangling_symlink":
                    os.symlink(d / "nope.json", f)
                elif kind == "dir_as_file":
                    f.mkdir()
                elif kind == "oversized":
                    f.write_bytes(raw + b" " * (updater.MAX_ARTIFACT_BYTES + 1 - len(raw)))
            return art

        for kind, pat in [("symlink_dir", "non-symlink"), ("missing_dir", "Cannot stat"), ("empty_dir", "contain exactly"),
                          ("extra_file", "contain exactly"), ("hidden_file", "contain exactly"), ("live_symlink", "non-symlink"),
                          ("dangling_symlink", "non-symlink"), ("dir_as_file", "non-symlink"), ("oversized", "exceeds")]:
            with self.subTest(case=kind):
                self.assert_rejected(b"", pat, artifact_dir=build(self.next_dir(), kind))
        d = self.next_dir()
        out = d / "exact.json"
        updater.apply_artifact(self.write_art(d, raw + b" " * (updater.MAX_ARTIFACT_BYTES - len(raw))), {"fedora": POLICY}, self.baseline(), out)
        self.assert_canonical(out, self.snap())

    def test_rejects_symlinked_output_parent_and_traversal_before_reading_previous(self):
        sentinel = b"SENTINEL_UNTOUCHED_NOT_JSON\n"
        for case in ("live_output_symlink", "dangling_output_symlink", "symlink_parent", "symlink_ancestor"):
            with self.subTest(case=case):
                d = self.next_dir()
                sources_path, art = d / "sources.json", self.write_art(d, self.snap())
                sources_path.write_text(json.dumps({"fedora": POLICY}), encoding="utf-8")
                sentinel_file = dangling = None
                if case == "live_output_symlink":
                    sentinel_file, output = d / "ext.json", d / "link.json"
                    sentinel_file.write_bytes(sentinel)
                    os.symlink(sentinel_file, output)
                elif case == "dangling_output_symlink":
                    dangling, output = d / "never.json", d / "dangling.json"
                    os.symlink(dangling, output)
                else:
                    real = d / ("real" if case == "symlink_parent" else "real/sub")
                    real.mkdir(parents=True)
                    sentinel_file = real / "lifecycle.json"
                    sentinel_file.write_bytes(sentinel)
                    os.symlink(d / "real", d / "sym")
                    output = d / ("sym/lifecycle.json" if case == "symlink_parent" else "sym/sub/lifecycle.json")
                orig_read, reads = Path.read_text, []
                def spy_read(p, *a, **kw):
                    reads.append(p)
                    return orig_read(p, *a, **kw)
                with (patch.object(updater, "SOURCES", sources_path), patch.object(Path, "read_text", spy_read),
                      patch("sys.argv", ["update_lifecycle.py", "--apply-artifact", str(art), "--output", str(output)])):
                    with self.assertRaisesRegex(ValueError, "non-symlink") as ctx:
                        updater.main()
                    self.assertNotIsInstance(ctx.exception, json.JSONDecodeError)
                self.assertEqual(reads, [])
                with self.assertRaisesRegex(ValueError, "non-symlink"):
                    updater.apply_artifact(art, {"fedora": POLICY}, None, output)
                if sentinel_file is not None:
                    self.assertEqual(sentinel_file.read_bytes(), sentinel)
                if dangling is not None:
                    self.assertFalse(dangling.exists())

        d = self.next_dir()
        (d / "sub").mkdir()
        keep, art = d / "escaped.json", self.write_art(d, self.snap())
        keep.write_bytes(sentinel)
        sources_path = d / "sources.json"
        sources_path.write_text(json.dumps({"fedora": POLICY}), encoding="utf-8")
        for target in (Path("../escaped.json"), Path("sub/../escaped.json"), d / "sub/../escaped.json"):
            with self.subTest(target=str(target)):
                with self.assertRaisesRegex(ValueError, r"\.\."):
                    updater.apply_artifact(art, {"fedora": POLICY}, None, target)
                with (patch.object(updater, "SOURCES", sources_path),
                      patch("sys.argv", ["update_lifecycle.py", "--apply-artifact", str(art), "--output", str(target)])):
                    with self.assertRaisesRegex(ValueError, r"\.\."):
                        updater.main()
                self.assertEqual(keep.read_bytes(), sentinel)

    def test_rejects_malformed_json_bom_duplicates_and_constants(self):
        p = '{"source":"https://endoflife.date/api/v1/products/fedora","vendor_url":"https://vendor.example/support","support":"Security Support","releases":{"38":"2024-06-01"}}'
        ok = f'{{"schema_version":2,"refreshed_at":"2026-01-08T00:00:00Z","products":{{"fedora":{p}}}}}'
        for label, raw, pat in [
            ("invalid_utf8", b'{"bad":"\xff"}', "UTF-8"), ("utf8_bom", b"\xef\xbb\xbf" + ok.encode(), "BOM"),
            ("trailing_garbage", (ok + "{}").encode(), "Invalid lifecycle JSON"),
            ("dup_top", ok.replace('"schema_version":2,', '"schema_version":2,"schema_version":2,').encode(), "Duplicate JSON key"),
            ("dup_product", ok.replace(f'"fedora":{p}', f'"fedora":{p},"fedora":{p}').encode(), "Duplicate JSON key"),
            ("dup_product_field", ok.replace('"support":"Security Support"', '"support":"Security Support","support":"Security Support"').encode(), "Duplicate JSON key"),
            ("dup_release", ok.replace('"38":"2024-06-01"', '"38":"2024-05-21","38":"2024-06-01"').encode(), "Duplicate JSON key"),
            ("nan", ok.replace('"2024-06-01"', "NaN").encode(), "Invalid JSON constant"),
            ("inf", ok.replace('"2024-06-01"', "Infinity").encode(), "Invalid JSON constant"),
            ("neg_inf", ok.replace('"2024-06-01"', "-Infinity").encode(), "Invalid JSON constant"),
        ]:
            with self.subTest(case=label):
                self.assert_rejected(raw, pat)

    def test_rejects_invalid_top_level_schema_and_refreshed_at(self):
        cases = [("non_object", [], "Top-level JSON"), ("unknown_key", {**self.snap(), "extra": 1}, "Top-level JSON")]
        cases += [(f"missing_{k}", {kk: vv for kk, vv in self.snap().items() if kk != k}, "Top-level JSON")
                  for k in ("schema_version", "refreshed_at", "products")]
        cases += [(f"version_{v!r}", self.snap(schema_version=v), "schema_version") for v in (1, "2", 2.0, True, False)]
        cases += [(f"ts_{ts!r}", self.snap(refreshed_at=ts), "refreshed_at") for ts in (
            "2026-01-08T00:00:00+24:00", "2026-01-08T00:00:00+00:60", "2026-01-08T00:00:00.1234567890Z",
            "2026-02-30T00:00:00Z", "2026-01-08T00:00:00", "٢٠٢٦-01-08T00:00:00Z", "2026-01-08T00:00:00Z\n", 123)]
        for label, payload, pat in cases:
            with self.subTest(case=label):
                self.assert_rejected(payload, pat)

    def test_rejects_product_manifest_url_and_support_mismatches(self):
        two, ws_pol = {"fedora": POLICY, "ubuntu": self.SECOND_POLICY}, {"vendor_url": "https://vendor.example/support ", "eol_label": POLICY["eol_label"]}
        cases = [
            ("unknown_key", {"fedora": POLICY}, self.snap({"fedora": self.product(extra=1)}), "exact keys"),
            ("empty_releases", {"fedora": POLICY}, self.snap({"fedora": self.product(releases={})}), "non-empty object"),
            ("missing_product", two, self.snap({"fedora": self.product()}), r"missing=\['ubuntu'\]"),
            ("extra_product", {"fedora": POLICY}, self.snap({"fedora": self.product(), "ubuntu": self.product("ubuntu", self.SECOND_POLICY, {"24.04": "2029-05-31"})}), r"extra=\['ubuntu'\]"),
            ("source_mismatch", {"fedora": POLICY}, self.snap({"fedora": self.product(source="https://evil.example/api/v1/products/fedora")}), "source mismatch"),
            ("source_http", {"fedora": POLICY}, self.snap({"fedora": self.product(source="http://endoflife.date/api/v1/products/fedora")}), "https://"),
            ("vendor_mismatch", {"fedora": POLICY}, self.snap({"fedora": self.product(vendor_url="https://evil.example/support")}), "vendor_url mismatch"),
            ("support_mismatch", {"fedora": POLICY}, self.snap({"fedora": self.product(support="Paid Extended Support")}), "support mismatch"),
            ("source_space", {"fedora": POLICY}, self.snap({"fedora": self.product(source=updater.API + "fedora ")}), "whitespace or control"),
            ("source_ctrl", {"fedora": POLICY}, self.snap({"fedora": self.product(source=updater.API + "fedora\n\x00")}), "whitespace or control"),
            ("vendor_del", {"fedora": POLICY}, self.snap({"fedora": self.product(vendor_url=POLICY["vendor_url"] + "\x7f")}), "whitespace or control"),
            ("vendor_ws_policy_match", {"fedora": ws_pol}, self.snap({"fedora": self.product(vendor_url=ws_pol["vendor_url"])}), "whitespace or control"),
        ]
        for k in ("source", "vendor_url", "support", "releases"):
            cases.append((f"missing_{k}", {"fedora": POLICY}, self.snap({"fedora": {kk: vv for kk, vv in self.product().items() if kk != k}}), "exact keys"))
        for label, sources, payload, pat in cases:
            with self.subTest(case=label):
                self.assert_rejected(payload, pat, sources=sources)

    def test_rejects_invalid_release_names_and_cutoff_dates(self):
        for bad_name in ("", "-bad", "../x", "38\u00e9", "٣٨"):
            with self.subTest(release_name=bad_name):
                self.assert_rejected(self.snap({"fedora": self.product(releases={"38": "2024-06-01", bad_name: "2025-01-01"})}), "Invalid release name")
        for bad_cutoff, pat in (("2026-02-30", "out of range"), ("2026-1-1", "YYYY-MM-DD"),
                                ("٢٠٢٦-٠١-٠١", "YYYY-MM-DD"), (True, "YYYY-MM-DD"), (20260101, "YYYY-MM-DD")):
            with self.subTest(cutoff=bad_cutoff):
                self.assert_rejected(self.snap({"fedora": self.product(releases={"38": bad_cutoff})}), pat)

    def test_rejects_regressions_and_timestamp_only_churn(self):
        prev_two = self.baseline({"fedora": self.product(releases={"38": "2024-05-21"}),
                                  "ubuntu": self.product("ubuntu", self.SECOND_POLICY, {"24.04": "2029-05-31"})})
        prev_rel = self.baseline({"fedora": self.product(releases={"38": "2024-05-21", "39": "2024-11-12"})})
        cases = [
            ("disappearing_product", prev_two, self.snap({"fedora": self.product(releases={"38": "2024-06-01"})}), "remove product ubuntu"),
            ("disappearing_release", prev_rel, self.snap({"fedora": self.product(releases={"38": "2024-05-21", "40": "2025-05-13"})}), "Upstream lost release fedora/39"),
            ("cutoff_to_null", self.baseline(), self.snap({"fedora": self.product(releases={"38": None})}), "Upstream lost date fedora/38"),
            ("timestamp_only_churn", self.baseline(), self.snap(self.baseline()["products"], "2026-01-08T00:00:00Z"), "no product or release changes"),
        ]
        for label, prev, candidate, pat in cases:
            with self.subTest(case=label):
                self.assert_rejected(candidate, pat, previous=prev)

        d, prev = self.next_dir(), self.baseline()
        sources_path, output = d / "sources.json", d / "snapshot.json"
        sources_path.write_text(json.dumps({"fedora": POLICY}), encoding="utf-8")
        updater.write_snapshot(output, prev)
        original, art = output.read_bytes(), self.write_art(d, self.snap(prev["products"], "2026-01-08T00:00:00Z"))
        with (patch.object(updater, "SOURCES", sources_path),
              patch("sys.argv", ["update_lifecycle.py", "--apply-artifact", str(art), "--output", str(output)])):
            with self.assertRaisesRegex(ValueError, "no product or release changes"):
                updater.main()
        self.assertEqual(output.read_bytes(), original)
        self.assertEqual([p for p in d.iterdir() if p.name.endswith(".tmp")], [])


if __name__ == "__main__":
    unittest.main()
