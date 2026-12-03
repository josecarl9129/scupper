"""Adversarial checks for the counts-only UAPI evidence contract."""
import ast
import copy
import json
from pathlib import Path
import unittest
from uapi_artifacts import CASES, REQUIRED, validate_uapi

REPO = Path(__file__).resolve().parents[3]


class UapiArtifacts(unittest.TestCase):
    def fixture(self):
        rows, results = [], {}
        for case, id in zip(CASES, REQUIRED):
            raw = dict(refused=True, closed=1, connections=1, bytes=400,
                       elapsed_ms=1500, deadline_ms=1500, secret_scan="clean")
            if case in ("ROUNDTRIP", "SECRET-HYGIENE"):
                raw = dict(matched=True, differs=True, trace_clean=True, generation=7, listen_port_present=False, secret_scan="clean")
            elif case in ("GENERATION", "NO-MATERIAL"):
                raw = dict(refused=True, read_refused=True, connections=0, secret_scan="clean")
            elif case == "FOREIGN-A":
                raw = dict(refused=True, retained=True, bytes=0, connections=1, secret_scan="clean")
            elif case.removesuffix("-READ") in ("FOREIGN-B", "REEXEC"):
                raw["bytes"] = 0
                if case.startswith("REEXEC"):
                    raw.update(executions=1, last_step="uapi:child-recheck", reason="child-version")
                else:
                    raw.update(last_step="uapi:peerpid", reason="peer-pid", child_alive_before=True, child_alive_after=True)
            elif case == "STALE":
                raw.update(econnrefused=True, last_step="uapi:connect", reason="connection-refused")
            elif case == "MODES":
                raw = dict(directory_refused=True, socket_refused=True, connections=0, bytes=0, secret_scan="clean")
            elif case == "NO-REUSE":
                raw.update(connections=2, closed=2)
            elif case == "ROAMING":
                raw = dict(matched=True, secret_scan="clean")
            if case == "READ-INPUT":
                raw["bytes"] = 1
            rows.append(dict(id=id, status="pass", raw=raw))
            results[id] = dict(verdict="assumption_holds", iterations=1)
            if "elapsed_ms" in raw:
                results[id]["elapsed_ms"] = raw["elapsed_ms"]
        return rows, results

    def test_complete_rows_recompute_every_oracle(self):
        rows, results = self.fixture()
        validate_uapi(rows, results)
        for row in rows:
            for key, value in row["raw"].items():
                bad = copy.deepcopy(rows)
                raw = next(r for r in bad if r["id"] == row["id"])["raw"]
                if key == "listen_port_present":
                    raw[key] = "invalid"
                elif isinstance(value, bool):
                    raw[key] = not value
                elif key in ("reason", "last_step"):
                    raw[key] = "other" if key == "reason" else "uapi:other"
                elif key == "secret_scan":
                    raw[key] = "hit"
                elif key in ("elapsed_ms", "deadline_ms"):
                    raw[key] = -1
                elif key == "bytes" and row["id"] not in ("Q-UAPI-STALE", "Q-UAPI-NO-REUSE"):
                    raw[key] = 1 if value == 0 else 0
                elif key == "connections" and row["id"] != "Q-UAPI-STALE":
                    raw[key] = 0 if value else 1
                elif key == "closed" and row["id"] != "Q-UAPI-STALE":
                    raw[key] = 0
                elif key in ("generation", "executions"):
                    raw[key] = 8
                else:
                    continue
                with self.subTest(id=row["id"], key=key), self.assertRaises(ValueError):
                    validate_uapi(bad, results)
        for bad in (rows[:-1], rows + [rows[0]], [dict(r, id="Q-UAPI-UNKNOWN") for r in rows]):
            with self.assertRaises(ValueError):
                validate_uapi(bad, results)

    def test_scalar_evidence_and_verdict_timing_are_required(self):
        rows, results = self.fixture()
        for value in ("frame content", [1], {"bytes": 1}, None):
            bad = copy.deepcopy(rows)
            bad[0]["raw"]["diagnostic"] = value
            with self.assertRaises(ValueError):
                validate_uapi(bad, results)
        for key, value in (("verdict", "inconclusive"), ("iterations", 0), ("elapsed_ms", 1501)):
            bad = copy.deepcopy(results)
            bad[REQUIRED[0]][key] = value
            with self.assertRaises(ValueError):
                validate_uapi(rows, bad)
        rows[0]["raw"] = dict(measurement_error=True, measurement_step="counts", secret_scan="clean")
        rows[0]["status"] = "fail"
        results[REQUIRED[0]] = dict(verdict="contract_violation", iterations=1)
        validate_uapi(rows, results)
        for label in [None, "socket text", 1]:
            bad = copy.deepcopy(rows)
            bad[0]["raw"]["measurement_step"] = label
            with self.assertRaises(ValueError):
                validate_uapi(bad, results)

    def test_foreign_hook_registers_cleanup_before_binding(self):
        source = (REPO / "crates/scupper-mac/src/qual/uapi.rs").read_text()
        hook = source.split("p.with_uapi_spawn_hook(move |name| {", 1)[1].split("Ok(())", 1)[0]
        self.assertLess(hook.index(".push(path.clone())"), hook.index("foreign(&output"))
        # Independent restoration accepts only numeric utun socket names.
        import re
        temporary_names = re.findall(r'let temporary = socket\("(utun[0-9]+)"\);', source)
        self.assertEqual(len(temporary_names), 2)
        self.assertIn("for path in self", source)
        self.assertIn(".sockets", source.split("impl Drop for Session", 1)[1])

    def test_mutations_require_the_specific_observed_fault(self):
        path = REPO / "crates/scupper-mac/tests/r4_native_mutations.py"
        tree = ast.parse(path.read_text())
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "uapi_killed")
        namespace = {}
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
        killed = namespace["uapi_killed"]
        observations = {
            "uapi-no-peerpid": dict(bytes=400, closed=1, child_alive_before=True, child_alive_after=True),
            "uapi-read-no-auth": dict(bytes=7, closed=1, child_alive_before=True, child_alive_after=True),
            "uapi-no-recheck": dict(executions=1, bytes=400, refused=False),
            "uapi-nonzero-success": dict(refused=False, closed=1, bytes=400),
            "uapi-truncated-success": dict(refused=False, closed=1, bytes=400),
            "uapi-reuse-timeout": dict(connections=1, closed=0, refused=True),
            "uapi-trace-frame": dict(trace_clean=False, matched=True, differs=True),
            "uapi-unchecked-modes": dict(connections=2, bytes=800),
            "uapi-ignore-roaming": dict(matched=False),
        }
        for name, raw in observations.items():
            self.assertTrue(killed(name, raw), name)
            self.assertFalse(killed(name, dict(raw, measurement_error=True)), name)
            for key, value in raw.items():
                bad = dict(raw)
                bad[key] = not value if type(value) is bool else value + 1 if value in (0, 1) else 0
                with self.subTest(name=name, field=key):
                    self.assertFalse(killed(name, bad))

    def test_child_arm_covers_run_capture_and_restore_ceilings(self):
        import re
        path = REPO / "crates/scupper-mac/tests/r4_native_mutations.py"
        tree = ast.parse(path.read_text())
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "mutation_arm_seconds")
        namespace = {"ROOT": REPO}
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
        arm = namespace["mutation_arm_seconds"](True)
        source = (REPO / "crates/scupper-mac/src/qual/jobs.rs").read_text()
        budget = re.search(r"CHILD_WORKER_SECONDS: u64 = (\d+) \* 60;", source)
        self.assertIsNotNone(budget)
        self.assertGreater(arm, int(budget[1]) * 60 + (4 + 10 + 1) * 60)
        self.assertIn('str(mutation_arm_seconds(child))', path.read_text())
        self.assertIn('"arm", "--group", "child" if child else "tool"', path.read_text())

    def test_refusal_labels_and_deadline_boundaries(self):
        from uapi_artifacts import measured
        rows, _ = self.fixture()
        for row in rows:
            case, raw = row["id"].removeprefix("Q-UAPI-"), row["raw"]
            if "deadline_ms" in raw:
                for deadline in [0, 2001]:
                    self.assertFalse(measured(case, dict(raw, deadline_ms=deadline)))
        foreign = next(r["raw"] for r in rows if r["id"] == "Q-UAPI-FOREIGN-B")
        self.assertFalse(measured("FOREIGN-B", dict(foreign, last_step="uapi:child-recheck")))
        self.assertFalse(measured("FOREIGN-B", dict(foreign, child_alive_after=False)))
        self.assertFalse(measured("FOREIGN-B-READ", dict(foreign, bytes=7)))
        # Either observed port state is valid evidence.
        real = next(r["raw"] for r in rows if r["id"] == "Q-UAPI-ROUNDTRIP")
        for present in [True, False]:
            self.assertTrue(measured("ROUNDTRIP", dict(real, listen_port_present=present)))

    def test_manifest_mutants_and_existing_matrix(self):
        manifest = json.loads((REPO / "crates/scupper-mac/qualification/manifest.json").read_text())
        cases = [case for case in manifest["cases"] if case["id"].startswith("Q-UAPI-")]
        self.assertEqual({case["id"] for case in cases}, set(REQUIRED))
        self.assertTrue(all(case["group"] == "child" and case["minimum_iterations"] == 1 for case in cases))
        path = REPO / "crates/scupper-mac/tests/r4_native_mutations.py"
        namespace = {key: REPO / value for key, value in dict(
            SOURCE="crates/scupper-darwin/src/sys.rs", NATIVE="crates/scupper-mac/src/native/mod.rs",
            ARTIFACT_NATIVE="crates/scupper-mac/src/native/artifacts.rs", UAPI_NATIVE="crates/scupper-mac/src/native/uapi.rs", UAPI_CODEC="crates/scupper-mac/src/decode/uapi.rs").items()}
        node = next(n for n in ast.parse(path.read_text()).body if isinstance(n, ast.Assign)
                    and n.targets[0].id == "CHILD_MUTANTS")
        mutants = eval(compile(ast.Expression(node.value), str(path), "eval"), namespace)
        uapi = [m for m in mutants if m[0].startswith("uapi-")]
        self.assertEqual(len(uapi), 9)
        for name, source, before, after, case in uapi:
            self.assertEqual(source.read_text().count(before), 1, name)
            self.assertNotEqual(before, after)
            self.assertIn(case, REQUIRED)
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        self.assertIn("probe/uapi-stub.c", workflow)
        self.assertIn("qual-out/uapi-*", workflow)
        source = (REPO / "crates/scupper-mac/src/qual/uapi.rs").read_text()
        for encoding in ("base64", "hex(secret, false)", "hex(secret, true)", "secret.as_slice()"):
            self.assertIn(encoding, source)
        self.assertIn('scan(out, &secret)?', source)
        checker = (REPO / "crates/scupper-mac/qualification/check-artifacts.py").read_text()
        self.assertIn("validate_uapi", checker)
        self.assertIn("uapi-secret-scan.json", checker)


if __name__ == "__main__":
    unittest.main()
