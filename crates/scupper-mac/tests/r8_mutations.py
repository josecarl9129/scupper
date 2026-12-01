#!/usr/bin/env python3
"""Portable recursive-descendant assertion mutants; importing the list never runs a campaign."""
from pathlib import Path
import hashlib
import json
import os
import subprocess

ROOT = Path(__file__).resolve().parents[3]
ANCHOR = ROOT / "crates/scupper-mac/src/decode/pfanchor.rs"
CONTROLS = ROOT / "crates/scupper-mac/src/qual/desc_controls.rs"
R8_MUTANTS = [
    ("skip-first-absent-owned-census", ANCHOR,
     '(false, Text::Missing, None) => {',
     '(false, Text::Missing, _) => {',
     "decode::pfanchor::tests::absent_owned_path_rejects_kernel_presence_on_either_take"),
    ("skip-second-absent-owned-census", ANCHOR,
     'if census(io, path.as_str())?.is_some() {\n                return Err(SysError::Unknown);\n            }',
     '',
     "decode::pfanchor::tests::absent_owned_path_rejects_kernel_presence_on_either_take"),
    ("skip-descendant-tables", ANCHOR,
     'for flag in ["-sn", "-sT", "-sA", "-sd"] {',
     'for flag in ["-sn", "-sA", "-sd"] {',
     "qual::desc_controls::tests::every_class_and_empty_counterpart_use_recursive_production_read"),
    # -sT lists table objects, with identical bytes at zero and nonzero address
    # cardinalities. Returning empty for this name invents a cardinality rule.
    ("zero-address-persistent-table-is-empty", ANCHOR,
     'if matches!(op, Operation::Extra | Operation::DummynetShow) && !text.is_empty() {',
     'if op == Operation::Extra && text == "q\\n" { return Ok(Text::Present(String::new())); }\n    '
     'if matches!(op, Operation::Extra | Operation::DummynetShow) && !text.is_empty() {',
     "qual::desc_controls::tests::persistent_zero_address_table_is_an_object"),
    ("accept-descendant-depth-nine", ANCHOR,
     'depth >= 8', 'depth > 8',
     "decode::pfanchor::tests::descendant_depth_bound_precedes_component_limit"),
    ("accept-anchor-count-65", ANCHOR,
     '*count > 64', '*count > 65',
     "qual::desc_controls::tests::count_boundary_includes_anchor_and_checks_64_65"),
    ("absent-control-is-measurement", CONTROLS,
     'Some((true, "control read absent".into()))',
     'Some((false, "control read absent".into()))',
     "qual::desc_controls::tests::absent_control_is_violation_with_precedence_and_refusal_is_optional_only"),
    ("anonymous-cleanup-only-flushes-parent", CONTROLS,
     'for source in anonymous_cleanup_sources() {\n                if let Err(error) = load(io, &mut calls, parent, source)',
     'for source in ["\\n"] {\n                if let Err(error) = load(io, &mut calls, parent, source)',
     "qual::desc_controls::tests::cleanup_uses_reviewed_underscore_bytes_and_retained_empty_listings"),
]


def main():
    output = ROOT / "target/r8-mutants"
    output.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_BUILD_JOBS="2", RUST_TEST_THREADS="2")
    originals = {path: path.read_bytes() for _, path, *_ in R8_MUTANTS}
    results = []
    try:
        for name, path, before, after, test in R8_MUTANTS:
            source = originals[path].decode()
            if source.count(before) != 1:
                raise RuntimeError(f"{name}: expected exactly one mutation site")
            path.write_text(source.replace(before, after, 1))
            try:
                command = ["cargo", "test", "-p", "scupper-mac", "--lib", "--all-features", "--locked", test, "--", "--nocapture"]
                result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True,
                                        text=True, timeout=300, check=False)
                log = result.stdout + result.stderr
                (output / f"{name}.log").write_text(log)
                killed = result.returncode != 0 and "test result: FAILED" in log and "assertion" in log
                results.append({"mutant": name, "killed_by_assertion": killed, "exit_code": result.returncode})
            finally:
                path.write_bytes(originals[path])
    finally:
        for path, data in originals.items():
            path.write_bytes(data)
            assert hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(data).digest(), "assertion failed: source restoration"
        (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    assert all(result["killed_by_assertion"] for result in results), "assertion failed: surviving or noncompiling mutant"


if __name__ == "__main__":
    main()
