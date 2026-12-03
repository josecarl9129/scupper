"""Portable executable-identity and redaction regression checks."""
import json
import copy
import hashlib
import os
import re
import ast
from pathlib import Path
import subprocess
import shlex
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

CHECKER = Path(__file__).with_name("check-artifacts.py").resolve()
REPO = CHECKER.parents[3]
SHA256 = "a" * 64


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        target_tmp = os.environ.get("CARGO_TARGET_TMPDIR")
        if target_tmp is None and os.environ.get("CARGO_TARGET_DIR"):
            target_tmp = str(Path(os.environ["CARGO_TARGET_DIR"]) / "tmp")
        if target_tmp is not None:
            Path(target_tmp).mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(prefix=".qual-test-", dir=target_tmp)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.write_json("preflight.json", {"binary_sha256": SHA256})
        for name in ["built-harness-sha256.txt", "executed-harness-sha256.txt"]:
            (self.root / name).write_text(f"{SHA256}  harness\n")
        for name in ["built-abi-sha256.txt", "executed-probe-sha256.txt"]:
            (self.root / name).write_text(f"{SHA256}  abi-probe\n")
        for name in ["built-binaries-sha256.txt", "executed-binaries-sha256.txt"]:
            (self.root / name).write_text(f"{SHA256}  harness\n{SHA256}  abi-probe\n")
        self.result = {"case": "Q-SMOKE", "binary_sha256": SHA256,
                       "verdict": "assumption_holds", "iterations": 1000,
                       "detail": "fixture"}
        self.write_json("Q-SMOKE.json", self.result)
        self.write_json("verdicts.json", [self.result])

    def test_descendant_cases_have_independent_manifest_budgets_and_json(self):
        manifest = json.loads((REPO / "crates/scupper-mac/qualification/manifest.json").read_text())
        cases = {case["id"]: case for case in manifest["cases"]}
        for case in ["Q-DESC-CLASSES", "Q-DESC-HIDDEN-D1", "Q-DESC-HIDDEN-D2"]:
            self.assertEqual(cases[case]["budget_minutes"], {"Q-DESC-CLASSES": 3, "Q-DESC-HIDDEN-D1": 4, "Q-DESC-HIDDEN-D2": 5}[case])
            self.assertEqual(cases[case]["group"], "contracts")
            self.assertEqual(cases[case]["supported_assumptions"], [])
        self.assertEqual(cases["Q-DESC-BOUNDS"]["budget_minutes"], 2)
        self.assertEqual(cases["Q-DESC-BOUNDS"]["minimum_iterations"], 2)
        self.assertEqual(cases["Q-DESC-COUNT"]["budget_minutes"], 4)
        self.assertEqual(cases["Q-DESC-COUNT"]["group"], "contracts")
        self.assertEqual(cases["Q-DESC-COUNT"]["minimum_iterations"], 1)
        self.assertEqual(cases["Q-DESC-COUNT"]["supported_assumptions"], [])
        self.assertEqual(cases["Q-DESCENDANTS"]["budget_minutes"], 3)
        worker = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        self.assertIn('("Q-DESC-CLASSES", super::desc_controls::classes)', worker)
        self.assertIn('("Q-DESC-BOUNDS", super::desc_controls::bounds)', worker)
        self.assertIn('("Q-DESC-COUNT", super::desc_controls::count)', worker)
        for depth in [1, 2]:
            self.assertIn(f'("Q-DESC-HIDDEN-D{depth}", super::desc_controls::hidden_d{depth})', worker)
            self.assertEqual(cases[f"Q-DESC-HIDDEN-D{depth}"]["minimum_iterations"], 12)
        native = (REPO / "crates/scupper-mac/src/qual/desc_controls_native.rs").read_text()
        campaign = native.split("fn campaign(", 1)[1].split("pub(super) fn classes(", 1)[0]
        self.assertLess(campaign.index("controls::reserve_bound_sample("), campaign.index("controls::fixture_root("))
        self.assertLess(campaign.index("controls::reserve_bound_sample("), campaign.index("fresh(&session"))

    def hidden_rows(self):
        from desc_artifacts import HIDDEN_ROUTES, HIDDEN_CHILDREN, PREAMBLE, FOREIGN
        import copy
        def call(command, stdout='', rc=0, source=None):
            return dict(command=['/sbin/pfctl', *command], stdout=stdout, stderr=PREAMBLE,
                        exit_code=rc, stdin=source, timed_out=False, truncated=False)
        rows = []
        for depth in [1, 2]:
            for route, kind in HIDDEN_ROUTES:
                root = f'sq80000/a{len(rows):x}'
                parent = root + ('/x' if depth == 2 else '')
                path = parent + '/' + HIDDEN_CHILDREN.get(route, '_pf')
                parent = path.rsplit('/', 1)[0]
                direct = [call(['-a', path, flag]) for flag in ['-sr', '-sn', '-sT', '-sA', '-sd']]
                direct.append(call(['-a', path, '-t', 'q', '-T', 'show']))
                attempt = (call(['-a', path, '-t', 'q', '-T', 'add', '192.0.2.9'], rc=1)
                           if route.startswith('table-add') else
                           call(['-o', 'none', '-a', parent if route.startswith('inline-') else path, '-f', '-'],
                                rc=1, source='fixture source'))
                read = dict(root=root, recursive=False, descendants_reviewed=False, adapter_result='Ok(None)' if depth == 1 else FOREIGN,
                            calls=[call(['-a', root, '-sr'])], kernel_calls=[])
                recursive = dict(copy.deepcopy(read), recursive=True, adapter_result='Ok(None)')
                observation = dict(phase='after-attempt', direct=copy.deepcopy(direct), populated_classes=[],
                                   parent_text=call(['-a', parent, '-sA']), parent_verbose=call(['-a', parent, '-sA', '-v']),
                                   kernel_parent=dict(path=parent, cap=256, result={'Ok': []}),
                                   production=read, measurement_recursive=recursive)
                ancestors = []
                ancestor_path = root
                for name in path[len(root) + 1:].split('/'):
                    ancestors.append(dict(path=ancestor_path, name=name,
                                          text=call(['-a', ancestor_path, '-sA']),
                                          verbose=call(['-a', ancestor_path, '-sA', '-v']),
                                          kernel=dict(path=ancestor_path, cap=256, result={'Ok': []}),
                                          kernel_lists_name=False, text_lists_name=False))
                    ancestor_path += '/' + name
                observation['ancestors'] = ancestors
                if '/' in HIDDEN_CHILDREN.get(route, ''):
                    ancestors[-1]['kernel']['result'] = {'Ok': None}
                    observation['kernel_parent'] = ancestors[-1]['kernel']
                rows.append(dict(root=root, fixture_path=path, depth=depth, route=route, **{'class': kind},
                                 calls=[attempt, *direct, *[a[key] for a in ancestors for key in ['text', 'verbose']]], fresh_calls=[], duration_ms=1, findings=[],
                                 missing=dict(path=path, parent=parent, target_kernel=None,
                                              parent_kernel=None if '/' in HIDDEN_CHILDREN.get(route, '') else [], direct=direct),
                                 attempt=attempt, observations=[observation], cleanup={'Ok': {'configuration_absent': True}}))
        return rows

    def test_hidden_artifacts_require_all_routes_raw_missing_rows_and_both_read_modes(self):
        from desc_artifacts import validate_hidden_rows
        import copy
        rows = self.hidden_rows()
        validate_hidden_rows(rows, 'assumption_holds')
        mutations = [lambda r: r.pop(),
                     lambda r: r[0]['missing']['direct'].pop(),
                     lambda r: r[0]['attempt'].update(exit_code=0),
                     lambda r: r[0]['attempt'].update(timed_out=True),
                     lambda r: r[0]['observations'][0]['production'].update(recursive=True),
                     lambda r: r[0]['observations'][0]['measurement_recursive'].update(adapter_result='Err(Unknown)'),
                     lambda r: r[0]['observations'][0]['kernel_parent'].update(cap=64),
                     lambda r: r[0].update(cleanup={'Err': 'retained content'}),
                     lambda r: r[0]['observations'][0]['direct'][0].update(command=['/sbin/pfctl', '-a', 'other', '-sr'])]
        for mutate in mutations:
            broken = copy.deepcopy(rows)
            mutate(broken)
            with self.assertRaises(ValueError):
                validate_hidden_rows(broken, 'assumption_holds')

    def violating_hidden_rows(self, depth=1, mode='production', index=0, kind='filter', route=None):
        from desc_artifacts import FOREIGN
        row = next(row for row in self.hidden_rows() if row['depth'] == depth and (route is None or row['route'] == route))
        row['attempt']['exit_code'] = 0
        observation = row['observations'][0]
        observation['direct'][index]['stdout'] = 'populated content\n'
        observation['populated_classes'] = [kind]
        if route is not None:
            for ancestor in observation['ancestors']:
                ancestor['kernel']['result'] = {'Ok': [ancestor['name']]}
                ancestor['kernel_lists_name'] = True
                visible = ancestor['name'] != '_pf'
                ancestor['text_lists_name'] = visible
                for field in ['text', 'verbose']:
                    ancestor[field]['stdout'] = f"  {ancestor['path']}/{ancestor['name']}\n" if visible else ''
            observation['parent_text'] = observation['ancestors'][-1]['text']
            observation['parent_verbose'] = observation['ancestors'][-1]['verbose']
            observation['kernel_parent'] = observation['ancestors'][-1]['kernel']
        for read_mode in ['production', 'measurement_recursive']:
            observation[read_mode]['adapter_result'] = 'Ok(None)' if read_mode == mode else FOREIGN
        row['findings'] = [[True, f"{row['fixture_path']}: class={row['class']}; route={row['route']}; absent_modes={mode}"]]
        return [row]

    def test_populated_listed_x_stays_foreign_and_cannot_qualify(self):
        from desc_artifacts import FOREIGN, validate_hidden_rows
        import copy
        for depth in [1, 2]:
            rows = self.violating_hidden_rows(depth, route='table-add-x', index=2, kind='table')
            row = rows[0]
            observation = row['observations'][0]
            self.assertTrue(observation['ancestors'][-1]['text_lists_name'])
            self.assertTrue(observation['ancestors'][-1]['kernel_lists_name'])
            for mode in ['production', 'measurement_recursive']:
                observation[mode]['adapter_result'] = FOREIGN
            row['findings'] = [[False, 'populated _x rejected as foreign content']]
            validate_hidden_rows(rows, 'inconclusive', depth=depth)
            holds_rows = [candidate for candidate in self.hidden_rows() if candidate['depth'] == depth]
            refused = copy.deepcopy(row)
            refused['attempt']['exit_code'] = 1
            refused['findings'] = []
            holds_rows = [refused if candidate['route'] == row['route'] else candidate for candidate in holds_rows]
            with self.assertRaisesRegex(ValueError, '^hidden population evidence mismatch$'):
                validate_hidden_rows(holds_rows, 'assumption_holds', depth=depth)
            for mode in ['production', 'measurement_recursive']:
                broken = copy.deepcopy(rows)
                broken[0]['observations'][0][mode]['adapter_result'] = 'Ok(None)'
                with self.assertRaises(ValueError):
                    validate_hidden_rows(broken, 'inconclusive', depth=depth)

    def test_hidden_split_cases_accept_only_their_own_complete_depth_matrix(self):
        from desc_artifacts import validate_hidden_rows
        for depth in [1, 2]:
            rows = [row for row in self.hidden_rows() if row['depth'] == depth]
            validate_hidden_rows(rows, 'assumption_holds', depth=depth)
            with self.assertRaises(ValueError):
                validate_hidden_rows(rows, 'assumption_holds', depth=3-depth)

    def test_extended_deadman_cap_is_carried_only_by_the_contracts_group(self):
        arm = self.qualification_step('Arm independent launchd restore')
        self.assertIn('arm --group ${{ matrix.group }} --after "$after"', arm)
        native = (REPO / 'crates/scupper-mac/src/qual/native.rs').read_text()
        self.assertIn('options.after > max_arm_seconds(&options.group)', native)
        self.assertIn('<string>--group</string><string>{group}</string>', native)
        self.assertIn('group: options.group.clone()', native)

    def test_hidden_violation_requires_either_mode_at_each_depth_and_exact_finding(self):
        from desc_artifacts import validate_hidden_rows
        for depth in [1, 2]:
            for mode in ['production', 'measurement_recursive']:
                rows = self.violating_hidden_rows(depth, mode)
                validate_hidden_rows(rows, 'contract_violation', depth=depth)
                for weaker in ['inconclusive', 'assumption_holds']:
                    with self.assertRaises(ValueError):
                        validate_hidden_rows(rows, weaker, depth=depth)
                rows[0]['findings'][0][1] = 'unrelated path'
                with self.assertRaises(ValueError):
                    validate_hidden_rows(rows, 'contract_violation')
                rows[0]['findings'] = []
                with self.assertRaises(ValueError):
                    validate_hidden_rows(rows, 'inconclusive')
                rows[0]['observations'][0]['direct'][0]['stdout'] = ''
                rows[0]['observations'][0]['populated_classes'] = []
                with self.assertRaises(ValueError):
                    validate_hidden_rows(rows, 'contract_violation')
                validate_hidden_rows(rows, 'inconclusive')

    def test_hidden_population_includes_table_addresses_and_children(self):
        from desc_artifacts import validate_hidden_rows
        for index, kind in [(5, 'table-addresses'), (3, 'children')]:
            rows = self.violating_hidden_rows(index=index, kind=kind)
            validate_hidden_rows(rows, 'contract_violation')
            with self.assertRaises(ValueError):
                validate_hidden_rows(rows, 'inconclusive')

    def test_new_hidden_routes_require_ancestor_evidence_and_strong_verdicts(self):
        from desc_artifacts import HIDDEN_CHILDREN, validate_hidden_rows
        import copy
        for depth in [1, 2]:
            for route, child in HIDDEN_CHILDREN.items():
                for mode in ['production', 'measurement_recursive']:
                    rows = self.violating_hidden_rows(depth, mode, index=5, kind='table-addresses', route=route)
                    self.assertTrue(rows[0]['fixture_path'].endswith('/' + child))
                    validate_hidden_rows(rows, 'contract_violation', depth=depth)
                    case = f'Q-DESC-HIDDEN-D{depth}'
                    self.write_json(f'desc-hidden-d{depth}.json', rows)
                    self.write_json(f'{case}.json', dict(self.result, case=case, verdict='contract_violation'))
                    self.write_json('Q-SMOKE.json', self.result)
                    self.write_json('verdicts.json', [self.result])
                    checked = self.check()
                    self.assertEqual(checked.returncode, 0, checked.stderr)
                    for weaker in ['inconclusive', 'assumption_holds']:
                        self.write_json(f'{case}.json', dict(self.result, case=case, verdict=weaker))
                        self.assertNotEqual(self.check().returncode, 0)
                    (self.root / f'{case}.json').unlink()
                    for mutate in [lambda r: r[0]['observations'][0]['ancestors'].pop(),
                                   lambda r: r[0]['observations'][0]['ancestors'][0].update(path='other'),
                                   lambda r: r[0]['observations'][0]['ancestors'][0].update(kernel_lists_name=False),
                                   lambda r: r[0]['observations'][0]['ancestors'][0].update(text_lists_name=None)]:
                        broken = copy.deepcopy(rows)
                        mutate(broken)
                        with self.assertRaises(ValueError):
                            validate_hidden_rows(broken, 'contract_violation', depth=depth)

    def test_hidden_true_finding_cannot_be_downgraded_even_without_observations(self):
        from desc_artifacts import validate_hidden_rows
        rows = self.hidden_rows()[:1]
        rows[0].update(attempt=None, observations=[], findings=[[True, 'retained violation']])
        with self.assertRaises(ValueError):
            validate_hidden_rows(rows, 'inconclusive')

    def test_hidden_checker_rejects_missing_evidence_and_incomplete_matrix(self):
        for case, artifact, depth in [('Q-DESC-HIDDEN', 'desc-hidden.json', None),
                                      ('Q-DESC-HIDDEN-D1', 'desc-hidden-d1.json', 1),
                                      ('Q-DESC-HIDDEN-D2', 'desc-hidden-d2.json', 2)]:
            for verdict in ['assumption_holds', 'inconclusive']:
                result = dict(self.result, case=case, verdict=verdict)
                self.write_json(f'{case}.json', result)
                checked = self.check()
                self.assertNotEqual(checked.returncode, 0)
                self.assertIn(f'{case}: invalid hidden evidence', checked.stderr)
            result = dict(self.result, case=case)
            self.write_json(f'{case}.json', result)
            rows = [row for row in self.hidden_rows() if depth is None or row['depth'] == depth]
            self.write_json(artifact, rows[:-1])
            checked = self.check()
            self.assertNotEqual(checked.returncode, 0)
            self.assertIn('hidden route matrix incomplete', checked.stderr)
            (self.root / f'{case}.json').unlink()
            (self.root / artifact).unlink()

    def test_hidden_checker_rejects_downgraded_violation_at_each_depth(self):
        for depth in [1, 2]:
            for mode in ['production', 'measurement_recursive']:
                for verdict in ['inconclusive', 'assumption_holds']:
                    case = f'Q-DESC-HIDDEN-D{depth}'
                    self.write_json(f'{case}.json', dict(self.result, case=case, verdict=verdict))
                    self.write_json(f'desc-hidden-d{depth}.json', self.violating_hidden_rows(depth, mode))
                    checked = self.check()
                    self.assertNotEqual(checked.returncode, 0)
                    self.assertIn(f'{case}: invalid hidden evidence', checked.stderr)
                    (self.root / f'{case}.json').unlink()

    def test_hidden_missing_evidence_requires_explicit_pre_mutation_environment_reason(self):
        case = 'Q-DESC-HIDDEN-D2'
        result = dict(self.result, case=case, verdict='inconclusive', iterations=0, evidence=[],
                      detail='environment failure before fixture mutation: prior hidden cleanup failed')
        self.write_json(f'{case}.json', result)
        self.assertEqual(self.check().returncode, 0)
        for field, value in [('detail', 'environment failure'), ('iterations', 1), ('evidence', [{}]),
                             ('detail', 'environment failure before fixture mutation: ')]:
            self.write_json(f'{case}.json', dict(result, **{field: value}))
            checked = self.check()
            self.assertNotEqual(checked.returncode, 0)
            self.assertIn(f'{case}: invalid hidden evidence', checked.stderr)

    def test_hidden_cleanup_failure_reaches_restore_and_blocks_the_next_case(self):
        native = (REPO / 'crates/scupper-mac/src/qual/desc_controls_native.rs').read_text()
        hidden = native.split('fn hidden(', 1)[1]
        marker = 'desc-hidden-cleanup-failure.json'
        self.assertLess(hidden.index(f'out.join("{marker}").exists()'), hidden.index('controls::fixture_root('))
        self.assertIn(f'write_json(out, "{marker}", &row)', hidden)
        self.assertIn('desc_hidden::campaign(&[depth]', hidden)
        restore = (REPO / 'crates/scupper-mac/src/qual/resources.rs').read_text()
        self.assertIn(f'out.join("{marker}")', restore)
        self.assertIn('hidden case cleanup failed before Q-RESTORE', restore)

    def direct_fixture(self):
        from direct_artifacts import REQUIRED
        raws = {
            "spawn": dict(pid=123, source_fd=10, source_getfd=1, return_codes=[0] * 16,
                          child_fd3_getfd="not observable"),
            "alive": dict(pid=123, alive=True, observed_ms=3000),
            "socket": dict(fd=11, appeared_ms=50, name="utun7"),
            "kernel_socket": dict(matches=1, unit=7, observed=True),
            "uapi": dict(sent=7, reply="errno=0\n\n"),
            "offsets": dict(socket_info=136, socket_fdinfo=160),
            "shared_identity": dict(matches=1, own=42, all_equal_nonzero=True),
            "independent_identity": dict(own=42, other=43),
            "dup_identity": dict(own=42, duplicate=42),
            "uapi_peer": dict(rc=0, peer=123, pid=123, length=4, expected_length=4),
            "child_killed": dict(killed=True),
            "holder_killed": dict(killed=True),
            "held_after_child": dict(present=True, connect_rc=-1, errno=16, child_alive=True),
            "held_after_holder": dict(present=True, connect_rc=-1, errno=16, child_alive=True),
            "release_after_close": dict(connect_rc=10, present=False, elapsed_ms=50),
            "release_after_both": dict(connect_rc=10, present=False, elapsed_ms=50, child_killed=True),
            "cleanup": dict(no_added_utun=True, before_rc=0, after_rc=0, processes_clean=True, paths_clean=True),
        }
        return {"events": [dict(event="direct-result", id=id, status="pass", raw=raws[id])
                           for id in REQUIRED] +
                          [dict(event="direct-verdict", verdict="assumption_holds")]}

    def save_direct(self, value, verdict):
        # Invalid artifacts are quarantined; each subtest starts with fresh cases.
        self.write_json("Q-SMOKE.json", self.result)
        self.write_json("verdicts.json", [self.result])
        record = dict(self.result, case="Q-PROBE-UTUN-DIRECT", verdict=verdict, iterations=1,
                      evidence=[dict(stdout=json.dumps(value), exit_code=0, timed_out=False,
                                     truncated=False)])
        self.write_json("Q-PROBE-UTUN-DIRECT.json", record)

    def test_direct_holds_and_each_required_false_is_a_violation(self):
        value = self.direct_fixture()
        self.save_direct(value, "assumption_holds")
        self.assertEqual(self.check().returncode, 0)
        false_values = {
            "spawn": dict(pid=-1), "alive": dict(alive=False),
            "socket": dict(fd=-1), "kernel_socket": dict(matches=0),
            "uapi": dict(reply="errno=5\n\n"), "offsets": dict(socket_info=135),
            "shared_identity": dict(all_equal_nonzero=False),
            "independent_identity": dict(other=42), "dup_identity": dict(duplicate=43),
            "uapi_peer": dict(peer=124), "child_killed": dict(killed=False),
            "holder_killed": dict(killed=False), "held_after_child": dict(present=False),
            "held_after_holder": dict(child_alive=False),
            "release_after_close": dict(connect_rc=-1, present=True),
            "release_after_both": dict(connect_rc=-1, present=True),
            "cleanup": dict(no_added_utun=False),
        }
        for id, changes in false_values.items():
            with self.subTest(id=id):
                bad = copy.deepcopy(value)
                row = next(row for row in bad["events"] if row.get("id") == id)
                row["raw"].update(changes)
                row["status"] = "fail"
                bad["events"][-1]["verdict"] = "contract_violation"
                self.save_direct(bad, "contract_violation")
                self.assertEqual(self.check().returncode, 0)
                self.save_direct(bad, "assumption_holds")
                self.assertNotEqual(self.check().returncode, 0)
                row["status"] = "pass"
                bad["events"][-1]["verdict"] = "assumption_holds"
                self.save_direct(bad, "assumption_holds")
                self.assertNotEqual(self.check().returncode, 0)

    def test_direct_environment_errors_and_measurement_only_rows(self):
        from direct_artifacts import REQUIRED
        for id in REQUIRED:
            with self.subTest(id=id):
                value = self.direct_fixture()
                row = next(row for row in value["events"] if row.get("id") == id)
                row.update(status="env_error", raw=dict(reason="SDK observation unavailable", errno=1))
                value["events"][-1]["verdict"] = "inconclusive"
                self.save_direct(value, "inconclusive")
                self.assertEqual(self.check().returncode, 0)
        for status in ("pass", "fail", "env_error"):
            value = self.direct_fixture()
            for id in ("adopt-generic", "adopt-wrong", "listener-peer", "stderr-capture"):
                value["events"].append(dict(event="direct-measurement", id=id, status=status,
                                            raw=dict(mode=2, peer=999)))
            self.save_direct(value, "assumption_holds")
            self.assertEqual(self.check().returncode, 0)
        value = self.direct_fixture()
        value["events"][0].update(status="env_error", raw=dict(reason="spawn unavailable"))
        value["events"][1].update(status="fail", raw=dict(alive=False, observed_ms=3000))
        value["events"][-1]["verdict"] = "contract_violation"
        self.save_direct(value, "contract_violation")
        self.assertEqual(self.check().returncode, 0)

    def test_direct_rejects_incomplete_duplicate_and_unexplained_rows(self):
        for change in ("missing", "duplicate", "unknown", "unexplained", "declaration"):
            with self.subTest(change=change):
                value = self.direct_fixture()
                if change == "missing":
                    value["events"].pop(0)
                elif change == "duplicate":
                    value["events"].append(copy.deepcopy(value["events"][0]))
                elif change == "unknown":
                    value["events"][0]["id"] = "unknown"
                elif change == "unexplained":
                    value["events"][0].update(status="env_error", raw={})
                else:
                    value["events"][-1]["verdict"] = "inconclusive"
                self.save_direct(value, "assumption_holds")
                self.assertNotEqual(self.check().returncode, 0)
        self.save_direct(self.direct_fixture(), "assumption_holds")
        record = json.loads((self.root / "Q-PROBE-UTUN-DIRECT.json").read_text())
        record["evidence"][0]["truncated"] = True
        self.write_json("Q-PROBE-UTUN-DIRECT.json", record)
        self.assertNotEqual(self.check().returncode, 0)

    @unittest.skipUnless(sys.platform == "darwin", "requires the Darwin SDK")
    def test_direct_compiles_with_native_ci_flags(self):
        command = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-v",
                   str(REPO / "crates/scupper-mac/qualification/probes/utun-direct.c"),
                   "-framework", "SystemConfiguration", "-framework", "CoreFoundation",
                   "-o", str(self.root / "probe-utun-direct")]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def qualification_step(self, name):
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        step = workflow.split("      - name: " + name + "\n", 1)[1]
        return re.split(r"^      - (?:name:|uses:)", step, maxsplit=1, flags=re.M)[0]

    def workflow_value(self, value, group):
        """Evaluate the native job's small expression grammar, failing on others."""
        expression = value.removeprefix('${{').removesuffix('}}').strip()
        expression = expression.replace('matrix.group', 'group').replace('&&', ' and ').replace('||', ' or ')
        def evaluate(node):
            if isinstance(node, ast.Constant):
                return node.value
            if isinstance(node, ast.Name) and node.id == 'group':
                return group
            if isinstance(node, ast.BoolOp):
                values = [evaluate(item) for item in node.values]
                if isinstance(node.op, ast.And):
                    return next((item for item in values if not item), values[-1])
                return next((item for item in values if item), values[-1])
            if isinstance(node, ast.Compare) and len(node.ops) == 1:
                left, right = evaluate(node.left), evaluate(node.comparators[0])
                if isinstance(node.ops[0], ast.Eq):
                    return left == right
                if isinstance(node.ops[0], ast.NotEq):
                    return left != right
            self.fail(f'unsupported workflow expression: {value}')
        return evaluate(ast.parse(expression, mode='eval').body)

    def test_every_native_group_fits_all_step_ceilings(self):
        workflow = (REPO / '.github/workflows/ci.yml').read_text()
        native = workflow.split('  macos-native:\n', 1)[1].split('\n  leaktest:', 1)[0]
        groups = re.search(r'^        group: \[(.+)\]$', native, re.M)[1].split(', ')
        job_timeout = re.search(r'^    timeout-minutes: (.+)$', native, re.M)[1]
        steps = re.split(r'^      - (?:name:|uses:) ', native, flags=re.M)[1:]
        manifest = json.loads((REPO / 'crates/scupper-mac/qualification/manifest.json').read_text())
        expected_setup = dict(smoke=35, base=40, tool=41, child=41, store=40, pf=41,
                              **{'tool-mutants': 37, 'child-mutants': 37, 'pf-x': 41, 'pf-x-stale': 41,
                                 'probe': 42, 'probe-hijack': 42, 'contracts': 41})
        for group in groups:
            with self.subTest(group=group):
                ceilings = {}
                for step in steps:
                    name = step.splitlines()[0]
                    condition = re.search(r'^        if: (.+)$', step, re.M)
                    if condition and condition[1] != 'always()' and not self.workflow_value(condition[1], group):
                        continue
                    timeout = re.search(r'^        timeout-minutes: (.+)$', step, re.M)
                    self.assertIsNotNone(timeout, f'{group}: missing step ceiling: {name}')
                    ceilings[name] = self.workflow_value(timeout[1], group)
                    self.assertGreater(ceilings[name], 0)
                job_minutes = self.workflow_value(job_timeout, group)
                self.assertEqual(job_minutes, manifest['group_budgets'].get(group, manifest)['cell_budget_minutes'])
                self.assertEqual(ceilings['Restore qualification state'], 22 if group == 'contracts' else 10)
                run_name = ('Kill native tool spawn mutants and confirm restored baseline'
                            if group == 'tool-mutants' else 'Kill native child mutants and confirm restored baseline'
                            if group == 'child-mutants' else 'Run qualification cell')
                setup = sum(value for name, value in ceilings.items()
                            if name not in [run_name, 'Restore qualification state',
                                            'Stop dead-man and export evidence',
                                            'Check artifact redaction and executable identity',
                                            'Summarize verdicts', 'actions/upload-artifact@v4'])
                self.assertEqual(setup, expected_setup[group])
                self.assertLessEqual(sum(ceilings.values()), job_minutes,
                                     f'{group}: {ceilings}')
                if group == 'contracts':
                    after = int(re.search(r'= contracts ]; then after=(\d+);', native)[1])
                    self.assertGreater(after, ceilings[run_name] * 60 + 2 * 600 + 60)
                    # Setup, export and artifact checks must fit around the timer.
                    self.assertGreater(job_minutes * 60, after + (setup + 1 + 4) * 60)

    def test_restore_and_export_have_independent_always_deadlines(self):
        restore = self.qualification_step("Restore qualification state")
        export = self.qualification_step("Stop dead-man and export evidence")
        for step, timeout in [(restore, "${{ matrix.group == 'contracts' && 22 || 10 }}"), (export, '1')]:
            self.assertIn("if: always()", step)
            self.assertIn(f"timeout-minutes: {timeout}\n", step)
        self.assertIn('exit "$restore_status"', restore)
        self.assertNotIn("/usr/bin/tar", restore)
        self.assertNotIn("restore_status", export)
        # The export gate must cover every launchd campaign mode, even if restore
        # timed out before reaching its normal stop-writers phase.
        jobs = (REPO / "crates/scupper-mac/src/qual/jobs.rs").read_text()
        modes = re.findall(r'"([a-z0-9-]+)"', jobs.split("MODES:", 1)[1].split("];", 1)[0])
        loop = export.split("for mode in ", 1)[1].split("; do", 1)[0].split()
        self.assertEqual(loop, modes)

    def test_failed_or_interrupted_restore_still_exports_only_after_workers_stop(self):
        restore = self.qualification_step("Restore qualification state")
        export = self.qualification_step("Stop dead-man and export evidence")
        source = self.root / "evidence"
        source.mkdir()
        (source / "preflight.json").write_text('{}')
        (source / "Q-DESC-BOUNDS.json").write_text('preserved verdict')
        (source / "storage.dmg").write_text('excluded')
        restore_command = self.root / "restore-command"
        restore_command.write_text('#!/bin/bash\nexit 7\n')
        restore_command.chmod(0o755)
        launchctl = self.root / "launchctl"
        launchctl.write_text('''#!/bin/bash
service="$2"
case "$1" in
  bootout)
    if [ "$service" = "$BLOCKED_SERVICE" ]; then exit 1; fi
    if [ "$service" = system/net.scupper.qual.restore ]; then rm -f deadman-alive; fi
    exit 0 ;;
  print)
    if [ "$service" = "$BLOCKED_SERVICE" ]; then exit 0; fi
    if [ "$service" = system/net.scupper.qual.restore ] && [ -f deadman-alive ]; then exit 0; fi
    exit 113 ;;
esac
exit 1
''')
        launchctl.chmod(0o755)

        def script(step):
            body = step.split("        run: |\n", 1)[1]
            body = "\n".join(line[10:] for line in body.splitlines())
            return (body.replace("/usr/bin/sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT ", "")
                    .replace("/usr/bin/sudo ", "")
                    .replace("/private/var/db/scupper-qual/evidence", shlex.quote(str(source)))
                    .replace("/private/var/db/scupper-qual/scupper-mac-qual", shlex.quote(str(restore_command)))
                    .replace("/bin/launchctl", shlex.quote(str(launchctl))))

        failed = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script(restore)],
                                cwd=self.root, capture_output=True, text=True)
        self.assertEqual(failed.returncode, 7, failed.stderr)
        # Running the independent step also models a restore step killed before
        # it could execute any export or stop-deadman commands.
        for blocked in ["system/net.scupper.qual.restore", "system/net.scupper.qual.r4-contracts", ""]:
            with self.subTest(blocked=blocked):
                (self.root / "deadman-alive").touch()
                env = dict(os.environ, BLOCKED_SERVICE=blocked)
                exported = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script(export)],
                                          cwd=self.root, env=env, capture_output=True, text=True)
                verdict = self.root / "qual-out/Q-DESC-BOUNDS.json"
                self.assertEqual(exported.returncode, 1 if blocked else 0, exported.stderr)
                self.assertEqual(verdict.exists(), not blocked)
                if not blocked:
                    self.assertEqual(verdict.read_text(), "preserved verdict")
                    self.assertFalse((self.root / "qual-out/storage.dmg").exists())

    def test_launchd_case_progress_reaches_run_stdout_before_worker_completion(self):
        native = (REPO / "crates/scupper-mac/src/qual/native.rs").read_text()
        save = native.split("fn save_case(", 1)[1].split("fn capture(", 1)[0]
        self.assertIn('println!("{}", super::progress::line(result))', save)
        tool = (REPO / "crates/scupper-mac/src/qual/tool.rs").read_text()
        wait = tool.split("pub(super) fn launch_job(", 1)[1].split("fn group_gone(", 1)[0]
        self.assertLess(wait.index("report_progress(out, &mut progress)?"), wait.index("if record.exists()"))
        self.assertIn('println!("{line}")', tool.split("fn report_progress(", 1)[1].split("pub(super) fn launch_job(", 1)[0])

    def desc_rows(self, bounds=False, count=False):
        from desc_artifacts import FOREIGN, BOUND, BUDGET
        import copy
        names = (["Count"] if count else ["Depth", "Budget"] if bounds else
                 [f"{kind}-{level}" for level in ["child", "grandchild"]
                  for kind in ["table-addresses", "table-zero", "dummynet", "nat", "rdr"]]
                 + ["mixed", "doubled", "anonymous-nat"])
        rows = []
        for name in names:
            phases = ([('last-accepted', 'Ok(None)'), ('injected-budget', BUDGET), ('uninjected-counterpart', 'Ok(None)')]
                      if name == 'Budget' else [('last-accepted', 'Ok(None)'), ('first-rejected', 'Err(Unknown)' if name == 'Depth' else BOUND)]) if bounds or count else (
                     [('populated', FOREIGN)] + ([('translation-removed', FOREIGN), ('table-removed', FOREIGN)] if name == 'mixed' else [])
                     + [('empty-counterpart', 'Ok(None)')])
            calls = [dict(command=['/sbin/pfctl', '-a', 'sq80000/a0/c', flag], stdin=None,
                          exit_code=0, stdout={'-sT': 'q\n', '-sn': 'rdr on lo0\n' if name.startswith('rdr') else 'nat on lo0\n', '-sd': 'dummynet in quick\n'}[flag],
                          stderr='No ALTQ support in kernel\nALTQ related functions disabled\n',
                          started_unix_ms=0, elapsed_ms=0, timed_out=False, truncated=False)
                     for flag in ['-sT', '-sn', '-sd']]
            table = dict(calls[0], command=['/sbin/pfctl', '-a', 'sq80000/a0/c', '-t', 'q', '-T', 'show'],
                         stdout='' if name.startswith('table-zero') else '192.0.2.9\n')
            calls.append(table)
            reads = [dict(phase=phase, adapter_result=outcome, expected=outcome, duration_ms=1) for phase, outcome in phases]
            # Native adapter evidence is constructed independently of the checked reads.
            adapter_outcomes = {
                'populated': 'Err(Failed("foreign content in owned anchor"))',
                'translation-removed': 'Err(Failed("foreign content in owned anchor"))',
                'table-removed': 'Err(Failed("foreign content in owned anchor"))',
                'empty-counterpart': 'Ok(None)', 'last-accepted': 'Ok(None)',
                'first-rejected': 'Err(Unknown)' if name == 'Depth' else 'Err(Failed("descendant bound exceeded"))',
                'injected-budget': 'Err(Failed("descendant measurement budget exhausted"))',
                'uninjected-counterpart': 'Ok(None)',
            }
            adapter_reads = [dict(calls=[dict(copy.deepcopy(call), started_unix_ms=10) for call in calls],
                                  recursive=True, adapter_result=adapter_outcomes[phase],
                                  successful_steps=8 if phase == 'injected-budget' else 10,
                                  injected_after=8 if phase == 'injected-budget' else None)
                             for phase, _ in phases]
            rows.append(dict(name=name, fixture_path='sq80000/a0/c', depth=1,
                             **{'class': 'mixed' if name == 'mixed' else name.split('-child')[0].split('-grandchild')[0] if name.startswith('table-') else 'dummynet' if name.startswith('dummynet') else 'rdr' if name.startswith('rdr') else 'nat'},
                             calls=calls, fresh_calls=calls, reads=reads, adapter_reads=adapter_reads,
                             findings=[], duration_ms=10, phase_durations_ms={'setup': 1, 'traversal': 1, 'cleanup': 1}, cleanup={'Ok': {'configuration_absent': True}}))
            if bounds or count:
                rows[-1]['fixture_path'] = 'sq80000/a0'
            if name == 'Depth':
                proof = dict(calls[0], command=['/sbin/pfctl', '-a', 'sq80000/a0/a/b/c/d/e/f/g/h', '-sA'],
                             stdout='  sq80000/a0/a/b/c/d/e/f/g/h/i\n')
                rows[-1]['adapter_reads'][1]['calls'] = [proof]
                rows[-1]['reads'][1]['grammar_rejection_call'] = proof
        return rows

    def test_descendant_artifacts_preserve_calls_errors_empty_pairs_and_durations(self):
        from desc_artifacts import validate_desc_rows
        import copy
        for bounds, count in [(False, False), (True, False), (True, True)]:
            rows = self.desc_rows(bounds, count=count)
            validate_desc_rows(rows, bounds=bounds, holds=True, count=count)
            for field in ['fixture_path', 'class', 'depth', 'calls', 'reads', 'adapter_reads', 'fresh_calls', 'duration_ms']:
                broken = copy.deepcopy(rows)
                del broken[0][field]
                with self.assertRaises(ValueError):
                    validate_desc_rows(broken, bounds=bounds, holds=True, count=count)
            for mutation in [lambda row: row['reads'][0].update(adapter_result='Err(Unknown)'),
                             lambda row: row.update(cleanup={'Err': 'cleanup failed'}),
                             lambda row: row['adapter_reads'][0].update(recursive=False),
                             lambda row: row['calls'][0].update(truncated=True),
                             lambda row: row.update(duration_ms=-1)]:
                broken = copy.deepcopy(rows)
                mutation(broken[0])
                with self.assertRaises(ValueError):
                    validate_desc_rows(broken, bounds=bounds, holds=True, count=count)
        rows = self.desc_rows(True)
        rows[1]['adapter_reads'][1]['successful_steps'] = 0
        with self.assertRaises(ValueError):
            validate_desc_rows(rows, bounds=True, holds=True)

    def test_independent_adapter_read_spelling_must_match_checked_foreign_read(self):
        from desc_artifacts import validate_desc_rows
        rows = self.desc_rows()
        row = rows[0]
        self.assertEqual(row['reads'][0]['adapter_result'],
                         'Err(Failed("foreign content in owned anchor"))')
        self.assertEqual(row['adapter_reads'][0]['adapter_result'],
                         row['reads'][0]['adapter_result'])
        validate_desc_rows(rows, holds=True)
        row['adapter_reads'][0]['adapter_result'] = 'Err(ForeignAnchorContent(Translation))'
        with self.assertRaisesRegex(ValueError, 'unrelated result'):
            validate_desc_rows(rows, holds=True)

    def test_count_requires_exactly_the_64_and_65_boundary_reads(self):
        import copy
        from desc_artifacts import BOUND, validate_desc_rows
        rows = self.desc_rows(count=True)
        self.assertEqual([read['phase'] for read in rows[0]['reads']], ['last-accepted', 'first-rejected'])
        self.assertEqual(rows[0]['reads'][1]['adapter_result'], BOUND)
        validate_desc_rows(rows, count=True, holds=True)
        for change in ['missing', 'unknown', 'absent', 'extra']:
            broken = copy.deepcopy(rows)
            row = broken[0]
            if change == 'missing':
                row['reads'].pop()
                row['adapter_reads'].pop()
            elif change == 'extra':
                row['reads'].append(dict(row['reads'][1], phase='beyond-bound'))
                row['adapter_reads'].append(copy.deepcopy(row['adapter_reads'][1]))
            else:
                outcome = 'Err(Unknown)' if change == 'unknown' else 'Ok(None)'
                row['reads'][1].update(adapter_result=outcome, expected=outcome)
                row['adapter_reads'][1]['adapter_result'] = outcome
            with self.assertRaisesRegex(ValueError, 'boundary outcomes incomplete'):
                validate_desc_rows(broken, count=True, holds=True)
        skipped = [{'name': 'Count', 'skipped': True, 'findings': [[False, 'insufficient reservation']]}]
        validate_desc_rows(skipped, count=True, holds=False)
        with self.assertRaises(ValueError):
            validate_desc_rows(skipped, count=True, holds=True)

    def test_count_checker_rejects_missing_65_bound_read(self):
        result = dict(self.result, case='Q-DESC-COUNT')
        self.write_json('Q-DESC-COUNT.json', result)
        rows = self.desc_rows(count=True)
        rows[0]['reads'].pop()
        rows[0]['adapter_reads'].pop()
        self.write_json('desc-count.json', rows)
        checked = self.check()
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn('Q-DESC-COUNT: invalid descendant evidence: descendant boundary outcomes incomplete', checked.stderr)

    def test_descendant_raw_controls_reject_wrong_paths_markers_and_cardinality(self):
        import copy
        from desc_artifacts import validate_desc_rows
        rows = self.desc_rows()
        for index, change in [
            (0, lambda row: row['calls'][0].update(stdout='')),
            (0, lambda row: row['calls'][0]['command'].__setitem__(3, 'sq80000/a0/wrong')),
            (0, lambda row: row['calls'][-1].update(stdout='')),
            (1, lambda row: row['calls'][-1].update(stdout='192.0.2.9\n')),
            (0, lambda row: row['calls'][0].update(started_unix_ms=11)),
        ]:
            broken = copy.deepcopy(rows)
            change(broken[index])
            with self.assertRaises(ValueError):
                validate_desc_rows(broken, holds=True)

    def test_anonymous_refusal_requires_the_actual_rejected_parent_load(self):
        import copy
        from desc_artifacts import validate_desc_rows
        rows = self.desc_rows()
        row = rows[-1]
        row.update(fixture_path='sq80000/a0/n/_1', optional=True, refused=True, reads=[], adapter_reads=[])
        row['calls'] = [dict(row['calls'][0], command=['/sbin/pfctl', '-o', 'none', '-a', 'sq80000/a0/n', '-f', '-'],
                             stdin='anchor {\n nat on lo0 from any to any -> 127.0.0.1\n}\n', exit_code=1)]
        validate_desc_rows(rows, holds=True)
        for change in [lambda call: call['command'].__setitem__(4, 'sq80000/a0/wrong'),
                       lambda call: call.update(stdin=None)]:
            broken = copy.deepcopy(rows)
            change(broken[-1]['calls'][0])
            with self.assertRaises(ValueError):
                validate_desc_rows(broken, holds=True)

    def test_depth_requires_exact_grammar_call_and_skips_are_inconclusive(self):
        import copy
        from desc_artifacts import validate_desc_rows
        rows = self.desc_rows(True)
        for field, value in [('stdout', ''), ('command', ['/sbin/pfctl', '-a', 'wrong', '-sA'])]:
            broken = copy.deepcopy(rows)
            broken[0]['reads'][1]['grammar_rejection_call'][field] = value
            with self.assertRaises(ValueError):
                validate_desc_rows(broken, bounds=True, holds=True)
        rows[1] = {'name': 'Budget', 'skipped': True, 'findings': [[False, 'insufficient reservation']]}
        validate_desc_rows(rows, bounds=True, holds=False)
        with self.assertRaises(ValueError):
            validate_desc_rows(rows, bounds=True, holds=True)

    def test_descendant_holds_requires_complete_artifact_but_inconclusive_retains_wrong_error(self):
        for case, artifact, bounds in [('Q-DESC-CLASSES', 'desc-classes.json', False), ('Q-DESC-BOUNDS', 'desc-bounds.json', True), ('Q-DESC-COUNT', 'desc-count.json', True)]:
            result = dict(self.result, case=case, verdict='assumption_holds')
            self.write_json(f'{case}.json', result)
            self.assertNotEqual(self.check().returncode, 0)
            self.write_json('Q-SMOKE.json', self.result)
            self.write_json('verdicts.json', [self.result])
            self.write_json(f'{case}.json', result)
            rows = self.desc_rows(bounds, count=case == 'Q-DESC-COUNT')
            self.write_json(artifact, rows)
            self.assertEqual(self.check().returncode, 0)
            result['verdict'] = 'inconclusive'
            rows[0]['reads'][0]['adapter_result'] = 'Err(Unknown)'
            rows[0]['findings'] = [[False, 'wrong adapter error']]
            self.write_json(f'{case}.json', result)
            self.write_json(artifact, rows)
            self.assertEqual(self.check().returncode, 0)
            (self.root / f'{case}.json').unlink()

    def test_r8_mutation_sites_are_unique_and_targets_exist_without_running_driver(self):
        import runpy
        mutants = runpy.run_path(str(REPO / 'crates/scupper-mac/tests/r8_mutations.py'))['R8_MUTANTS']
        self.assertGreaterEqual(len(mutants), 5)
        sources = '\n'.join(path.read_text() for path in (REPO / 'crates/scupper-mac/src').rglob('*.rs'))
        for name, path, before, after, test in mutants:
            self.assertEqual(path.read_text().count(before), 1, name)
            self.assertNotEqual(before, after)
            self.assertIn('fn ' + test.split('::')[-1] + '(', sources)

    def write_json(self, name, value):
        (self.root / name).write_text(json.dumps(value))

    def check(self, *arguments, env=None):
        return subprocess.run([sys.executable, "-I", "-B", str(CHECKER), str(self.root), *arguments],
                              capture_output=True, text=True, env=env, check=False)

    def test_flush_precedence_for_all_main_selector_and_cleanup_outcomes(self):
        from itertools import product
        from flush_artifacts import validate_flush_outcomes
        statuses = ('ok', 'environment_issue', 'contract_violation', 'not_run')
        verdicts = ('assumption_holds', 'inconclusive', 'contract_violation',
                    'measurement', 'assumption_refuted')
        for main, selector, cleanup in product(statuses, repeat=3):
            outcomes = {name: dict(status=status, detail=f'{name}: {status}')
                        for name, status in [('main', main), ('selector', selector),
                                             ('cleanup', cleanup)]}
            expected = ('contract_violation' if 'contract_violation' in (main, selector, cleanup)
                        else 'assumption_holds' if main == selector == cleanup == 'ok'
                        else 'inconclusive')
            for verdict in verdicts:
                with self.subTest(main=main, selector=selector, cleanup=cleanup, verdict=verdict):
                    if verdict == expected:
                        validate_flush_outcomes(outcomes, verdict)
                    else:
                        with self.assertRaises(ValueError):
                            validate_flush_outcomes(outcomes, verdict)

    def test_flush_outcomes_require_status_and_detail_including_not_run_reason(self):
        import copy
        from flush_artifacts import validate_flush_outcomes
        valid = {name: dict(status='not_run', detail='fixture unavailable')
                 for name in ('main', 'selector', 'cleanup')}
        for name in valid:
            for change in [lambda value: value.pop(name),
                           lambda value: value[name].pop('status'),
                           lambda value: value[name].pop('detail'),
                           lambda value: value[name].update(status='unknown'),
                           lambda value: value[name].update(detail='  '),
                           lambda value: value[name].update(detail=None)]:
                broken = copy.deepcopy(valid)
                change(broken)
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    validate_flush_outcomes(broken, 'inconclusive')

    def test_flush_checker_checks_case_and_combined_verdicts(self):
        outcomes = dict(main=dict(status='contract_violation', detail='flush failed'),
                        selector=dict(status='environment_issue', detail='fresh fixture unavailable'),
                        cleanup=dict(status='ok', detail='completed'))
        result = dict(self.result, case='Q-FLUSH', verdict='contract_violation')
        self.write_json('flush-outcomes.json', outcomes)
        for filename in ['Q-FLUSH.json', 'verdicts.json']:
            with self.subTest(filename=filename):
                def write_result(verdict):
                    record = dict(result, verdict=verdict)
                    self.write_json(filename, [record] if filename == 'verdicts.json' else record)
                write_result('contract_violation')
                checked = self.check()
                self.assertEqual(checked.returncode, 0, checked.stderr)
                for verdict in ['inconclusive', 'assumption_holds']:
                    self.write_json('Q-SMOKE.json', self.result)
                    self.write_json('verdicts.json', [self.result])
                    write_result(verdict)
                    checked = self.check()
                    self.assertEqual(checked.returncode, 1)
                    self.assertIn('contradicts outcomes', checked.stderr)
                if filename == 'Q-FLUSH.json':
                    (self.root / filename).unlink()
                self.write_json('Q-SMOKE.json', self.result)
                self.write_json('verdicts.json', [self.result])

    def test_missing_flush_outcomes_report_case_verdict_and_detail(self):
        for filename in ['Q-FLUSH.json', 'verdicts.json']:
            for verdict in ['contract_violation', 'inconclusive', 'assumption_holds']:
                with self.subTest(filename=filename, verdict=verdict):
                    self.write_json('Q-SMOKE.json', self.result)
                    self.write_json('verdicts.json', [self.result])
                    result = dict(self.result, case='Q-FLUSH', verdict=verdict,
                                  detail='panic: selector failed')
                    self.write_json(filename, [result] if filename == 'verdicts.json' else result)
                    checked = self.check()
                    self.assertEqual(checked.returncode, 1)
                    self.assertIn('flush-outcomes.json', checked.stderr)
                    self.assertIn(f'Q-FLUSH verdict {verdict!r}', checked.stderr)
                    self.assertIn('panic: selector failed', checked.stderr)
                    self.assertNotIn('missing or invalid executable identity evidence', checked.stderr)
                    if filename == 'Q-FLUSH.json':
                        (self.root / filename).unlink()

    def test_invalid_flush_outcomes_do_not_hide_other_verdict_errors(self):
        result = dict(self.result, case='Q-FLUSH', verdict='contract_violation',
                      detail='panic: selector failed')
        other = dict(self.result, binary_sha256='b' * 64)
        self.write_json('verdicts.json', [result, other])
        for content in ['invalid json', '{}']:
            with self.subTest(content=content):
                self.write_json('Q-SMOKE.json', self.result)
                self.write_json('verdicts.json', [result, other])
                (self.root / 'flush-outcomes.json').write_text(content)
                checked = self.check()
                self.assertEqual(checked.returncode, 1)
                self.assertIn('flush-outcomes.json', checked.stderr)
                self.assertIn("Q-FLUSH verdict 'contract_violation'", checked.stderr)
                self.assertIn('panic: selector failed', checked.stderr)
                self.assertIn('Q-SMOKE: harness SHA256 mismatch', checked.stderr)

    def test_flush_selectors_use_retaining_measurement_loop(self):
        contracts = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        flush = contracts[contracts.index("fn flush_measurement("):]
        self.assertEqual(flush.count("super::super::state_measure::selector_measurements("), 1)
        self.assertNotIn("drop(fresh)", flush)
        helper = (REPO / "crates/scupper-mac/src/qual/state_measure.rs").read_text()
        helper = helper[helper.index("pub(super) fn selector_measurements<"):]
        helper = helper[:helper.index("/// A state read")]
        self.assertEqual(helper.count("connections.push(fresh);"), 1)
        self.assertIn("with_cleanup(", helper)
        self.assertIn("Vec::clear", helper)

    def test_descendant_count_tracks_load_attempts_and_names_reviewed_skip(self):
        contracts = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        descendants = contracts[contracts.index("fn descendants("):contracts.index("fn anchor_lifecycle(")]
        self.assertNotIn("r.iterations = 9", descendants)
        self.assertNotIn("all descendant", descendants)
        measurements = contracts[contracts.index("fn descendant_measurements("):contracts.index("fn kernel_comparison(")]
        self.assertEqual(measurements.count("r.iterations += 1;"), 1)
        self.assertIn("r.iterations += 1;\n                    let load = raw(", measurements)
        self.assertLess(measurements.index("continue;"), measurements.index("r.iterations += 1;"))
        self.assertIn("skipped.push(name);", measurements)
        self.assertIn('"inline-multiline"', measurements)
        self.assertIn('skipped fixtures: {skipped:?}', measurements)
        self.assertIn('r.iterations = 0;', measurements)

    def test_review_sha256_matches_exact_golden_bytes(self):
        goldens = REPO / "crates/scupper-mac/qualification/goldens"
        for build in ["24H232", "25G332"]:
            review = json.loads((goldens / build / "review.json").read_text())
            self.assertEqual(set(review["sha256"]), {"lockdown.txt", "pretunnel-fixture.txt"})
            for name, expected in review["sha256"].items():
                self.assertEqual(hashlib.sha256((goldens / build / name).read_bytes()).hexdigest(), expected,
                                 f"{build}/{name} golden drift")

    def test_historical_fact_provenance_names_evidence_archive(self):
        facts = json.loads((REPO / "crates/scupper-mac/qualification/goldens/25G332/pass2-facts.json").read_text())
        self.assertEqual(facts["provenance"],
                         "25G332 pass-2 evidence archive art26; evidence filenames recorded per fact; historical observations")
        self.assertEqual(facts["related_24H232_review"],
                         "../24H232/measurement-review.json (UDP and rejection measurement pins)")
        for fact in facts["facts"]:
            self.assertTrue(fact["evidence"])

    def test_measurement_reviews_pin_udp_tcp_multiline_and_full_rejections(self):
        goldens = REPO / "crates/scupper-mac/qualification/goldens"
        for build in ["24H232", "25G332"]:
            review = json.loads((goldens / build / "measurement-review.json").read_text())
            self.assertEqual(review["build"], build)
            self.assertIs(review["states_v_reviewed"], True)
            self.assertEqual(review["protocol_allowlist"], ["udp", "tcp"])
            self.assertIs(review["states_vv_reviewed"], False)
            self.assertIs(review["descendants_reviewed"], False)
            self.assertTrue(review["inline_multiline_reviewed"])
            self.assertIn(f"{build}/anchor-children-inline-multiline.json", review["inline_multiline"]["provenance"])
            self.assertEqual(len(review["inline_multiline"]["facts"]), 3)
            observations = review["inline_multiline"]["normalized_observations"]
            self.assertEqual(observations["load"]["exit_code"], 0)
            self.assertEqual(observations["load"]["stdout"], "")
            self.assertEqual(observations["source"], "anchor {\n pass quick on lo0 all no state\n}\n")
            self.assertEqual(observations["parent_filter_stdout"], "anchor all {\n  pass quick on lo0 all no state\n}\n")
            self.assertEqual(observations["inventory_agreement"], "K=T at every level before and after")
            self.assertTrue(observations["after_parent_flush"]["rule_bearing_child_survives"])
            self.assertFalse(observations["after_parent_flush"]["empty_doubled_leaf_survives"])
            tcp = review["states_v_tcp"]
            self.assertEqual(hashlib.sha256((goldens / build / tcp["fixture"]).read_bytes()).hexdigest(), tcp["sha256"])
            text = (goldens / build / tcp["fixture"]).read_text()
            self.assertEqual(text.count("ALL tcp "), 5)
            self.assertEqual(text.count("ESTABLISHED:ESTABLISHED"), 5)
            refusal = review["underscore_flush_refusal"]
            self.assertTrue(refusal["reviewed"])
            self.assertEqual(refusal["classes"], ["rules", "nat", "Tables", "dummynet"])
            self.assertEqual(refusal["exit_code"], 1)
            self.assertEqual(refusal["stdout"], "")
            self.assertEqual(refusal["stderr"], "No ALTQ support in kernel\nALTQ related functions disabled\npfctl: anchor names beginning with '_' cannot be modified from the command line\n")
            self.assertEqual(hashlib.sha256((goldens / build / "states-v.txt").read_bytes()).hexdigest(),
                             review["states_v_sha256"])
            self.assertEqual({row["name"] for row in review["rejections"]}, {"underscore", "inline", "direct-underscore", "direct-grandchild-underscore"})
            for row in review["rejections"]:
                self.assertTrue(row["reviewed"])
                direct = row["name"].startswith("direct-")
                suffix = ("/f00003/_x" if row["name"] == "direct-underscore" else "/f00004/qchild/_x") if direct else ""
                self.assertEqual(row["command"], ["/sbin/pfctl", "-o", "none", "-a", "scupper-qual/children" + suffix, "-f", "-"])
                self.assertEqual(row["exit_code"], 1)
                self.assertEqual(row["stdout"], "")
                if direct:
                    self.assertEqual(row["stdin"], "pass quick on lo0 all no state\n")
                    self.assertIn("CI 45478867692", row["provenance"])
                    self.assertEqual(row["stderr"], "pfctl: Use of -f option, could result in flushing of rules\npresent in the main ruleset added by the system at startup.\nSee /etc/pf.conf for further details.\n\nNo ALTQ support in kernel\nALTQ related functions disabled\npfctl: anchor names beginning with '_' cannot be modified from the command line\n")
                else:
                    self.assertTrue(row["stderr"].endswith("pfctl: Syntax error in config file: pf rules not loaded\n"))
        a = json.loads((goldens / "24H232/measurement-review.json").read_text())["rejections"]
        b = json.loads((goldens / "25G332/measurement-review.json").read_text())["rejections"]
        self.assertEqual(a, b)

    def test_fix8_mutants_have_exactly_one_source_site(self):
        # Inspect the literal assignments only: never import/run the mutation driver.
        tree = ast.parse((REPO / "crates/scupper-mac/tests/r7_mutations.py").read_text())
        paths = {}
        mutants_node = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if (isinstance(node.value, ast.BinOp) and isinstance(node.value.left, ast.Name)
                        and node.value.left.id == "ROOT" and isinstance(node.value.right, ast.Constant)):
                    paths[name] = REPO / node.value.right.value
                if name == "MUTANTS":
                    mutants_node = node.value
        expected = {"underscore-refusal-is-success", "foreign-content-labelled-incomplete",
                    "process-sweep-retries-own-pid", "non-established-tcp-accepted",
                    "direct-underscore-refusal-accepts-any-stderr", "descendant-fixture-ignores-path-length-bound",
                    "path-length-cleanup-rereads-whole-tree", "path-length-budget-guard-ignored",
                    "path-length-altq-only-tables-is-missing", "path-length-mixed-classes-is-absent"}
        found = set()
        for row in mutants_node.elts:
            name = ast.literal_eval(row.elts[0])
            if name not in expected:
                continue
            found.add(name)
            path = paths[row.elts[1].id]
            site = ast.literal_eval(row.elts[2])
            self.assertEqual(path.read_text().count(site), 1, name)
        self.assertEqual(found, expected)

    def test_pass3_descendant_order_skip_and_read_only_flushes(self):
        native = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        start = native.index("for (name, source, suffix) in [")
        end = native.index("let parent = super::super::descendant_measure::fixture_parent(", start)
        campaign = native[start:end]
        names = ["named-inline", "wildcard", "grandchild", "direct-underscore",
                 "direct-grandchild-underscore", "named", "underscore", "inline", "inline-multiline"]
        positions = [campaign.index(f'"{name}"') for name in names]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('inline_multiline_reviewed', campaign)
        self.assertIn('continue;', campaign)
        self.assertIn('"fixture_loaded":false', campaign)
        # Pass-4 direct creation refusals are now pinned reviewed rejections.
        for build in ["24H232", "25G332"]:
            review = json.loads((REPO / f"crates/scupper-mac/qualification/goldens/{build}/measurement-review.json").read_text())
            self.assertEqual({row["name"] for row in review["rejections"] if row["name"].startswith("direct-")},
                             {"direct-underscore", "direct-grandchild-underscore"})
        resources = (REPO / "crates/scupper-mac/src/qual/resources.rs").read_text()
        self.assertIn('skip_unmodifiable(&mut io, target, &mut failures)', resources)
        self.assertIn('skip_unmodifiable(&mut io, path, &mut failures)', resources)
        self.assertIn('read_only_underscore', resources)
        self.assertIn('flush-vv-identity-measurement.json', native)
        self.assertIn('vv_stability(&vv_before)', native)
        self.assertIn('vv_stability(&vv_reused)', native)
        self.assertIn('let reuse_attempt = udp.send_ten()', native)

    def test_path_length_measurements_follow_fixtures_and_remain_observational(self):
        native = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        campaign = native[native.index("fn descendant_measurements("):native.index("struct PathLengthIo")]
        self.assertLess(campaign.index("inventory_findings\n"), campaign.index("path_length_measurements(out,"))
        self.assertIn("&mut next_parent", campaign)
        helper = native[native.index("fn path_length_measurements("):native.index("fn kernel_comparison(")]
        self.assertIn("for nested in [false, true]", helper)
        self.assertIn("for length in LENGTHS", helper)
        self.assertIn("measurement_attempt(", helper)
        self.assertIn("cleanup_failure", helper)
        self.assertNotIn(".complete()", helper)
        self.assertNotIn("ContractViolation", helper)
        self.assertIn("anchor-children-path-length-summary.json", helper)
        self.assertIn("{length_detail}", campaign)

    def test_path_length_cleanup_is_scoped_and_freshness_is_complete(self):
        native = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        io = native[native.index("struct PathLengthIo"):native.index("fn path_length_measurements(")]
        self.assertIn("cleanup_length_sample", io)
        self.assertNotIn("cleanup_measurement(", io)
        resources = (REPO / "crates/scupper-mac/src/qual/resources.rs").read_text()
        helper = resources[resources.index("pub(super) fn cleanup_length_sample("):resources.index("pub(super) fn control_read(")]
        self.assertIn("cleanup_sample(", helper)
        self.assertIn("sample_classes_absent(self.io.out, path, self.io.deadline, own_child)", helper)
        self.assertNotIn("pfanchor::read", helper)
        self.assertNotIn("measurement_paths", helper)
        fresh = resources[resources.index("pub(super) fn fresh_length_sample("):resources.index("pub(super) fn cleanup_length_sample(")]
        self.assertEqual(fresh.count("qual_pf_rulesets(path)"), 2)
        self.assertIn("sample_classes_absent(out, path, deadline, None)", fresh)
        sweep = native[native.index("fn path_length_measurements("):native.index("fn kernel_comparison(")]
        self.assertIn('"skipped":skipped', sweep)
        self.assertIn('row["elapsed_before_evidence_write_ms"]', sweep)
        self.assertIn("excludes sample-row evidence write", sweep)
        self.assertIn("per-sample cost", sweep)

    def test_ruleset_probe_falls_back_and_records_header_provenance(self):
        header = REPO / "crates/scupper-darwin/probe/pf-rulesets-layout.h"
        # Select the absent branch in a copy without redefining compiler builtins.
        missing_header = self.root / "missing-layout.h"
        text = header.read_text()
        (self.root / "pf-rulesets-values.h").write_text(header.with_name("pf-rulesets-values.h").read_text())
        self.assertEqual(text.count("#if __has_include(<net/pfvar.h>)"), 1)
        missing_header.write_text(text.replace("#if __has_include(<net/pfvar.h>)", "#if 0", 1))
        net = self.root / "net"
        net.mkdir()
        synthetic = ("struct pfioc_ruleset { uint32_t nr; char path[1024]; char name[64]; };\n"
                     "#define DIOCGETRULESETS 0xC444443AUL\n#define DIOCGETRULESET 0xC444443BUL\n")
        pfvar = net / "pfvar.h"
        pfvar.write_text(synthetic)
        for present in [False, True]:
            with self.subTest(from_sdk_header=present):
                # BSD ioctl encoding for this portable synthetic-header test only.
                # This is not a compile against a macOS SDK.
                source = ('#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n#include <sys/ioctl.h>\n'
                          '#if !defined(__APPLE__)\n#undef _IOWR\n'
                          '#define _IOWR(g,n,t) (0xC0000000UL | (sizeof(t) << 16) | ((g) << 8) | (n))\n#endif\n'
                          '#include "' + str(header if present else missing_header) + '"\n'
                          'int main(void) { ruleset_layout(); return 0; }\n')
                c_file = self.root / "probe.c"
                c_file.write_text(source)
                binary = self.root / "probe"
                log = self.root / "abi-build.log"
                command = [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", "-v", "-I", str(self.root),
                           str(c_file), "-o", str(binary)]
                compiled = subprocess.run(["bash", "-eo", "pipefail", "-c",
                                           shlex.join(command) + " 2>&1 | tee " + shlex.quote(str(log))],
                                          capture_output=True, text=True, check=False)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                self.assertIn("checking XNU-published layout pins" if present else
                              "XNU-published layout pin, not SDK-verified", log.read_text())
                measured = subprocess.run([str(binary)], capture_output=True, text=True, check=True)
                layout = json.loads("{" + measured.stdout.rstrip(",") + "}")
                self.assertIs(layout["pfioc_ruleset"]["from_sdk_header"], present)
                self.assertEqual(layout["pfioc_ruleset"]["layout_source"],
                                 "sdk-header" if present else "xnu-published-pin")
                self.assertEqual(layout["pfioc_ruleset"]["size"], 1092)
                self.assertEqual(layout["pfioc_ruleset"]["fields"], {
                    "nr": {"offset": 0, "size": 4, "alignment": 4},
                    "path": {"offset": 4, "size": 1024, "alignment": 1, "array_length": 1024},
                    "name": {"offset": 1028, "size": 64, "alignment": 1, "array_length": 64}})
                self.assertEqual(layout["pfioc_ruleset"]["alignment"], 4)
                self.assertEqual(layout["DIOCGETRULESETS"], 0xC444443A)
                self.assertEqual(layout["DIOCGETRULESET"], 0xC444443B)
        for broken in [synthetic.replace("#define DIOCGETRULESETS 0xC444443AUL", ""),
                       synthetic.replace("#define DIOCGETRULESET 0xC444443BUL", ""),
                       synthetic.replace("path[1024]", "path[1023]"),
                       synthetic.replace("0xC444443AUL", "0xC444443CUL")]:
            pfvar.write_text(broken)
            compiled = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(compiled.returncode, 0)
        native = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        self.assertNotIn('layout["pfioc_ruleset"]["from_sdk_header"] == true', native)
        self.assertIn('let from_sdk_header = layout["pfioc_ruleset"]["from_sdk_header"]', native)
        self.assertIn('from_sdk_header={from_sdk_header}', native)
        self.assertIn('XNU-published layout pin, not SDK-verified', native)
        if sys.platform == "darwin":
            # On macOS also compile the entire probe using the CI flags/pipeline.
            full_command = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-v",
                            str(REPO / "crates/scupper-darwin/probe/abi.c"), "-o", str(binary)]
            full = subprocess.run(["bash", "-eo", "pipefail", "-c", shlex.join(full_command) +
                                   " 2>&1 | tee " + shlex.quote(str(log))],
                                  capture_output=True, text=True, check=False)
            self.assertEqual(full.returncode, 0, full.stdout + full.stderr)
            measured = subprocess.run([str(binary)], capture_output=True, text=True, check=True)
            self.assertIsInstance(json.loads(measured.stdout)["pfioc_ruleset"]["from_sdk_header"], bool)

    def test_ruleset_kdk_probe_emits_compiling_mismatches(self):
        source = REPO / "crates/scupper-darwin/probe/pf-rulesets-kdk.c"
        net = self.root / "net"
        net.mkdir()
        header = net / "pfvar.h"
        synthetic = ("struct pfioc_ruleset { uint32_t nr; char path[1024]; char name[64]; };\n"
                     "#define DIOCGETRULESETS 0xC444443AUL\n#define DIOCGETRULESET 0xC444443BUL\n")
        binary = self.root / "kdk-probe"
        for mismatch in [False, True]:
            with self.subTest(mismatch=mismatch):
                header.write_text(synthetic.replace("path[1024]", "path[1023]") if mismatch else synthetic)
                compiled = subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(self.root),
                                           str(source), "-o", str(binary)], capture_output=True, text=True, check=False)
                self.assertEqual(compiled.returncode, 0, compiled.stderr)
                measured = subprocess.run([str(binary)], capture_output=True, text=True, check=True)
                layout = json.loads(measured.stdout)
                self.assertEqual(layout["pfioc_ruleset"]["layout_source"], "kdk")
                self.assertEqual(layout["pfioc_ruleset"]["fields"]["name"]["offset"], 1027 if mismatch else 1028)
                self.assertEqual(layout["pfioc_ruleset"]["fields"]["path"]["array_length"], 1023 if mismatch else 1024)
        header.write_text(synthetic.replace("#define DIOCGETRULESET 0xC444443BUL", ""))
        compiled = subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(self.root),
                                   str(source), "-o", str(binary)], capture_output=True, text=True, check=False)
        self.assertNotEqual(compiled.returncode, 0)

    def ruleset_abi(self):
        return json.loads((REPO / "crates/scupper-mac/qualification/goldens/ruleset-abi.json").read_text())

    def test_ruleset_abi_requires_every_evidence_and_metric_field(self):
        from ruleset_artifacts import validate_ruleset_abi
        good = self.ruleset_abi()

        def paths(value, prefix=()):
            if isinstance(value, dict):
                for key, child in value.items():
                    yield prefix + (key,)
                    yield from paths(child, prefix + (key,))

        for path in paths(good):
            with self.subTest(missing=path):
                bad = copy.deepcopy(good)
                parent = bad
                for key in path[:-1]:
                    parent = parent[key]
                del parent[path[-1]]
                with self.assertRaises((ValueError, KeyError)):
                    validate_ruleset_abi(bad, "assumption_holds")
        self.assertEqual(validate_ruleset_abi(good, "assumption_holds"), "assumption_holds")

    def test_ruleset_abi_rejects_invalid_types_enums_and_inconsistencies(self):
        from ruleset_artifacts import validate_ruleset_abi
        for path, value in [
            (("kdk",), "unknown"), (("reference_kind",), "kernel"),
            (("kdk_reference_kind",), "transcription"), (("arch",), "unknown"),
            (("sdk_version",), 15), (("cc_version",), ""), (("rustc_version",), []),
            (("probe_complete",), 1), (("enumeration_complete",), "true"),
            (("anchors_enumerated",), True), (("anchors_with_children",), -1),
            (("anchors_with_children",), 3), (("environment_errors",), "failed"),
            (("pfioc_ruleset", "from_sdk_header"), "false"),
            (("rust", "size"), 1091), (("reference", "alignment"), True),
            (("reference", "fields", "name", "array_length"), "64"),
            (("reference_kind",), "sdk"),
            (("reference", "fields", "nr", "offset"), 1),
        ]:
            with self.subTest(path=path, value=value):
                bad = self.ruleset_abi()
                parent = bad
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value
                with self.assertRaises(ValueError):
                    validate_ruleset_abi(bad, "assumption_holds")

    def test_ruleset_abi_missing_build_versions_are_optional(self):
        from ruleset_artifacts import validate_ruleset_abi
        record = self.ruleset_abi()
        for key in ["rustc_version", "cc_version", "sdk_version"]:
            record[key] = None
            self.assertEqual(validate_ruleset_abi(record, "assumption_holds"), "assumption_holds")
        record["reference"]["ioctls"]["get_rulesets"] += 1
        self.assertEqual(validate_ruleset_abi(record, "contract_violation"), "contract_violation")

    def test_ruleset_abi_collection_uses_build_versions_and_does_not_withhold_measurements(self):
        native = (REPO / "crates/scupper-mac/src/qual/ruleset_abi_native.rs").read_text()
        for tool in ["RUSTC", "CC", "SDK"]:
            self.assertIn(f'env!("SCUPPER_ABI_BUILD_{tool}_VERSION")', native)
        for lookup in ['"--version"', '"--show-sdk-version"', '"/usr/bin/env"']:
            self.assertNotIn(lookup, native)
        contracts = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        case = contracts.split('fn descendants(out:', 1)[1].split('fn anchor_lifecycle(', 1)[0]
        self.assertNotIn('if abi_verdict == Verdict::AssumptionHolds', case)
        for group in ['optimizer_controls', 'foreign_fixtures', 'descendant_measurements']:
            self.assertIn(group + '(out,', case)
        self.assertIn('measurements skipped: platform setup failed', case)
        skip = contracts.split('            skipped.push(name);', 1)[1].split('            continue;', 1)[0]
        self.assertIn('coverage.complete = false;', skip)

    def test_ruleset_abi_environment_failures_cannot_hide_mismatches(self):
        from ruleset_artifacts import validate_ruleset_abi
        for change in ["probe_complete", "kdk", "environment_errors"]:
            bad = self.ruleset_abi()
            bad[change] = {"probe_complete": False, "kdk": "failed", "environment_errors": ["unreadable KDK dir"]}.get(change)
            with self.subTest(change=change):
                self.assertEqual(validate_ruleset_abi(bad, "inconclusive"), "inconclusive")
                with self.assertRaises(ValueError):
                    validate_ruleset_abi(bad, "assumption_holds")
                bad["reference"]["ioctls"]["get_rulesets"] += 1
                self.assertEqual(validate_ruleset_abi(bad, "contract_violation"), "contract_violation")
                with self.assertRaises(ValueError):
                    validate_ruleset_abi(bad, "inconclusive")
        # Malformed output is retained separately; unavailable metrics are null.
        bad = self.ruleset_abi()
        bad["probe_complete"] = False
        bad["reference"]["size"] = bad["pfioc_ruleset"]["size"] = None
        self.assertEqual(validate_ruleset_abi(bad, "inconclusive"), "inconclusive")
        bad["reference"]["ioctls"]["get_ruleset"] += 1
        self.assertEqual(validate_ruleset_abi(bad, "contract_violation"), "contract_violation")
        # A failed command with no parseable layout still has every schema key.
        empty = self.ruleset_abi()

        def unavailable(value):
            return {key: unavailable(child) if isinstance(child, dict) else None
                    for key, child in value.items()}

        empty["reference"] = unavailable(empty["reference"])
        empty["pfioc_ruleset"].update({key: empty["reference"][key] for key in ["size", "alignment", "fields"]})
        empty["pfioc_ruleset"].update(from_sdk_header=None, layout_source=None)
        empty["probe_complete"] = False
        empty["environment_errors"] = ["probe output was not JSON"]
        self.assertEqual(validate_ruleset_abi(empty, "inconclusive"), "inconclusive")

    def test_ruleset_abi_kdk_outcomes_and_matching_build_selection(self):
        from ruleset_artifacts import validate_ruleset_abi
        record = self.ruleset_abi()
        other = {"build": "24D60", "path": "/Library/Developer/KDKs/KDK_15.3_24D60.kdk"}
        selected = {"build": "24H232", "path": "/Library/Developer/KDKs/KDK_15.7_24H232.kdk"}
        record["kdk_selection"]["installed"] = [other]
        self.assertEqual(validate_ruleset_abi(record, "assumption_holds"), "assumption_holds")
        record["kdk_selection"]["installed"].append(selected)
        with self.assertRaises(ValueError):
            validate_ruleset_abi(record, "assumption_holds")
        record["kdk_selection"]["selected"] = selected
        record["kdk_selection"]["header"] = selected["path"] + "/System/Library/Frameworks/Kernel.framework/Headers/net/pfvar.h"
        record["kdk_reference"] = copy.deepcopy(record["reference"])
        record["kdk"] = "match"
        self.assertEqual(validate_ruleset_abi(record, "assumption_holds"), "assumption_holds")
        record["kdk_reference"]["fields"]["path"]["offset"] = 5
        with self.assertRaises(ValueError):
            validate_ruleset_abi(record, "assumption_holds")
        record["kdk"] = "mismatch"
        record["environment_errors"] = ["SDK version unavailable"]
        record["sdk_version"] = None
        self.assertEqual(validate_ruleset_abi(record, "contract_violation"), "contract_violation")
        with self.assertRaises(ValueError):
            validate_ruleset_abi(record, "inconclusive")
        del record["kdk_reference"]["fields"]["name"]["array_length"]
        with self.assertRaises(ValueError):
            validate_ruleset_abi(record, "contract_violation")

    def test_ruleset_abi_checker_requires_record_and_checks_verdict(self):
        case = dict(self.result, case="Q-DESCENDANTS")
        self.write_json("Q-DESCENDANTS.json", case)
        self.assertEqual(self.check().returncode, 1)
        record = self.ruleset_abi()
        for verdict, accepted in [("assumption_holds", True), ("inconclusive", True)]:
            self.write_json("Q-SMOKE.json", self.result)
            self.write_json("verdicts.json", [self.result])
            self.write_json("Q-DESCENDANTS.json", dict(case, verdict=verdict))
            self.write_json("descendant-abi.json", record)
            self.assertEqual(self.check().returncode, 0 if accepted else 1)
        record["reference"]["ioctls"]["get_ruleset"] += 1
        self.write_json("descendant-abi.json", record)
        self.write_json("Q-DESCENDANTS.json", dict(case, verdict="inconclusive"))
        self.assertEqual(self.check().returncode, 1)
        self.write_json("Q-SMOKE.json", self.result)
        self.write_json("verdicts.json", [self.result])
        self.write_json("Q-DESCENDANTS.json", dict(case, verdict="contract_violation"))
        self.assertEqual(self.check().returncode, 0)

    def test_ruleset_abi_coverage_is_factual_and_does_not_change_verdict(self):
        from ruleset_artifacts import validate_ruleset_abi
        for enumerated, with_children, complete in [(0, 0, False), (2, 0, True), (2, 1, True), (2, 1, False)]:
            record = self.ruleset_abi()
            record.update(anchors_enumerated=enumerated, anchors_with_children=with_children,
                          enumeration_complete=complete)
            self.assertEqual(validate_ruleset_abi(record, "assumption_holds"), "assumption_holds")

    def test_ruleset_abi_complete_enumeration_requires_fixture_anchors(self):
        from ruleset_artifacts import validate_ruleset_abi
        record = self.ruleset_abi()
        record.update(anchors_enumerated=0, anchors_with_children=0, enumeration_complete=True)
        with self.assertRaises(ValueError):
            validate_ruleset_abi(record, "assumption_holds")

    def test_ruleset_abi_source_excerpt_checksum(self):
        from ruleset_artifacts import PROVENANCE
        excerpt = (REPO / "crates/scupper-darwin/probe/pfioc-ruleset-xnu-11215.81.4.txt").read_bytes()
        self.assertNotIn(b"\r", excerpt)
        self.assertEqual(hashlib.sha256(excerpt).hexdigest(), PROVENANCE["struct_checksum"])

    def test_anchor_state_issues_cannot_bypass_continuation_or_verdict_guard(self):
        source = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        lifecycle = source[source.index("fn anchor_lifecycle("):source.index("fn adapter_measurement_complete(")]
        scope = source[source.index("fn fall_scope("):source.index("fn flush(")]
        self.assertIn("state_measure::finish_anchor(r, &state_issues, env)", lifecycle)
        self.assertIn("states_every_time &= state_issues.is_empty()", lifecycle)
        self.assertEqual(lifecycle.count("state_measure::continue_after_read("), 1)
        self.assertEqual(scope.count("state_measure::continue_after_read("), 2)
        self.assertNotRegex(lifecycle + scope, r"known_id\([^;]*?\)\?")
        self.assertNotIn("state_ids(&states_after)?", scope)

    def test_inventory_findings_reach_case_verdict_and_restore_census_continues(self):
        source = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        campaign = source[source.index("fn descendant_measurements("):source.index("fn kernel_comparison(")]
        self.assertRegex(campaign, r"findings\.extend\(\s*inventory_findings\s*\.into_iter\(\)\s*\.map\(\|finding\| \(true, finding\)\),?\s*\)")
        case = source[source.index("fn descendants("):source.index("fn anchor_lifecycle(")]
        self.assertIn("desc_inventory::verdict(&findings)", case)
        self.assertLess(case.index("verdict != Verdict::ContractViolation"), case.index("r.verdict = verdict"))
        restore = (REPO / "crates/scupper-mac/src/qual/resources.rs").read_text()
        targets = restore[restore.index("for target in targets.iter().rev()"):restore.index('"pf state" =>')]
        self.assertNotIn("qual_pf_rulesets(target)?", targets)
        self.assertIn("anchor restore census: {target}: {error}", targets)
        self.assertIn("continue;", targets)
        restore_error = targets.split('"anchor restore census: {target}: {error}"', 1)[1].split("if skip_unmodifiable", 1)[0]
        self.assertNotIn("continue;", restore_error)
        cleanup = restore[restore.index("pub(super) fn cleanup_measurement("):restore.index("pub(super) fn sample_classes_absent(")]
        cleanup_error = cleanup.split('"{path}: cleanup kernel census: {error}"', 1)[1].split("if skip_unmodifiable", 1)[0]
        self.assertNotIn("continue;", cleanup_error)

    def test_cleanup_classification_and_declaration_reach_native_cases(self):
        source = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        fixture = source[source.index("fn fixture<"):source.index("fn shared_anchor_authorized(")]
        self.assertIn("if after != Ok(None)", fixture)
        self.assertIn("contract_check::cleanup_contradicted(&removed, &after)", fixture)
        worker = source[source.index("pub(super) fn worker("):source.index("struct Harness")]
        self.assertIn("if path == ANCHOR && absence != Ok(None)", worker)
        native = (REPO / "crates/scupper-mac/src/qual/native.rs").read_text()
        restore = native[native.index("fn restore("):native.index("fn restore_checked(")]
        self.assertIn('directory.join("inline-multiline-declared-restore-failure.json")', restore)
        declaration = restore[restore.index("let declaration ="):restore.index("let has_pending =")]
        self.assertIn("read_json::<Value>(&declaration)", declaration)
        self.assertIn("violations.push", declaration)
        self.assertIn("declared restore failure", declaration)

    def test_arm_keeps_last_poll_status_outside_polling_loop(self):
        native = (REPO / "crates/scupper-mac/src/qual/native.rs").read_text()
        arm = native[native.index("let mut last_status = None;"):native.index("fn arm_diagnostics(")]
        self.assertIn("last_status = Some(status)", arm)
        self.assertEqual(arm.count("write_json("), 1)
        self.assertLess(arm.index("if let Some(status) = last_status"), arm.index("write_json("))
        self.assertIn('"deadman-arm-status.json"', arm)

    def test_anchor_campaign_orders_and_isolates_descendants(self):
        source = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        campaign = source[source.index("fn anchors("):source.index("fn descendants(")]
        self.assertNotIn("optimizer_controls(", campaign)
        worker = source[source.index("pub(super) fn worker("):source.index("struct Harness")]
        self.assertLess(worker.index('("Q-FLUSH", flush)'), worker.index('("Q-DESCENDANTS", descendants)'))
        campaign = source[source.index("fn descendants("):source.index("fn anchor_lifecycle(")]
        self.assertLess(campaign.index("optimizer_controls("), campaign.index("foreign_fixtures("))
        self.assertLess(campaign.index("foreign_fixtures("), campaign.index("descendant_measurements("))
        foreign = source[source.index("fn foreign_fixtures("):source.index("fn descendant_measurements(")]
        self.assertNotIn('anchor \"', foreign)
        self.assertIn("read.is_err()", foreign)
        self.assertIn('const ROOT: &str = "scupper-qual/children"', source)
        self.assertIn('"measurement_only":true', source)
        recovery = (REPO / "crates/scupper-mac/src/qual/resources.rs").read_text()
        self.assertIn("super::super::resources::undo(", recovery)
        self.assertIn("|| super::tool::jobs_absent(out, deadline)", recovery)

    def test_qualification_never_uses_production_paths(self):
        paths = list((REPO / "crates/scupper-mac/src/qual").rglob("*.rs"))
        paths += [REPO / "crates/scupper-mac/src/platform/tests.rs",
                  REPO / "crates/scupper-mac/src/decode/qualification_trace.rs"]
        for path in paths:
            self.assertNotRegex(path.read_text(), r"Paths\s*::\s*production", str(path))
        native = (REPO / "crates/scupper-mac/src/native/mod.rs").read_text()
        self.assertIn('cfg(all(feature = "qualification", not(test)))', native)
        self.assertIn('paths.anchor_path() == "com.apple/scupper"', native)
        self.assertIn("paths.root.starts_with(PRODUCTION_ROOT)", native)
        self.assertIn("paths.lock == Path::new(PRODUCTION_LOCK)", native)
        self.assertIn("paths.control == Path::new(PRODUCTION_CONTROL)", native)
        stage = REPO / "crates/scupper-mac/src/qual/child_stage.rs"
        self.assertIn('const CHILD: &str = crate::platform::DEFAULT_CHILD_PATH;', stage.read_text())
        platform = (REPO / "crates/scupper-mac/src/platform.rs").read_text()
        self.assertIn('const DEFAULT_CHILD_PATH: &str = "/opt/scupper/wireguard-go";', platform)
        for path in paths:
            if path != stage and path.parent.name == "qual":
                self.assertNotIn('"/opt/scupper', path.read_text(), str(path))
                if path.name != "contracts.rs":
                    self.assertNotIn("child_stage::stage(", path.read_text(), str(path))
            self.assertNotRegex(path.read_text(), r'["\']/private/var/db/scupper(?:/|["\'])', str(path))
        contracts = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        self.assertIn("Path::new(super::super::child_stage::CHILD)", contracts)
        body = contracts[contracts.index("fn e2e("):contracts.index("fn e2e_scenarios(")]
        self.assertIn("child_stage::stage(&bytes", body)
        self.assertEqual(contracts.count("child_stage::stage("), 1)

    def test_shared_anchor_gate_only_blocks_anchor_work(self):
        source = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        worker = source[source.index("pub(super) fn worker("):source.index("struct Harness")]
        self.assertNotIn("shared_anchor_clean(out)?", worker)
        contracts = source[source.index("fn contracts("):source.index("fn seed(")]
        self.assertLess(contracts.index('"Q-CONTRACTS-core"'), contracts.index('"Q-CONTRACTS-anchor"'))
        self.assertGreater(contracts.index("shared_anchor_clean(out)?"), contracts.index('"Q-CONTRACTS-anchor"'))
        e2e = source[source.index("fn e2e_scenarios("):source.index("fn inventory(")]
        self.assertLess(e2e.index('"e2e-left.json"'), e2e.index("shared_anchor_clean(out)?"))
        self.assertLess(e2e.index("shared_anchor_clean(out)?"), e2e.index('"engine-join"'))

    def test_deep_descendant_targets_keep_the_adapter_namespace_fixed(self):
        source = (REPO / "crates/scupper-mac/src/qual/contracts.rs").read_text()
        campaign = source[source.index("fn descendant_measurements("):source.index("fn kernel_comparison(")]
        self.assertIn("journal_measurement_target(out, &parent)", campaign)
        self.assertIn("journal_measurement_target(out, &target)", campaign)
        self.assertNotIn("journal_anchor(out, &parent", campaign)
        self.assertNotIn("journal_anchor(out, &target", campaign)
        adapter = (REPO / "crates/scupper-mac/src/decode/pfanchor.rs").read_text()
        self.assertIn("components.len() != 2", adapter)

    def test_pf_contract_and_stale_measurement_have_separate_artifacts(self):
        manifest = json.loads((REPO / "crates/scupper-mac/qualification/manifest.json").read_text())
        cases = {case["id"]: case for case in manifest["cases"]}
        self.assertEqual(cases["Q-X"]["supported_assumptions"], ["disable_voids_references"])
        self.assertEqual(cases["Q-X-STALE"]["supported_assumptions"], [])
        self.assertEqual(cases["Q-X"]["group"], "pf-x")
        self.assertEqual(cases["Q-X-STALE"]["group"], "pf-x-stale")
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        self.assertIn("pf, pf-x, pf-x-stale, probe", workflow)
        contract = dict(self.result, case="Q-X", verdict="assumption_holds", iterations=3)
        stale = dict(self.result, case="Q-X-STALE", verdict="measurement", iterations=1)
        self.write_json("Q-X.json", contract)
        self.write_json("Q-X-STALE.json", stale)
        self.write_json("verdicts.json", [contract, stale])
        self.assertEqual(self.check().returncode, 0)
        summary = self.root / "pf-summary.txt"
        env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), QUAL_RUNNER="fixture", QUAL_GROUP="pf-x")
        self.assertEqual(self.check("--summary", env=env).returncode, 0)
        self.assertIn("Q-X: **assumption_holds**", summary.read_text())
        self.assertIn("Q-X-STALE: **measurement**", summary.read_text())

    def test_missing_both_complete_manifests_rejects_verdicts(self):
        for name in ["built-binaries-sha256.txt", "executed-binaries-sha256.txt"]:
            (self.root / name).unlink()
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("incomplete staged binary manifest", result.stderr)

    def test_native_full_sync_checks_fcntl_without_fallback(self):
        darwin = REPO / "crates/scupper-darwin/src"
        source = (darwin / "sys.rs").read_text()
        body = source.split("pub fn full_sync(", 1)[1]
        self.assertIn("libc::fcntl(fd.as_fd().as_raw_fd(), libc::F_FULLFSYNC)", body)
        self.assertIn("if rc == -1 { Err(last_errno()) } else { Ok(()) }", body)
        self.assertIn("pub const FULLFSYNC_COMMAND: i32 = libc::F_FULLFSYNC;", source)
        self.assertIn("const _: () = assert!(libc::F_FULLFSYNC == 51);", source)
        storage = REPO / "crates/scupper-mac/src/platform/storage.rs"
        for path in [*darwin.rglob("*.rs"), storage, storage.with_suffix("") / "darwin.rs"]:
            self.assertNotIn("fsync(", path.read_text(), str(path))
        probe = (REPO / "crates/scupper-darwin/probe/abi.c").read_text()
        self.assertIn('_Static_assert(F_FULLFSYNC == 51, "full-sync command")', probe)
        self.assertIn('printf("{\\"F_FULLFSYNC\\":%d,", F_FULLFSYNC)', probe)
        qualification = (REPO / "crates/scupper-mac/src/qual/store.rs").read_text()
        self.assertIn('abi["F_FULLFSYNC"].as_i64() == Some(i64::from(scupper_darwin::FULLFSYNC_COMMAND))', qualification)

    def test_store_full_path_never_reclaims_before_detach(self):
        source = (REPO / "crates/scupper-mac/src/qual/store.rs").read_text()
        # Path checks may resize short fixtures on the unfilled image only.
        full_path = source.split("fn fixtures(", 1)[1].split("fn path_checks(", 1)[0]
        self.assertNotIn("set_len(", full_path)
        self.assertNotIn("fs::rename(", full_path)
        self.assertNotIn('remove_file(root.join("filler"))', source)
        for removed in ["reclaim_for_concurrency", "RECLAIM_RETRIES", "reclaim-slack",
                        "reserved-b", "full/concurrency_reset", "store-full-concurrency.json"]:
            self.assertNotIn(removed, source)
        fixtures = full_path.split("fn full_race(", 1)[0]
        self.assertIn("synced(&mut p, root, Copy::A, old, true, end)", fixtures)
        # B stays absent: creating it would force an unlink on the full image.
        self.assertNotIn("Copy::B", fixtures)
        self.assertIn("racing_valid_reads", source)
        loops = source.split("fn fault_loops(", 1)[1].split("fn ordinary(", 1)[0]
        self.assertLess(loops.index('"full/fill"'), loops.index('"full/race"'))
        self.assertLess(loops.index('"full/race"'), loops.index('"{label}/fault_loop"'))
        self.assertRegex(loops, r'if !full \{\s*phase\(phases, out, "unfilled/concurrency"')
        restore = source.split("pub(super) fn restore_tree(", 1)[1]
        self.assertIn("after all fixture images were detached", source)
        self.assertIn("fs::remove_dir_all(&entry.path)", restore)

    def test_child_rows_recompute_every_pass_and_require_complete_results(self):
        from child_artifacts import REQUIRED, validate_child
        raw = {
            "A": dict(direct=True, observed_path="/fixture/wireguard-go", pinned_path="/fixture/wireguard-go",
                      ppid=122, helper_pid=122, image=[1]*16, pinned_image=[1]*16, source_reader_cloexec=True,
                      fd=3, cloexec=False, spawn_ok=True, pid=123, utun_socket=True),
            "B": dict(identity_attempts=1000, identity_failures={}, identity_observed_ms=3100,
                      substituted_so_error='Failed("native: utun socket identity mismatch")', matches=2, unit=8, source_fd=10, source_cloexec=True, all_equal=True, identity_ok=True,
                      independent_so_differs=True, substituted_so_rejected=True,
                      helper_so=100, independent_so=200,
                      sockets=[dict(so=100, unit=8, kind=6, family=32)] * 2),
            "C": dict(unit=8, ebusy=True),
            "D": dict(identity_error_reason='Failed("native: child gone")', identity_error=True, held_present=True, held_ebusy=True, gone=True, release_ms=50),
            "E": dict(members=[122, 123], expected=[122, 123], late_members=[122,123], descendants=[123], child_pid=123),
            "F": dict(path="/sbin/pfctl", pid=124, sentinel_fd=60, fds=[0, 1, 2, 3], utun_inherited=False, retained_identity=True),
            "H": dict(release_error='Failed("native: child may hold utun")', second_spawn_error='Failed("native: utun already held")', live_release_rejected=True, second_spawn_rejected=True, retained_identity=True),
        }
        for case in ["G", "NO-LISTENER", "STALE", "WRONG-PATH", "INDEPENDENT", "EMPTY"]:
            identity = case in ["NO-LISTENER", "STALE", "WRONG-PATH"]
            reason = 'Failed("native: child utun sockets empty")' if case == "EMPTY" else 'Failed("native: utun socket identity mismatch")'
            reasons = {} if identity else {'Failed("native: child socket observation")': 1000} if case == "G" else {reason: 1}
            raw[case] = dict(alive=True, fixture_observed=True, spawn_refused=True,
                             spawn_error="TimedOut" if identity else 'Failed("native: child socket observation")' if case == "G" else reason,
                             shared_utun=identity or case == "G", foreign_utun=case == "G", wrong_listener=case == "WRONG-PATH",
                             race_refusals=1000 if case == "G" else 0, refusal_reasons=reasons,
                             identity_expected=identity, identity_attempts=1000 if case == "G" else 1,
                             socket_refusals=0 if identity else 1000 if case == "G" else 1,
                             identity_successes=1 if identity else 0,
                             socket_inode=case not in ["NO-LISTENER", "WRONG-PATH"], utun_sockets=0 if case == "EMPTY" else 2 if case == "G" else 1)
        from test_child_artifacts import cleanup_raws
        raw.update(cleanup_raws())
        rows = [dict(id=case, status="pass", raw=raw[case.removeprefix("Q-CHILD-")]) for case in REQUIRED]
        results = {case: dict(verdict="assumption_holds", iterations=1000 if case == "Q-CHILD-G" else 1) for case in REQUIRED}
        validate_child(rows, results)
        for index, row in enumerate(rows):
            with self.subTest(case=row["id"]):
                bad = json.loads(json.dumps(rows))
                bad[index]["status"] = "fail"
                with self.assertRaises(ValueError):
                    validate_child(bad, results)
        for bad in [rows[:-1], rows + [rows[0]], rows[:-1] + [rows[0]]]:
            with self.assertRaises(ValueError):
                validate_child(bad, results)
        for case, key, value in [("A", "source_reader_cloexec", False), ("A", "observed_path", "/bin/sh"),
                                 ("A", "ppid", 999), ("A", "image", [2]*16), ("A", "cloexec", True),
                                 ("B", "identity_failures", {'Failed("native: child socket observation")': 1}),
                                 ("B", "substituted_so_error", "TimedOut"),
                                 ("G", "race_refusals", 0),
                                 ("G", "refusal_reasons", {'Failed("native: child utun sockets empty")': 1000}),
                                 ("WRONG-PATH", "wrong_listener", False), ("STALE", "spawn_error", "Unknown"),
                                 ("H", "second_spawn_error", "Unknown"), ("E", "descendants", [123, 125]), ("B", "substituted_so_rejected", False),
                                 ("B", "sockets", [dict(so=200, unit=8, kind=6, family=32)] * 2),
                                 ("C", "ebusy", False), ("D", "release_ms", 2001),
                                 ("E", "members", [122, 123, 124]), ("F", "fds", [0, 1, 2, 60]),
                                 ("G", "identity_successes", 1), ("H", "live_release_rejected", False),
                                 ("STALE", "fixture_observed", False), ("EMPTY", "utun_sockets", 1),
                                 ("INDEPENDENT", "spawn_refused", False), ("NO-LISTENER", "alive", False)]:
            bad = json.loads(json.dumps(rows))
            next(row for row in bad if row["id"] == "Q-CHILD-" + case)["raw"][key] = value
            with self.subTest(case=case, key=key), self.assertRaises(ValueError):
                validate_child(bad, results)

    def test_child_matrix_and_native_mutation_anchors(self):
        manifest = json.loads((REPO / "crates/scupper-mac/qualification/manifest.json").read_text())
        from child_artifacts import REQUIRED
        from uapi_artifacts import REQUIRED as UAPI_REQUIRED
        cases = [case for case in manifest["cases"] if case["group"] == "child" and case["id"].startswith("Q-CHILD-")]
        self.assertEqual({case["id"] for case in cases}, set(REQUIRED))
        self.assertEqual(sum(case["budget_minutes"] for case in cases), 27)
        path = REPO / "crates/scupper-mac/tests/r4_native_mutations.py"
        tree = ast.parse(path.read_text())
        namespace = {"NATIVE": REPO / "crates/scupper-mac/src/native/mod.rs", "SOURCE": REPO / "crates/scupper-darwin/src/sys.rs", "UAPI_NATIVE": REPO / "crates/scupper-mac/src/native/uapi.rs", "UAPI_CODEC": REPO / "crates/scupper-mac/src/decode/uapi.rs", "ARTIFACT_NATIVE": REPO / "crates/scupper-mac/src/native/artifacts.rs"}
        node = next(node for node in tree.body if isinstance(node, ast.Assign)
                    and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "CHILD_MUTANTS")
        mutants = eval(compile(ast.Expression(node.value), str(path), "eval"), namespace)
        self.assertEqual(len(mutants), 29)
        for name, source, before, after, case in mutants:
            for anchor in before if isinstance(before, list) else [before]:
                self.assertEqual(source.read_text().count(anchor), 1, name)
            self.assertNotEqual(before, after)
            self.assertIn(case, (*REQUIRED, *UAPI_REQUIRED))
        native = namespace["NATIVE"].read_text()
        self.assertNotIn("corroborating_socket", native)
        self.assertNotIn("utun_crosscheck", native)
        self.assertNotIn("utun_name(", native)

    def test_child_spawn_serialization_and_capability_boundaries(self):
        source = (REPO / "crates/scupper-darwin/src/sys.rs").read_text()
        spawn = source.split("fn spawn_inner(", 1)[1].split("/// List a live", 1)[0]
        self.assertLess(spawn.index("spawn_guard()"), spawn.index("libc::posix_spawn("))
        create = source.split("fn utun_create_unit(", 1)[1].split("pub fn qual_utun_unit", 1)[0]
        self.assertLess(create.index("spawn_guard()"), create.index("libc::socket("))
        self.assertLess(create.index("fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)"), create.index("high_fd(fd)"))
        self.assertLess(create.index("high_fd(fd)"), create.index("drop(spawn_guard)"))
        for name in ["base.rs", "command.rs", "pf.rs"]:
            content = (REPO / "crates/scupper-mac/src/qual" / name).read_text()
            self.assertEqual(content.count("Command::new("), content.count("scupper_darwin::spawn_guard()"))
        self.assertNotIn("ControlSocket", source)
        self.assertNotIn("read_control(", source)
        self.assertNotIn("control_socket(&self", source)
        self.assertIn('r.prefix[FI_STATUS..FI_STATUS + size_of::<u32>()]', source)
        self.assertIn('("proc_fileinfo.fi_status", FI_STATUS)', source)
        self.assertIn('("PROC_FP_CLEXEC", PROC_FP_CLEXEC as usize)', source)
        handle = source.split("pub struct UtunHandle {", 1)[1].split("impl AsFd", 1)[0]
        self.assertNotIn("pub ", handle)
        # Only the qualification export may expose an arbitrary pid reader.
        exports = (REPO / "crates/scupper-darwin/src/lib.rs").read_text()
        production = exports.split("pub use sys::{", 1)[1].split("};", 1)[0]
        self.assertNotRegex(production, r"(?<!own_)\bsocket_so\b")

    def test_child_final_publication_and_production_tool_census(self):
        source = (REPO / "crates/scupper-mac/src/qual/child.rs").read_text()
        rows = source.split("impl Rows {", 1)[1].split("pub(super) fn run", 1)[0]
        self.assertNotIn("save_case(", rows)
        worker = source.split("pub(super) fn worker", 1)[1].split("fn child(", 1)[0]
        self.assertLess(worker.index("negative(out"), worker.index("save_case(out, result)"))
        self.assertIn("*previous = result", rows)
        census = source.split("fn pfctl_census(", 1)[1]
        self.assertRegex(census, r"p\s*\.run_tool\(")
        self.assertNotIn("scupper_darwin::spawn(", census)
        real = source.split("fn real(", 1)[1].split("fn group_members(", 1)[0]
        self.assertIn('with_pins(vec![pin(&wg)?, pin(Path::new("/sbin/pfctl"))?]', real)
        self.assertIn("child_check::finish(", real)
        self.assertIn("Step::Terminate => terminate(p, &c)", real)
        self.assertIn("Step::D => measure_d(out, rows, p, &c, unit)", real)
        for function, spawn in [(real, "let spawned = p.spawn("),
                                (real, "let second = p.spawn("),
                                (source.split("fn negative(", 1)[1], "let outcome = p.spawn("),
                                (census, "let result = p")]:
            before = function.split(spawn, 1)[0].rstrip()
            self.assertTrue(before.endswith("journal_child(out, std::process::id())?;"))
        runner = (REPO / "crates/scupper-mac/src/native/tool.rs").read_text()
        shared = runner.split("pub(super) fn run_observed(", 1)[1]
        self.assertLess(shared.index("records.tools.push"), shared.index("observe("))
        self.assertLess(shared.index("observe("), shared.index("drop((stdin_read"))

    def test_child_identity_retries_only_incomplete_snapshots_within_deadline(self):
        source = (REPO / "crates/scupper-mac/src/native/mod.rs").read_text()
        retry = source.split("fn socket_identity_bounded(", 1)[1]
        self.assertIn("for attempt in 0..3", retry)
        self.assertLess(retry.index("if now >= end"), retry.index("match socket_identity("))
        self.assertIn("return Err(SysError::TimedOut)", retry)
        self.assertIn("socket_race(&error) && attempt < 2", retry)
        self.assertIn("result => return result", retry)
        self.assertNotIn("Ok(())", retry)
        classifier = source.split("fn socket_race(", 1)[1].split("fn socket_identity(", 1)[0]
        self.assertNotIn("identity mismatch", classifier)
        self.assertNotIn("sockets empty", classifier)
        self.assertIn("child socket observation", classifier)
        identity = source.split("fn socket_identity(", 1)[1].split("fn child_listener(", 1)[0]
        self.assertIn('return Err(SysError::Failed("native: child socket changed"))', identity)
        self.assertNotIn("continue", identity)

    def test_child_reservation_residual_is_attributed_to_direct_probe(self):
        for name in ["DECISIONS.md", "crates/scupper-mac/qualification/README.md"]:
            text = (REPO / name).read_text()
            self.assertIn("Q-PROBE-UTUN-DIRECT", text)
            for measurement in ["holder_killed", "held_after_holder", "release_after_both"]:
                self.assertIn(measurement, text)

    def test_native_mutation_groups_have_separate_experiment_budgets(self):
        path = REPO / "crates/scupper-mac/tests/r4_native_mutations.py"
        source = path.read_text()
        tree = ast.parse(source)
        namespace = {"SOURCE": REPO / "crates/scupper-darwin/src/sys.rs",
                     "NATIVE": REPO / "crates/scupper-mac/src/native/mod.rs", "UAPI_NATIVE": REPO / "crates/scupper-mac/src/native/uapi.rs", "UAPI_CODEC": REPO / "crates/scupper-mac/src/decode/uapi.rs", "ARTIFACT_NATIVE": REPO / "crates/scupper-mac/src/native/artifacts.rs"}
        manifest = json.loads((REPO / "crates/scupper-mac/qualification/manifest.json").read_text())
        for name, case, group, budget in [("MUTANTS", "Q-TOOL-NATIVE-MUTANTS", "tool", 18),
                                           ("CHILD_MUTANTS", "Q-CHILD-NATIVE-MUTANTS", "child", 110)]:
            node = next(n for n in tree.body if isinstance(n, ast.Assign)
                        and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name)
            experiments = eval(compile(ast.Expression(node.value), str(path), "eval"), namespace)
            row = next(c for c in manifest["cases"] if c["id"] == case)
            self.assertEqual(row["minimum_iterations"], len(experiments) + 1)
            self.assertEqual(row["budget_minutes"], budget)
            self.assertIn("--group " + group, (REPO / ".github/workflows/ci.yml").read_text())
        self.assertIn('CHILD_MUTANTS if group == "child" else MUTANTS', source)
        self.assertIn('"wall_seconds": elapsed', source)

    def test_native_mutation_worker_record_is_checked_before_parsing(self):
        # Extract only the pure function: never execute a mutation driver's module.
        path = REPO / "crates/scupper-mac/tests/r4_native_mutations.py"
        tree = ast.parse(path.read_text(), filename=str(path))
        function = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef) and node.name == "parse_worker_record")
        namespace = {"json": json}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(path), "exec"), namespace)
        parse = namespace["parse_worker_record"]
        diagnostics = "worker stderr: died\nlaunchd job status: last exit code = 9"
        for code, text in [(1, ""), (0, ""), (0, " \n"), (1, '{"error":"expected"}')]:
            with self.subTest(returncode=code, stdout=text):
                failure = subprocess.CompletedProcess([], code, stdout=text)
                with self.assertRaises(AssertionError) as error:
                    parse("omit-sigchld-check", failure, diagnostics)
                message = str(error.exception)
                self.assertIn("worker record missing, empty or unreadable", message)
                self.assertIn("omit-sigchld-check", message)
                self.assertIn(diagnostics, message)
        failure = subprocess.CompletedProcess([], 0, stdout='{"error":"expected"}')
        self.assertEqual(parse("fixture", failure, diagnostics), {"error": "expected"})

    def test_abi_probe_stringifies_member_before_macro_expansion(self):
        source = (REPO / "crates/scupper-darwin/probe/abi.c").read_text()
        macros = "\n".join(line for line in source.splitlines()
                           if line.startswith(("#define FIELD(", "#define NEXT_FIELD(")))
        shim = (macros + "\n#define p_starttime p_un.__p_starttime\n"
                "NEXT_FIELD(kinfo_proc, kp_proc.p_starttime);\n"
                "NEXT_FIELD(kinfo_proc, kp_proc.p_starttime.tv_sec);\n"
                "NEXT_FIELD(kinfo_proc, kp_proc.p_starttime.tv_usec);\n")
        result = subprocess.run(["cc", "-E", "-P", "-x", "c", "-"], input=shim,
                                capture_output=True, text=True, check=True)
        for member in ["kp_proc.p_starttime", "kp_proc.p_starttime.tv_sec",
                       "kp_proc.p_starttime.tv_usec"]:
            self.assertIn('"' + member + '"', result.stdout)
        self.assertNotIn('"kp_proc.p_un.__p_starttime', result.stdout)
        self.assertIn("offsetof(struct kinfo_proc, kp_proc.p_un.__p_starttime)",
                      result.stdout)

    def test_contract_scratch_copy_requires_the_built_source_digest(self):
        built = self.root / "built-binaries-sha256.txt"
        staged = self.root / "executed-binaries-sha256.txt"
        for manifest in [built, staged]:
            with manifest.open("a") as output:
                output.write(SHA256 + "  /fixture/wireguard-go\n")
        copied = dict(source_name="wireguard-go", source_sha256=SHA256, copy_sha256=SHA256)
        self.write_json("contract-copy-identities.json", copied)
        self.assertEqual(self.check().returncode, 0)
        for field in ["source_sha256", "copy_sha256"]:
            with self.subTest(field=field):
                self.write_json("contract-copy-identities.json", dict(copied, **{field: "b" * 64}))
                self.assertEqual(self.check().returncode, 1)
                self.write_json("contract-copy-identities.json", copied)
                self.write_json("Q-SMOKE.json", self.result)
                self.write_json("verdicts.json", [self.result])

    def test_matching_identity_passes_and_summary_names_hash(self):
        self.assertEqual(self.check().returncode, 0)
        summary = self.root / "summary.txt"
        env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary),
                   QUAL_RUNNER="fixture", QUAL_GROUP="smoke")
        self.assertEqual(self.check("--summary", env=env).returncode, 0)
        self.assertIn(SHA256, summary.read_text())

    def test_stale_build_or_stage_or_preflight_quarantines_verdicts(self):
        for filename in ["built-harness-sha256.txt", "executed-harness-sha256.txt",
                         "preflight.json"]:
            with self.subTest(filename=filename):
                original = (self.root / filename).read_text()
                (self.root / filename).write_text(original.replace(SHA256, "b" * 64))
                self.write_json("Q-SMOKE.json", self.result)
                self.write_json("verdicts.json", [self.result])
                self.assertEqual(self.check().returncode, 1)
                self.assertIn("quarantined", (self.root / "Q-SMOKE.json").read_text())
                self.assertIn("quarantined", (self.root / "verdicts.json").read_text())
                (self.root / filename).write_text(original)

    def test_stale_verdict_in_each_location_is_rejected(self):
        stale = dict(self.result, binary_sha256="b" * 64)
        for filename, value in [("Q-SMOKE.json", stale), ("verdicts.json", [stale])]:
            with self.subTest(filename=filename):
                self.write_json("Q-SMOKE.json", self.result)
                self.write_json("verdicts.json", [self.result])
                self.write_json(filename, value)
                self.assertEqual(self.check().returncode, 1)

    def test_missing_identity_and_verdict_without_preflight_fail_closed(self):
        (self.root / "built-harness-sha256.txt").unlink()
        self.assertEqual(self.check().returncode, 1)
        (self.root / "preflight.json").unlink()
        self.assertEqual(self.check().returncode, 1)

    def test_redaction_quarantines_text_and_probe_is_not_uploaded(self):
        (self.root / "abi-probe").write_bytes(b"fixture executable")
        (self.root / "command.json").write_text("private_key=fixture-only\n")
        self.assertEqual(self.check().returncode, 1)
        self.assertFalse((self.root / "abi-probe").exists())
        self.assertNotIn("fixture-only", (self.root / "command.json").read_text())

    def test_nested_probe_output_is_redacted_and_all_executables_are_removed(self):
        for name in ["probe-pf-starters", "probe-dns-default", "wireguard-go", "storage.dmg"]:
            (self.root / name).write_bytes(b"fixture executable")
        self.write_json("probe.json", {"stdout": '{"reply":"trace: preshared_key=fixture-shared"}'})
        self.assertEqual(self.check().returncode, 1)
        self.assertNotIn("fixture-shared", (self.root / "probe.json").read_text())
        for name in ["probe-pf-starters", "probe-dns-default", "wireguard-go", "storage.dmg"]:
            self.assertFalse((self.root / name).exists())

    def test_scoped_recovery_exports_only_text(self):
        scope = self.root / "scope-storage"
        scope.mkdir()
        for name in ["storage.dmg", "scratch-sleep", "renamed-sleep", "hard-sleep"]:
            (scope / name).write_bytes(b"fixture binary")
        (scope / "resources.jsonl").write_text('{"kind":"image","path":"fixture"}\n')
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual([path.name for path in scope.iterdir()], ["resources.jsonl"])

    def test_magic_removes_unknown_probes_before_redaction(self):
        scope = self.root / "nested"
        scope.mkdir()
        names = []
        for index, magic in enumerate(["cf fa ed fe", "ce fa ed fe", "fe ed fa cf",
                                       "fe ed fa ce", "ca fe ba be", "be ba fe ca"]):
            path = scope / ("probe-dns-default-minimal" if index == 0 else f"unknown-{index}")
            path.write_bytes(bytes.fromhex(magic) + b"private_key=compiled literal")
            names.append(path)
        for name in ["unknown.dmg", "other.DMG", "scratch.sparseimage", "optical.iso"]:
            path = scope / name
            path.write_bytes(b"preshared_key=image fixture")
            names.append(path)
        text = scope / "keep.json"
        text.write_text('{"fixture":"retained"}\n')
        (scope / "short.txt").write_bytes(b"\xcf\xfa\xed")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(not path.exists() for path in names))
        self.assertEqual(text.read_text(), '{"fixture":"retained"}\n')
        self.assertTrue((scope / "short.txt").exists())

    def test_unicode_escaped_assignments_inside_embedded_json_are_quarantined(self):
        escaped = '{"reply":"private\\u005fkey\\u003dfixture-escaped"}'
        self.write_json("escaped.json", {"stdout": escaped})
        self.assertEqual(self.check().returncode, 1)
        self.assertNotIn("fixture-escaped", (self.root / "escaped.json").read_text())

    def test_capability_evidence_must_match_the_built_staged_and_executed_hashes(self):
        for name in ["built-capability-sha256.txt", "executed-capability-sha256.txt"]:
            (self.root / name).write_text(f"{SHA256}  /fixture/probe-pf-starters\n")
        (self.root / "wireguard-sha256.txt").write_text(f"{SHA256}  /fixture/wireguard-go\n")
        with (self.root / "executed-capability-sha256.txt").open("a") as staged:
            staged.write(f"{SHA256}  /fixture/wireguard-go\n")
        self.write_json("probe-identity-pf-starters.json", {"name":"pf-starters", "sha256":SHA256})
        self.assertEqual(self.check().returncode, 0)
        self.write_json("probe-identity-pf-starters.json", {"name":"pf-starters", "sha256":"b" * 64})
        self.assertEqual(self.check().returncode, 1)
        self.assertIn("quarantined", (self.root / "Q-SMOKE.json").read_text())


    def test_built_capabilities_and_qproc_require_executed_manifest(self):
        for name in ["built-capability-sha256.txt", "wireguard-sha256.txt",
                     "base-churn-sha256.txt", "base-image-sha256.txt", "Q-PROC.json",
                     "base-processes.json", "base-pin-images.json", "base-stopped-inventory.json",
                     "base-images.json", "proc-churn.json"]:
            with self.subTest(name=name):
                path = self.root / name
                path.write_text(f"{SHA256}  /fixture/base-churn\n")
                result = self.check()
                self.assertEqual(result.returncode, 1)
                self.assertIn("executed-capability-sha256.txt", result.stderr)
                path.unlink()

    def test_staged_base_churn_counts_as_built_capability(self):
        (self.root / "built-capability-sha256.txt").write_text(f"{SHA256}  qual-out/probe-pf-starters\n")
        (self.root / "wireguard-sha256.txt").write_text(f"{SHA256}  qual-out/wireguard-go\n")
        (self.root / "executed-capability-sha256.txt").write_text(
            f"{SHA256}  /private/var/db/scupper-qual/probe-pf-starters\n"
            f"{SHA256}  /private/var/db/scupper-qual/wireguard-go\n"
            f"{SHA256}  /private/var/db/scupper-qual/base-churn\n")
        self.write_json("probe-identity-pf-starters.json", {"name":"pf-starters", "sha256":SHA256})
        self.assertEqual(self.check().returncode, 1)
        (self.root / "Q-SMOKE.json").write_text(json.dumps(self.result))
        self.write_json("verdicts.json", [self.result])
        (self.root / "base-churn-sha256.txt").write_text(f"{SHA256}  qual-out/base-churn\n")
        self.assertEqual(self.check().returncode, 0)
        (self.root / "base-churn-sha256.txt").write_text(f"{'b' * 64}  qual-out/base-churn\n")
        self.assertEqual(self.check().returncode, 1)

    def test_staged_base_images_require_matching_built_hashes(self):
        (self.root / "built-capability-sha256.txt").write_text(f"{SHA256}  qual-out/probe-pf-starters\n")
        (self.root / "wireguard-sha256.txt").write_text(f"{SHA256}  qual-out/wireguard-go\n")
        (self.root / "executed-capability-sha256.txt").write_text(
            "".join(f"{SHA256}  /fixture/{name}\n" for name in
                    ["probe-pf-starters", "wireguard-go", "base-image-a", "base-image-b"]))
        self.write_json("probe-identity-pf-starters.json", {"name":"pf-starters", "sha256":SHA256})
        self.assertEqual(self.check().returncode, 1)
        self.write_json("Q-SMOKE.json", self.result)
        self.write_json("verdicts.json", [self.result])
        (self.root / "base-image-sha256.txt").write_text(
            "".join(f"{SHA256}  qual-out/base-image-{name}\n" for name in ["a", "b"]))
        self.assertEqual(self.check().returncode, 0)
        (self.root / "base-image-sha256.txt").write_text(f"{SHA256}  qual-out/base-image-a\n")
        self.assertEqual(self.check().returncode, 1)

    def test_base_cell_hashes_are_checked_without_probe_identity(self):
        (self.root / "executed-capability-sha256.txt").write_text(f"{SHA256}  /fixture/base-image-a\n")
        (self.root / "base-image-sha256.txt").write_text(f"{SHA256}  /fixture/base-image-a\n")
        self.assertEqual(self.check().returncode, 0)
        (self.root / "base-image-sha256.txt").write_text(f"{'b' * 64}  /fixture/base-image-a\n")
        self.assertEqual(self.check().returncode, 1)

    def test_abi_probe_built_hash_is_required_and_matches_stage(self):
        (self.root / "built-abi-sha256.txt").unlink()
        self.assertEqual(self.check().returncode, 1)
        (self.root / "built-abi-sha256.txt").write_text(f"{'b' * 64}  abi-probe\n")
        self.assertEqual(self.check().returncode, 1)

    def test_tool_helper_manifest_is_required_and_checked(self):
        (self.root / "executed-capability-sha256.txt").write_text(f"{SHA256}  /fixture/tool-child\n")
        self.assertEqual(self.check().returncode, 1)
        (self.root / "tool-sha256.txt").write_text(f"{SHA256}  qual-out/tool-child\n")
        self.write_json("Q-SMOKE.json", self.result)
        self.write_json("verdicts.json", [self.result])
        self.assertEqual(self.check().returncode, 0)
        (self.root / "tool-sha256.txt").write_text(f"{'b' * 64}  qual-out/tool-child\n")
        self.assertEqual(self.check().returncode, 1)

    def test_rosetta_helper_digest_is_required_and_matches_stage(self):
        (self.root / "executed-capability-sha256.txt").write_text(
            f"{SHA256}  /fixture/tool-child\n{'c' * 64}  /fixture/tool-child-x86_64\n")
        (self.root / "tool-sha256.txt").write_text(f"{SHA256}  qual-out/tool-child\n")
        self.assertEqual(self.check().returncode, 1)
        (self.root / "tool-sha256.txt").write_text(
            f"{SHA256}  qual-out/tool-child\n{'c' * 64}  qual-out/tool-child-x86_64\n")
        self.write_json("Q-SMOKE.json", self.result)
        self.write_json("verdicts.json", [self.result])
        self.assertEqual(self.check().returncode, 0)
        (self.root / "tool-sha256.txt").write_text(
            f"{SHA256}  qual-out/tool-child\n{'d' * 64}  qual-out/tool-child-x86_64\n")
        self.assertEqual(self.check().returncode, 1)

    def test_store_evidence_requires_built_and_staged_manifests(self):
        self.write_json("Q-STORE.json", dict(self.result, case="Q-STORE"))
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("executed-capability-sha256.txt", result.stderr)

    def test_every_staged_helper_has_a_checked_built_hash(self):
        manifests = {
            "base-churn-sha256.txt": ["base-churn"],
            "base-image-sha256.txt": ["base-image-a", "base-image-b"],
            "wireguard-sha256.txt": ["wireguard-go"],
            "tool-sha256.txt": ["tool-child", "tool-child-x86_64", "child-independent", "child-empty", "child-churn", "child-stale", "child-wrong-path"] + ["uapi-" + mode for mode in ("read-input", "first-line", "before-reply", "errno", "malformed", "oversize", "truncated", "never", "slowloris", "reexec")],
            "built-capability-sha256.txt": ["probe-" + path.stem for path in
                sorted((REPO / "crates/scupper-mac/qualification/probes").glob("*.c"))],
        }
        for name, binaries in manifests.items():
            (self.root / name).write_text("".join(f"{SHA256}  qual-out/{binary}\n" for binary in binaries))
        (self.root / "executed-capability-sha256.txt").write_text("".join(
            f"{SHA256}  /fixture/{binary}\n" for binaries in manifests.values() for binary in binaries))
        self.assertEqual(self.check().returncode, 0)
        for name, binaries in manifests.items():
            for binary in binaries:
                with self.subTest(binary=binary):
                    path = self.root / name
                    original = path.read_text()
                    path.write_text(original.replace(f"{SHA256}  qual-out/{binary}\n", f"{'b' * 64}  qual-out/{binary}\n"))
                    self.write_json("Q-SMOKE.json", self.result)
                    self.write_json("verdicts.json", [self.result])
                    self.assertEqual(self.check().returncode, 1)
                    path.write_text(original)

    def test_duplicate_binary_across_built_manifests_is_rejected(self):
        for name in ["base-churn-sha256.txt", "tool-sha256.txt", "executed-capability-sha256.txt"]:
            (self.root / name).write_text(f"{SHA256}  /fixture/base-churn\n")
        self.assertEqual(self.check().returncode, 1)

    def test_complete_staging_manifest_including_nested_experiments(self):
        for directory in [self.root, self.root / "mutations" / "experiment"]:
            directory.mkdir(parents=True, exist_ok=True)
            built = directory / "built-binaries-sha256.txt"
            staged = directory / "executed-binaries-sha256.txt"
            manifest = f"{SHA256}  harness\n{'b' * 64}  abi-probe\n"
            built.write_text(manifest)
            staged.write_text(manifest)
            self.write_json("Q-SMOKE.json", self.result)
            self.write_json("verdicts.json", [self.result])
            self.assertEqual(self.check().returncode, 0)
            for wrong in [f"{SHA256}  harness\n", manifest.replace('b' * 64, 'c' * 64), manifest + f"{SHA256}  extra\n"]:
                staged.write_text(wrong)
                self.assertEqual(self.check().returncode, 1)
            staged.write_text(manifest)
            built.unlink()
            self.assertEqual(self.check().returncode, 1)
            built.write_text(manifest)
            staged.write_text(manifest)


if __name__ == "__main__":
    unittest.main()
