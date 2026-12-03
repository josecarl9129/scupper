"""Own-path socket evidence and native mutation kill conditions."""
import ast
import copy
import json
from pathlib import Path
import unittest
from child_artifacts import measured


def cleanup_raws():
    return json.loads(Path(__file__).with_name('child-cleanup-oracle.json').read_text())


class CleanupArtifacts(unittest.TestCase):
    def test_each_measurement_is_required(self):
        for case, raw in cleanup_raws().items():
            self.assertTrue(measured(case, raw), case)
            for key, value in raw.items():
                # Interface disappearance is a measurement, not an oracle.
                if key in ('interface_lingers', 'linger_ms'):
                    continue
                bad = copy.deepcopy(raw)
                bad[key] = not value if type(value) is bool else -1 if type(value) is int else 'wrong'
                with self.subTest(case=case, key=key):
                    self.assertFalse(measured(case, bad))

    def test_named_mutants_require_the_specific_observation(self):
        path = Path(__file__).resolve().parents[1] / 'tests/r4_native_mutations.py'
        tree = ast.parse(path.read_text())
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'artifact_killed')
        namespace = {}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(path), 'exec'), namespace)
        killed = namespace['artifact_killed']
        faults = {
            'artifact-skip-type': dict(refused=2, retained=4, reasons=['complete'], target_untouched=True),
            'artifact-follow-symlink': dict(socket_symlink_listed=True, retained=4, stale_target_untouched=True),
            'artifact-ignore-interface': dict(removed=True, bound_unlisted=False, bound_pruned=False, bound_retained=False),
            'artifact-first-blocked-returns': dict(inventory_incomplete=True, cleanup_refused=True, stale_removed=False, blocked_retained=True),
            'artifact-skip-recheck': dict(different_inode=True, refused=False, replacement_untouched=False),
            'artifact-remove-live': dict(incomplete=False, cleanup_refused=False, retained=False, bytes=0),
            'artifact-other-entry': dict(listed_only_ours=False, untouched=False),
            'artifact-error-complete': dict(incomplete=False, cleanup_refused=True, retained=True, nlink=2, read_incomplete=False, read_cleanup_refused=True, read_retained=True),
            'artifact-forget-release': dict(real_child=True, econnrefused=True, listed=False, path_absent=False),
            'artifact-journal-after-spawn': dict(flow_interrupted=True, stale_socket=True, journal_known=False, listed=False, path_absent=False),
            'artifact-corrupt-empty': dict(incomplete=False, cleanup_refused=False, complete_empty=True, retained=True, reason='complete'),
            'artifact-probe-bytes': dict(incomplete=True, cleanup_refused=True, retained=True, bytes=1),
        }
        for name, fault in faults.items():
            with self.subTest(name=name):
                self.assertTrue(killed(name, fault))
                self.assertFalse(killed(name, dict(fault, measurement_error=True)))
                self.assertFalse(killed(name, dict(fault, error='fixture unavailable')))
                for key in fault:
                    bad = fault.copy()
                    bad.pop(key)
                    self.assertFalse(killed(name, bad), (name, key))

    def test_restore_is_path_specific_and_registered_before_creation(self):
        root = Path(__file__).resolve().parents[1] / 'src'
        native = (root / 'native/mod.rs').read_text()
        self.assertLess(native.index('hook(utun.name())?'), native.index('let child = child.map_err'))
        tool = (root / 'qual/tool.rs').read_text()
        restore = tool.split('pub(super) fn restore_wireguard_paths(', 1)[1].split('pub(super) fn restore(', 1)[0]
        self.assertIn('r4-wireguard-path', restore)
        self.assertIn('fs::symlink_metadata(path)', restore)
        self.assertNotIn('read_dir', restore)
        self.assertNotIn('remove_dir_all', restore)
        self.assertIn('restore_case(out)', (root / 'qual/child.rs').read_text())
