"""Validate descendant control records independently of their case verdict."""
import re

FOREIGN = 'Err(Failed("foreign content in owned anchor"))'
BOUND = 'Err(Failed("descendant bound exceeded"))'
BUDGET = 'Err(Failed("descendant measurement budget exhausted"))'


def call_complete(call):
    return (call.get("exit_code") == 0 and call.get("timed_out") is False
            and call.get("truncated") is False)


def validate_desc_rows(rows, bounds=False, holds=False, count=False):
    if not isinstance(rows, list) or not rows:
        raise ValueError("missing descendant control rows")
    names = [row.get("name") for row in rows]
    expected = (["Count"] if count else ["Depth", "Budget"] if bounds else
                [f"{kind}-{level}" for level in ["child", "grandchild"]
                 for kind in ["table-addresses", "table-zero", "dummynet", "nat", "rdr"]]
                + ["mixed", "doubled", "anonymous-nat"])
    if len(names) != len(set(names)) or (holds and names != expected):
        raise ValueError("incomplete or duplicate descendant controls")
    for row in rows:
        if row.get("skipped"):
            if holds or row.get("name") not in expected or not row.get("findings") or row.get("calls"):
                raise ValueError("invalid skipped descendant sample")
            continue
        for field in ["fixture_path", "class", "depth", "calls", "reads", "adapter_reads", "fresh_calls", "duration_ms", "findings"]:
            if field not in row:
                raise ValueError(f"descendant row missing {field}")
        path = row["fixture_path"]
        if not isinstance(path, str) or len(path.encode()) > 63 or not re.fullmatch(r"sq8[a-z0-9]{4}/a[0-9a-f]+(?:/[A-Za-z0-9_]+)*", path):
            raise ValueError("invalid descendant fixture path")
        if not isinstance(row["depth"], int) or row["depth"] < 0:
            raise ValueError("invalid descendant depth")
        if not isinstance(row["duration_ms"], int) or row["duration_ms"] < 0:
            raise ValueError("missing measured descendant duration")
        for call in row["fresh_calls"] + row["calls"] + [call for read in row["adapter_reads"] for call in read["calls"]]:
            for key in ["command", "exit_code", "stdout", "stderr", "timed_out", "truncated"]:
                if key not in call:
                    raise ValueError(f"descendant call missing {key}")
            if not isinstance(call["command"], list) or not all(isinstance(call[key], str) for key in ["stdout", "stderr"]):
                raise ValueError("invalid raw descendant call")
        if not holds:
            continue  # Environment failures must still retain raw incomplete rows.
        durations = row.get("phase_durations_ms", {})
        if any(not isinstance(durations.get(phase), int) or durations[phase] < 0
               for phase in ["setup", "traversal", "cleanup"]):
            raise ValueError("missing descendant phase durations")
        if row["findings"] or row.get("cleanup", {}).get("Ok", {}).get("configuration_absent") is not True:
            raise ValueError("descendant qualification lacks verified cleanup")
        if row.get("refused"):
            if row.get("optional") is not True or row["name"] != "anonymous-nat" or row["reads"]:
                raise ValueError("mandatory descendant control exempted")
            parent = path.rsplit("/", 1)[0]
            if not any((call.get("stdin") or "").startswith("anchor {\n")
                       and call["command"] == ["/sbin/pfctl", "-o", "none", "-a", parent, "-f", "-"]
                       and isinstance(call["exit_code"], int)
                       and call["exit_code"] != 0 and not call["timed_out"] and not call["truncated"]
                       for call in row["calls"]):
                raise ValueError("anonymous refusal lacks complete rejected load")
            continue
        if not row["calls"] or any(not call_complete(call) for call in row["calls"]):
            raise ValueError("descendant setup or independent read incomplete")
        reads = row["reads"]
        if not reads or len(reads) != len(row["adapter_reads"]):
            raise ValueError("descendant adapter calls missing")
        for read, adapter in zip(reads, row["adapter_reads"]):
            if read["adapter_result"] != read["expected"] or adapter["adapter_result"] != read["adapter_result"]:
                raise ValueError("descendant adapter returned an unrelated result")
            if adapter.get("recursive") is not True or any(not call_complete(call) for call in adapter["calls"]):
                raise ValueError("descendant adapter path incomplete or nonrecursive")
        if bounds or count:
            outcomes = {read["phase"]: read["adapter_result"] for read in reads}
            required = ({"last-accepted": "Ok(None)", "injected-budget": BUDGET, "uninjected-counterpart": "Ok(None)"}
                        if row["name"] == "Budget" else
                        {"last-accepted": "Ok(None)", "first-rejected": BOUND})
            if row["name"] == "Depth":
                required["first-rejected"] = "Err(Unknown)"
                parent = path + "/a/b/c/d/e/f/g/h"
                proof = reads[1].get("grammar_rejection_call", {})
                if (len(path.split("/")) != 2
                    or proof != row["adapter_reads"][1]["calls"][-1]
                    or proof.get("command") != ["/sbin/pfctl", "-a", parent, "-sA"]
                    or proof.get("stdout") != f"  {parent}/i\n"
                    or proof.get("stderr") != "No ALTQ support in kernel\nALTQ related functions disabled\n"
                    or not call_complete(proof)):
                    raise ValueError("depth rejection lacks exact failing grammar call")
            if len(reads) != len(required) or outcomes != required:
                raise ValueError("descendant boundary outcomes incomplete")
            if row["name"] == "Budget":
                injected = row["adapter_reads"][1]
                if injected.get("successful_steps") != 8 or injected.get("injected_after") != 8:
                    raise ValueError("descendant budget not injected after verified steps")
        else:
            phases = [read["phase"] for read in reads]
            expected_phases = (["populated", "translation-removed", "table-removed", "empty-counterpart"]
                               if row["name"] == "mixed" else ["populated", "empty-counterpart"])
            if phases != expected_phases or any(read["adapter_result"] != FOREIGN for read in reads[:-1]) or reads[-1]["adapter_result"] != "Ok(None)":
                raise ValueError("descendant class lacks positive and empty controls")
            required_markers = ({"-sT": "q", "-sn": "nat"} if row["class"] == "mixed" else
                                {"-sT": "q"} if row["class"].startswith("table") else
                                {"-sd": "dummynet"} if row["class"] == "dummynet" else
                                {"-sn": "rdr" if row["class"] == "rdr" else "nat"})
            first_read = row["adapter_reads"][0]["calls"][0]
            for flag, marker in required_markers.items():
                if not any(call["command"] == ["/sbin/pfctl", "-a", path, flag]
                           and any(line.strip().startswith(marker) for line in call["stdout"].splitlines())
                           and call.get("started_unix_ms", float("inf")) + call.get("elapsed_ms", 0)
                               <= first_read.get("started_unix_ms", -1)
                           for call in row["calls"]):
                    raise ValueError("descendant class lacks preceding raw marker at fixture path")
            if row["class"] in ["table-zero", "table-addresses"]:
                if not any(call["command"] == ["/sbin/pfctl", "-a", path, "-t", "q", "-T", "show"]
                           and (call["stdout"] == "" if row["class"] == "table-zero" else "192.0.2.9" in call["stdout"])
                           and call.get("started_unix_ms", float("inf")) + call.get("elapsed_ms", 0)
                               <= first_read.get("started_unix_ms", -1)
                           for call in row["calls"]):
                    raise ValueError("descendant table lacks preceding address cardinality")


HIDDEN_ROUTES = [
    ('direct-load', 'filter'), ('inline-anchor', 'filter'),
    ('direct-load', 'table'), ('inline-anchor', 'table'),
    ('direct-load', 'nat'), ('inline-anchor', 'nat'),
    ('inline-nat-anchor', 'nat'), ('direct-load', 'dummynet'), ('table-add', 'table'),
    ('table-add-x', 'table'), ('table-add-nested', 'table'), ('table-add-visible', 'table'),
]
HIDDEN_CHILDREN = {'table-add-x': '_x', 'table-add-nested': '_pf/_pf',
                   'table-add-visible': '_pf/c'}
PREAMBLE = 'No ALTQ support in kernel\nALTQ related functions disabled\n'


def hidden_raw(call, complete=False):
    if (not isinstance(call, dict)
        or any(key not in call for key in ['command', 'exit_code', 'stdout', 'stderr', 'timed_out', 'truncated', 'stdin'])
        or not isinstance(call['command'], list)
        or not all(isinstance(call[key], str) for key in ['stdout', 'stderr'])):
        raise ValueError('invalid hidden raw call')
    if complete and (not isinstance(call['exit_code'], int) or call['timed_out'] is not False or call['truncated'] is not False):
        raise ValueError('hidden raw call incomplete')


def hidden_direct(rows, path, complete):
    commands = [['/sbin/pfctl', '-a', path, flag] for flag in ['-sr', '-sn', '-sT', '-sA', '-sd']]
    commands.append(['/sbin/pfctl', '-a', path, '-t', 'q', '-T', 'show'])
    if not isinstance(rows, list) or len(rows) != 6:
        raise ValueError('hidden direct class set incomplete')
    for call, command in zip(rows, commands):
        hidden_raw(call, complete)
        if call['command'] != command:
            raise ValueError('hidden direct path or class mismatch')


def hidden_population(rows):
    return [kind for index, kind in [(0, 'filter'), (1, 'nat'), (2, 'table'),
                                    (4, 'dummynet'), (5, 'table-addresses'), (3, 'children')]
            if call_complete(rows[index]) and rows[index]['stderr'] == PREAMBLE and rows[index]['stdout'].strip()]


def hidden_text_membership(parent, name, call):
    if not call_complete(call) or not call['stderr'].startswith(PREAMBLE):
        return None
    diagnostic = call['stderr'][len(PREAMBLE):]
    if diagnostic == f"Anchor '{parent}' not found.\n" and not call['stdout']:
        return False
    if diagnostic:
        return None
    names = []
    for line in call['stdout'].splitlines():
        if not line.startswith('  '):
            return None
        path = line[2:]
        parts = path.split('/')
        if (len(parts) > 10 or any(part in ['', '.', '..'] or not re.fullmatch(r'[A-Za-z0-9_.-]+', part) for part in parts)
            or path in names or not path.startswith(parent + '/') or '/' in path[len(parent) + 1:]):
            return None
        names.append(path)
    return f'{parent}/{name}' in names


def validate_hidden_rows(rows, verdict, depth=None):
    holds = verdict == 'assumption_holds'
    if not isinstance(rows, list) or (not rows and verdict != 'inconclusive'):
        raise ValueError('missing hidden child measurements')
    keys = [(row.get('depth'), row.get('route'), row.get('class')) for row in rows]
    depths = [depth] if depth is not None else [1, 2]
    expected = [(level, route, kind) for level in depths for route, kind in HIDDEN_ROUTES]
    if len(keys) != len(set(keys)) or any(key not in expected for key in keys) or (holds and keys != expected):
        raise ValueError('hidden route matrix incomplete or duplicate')
    supported_violation = False
    for row in rows:
        if not isinstance(row.get('findings'), list):
            raise ValueError('missing hidden findings')
        if any(finding[0] is True for finding in row['findings']) and verdict != 'contract_violation':
            raise ValueError('hidden violation finding requires contract_violation verdict')
        root = row.get('root', '')
        if not re.fullmatch(r'sq8[a-z0-9]{4}/a[0-9a-f]+', root):
            raise ValueError('invalid hidden fixture root')
        path = root + ('/x' if row['depth'] == 2 else '') + '/' + HIDDEN_CHILDREN.get(row['route'], '_pf')
        if row.get('fixture_path', path) != path:
            raise ValueError('invalid hidden fixture path')
        for call in row.get('fresh_calls', []) + row.get('calls', []):
            hidden_raw(call, holds)
        if not holds and row.get('attempt') in [None, {}] and not row.get('observations'):
            continue  # Freshness/setup failures still retain their partial calls.
        attempt = row.get('attempt')
        hidden_raw(attempt, holds)
        parent = path.rsplit('/', 1)[0]
        inline = row['route'].startswith('inline-')
        command = (['/sbin/pfctl', '-a', path, '-t', 'q', '-T', 'add', '192.0.2.9']
                   if row['route'].startswith('table-add') else
                   ['/sbin/pfctl', '-o', 'none', '-a', parent if inline else path, '-f', '-'])
        if attempt['command'] != command or attempt not in row['calls']:
            raise ValueError('hidden attempt route or raw capture mismatch')
        if not row['route'].startswith('table-add') and not isinstance(attempt['stdin'], str):
            raise ValueError('hidden load source missing')
        if holds and attempt['exit_code'] == 0:
            raise ValueError('hidden route was not refused')
        missing = row.get('missing')
        if holds or missing:
            if (missing.get('path') != path or missing.get('parent') != parent
                or missing.get('target_kernel', 'missing') is not None
                or not (isinstance(missing.get('parent_kernel'), list)
                        or ('/' in HIDDEN_CHILDREN.get(row['route'], '') and missing.get('parent_kernel', 'missing') is None))):
                raise ValueError('missing hidden baseline not established')
            hidden_direct(missing.get('direct'), path, holds)
        observations = row.get('observations', [])
        if holds and (not observations or row['findings'] or row.get('cleanup', {}).get('Ok', {}).get('configuration_absent') is not True):
            raise ValueError('hidden refusal lacks observations or verified cleanup')
        for observation in observations:
            direct = observation.get('direct')
            hidden_direct(direct, path, holds)
            classes = hidden_population(direct)
            if observation.get('populated_classes') != classes or (holds and classes):
                raise ValueError('hidden population evidence mismatch')
            for field, suffix in [('parent_text', []), ('parent_verbose', ['-v'])]:
                call = observation[field]
                hidden_raw(call, holds)
                if call['command'] != ['/sbin/pfctl', '-a', parent, '-sA'] + suffix:
                    raise ValueError('hidden parent inventory mismatch')
                if holds and not call_complete(call):
                    raise ValueError('hidden parent inventory incomplete')
            kernel = observation.get('kernel_parent', {})
            if kernel.get('path') != parent or kernel.get('cap') != 256 or (holds and 'Ok' not in kernel.get('result', {})):
                raise ValueError('hidden parent kernel census incomplete')
            ancestors = observation.get('ancestors', [])
            relative = path[len(root) + 1:].split('/')
            ancestor_path = root
            if len(ancestors) != len(relative):
                raise ValueError('hidden ancestor inventories incomplete')
            for ancestor, name in zip(ancestors, relative):
                if ancestor.get('path') != ancestor_path or ancestor.get('name') != name:
                    raise ValueError('hidden ancestor path mismatch')
                for field, suffix in [('text', []), ('verbose', ['-v'])]:
                    call = ancestor.get(field)
                    hidden_raw(call, holds)
                    if call['command'] != ['/sbin/pfctl', '-a', ancestor_path, '-sA'] + suffix or call not in row['calls']:
                        raise ValueError('hidden ancestor raw inventory mismatch')
                    if holds and not call_complete(call):
                        raise ValueError('hidden ancestor text inventory incomplete')
                kernel = ancestor.get('kernel', {})
                result = kernel.get('result', {})
                if kernel.get('path') != ancestor_path or kernel.get('cap') != 256 or (holds and 'Ok' not in result):
                    raise ValueError('hidden ancestor kernel census incomplete')
                names = result.get('Ok')
                kernel_listed = name in (names or []) if 'Ok' in result else None
                text_listed = hidden_text_membership(ancestor_path, name, ancestor['text'])
                if holds and text_listed is None:
                    raise ValueError('hidden ancestor text inventory incomplete')
                if ancestor.get('kernel_lists_name', 'missing') != kernel_listed or ancestor.get('text_lists_name', 'missing') != text_listed:
                    raise ValueError('hidden ancestor membership mismatch')
                ancestor_path += '/' + name
            if (observation['parent_text'] != ancestors[-1]['text']
                or observation['parent_verbose'] != ancestors[-1]['verbose']
                or observation['kernel_parent'] != ancestors[-1]['kernel']):
                raise ValueError('hidden parent and ancestor evidence mismatch')
            for mode, recursive in [('production', False), ('measurement_recursive', True)]:
                read = observation[mode]
                if read.get('root') != root or read.get('recursive') is not recursive or (holds and read.get('descendants_reviewed') is not False) or not read.get('calls'):
                    raise ValueError('hidden read mode or trace missing')
                for call in read['calls']:
                    hidden_raw(call, holds)
                # FOREIGN also covers a listed `_x`: agreement proceeds to the
                # content checks. Unknown still cannot qualify a complete read.
                if holds and read.get('adapter_result') not in ['Ok(None)', FOREIGN]:
                    raise ValueError('hidden read incomplete')
            absent_modes = [mode for mode in ['production', 'measurement_recursive']
                            if observation[mode]['adapter_result'] == 'Ok(None)']
            if classes and absent_modes:
                supported_violation = True
                if not any(finding[0] is True and path in finding[1]
                           and row['route'] in finding[1] and row['class'] in finding[1]
                           and all(mode in finding[1] for mode in absent_modes)
                           for finding in row['findings']):
                    raise ValueError('hidden absence finding lacks path, class or route')
    if supported_violation and verdict != 'contract_violation':
        raise ValueError('hidden populated content reported absent requires contract_violation verdict')
    if verdict == 'contract_violation' and not supported_violation:
        raise ValueError('hidden violation lacks populated content reported absent')
