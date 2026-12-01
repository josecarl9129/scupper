"""Validate descendant control records independently of their case verdict."""
import re

FOREIGN = 'Err(Failed("foreign content in owned anchor"))'
BOUND = 'Err(Failed("descendant bound exceeded"))'
BUDGET = 'Err(Failed("descendant measurement budget exhausted"))'


def call_complete(call):
    return (call.get("exit_code") == 0 and call.get("timed_out") is False
            and call.get("truncated") is False)


def validate_desc_rows(rows, bounds=False, holds=False):
    if not isinstance(rows, list) or not rows:
        raise ValueError("missing descendant control rows")
    names = [row.get("name") for row in rows]
    expected = (["Depth", "Count", "Budget"] if bounds else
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
        if bounds:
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
            if row["name"] == "Count":
                required["beyond-bound"] = BOUND
            if outcomes != required:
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
