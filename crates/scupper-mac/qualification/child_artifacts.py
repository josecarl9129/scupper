"""Recompute the direct child handoff results from their persisted observations."""
REQUIRED = tuple("Q-CHILD-" + case for case in (
    "A", "B", "C", "D", "E", "F", "G", "H", "NO-LISTENER", "STALE", "WRONG-PATH", "INDEPENDENT", "EMPTY", "I", "J", "K", "L", "M", "N", "O", "P", "P-CORRUPT", "OWNED-LIVE", "ERROR", "RESTORE", "BUSY", "ALL"))


def measured(case, raw):
    if case == "I":
        return all(raw[k] is True for k in ("real_child", "econnrefused", "listed", "cleaned", "empty", "path_absent"))
    if case == "J":
        return (all(raw[k] is True for k in ("incomplete", "cleanup_refused", "retained", "contract_ok"))
                and raw["bytes"] == 0 and raw["closed"] >= 2
                and raw["reason"] == 'Failed("foreign process listening at recorded name")')
    if case == "K":
        return (all(raw[k] is True for k in ("listed_only_ours", "untouched", "empty", "contract_ok"))
                and raw["unrelated_count"] == 4)
    if case == "L":
        return (raw["refused"] == 4 and raw["retained"] == 4 and raw["target_untouched"] is True
                and raw["stale_target_untouched"] is True and raw["socket_symlink_listed"] is False
                and raw["reasons"] == ['Failed("artifact: symlink")', 'Failed("artifact: regular file")', 'Failed("artifact: directory")', 'Failed("artifact: symlink")'])
    if case == "M":
        return (all(raw[k] is True for k in ("different_inode", "refused", "replacement_untouched"))
                and raw["reason"] == 'Err(Failed("artifact: path changed before unlink"))')
    if case == "N":
        return (raw["ordered"] is True and raw["empty"] is True and type(raw["linger_ms"]) is int and raw["linger_ms"] >= 0
                and type(raw["interface_lingers"]) is bool and raw["stopped"] is True and raw["swept"] is True
                and raw["scope"] == "adapter cleanup in engine order")
    if case == "O":
        return (all(raw[k] is True for k in ("reused", "stale_refused", "startup_removed", "authenticated_new", "new_path_exists"))
                and raw["cleanup_removed"] is False and raw["new_generation"] == 2)
    if case == "P":
        return all(raw[k] is True for k in ("flow_interrupted", "stale_socket", "journal_known", "listed", "cleaned", "empty", "journal_dropped", "path_absent"))
    if case == "P-CORRUPT":
        return (all(raw[k] is True for k in ("incomplete", "cleanup_refused", "retained"))
                and raw["complete_empty"] is False and raw["reason"] == 'Failed("artifact names: journal unreadable")')
    if case == "OWNED-LIVE":
        return (all(raw[k] is True for k in ("incomplete", "cleanup_refused", "retained"))
                and raw["reason"] == 'Failed("owned child still listening")')
    if case == "ERROR":
        return (all(raw[k] is True for k in ("incomplete", "cleanup_refused", "retained"))
                and raw["nlink"] == 2 and raw["read_incomplete"] is True and raw["read_cleanup_refused"] is True
                and raw["read_retained"] is True and raw["read_reason"] == 'Failed("artifact: socket metadata error")' and raw["reason"] == 'Failed("artifact: extra links")')
    if case == "BUSY":
        return all(raw[k] is True for k in ("unheld", "no_interface", "refused", "removed", "bound_unlisted", "bound_pruned", "bound_retained", "bound_unprobed", "backlog_full", "backlog_unlisted", "backlog_pruned", "backlog_retained", "backlog_unprobed", "race_retained", "race_pruned"))
    if case == "ALL":
        return all(raw[k] is True for k in ("inventory_incomplete", "cleanup_refused", "stale_removed", "blocked_retained", "all_traced", "first_reason"))
    if case == "RESTORE":
        return (all(raw[k] is True for k in ("before", "left_after_death", "group_absent", "absent", "idempotent", "target_untouched", "guards"))
                and raw["fixture_count"] == 6 and raw["failures"] == [])
    if case == "A":
        return (raw["direct"] is True
                and raw["observed_path"] == raw["pinned_path"]
                and isinstance(raw["pinned_path"], str) and raw["pinned_path"].startswith("/")
                and raw["ppid"] == raw["helper_pid"] > 1
                and raw["image"] == raw["pinned_image"]
                and len(raw["image"]) == 16 and any(raw["image"])
                and all(type(byte) is int and 0 <= byte <= 255 for byte in raw["image"])
                and raw["source_reader_cloexec"] is True and raw["fd"] == 3 and raw["cloexec"] is False
                and raw["spawn_ok"] is True and raw["pid"] > 1 and raw["utun_socket"] is True)
    if case == "B":
        return (raw["identity_attempts"] == 1000 and raw["identity_failures"] == {}
                and raw["identity_observed_ms"] >= 3000
                and raw["substituted_so_error"] == 'Failed("native: utun socket identity mismatch")'
                and raw["matches"] == len(raw["sockets"]) > 0 and raw["unit"] > 0
                and raw["source_fd"] >= 10 and raw["source_cloexec"] is True
                and raw["helper_so"] > 0 and raw["independent_so"] > 0
                and raw["helper_so"] != raw["independent_so"]
                and all(s["so"] == raw["helper_so"] and s["unit"] == raw["unit"]
                        and s["kind"] == 6 and s["family"] == 32 for s in raw["sockets"])
                and all(raw[key] is True for key in ("all_equal", "identity_ok",
                    "independent_so_differs", "substituted_so_rejected")))
    if case == "C":
        return raw["unit"] > 0 and raw["ebusy"] is True
    if case == "D":
        return (all(raw[key] is True for key in ("identity_error", "held_present", "held_ebusy", "gone"))
                and raw["identity_error_reason"] == 'Failed("native: child gone")'
                and 0 <= raw["release_ms"] <= 2000)
    if case == "E":
        return (len(raw["members"]) == len(raw["expected"]) == 2
                and len(set(raw["members"])) == 2 and all(pid > 1 for pid in raw["members"])
                and sorted(raw["members"]) == sorted(raw["expected"])
                and sorted(raw["late_members"]) == sorted(raw["expected"])
                and raw["descendants"] == [raw["child_pid"]]
                and raw["child_pid"] in raw["expected"])
    if case == "F":
        return (raw["path"] == "/sbin/pfctl" and raw["pid"] > 1 and raw["sentinel_fd"] >= 60
                and raw["sentinel_fd"] not in raw["fds"] and raw["utun_inherited"] is False
                and raw["retained_identity"] is True)
    if case == "H":
        return (all(raw[key] is True for key in (
            "live_release_rejected", "second_spawn_rejected", "retained_identity"))
            and raw["release_error"] == 'Failed("native: child may hold utun")'
            and raw["second_spawn_error"] == 'Failed("native: utun already held")')
    identity_expected = case in ("NO-LISTENER", "STALE", "WRONG-PATH")
    race = {'Failed("native: child fd inventory")', 'Failed("native: child socket observation")',
            'Failed("native: child socket changed")'}
    mismatch = 'Failed("native: utun socket identity mismatch")'
    empty = 'Failed("native: child utun sockets empty")'
    expected = "TimedOut" if identity_expected else empty if case == "EMPTY" else mismatch
    reasons = raw["refusal_reasons"]
    attempts = 1000 if case == "G" else 1
    if (not isinstance(reasons, dict)
            or any(type(n) is not int or n <= 0 for n in reasons.values())
            or sum(reasons.values()) + raw["identity_successes"] != attempts):
        return False
    if case == "G":
        refusal_ok = (set(reasons) <= race | {mismatch} and raw["identity_successes"] == 0
                      and raw["socket_refusals"] == attempts
                      and raw["race_refusals"] == sum(n for r, n in reasons.items() if r in race) > 0
                      and raw["shared_utun"] is True and raw["foreign_utun"] is True
                      and raw["spawn_error"] in race | {mismatch})
    else:
        refusal_ok = (raw["spawn_error"] == expected and raw["race_refusals"] == 0
                      and raw["socket_refusals"] == (0 if identity_expected else 1)
                      and (reasons == {} and raw["identity_successes"] == 1 if identity_expected
                           else reasons == {expected: 1} and raw["identity_successes"] == 0))
    return (raw["alive"] is True and raw["fixture_observed"] is True and raw["spawn_refused"] is True
            and raw["identity_expected"] is identity_expected and raw["identity_attempts"] == attempts
            and refusal_ok and (raw["shared_utun"] is True if identity_expected else True)
            and (raw["wrong_listener"] is True if case == "WRONG-PATH" else True)
            and raw["socket_inode"] is (case not in ("NO-LISTENER", "WRONG-PATH"))
            and (raw["utun_sockets"] > 0 if case != "EMPTY" else raw["utun_sockets"] == 0))


def validate_child(rows, results):
    if (not isinstance(rows, list) or len(rows) != len(REQUIRED)
            or {row["id"] for row in rows} != set(REQUIRED)):
        raise ValueError("missing, duplicate or unknown child row")
    for row in rows:
        case, status, raw = row["id"], row["status"], row["raw"]
        if status == "env_error":
            if not isinstance(raw.get("reason"), str) or not raw["reason"].strip():
                raise ValueError("child environment error requires a reason")
        elif status in ("pass", "fail"):
            # A failed syscall can prevent a measurement. It must never pass.
            if status == "fail" and isinstance(raw.get("error"), str) and raw["error"].strip():
                pass
            elif measured(case.removeprefix("Q-CHILD-"), raw) != (status == "pass"):
                raise ValueError("child status contradicts raw values: " + case)
        else:
            raise ValueError("invalid child status")
        expected = {"pass": "assumption_holds", "fail": "contract_violation", "env_error": "inconclusive"}[status]
        result = results[case]
        if result["verdict"] != expected:
            raise ValueError("child verdict contradicts row: " + case)
        iterations = (1000 if case == "Q-CHILD-G" else 1) if status != "env_error" else 0
        if result["iterations"] != iterations:
            raise ValueError("child iteration count contradicts row: " + case)
