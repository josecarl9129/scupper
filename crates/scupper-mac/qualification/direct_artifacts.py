"""Validation of the direct utun capability measurements."""

REQUIRED = (
    "spawn", "alive", "socket", "kernel_socket", "uapi", "offsets",
    "shared_identity", "independent_identity", "dup_identity", "uapi_peer",
    "child_killed", "held_after_child", "release_after_close", "holder_killed",
    "held_after_holder", "release_after_both", "cleanup",
)


def measured(id, raw):
    """Recompute completed observations using Darwin errno/layout values."""
    if id == "spawn":
        return (raw["pid"] > 1 and raw["source_fd"] >= 10
                and raw["source_getfd"] & 1 == 1
                and len(raw["return_codes"]) == 16
                and all(type(rc) is int and rc == 0 for rc in raw["return_codes"]))
    if id == "alive":
        return raw["alive"] is True and raw["observed_ms"] >= 3000
    if id == "socket":
        return raw["fd"] >= 0 and 0 <= raw["appeared_ms"] <= 5000
    if id == "kernel_socket":
        return raw["observed"] is True and raw["matches"] > 0
    if id == "uapi":
        return raw["sent"] == 7 and raw["reply"].endswith("errno=0\n\n")
    if id == "offsets":
        return raw["socket_info"] == 136 and raw["socket_fdinfo"] == 160
    if id == "shared_identity":
        return raw["matches"] > 0 and raw["own"] != 0 and raw["all_equal_nonzero"] is True
    if id == "independent_identity":
        return raw["own"] != 0 and raw["other"] != 0 and raw["own"] != raw["other"]
    if id == "dup_identity":
        return raw["own"] != 0 and raw["own"] == raw["duplicate"]
    if id == "uapi_peer":
        return (raw["rc"] == 0 and raw["peer"] == raw["pid"] and raw["pid"] > 1
                and raw["length"] == raw["expected_length"])
    if id in ("child_killed", "holder_killed"):
        return raw["killed"] is True
    if id in ("held_after_child", "held_after_holder"):
        return (raw["present"] is True and raw["connect_rc"] < 0
                and raw["errno"] == 16 and raw["child_alive"] is True)
    if id == "release_after_close":
        return raw["connect_rc"] >= 0 or raw["present"] is False
    if id == "release_after_both":
        return raw["child_killed"] is True and raw["connect_rc"] >= 0
    if id == "cleanup":
        return (raw["before_rc"] == raw["after_rc"] == 0 and raw["no_added_utun"] is True
                and raw["processes_clean"] is True and raw["paths_clean"] is True)
    raise ValueError("unknown direct result")


def validate_direct(value, verdict):
    rows = [row for row in value["events"] if row.get("event") == "direct-result"]
    if len(rows) != len(REQUIRED) or {row["id"] for row in rows} != set(REQUIRED):
        raise ValueError("missing, duplicate or unknown direct result")
    statuses = []
    for row in rows:
        status, raw = row["status"], row["raw"]
        if status == "env_error":
            if not isinstance(raw.get("reason"), str) or not raw["reason"].strip():
                raise ValueError("environment error needs a reason")
        elif status in ("pass", "fail"):
            if measured(row["id"], raw) != (status == "pass"):
                raise ValueError("direct status contradicts raw values: " + row["id"])
        else:
            raise ValueError("invalid direct status")
        statuses.append(status)
    expected = ("contract_violation" if "fail" in statuses else
                "inconclusive" if "env_error" in statuses else "assumption_holds")
    declarations = [row["verdict"] for row in value["events"]
                    if row.get("event") == "direct-verdict"]
    if declarations != [expected] or verdict != expected:
        raise ValueError("direct verdict contradicts required sub-results")
    return expected
