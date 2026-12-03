"""Recompute UAPI outcomes from scalar observations; never accept a status alone."""
CASES = ("READ-INPUT", "FIRST-LINE", "BEFORE-REPLY", "ERRNO", "MALFORMED", "OVERSIZE",
         "TRUNCATED", "NEVER", "SLOWLORIS", "FOREIGN-A", "FOREIGN-B", "STALE", "ROUNDTRIP",
         "GENERATION", "NO-MATERIAL", "REEXEC", "MODES", "NO-REUSE", "ROAMING", "SECRET-HYGIENE",
         "FOREIGN-B-READ", "ERRNO-READ", "OVERSIZE-READ", "TRUNCATED-READ", "REEXEC-READ")
REQUIRED = tuple("Q-UAPI-" + case for case in CASES)


def measured(case, raw):
    if raw.get("measurement_error") is True:
        return False
    case = case.removesuffix("-READ")
    bounded = lambda: (type(raw["elapsed_ms"]) is int and type(raw["deadline_ms"]) is int
                       and 0 <= raw["elapsed_ms"] <= raw["deadline_ms"] + 300
                       and 0 < raw["deadline_ms"] <= 2000)
    if case in ("ROUNDTRIP", "SECRET-HYGIENE"):
        return (raw["matched"] is True and raw["differs"] is True
                and raw["trace_clean"] is True and raw["generation"] == 7
                and type(raw["listen_port_present"]) is bool)
    if case in ("GENERATION", "NO-MATERIAL"):
        return raw["refused"] is True and raw["read_refused"] is True and raw["connections"] == 0
    if case == "FOREIGN-A":
        return (raw["refused"] is True and raw["retained"] is True and raw["bytes"] == 0
                and type(raw["connections"]) is int and raw["connections"] >= 1)
    if case == "READ-INPUT" and raw["bytes"] != 1:
        return False
    if case == "FOREIGN-B" and not (
            raw["last_step"] == "uapi:peerpid" and raw["reason"] == "peer-pid"
            and raw["child_alive_before"] is True and raw["child_alive_after"] is True):
        return False
    if case == "REEXEC" and not (raw["executions"] == 1
            and raw["last_step"] == "uapi:child-recheck" and raw["reason"] == "child-version"):
        return False
    if case in ("FOREIGN-B", "REEXEC"):
        return raw["refused"] is True and raw["bytes"] == 0 and raw["closed"] == 1 and raw["connections"] == 1 and bounded()
    if case == "STALE":
        return (raw["refused"] is True and raw["econnrefused"] is True
                and raw["last_step"] == "uapi:connect" and raw["reason"] == "connection-refused" and bounded())
    if case == "MODES":
        return (raw["directory_refused"] is True and raw["socket_refused"] is True
                and raw["connections"] == 0 and raw["bytes"] == 0)
    if case == "ROAMING":
        return raw["matched"] is True
    if case == "NO-REUSE":
        return raw["refused"] is True and raw["connections"] == 2 and raw["closed"] == 2 and bounded()
    return (raw["refused"] is True and raw["closed"] == 1 and raw["connections"] == 1
            and type(raw["bytes"]) is int and raw["bytes"] > 0 and bounded())


def validate_uapi(rows, results):
    if (not isinstance(rows, list) or len(rows) != len(REQUIRED)
            or {row["id"] for row in rows} != set(REQUIRED)):
        raise ValueError("missing, duplicate or unknown UAPI row")
    for row in rows:
        case, status, raw = row["id"], row["status"], row["raw"]
        if status not in ("pass", "fail"):
            raise ValueError("invalid UAPI status")
        # This evidence format permits only safe scalar observations.
        labels = {
            "secret_scan": ("clean", "hit"),
            "last_step": ("uapi:connect", "uapi:peerpid", "uapi:child-recheck", "uapi:write", "uapi:other"),
            "reason": ("peer-pid", "child-version", "connection-refused", "other", "success"),
            "measurement_step": ("session", "spawn", "counts", "replace", "foreign", "read", "configure", "remove"),
        }
        if raw.get("measurement_error") is True and raw.get("measurement_step") not in labels["measurement_step"]:
            raise ValueError("missing UAPI measurement step")
        if any(not (type(v) in (bool, int) or k in labels and v in labels[k])
               for k, v in raw.items()):
            raise ValueError("non-scalar UAPI evidence")
        passed = measured(case.removeprefix("Q-UAPI-"), raw) and raw["secret_scan"] == "clean"
        if passed != (status == "pass"):
            raise ValueError("UAPI status contradicts measurements: " + case)
        result = results[case]
        if result["verdict"] != ("assumption_holds" if passed else "contract_violation") or result["iterations"] != 1:
            raise ValueError("UAPI result contradicts row: " + case)
        if result.get("elapsed_ms") != raw.get("elapsed_ms"):
            raise ValueError("UAPI timing contradicts row: " + case)
