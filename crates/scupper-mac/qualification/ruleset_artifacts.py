"""Validate ruleset ABI evidence without treating unavailable measurements as matches."""

XNU_TAG = "xnu-11215.81.4"
XNU_COMMIT = "d4514f0bc1d3f944c22d92e68b646ac3fb40d452"
PROVENANCE = {
    "relationship": "verified_against", "file": "bsd/net/pfvar.h", "lines": "2018-2022",
    "checksum_algorithm": "sha256-lf",
    "struct_checksum": "fc0aa269811fe1ab2c0ee3cfdf681a0e38d102da1153ceb48e97ea85c4617602",
}
PIN = {
    "size": 1092, "alignment": 4,
    "fields": {
        "nr": {"offset": 0, "size": 4, "alignment": 4},
        "path": {"offset": 4, "size": 1024, "alignment": 1, "array_length": 1024},
        "name": {"offset": 1028, "size": 64, "alignment": 1, "array_length": 64},
    },
    "ioctls": {"get_rulesets": 0xC444443A, "get_ruleset": 0xC444443B},
}


def required(value, keys):
    if not isinstance(value, dict) or any(key not in value for key in keys):
        raise ValueError("ruleset ABI evidence missing required fields")


def layout_values(layout, template=PIN):
    required(layout, template)
    for key, expected in template.items():
        actual = layout[key]
        if isinstance(expected, dict):
            yield from layout_values(actual, expected)
        elif actual is None:
            yield None
        elif type(actual) is not int or actual < 0:
            raise ValueError("invalid ruleset ABI metric type")
        else:
            yield actual


def validate_ruleset_abi(record, verdict):
    required(record, ["xnu_tag", "xnu_commit", "provenance", "arch", "sdk_version", "cc_version",
                      "rustc_version", "probe_complete", "pfioc_ruleset", "reference_kind", "reference",
                      "rust", "kdk", "kdk_reference_kind", "kdk_reference", "kdk_selection",
                      "environment_errors", "anchors_enumerated", "anchors_with_children", "enumeration_complete"])
    if record["xnu_tag"] != XNU_TAG or record["xnu_commit"] != XNU_COMMIT or record["provenance"] != PROVENANCE:
        raise ValueError("invalid ruleset ABI provenance")
    if record["arch"] not in ["aarch64", "x86_64"]:
        raise ValueError("invalid ruleset ABI architecture")
    for key in ["probe_complete", "enumeration_complete"]:
        if type(record[key]) is not bool:
            raise ValueError("invalid ruleset ABI completeness type")
    for key in ["anchors_enumerated", "anchors_with_children"]:
        if type(record[key]) is not int or record[key] < 0:
            raise ValueError("invalid ruleset ABI anchor count")
    if record["anchors_with_children"] > record["anchors_enumerated"]:
        raise ValueError("inconsistent ruleset ABI anchor counts")
    if record["enumeration_complete"] and record["anchors_enumerated"] == 0:
        raise ValueError("complete ruleset ABI enumeration has no fixture anchors")
    errors = record["environment_errors"]
    if not isinstance(errors, list) or any(not isinstance(error, str) or not error.strip() for error in errors):
        raise ValueError("invalid ruleset ABI environment errors")
    incomplete = not record["probe_complete"] or bool(errors)
    for key in ["sdk_version", "cc_version", "rustc_version"]:
        if record[key] is not None and (not isinstance(record[key], str) or not record[key].strip()):
            raise ValueError("invalid ruleset ABI tool version")
    required(record["pfioc_ruleset"], ["from_sdk_header", "layout_source", "size", "alignment", "fields"])
    flag = record["pfioc_ruleset"]["from_sdk_header"]
    if flag is None:
        incomplete = True
    elif type(flag) is not bool:
        raise ValueError("invalid ruleset ABI SDK flag")
    if record["reference_kind"] not in ["sdk", "transcription"]:
        raise ValueError("invalid ruleset ABI reference kind")
    source = record["pfioc_ruleset"]["layout_source"]
    if source is None:
        incomplete = True
    elif source not in ["sdk-header", "xnu-published-pin"]:
        raise ValueError("invalid ruleset ABI layout source")
    if flag is not None and (record["reference_kind"] != ("sdk" if flag else "transcription")
        or source is not None and source != ("sdk-header" if flag else "xnu-published-pin")):
        raise ValueError("inconsistent ruleset ABI reference kind")
    reference = list(layout_values(record["reference"]))
    rust = list(layout_values(record["rust"]))
    if rust != list(layout_values(PIN)):
        raise ValueError("ruleset ABI Rust values do not equal the compiled pin")
    for key in ["size", "alignment", "fields"]:
        if record["pfioc_ruleset"][key] != record["reference"][key]:
            raise ValueError("ruleset ABI raw and reference values differ")
    incomplete |= None in reference
    mismatch = any(a is not None and a != b for a, b in zip(reference, rust))
    kdk = record["kdk"]
    if kdk not in ["absent", "failed", "mismatch", "match"] or record["kdk_reference_kind"] != "kdk":
        raise ValueError("invalid ruleset ABI KDK outcome or reference kind")
    selection = record["kdk_selection"]
    required(selection, ["running_build", "installed", "selected", "header"])
    if selection["running_build"] is None:
        incomplete = True
    elif not isinstance(selection["running_build"], str) or not selection["running_build"].strip():
        raise ValueError("invalid KDK running build")
    if not isinstance(selection["installed"], list):
        raise ValueError("invalid KDK installation list")
    for entry in selection["installed"]:
        required(entry, ["build", "path"])
        if any(not isinstance(entry[key], str) or not entry[key].strip() for key in ["build", "path"]):
            raise ValueError("invalid KDK build/path")
    if selection["header"] is not None and (not isinstance(selection["header"], str) or not selection["header"].strip()):
        raise ValueError("invalid KDK header path")
    selected = selection["selected"]
    if selected is not None and (selected not in selection["installed"] or selected["build"] != selection["running_build"]):
        raise ValueError("KDK selection does not match the running build")
    if kdk == "absent" and (selected is not None or any(entry["build"] == selection["running_build"] for entry in selection["installed"])):
        raise ValueError("matching KDK cannot be absent")
    if kdk in ["match", "mismatch"]:
        if selected is None or not isinstance(selection["header"], str) or not selection["header"].strip():
            raise ValueError("KDK comparison lacks selected build/path/header")
        kdk_values = list(layout_values(record["kdk_reference"]))
        incomplete |= None in kdk_values
        kdk_mismatch = any(a is not None and a != b for a, b in zip(kdk_values, rust))
        if kdk == "match" and (kdk_mismatch or None in kdk_values):
            raise ValueError("KDK match has inconsistent reference and Rust values")
        if kdk == "mismatch" and not kdk_mismatch:
            raise ValueError("KDK mismatch lacks differing values")
        mismatch |= kdk_mismatch
    elif record["kdk_reference"] is not None:
        raise ValueError("uncompiled KDK cannot supply a reference")
    incomplete |= kdk == "failed"
    expected = "contract_violation" if mismatch else "inconclusive" if incomplete else "assumption_holds"
    if (expected == "contract_violation" and verdict != expected
        or expected == "inconclusive" and verdict not in ["inconclusive", "contract_violation"]):
        raise ValueError(f"ruleset ABI evidence requires {expected}")
    return expected
