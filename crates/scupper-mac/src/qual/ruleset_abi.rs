//! Qualification evidence for the production ruleset request mirror.
use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::Verdict;

pub(super) fn build_version(version: &str) -> Option<&str> {
    (!version.trim().is_empty()).then_some(version)
}

// Retain measured differences before attempting any fallible evidence write.
pub(super) fn record_kdk_probe(
    evidence: &mut Value,
    stdout: &str,
    complete: bool,
    errors: &mut Vec<String>,
    persist: impl FnOnce() -> Result<(), String>,
) {
    let probe = serde_json::from_str::<Value>(stdout);
    evidence["kdk"] = json!("failed");
    evidence["kdk_reference"] = Value::Null;
    if !complete || probe.is_err() {
        errors.push("KDK probe incomplete or malformed".to_owned());
    }
    if let Ok(probe) = probe {
        let measured = reference(&probe);
        match compare(&measured, &evidence["rust"]) {
            Verdict::ContractViolation => {
                evidence["kdk"] = json!("mismatch");
                evidence["kdk_reference"] = measured;
            }
            Verdict::AssumptionHolds if complete => {
                evidence["kdk"] = json!("match");
                evidence["kdk_reference"] = measured;
            }
            _ => errors.push("KDK probe metrics missing or malformed".to_owned()),
        }
    }
    if let Err(error) = persist() {
        errors.push(format!("KDK probe evidence write failed: {error}"));
    }
}

pub(super) fn reference(probe: &Value) -> Value {
    let mut fields = json!({});
    for field in ["nr", "path", "name"] {
        fields[field] = json!({});
        for metric in ["offset", "size", "alignment"] {
            fields[field][metric] = json!(probe["pfioc_ruleset"]["fields"][field][metric].as_u64());
        }
        if field != "nr" {
            fields[field]["array_length"] =
                json!(probe["pfioc_ruleset"]["fields"][field]["array_length"].as_u64());
        }
    }
    json!({"size":probe["pfioc_ruleset"]["size"].as_u64(),
        "alignment":probe["pfioc_ruleset"]["alignment"].as_u64(),"fields":fields,
        "ioctls":{"get_rulesets":probe["DIOCGETRULESETS"].as_u64(),"get_ruleset":probe["DIOCGETRULESET"].as_u64()}})
}

// Every metric is compared independently, so a missing metric cannot hide a
// different, successfully measured mismatch. JSON booleans are never integers.
const METRICS: [&str; 15] = [
    "/size",
    "/alignment",
    "/fields/nr/offset",
    "/fields/nr/size",
    "/fields/nr/alignment",
    "/fields/path/offset",
    "/fields/path/size",
    "/fields/path/alignment",
    "/fields/path/array_length",
    "/fields/name/offset",
    "/fields/name/size",
    "/fields/name/alignment",
    "/fields/name/array_length",
    "/ioctls/get_rulesets",
    "/ioctls/get_ruleset",
];

pub(super) fn compare(reference: &Value, rust: &Value) -> Verdict {
    let mut mismatch = false;
    let mut incomplete = false;
    for metric in METRICS {
        match (
            reference.pointer(metric).and_then(Value::as_u64),
            rust.pointer(metric).and_then(Value::as_u64),
        ) {
            (Some(reference), Some(rust)) => mismatch |= reference != rust,
            _ => incomplete = true,
        }
    }
    if mismatch {
        Verdict::ContractViolation
    } else if incomplete {
        Verdict::Inconclusive
    } else {
        Verdict::AssumptionHolds
    }
}

pub(super) fn assess(evidence: &Value) -> Verdict {
    let mut incomplete = evidence["probe_complete"] != true
        || !evidence["environment_errors"]
            .as_array()
            .is_some_and(Vec::is_empty);
    let mut mismatch = evidence["kdk"] == "mismatch";
    for key in ["arch", "xnu_tag", "xnu_commit"] {
        incomplete |= evidence[key].as_str().is_none_or(|s| s.trim().is_empty());
    }
    incomplete |= !matches!(
        evidence["reference_kind"].as_str(),
        Some("sdk" | "transcription")
    );
    let sdk = evidence["pfioc_ruleset"]["from_sdk_header"].as_bool();
    incomplete |= sdk.is_none();
    if let Some(sdk) = sdk {
        incomplete |= evidence["reference_kind"] != if sdk { "sdk" } else { "transcription" }
            || evidence["pfioc_ruleset"]["layout_source"]
                != if sdk {
                    "sdk-header"
                } else {
                    "xnu-published-pin"
                };
    }
    incomplete |= evidence["kdk_reference_kind"] != "kdk";
    incomplete |= !matches!(
        evidence["kdk"].as_str(),
        Some("absent" | "match" | "mismatch")
    );
    let references = std::iter::once(&evidence["reference"]).chain(
        matches!(evidence["kdk"].as_str(), Some("match" | "mismatch"))
            .then_some(&evidence["kdk_reference"]),
    );
    for reference in references {
        let verdict = compare(reference, &evidence["rust"]);
        mismatch |= verdict == Verdict::ContractViolation;
        incomplete |= verdict == Verdict::Inconclusive;
    }
    if mismatch {
        Verdict::ContractViolation
    } else if incomplete {
        Verdict::Inconclusive
    } else {
        Verdict::AssumptionHolds
    }
}

#[derive(Default)]
pub(super) struct Coverage {
    anchors: BTreeMap<String, bool>,
    pub complete: bool,
}
impl Coverage {
    pub fn new() -> Self {
        Self {
            complete: true,
            ..Self::default()
        }
    }
    pub fn observe(&mut self, parent: &str, rows: &[Value]) {
        for row in rows {
            let Some(path) = row["path"].as_str() else {
                self.complete = false;
                continue;
            };
            self.complete &= row["kernel"]["kernel_complete"] == true;
            if path != parent
                && !path
                    .strip_prefix(parent)
                    .is_some_and(|p| p.starts_with('/'))
            {
                continue;
            }
            if row["kernel"]["kernel_complete"] != true {
                continue;
            }
            if row["kernel"]["kernel_path_missing"] == true {
                continue;
            }
            if let Some(names) = row["kernel"]["kernel_names"].as_array() {
                *self.anchors.entry(path.to_owned()).or_default() |= !names.is_empty();
            } else {
                self.complete = false;
            }
        }
    }
    pub fn record(&self, evidence: &mut Value) {
        evidence["anchors_enumerated"] = json!(self.anchors.len());
        evidence["anchors_with_children"] = json!(self.anchors.values().filter(|v| **v).count());
        evidence["enumeration_complete"] = json!(self.complete && !self.anchors.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn evidence() -> Value {
        serde_json::from_str(include_str!("../../qualification/goldens/ruleset-abi.json")).unwrap()
    }
    #[test]
    fn missing_build_versions_do_not_change_the_abi_result() {
        assert_eq!(build_version(""), None);
        assert_eq!(build_version(" \n"), None);
        assert_eq!(build_version("rustc test"), Some("rustc test"));
        assert!(build_version(env!("SCUPPER_ABI_BUILD_RUSTC_VERSION")).is_some());
        let mut value = evidence();
        for key in ["sdk_version", "cc_version", "rustc_version"] {
            value[key] = Value::Null;
            assert_eq!(assess(&value), Verdict::AssumptionHolds);
        }
    }

    #[test]
    fn kdk_measurements_survive_evidence_write_failure() {
        for complete in [false, true] {
            for mismatch in [false, true] {
                let mut value = evidence();
                let mut probe = json!({"pfioc_ruleset":value["reference"],
                    "DIOCGETRULESETS":value["reference"]["ioctls"]["get_rulesets"],
                    "DIOCGETRULESET":value["reference"]["ioctls"]["get_ruleset"]});
                if mismatch {
                    probe["pfioc_ruleset"]["fields"]["path"]["offset"] = json!(5);
                    // A missing metric and failed command cannot mask a measured difference.
                    probe["pfioc_ruleset"]["alignment"] = Value::Null;
                }
                let mut errors = Vec::new();
                record_kdk_probe(
                    &mut value,
                    &probe.to_string(),
                    complete,
                    &mut errors,
                    || Err("directory not writable".to_owned()),
                );
                assert!(
                    errors
                        .iter()
                        .any(|error| error.contains("evidence write failed"))
                );
                value["environment_errors"] = json!(errors);
                assert_eq!(
                    value["kdk"],
                    if mismatch {
                        "mismatch"
                    } else if complete {
                        "match"
                    } else {
                        "failed"
                    }
                );
                assert_eq!(
                    assess(&value),
                    if mismatch {
                        Verdict::ContractViolation
                    } else {
                        Verdict::Inconclusive
                    }
                );
            }
        }
        let mut value = evidence();
        let mut errors = Vec::new();
        record_kdk_probe(&mut value, "not JSON", true, &mut errors, || Ok(()));
        assert_eq!(value["kdk"], "failed");
        assert_eq!(value["kdk_reference"], Value::Null);
        assert_ne!(errors, Vec::<String>::new());
    }

    #[test]
    fn combined_findings_keep_violation_then_inconclusive_precedence() {
        for kdk in ["absent", "match", "failed", "mismatch"] {
            let mut value = evidence();
            value["kdk"] = json!(kdk);
            if matches!(kdk, "match" | "mismatch") {
                value["kdk_reference"] = value["reference"].clone();
            }
            if kdk == "mismatch" {
                value["kdk_reference"]["alignment"] = json!(8);
            }
            let abi = assess(&value);
            for measurement in [
                Verdict::AssumptionHolds,
                Verdict::Inconclusive,
                Verdict::ContractViolation,
            ] {
                let findings = [abi, measurement]
                    .into_iter()
                    .filter(|v| *v != Verdict::AssumptionHolds)
                    .map(|v| (v == Verdict::ContractViolation, format!("{v:?}")))
                    .collect::<Vec<_>>();
                let expected = if [abi, measurement].contains(&Verdict::ContractViolation) {
                    Verdict::ContractViolation
                } else if [abi, measurement].contains(&Verdict::Inconclusive) {
                    Verdict::Inconclusive
                } else {
                    Verdict::AssumptionHolds
                };
                assert_eq!(super::super::desc_inventory::verdict(&findings), expected);
            }
        }
    }

    #[test]
    fn mismatch_survives_failed_probe_and_missing_versions() {
        let mut value = evidence();
        assert_eq!(assess(&value), Verdict::AssumptionHolds);
        value["probe_complete"] = json!(false);
        value["rustc_version"] = Value::Null;
        assert_eq!(assess(&value), Verdict::Inconclusive);
        value["reference"]["fields"]["path"]["offset"] = json!(5);
        assert_eq!(assess(&value), Verdict::ContractViolation);
        value = evidence();
        value["kdk"] = json!("mismatch");
        value["environment_errors"] = json!(["cc unavailable"]);
        assert_eq!(assess(&value), Verdict::ContractViolation);
    }
    #[test]
    fn missing_metrics_and_failed_kdk_cannot_qualify() {
        for metric in METRICS {
            let mut value = evidence();
            *value["reference"].pointer_mut(metric).unwrap() = Value::Null;
            assert_eq!(assess(&value), Verdict::Inconclusive, "{metric}");
        }
        let mut value = evidence();
        value["kdk"] = json!("failed");
        assert_eq!(assess(&value), Verdict::Inconclusive);
        value["kdk"] = json!("match");
        value["kdk_reference"] = value["reference"].clone();
        assert_eq!(assess(&value), Verdict::AssumptionHolds);
        value["kdk_reference"]["alignment"] = json!(8);
        assert_eq!(assess(&value), Verdict::ContractViolation);
    }
    #[test]
    fn empty_complete_enumeration_differs_from_partial_enumeration() {
        let mut coverage = Coverage::new();
        coverage.observe(
            "a",
            &[json!({"path":"a", "kernel":{"kernel_complete":true,"kernel_names":[]}})],
        );
        let mut value = json!({});
        coverage.record(&mut value);
        assert_eq!(
            value,
            json!({"anchors_enumerated":1,"anchors_with_children":0,"enumeration_complete":true})
        );
        coverage.observe(
            "a",
            &[json!({"path":"a/b", "kernel":{"kernel_complete":false,"kernel_names":[]}})],
        );
        coverage.record(&mut value);
        assert_eq!(value["enumeration_complete"], false);
        coverage.observe(
            "a",
            &[json!({"path":"a", "kernel":{"kernel_complete":true,"kernel_names":["child"]}})],
        );
        coverage.record(&mut value);
        assert_eq!(value["anchors_with_children"], 1);
    }
    #[test]
    fn coverage_counts_only_the_fixture_parent_and_its_descendants() {
        let parent = "scupper-qual/children/m1";
        let mut coverage = Coverage::new();
        let rows = [
            "",
            "scupper-qual",
            "scupper-qual/children",
            "scupper-qual/children/m10",
        ]
        .map(
            |path| json!({"path":path,"kernel":{"kernel_complete":true,"kernel_names":["child"]}}),
        );
        coverage.observe(parent, &rows);
        let mut value = json!({});
        coverage.record(&mut value);
        assert_eq!(value["anchors_enumerated"], 0);
        assert_eq!(value["anchors_with_children"], 0);
        assert_eq!(value["enumeration_complete"], false);
        let rows = [parent.to_owned(), format!("{parent}/child")]
            .map(|path| json!({"path":path,"kernel":{"kernel_complete":true,"kernel_names":[]}}));
        coverage.observe(parent, &rows);
        coverage.observe(parent, &rows);
        coverage.record(&mut value);
        assert_eq!(value["anchors_enumerated"], 2);
        assert_eq!(value["anchors_with_children"], 0);
        assert_eq!(value["enumeration_complete"], true);
        coverage.complete = false;
        coverage.record(&mut value);
        assert_eq!(value["enumeration_complete"], false);
        assert_eq!(value["anchors_enumerated"], 2);
    }
    #[test]
    fn probe_fields_are_preserved_without_substituting_pins() {
        let probe = json!({"pfioc_ruleset":{"size":1091,"alignment":8,"fields":{"nr":{"offset":1}}},
            "DIOCGETRULESETS":3,"DIOCGETRULESET":4});
        let measured = reference(&probe);
        assert_eq!(measured["size"], 1091);
        assert_eq!(measured["fields"]["nr"]["offset"], 1);
        assert_eq!(measured["ioctls"]["get_ruleset"], 4);
    }
}
