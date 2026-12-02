//! Collect SDK and optional matching-build KDK evidence with embedded build versions.
use super::{Result, invoke_before, json, write_json};
use serde_json::Value;
use std::{fs, path::Path, time::Instant};

fn rust_layout() -> Value {
    use scupper_darwin::{
        PF_RULESET_ARRAY_LENGTHS as LENGTHS, PF_RULESET_FIELD_ALIGNMENTS as ALIGNMENTS,
        PF_RULESET_FIELD_SIZES as SIZES, PF_RULESET_FIELDS as OFFSETS,
    };
    let mut fields = json!({});
    for (index, name) in ["nr", "path", "name"].iter().enumerate() {
        fields[name] =
            json!({"offset":OFFSETS[index],"size":SIZES[index],"alignment":ALIGNMENTS[index]});
    }
    fields["path"]["array_length"] = json!(LENGTHS[0]);
    fields["name"]["array_length"] = json!(LENGTHS[1]);
    json!({"size":scupper_darwin::PF_RULESET_SIZE,"alignment":scupper_darwin::PF_RULESET_ALIGNMENT,
        "fields":fields,"ioctls":{"get_rulesets":scupper_darwin::DIOCGETRULESETS,
        "get_ruleset":scupper_darwin::DIOCGETRULESET}})
}

pub(super) fn collect(out: &Path, end: Instant) -> Value {
    let mut errors = Vec::new();
    let abi = match super::probe_path() {
        Ok(path) => {
            let call = invoke_before(&path.to_string_lossy(), &[], end);
            if let Err(error) = write_json(out, "descendant-abi-command.json", &call) {
                errors.push(format!("ABI command evidence write failed: {error}"));
            }
            Some(call)
        }
        Err(error) => {
            errors.push(error.to_string());
            None
        }
    };
    let probe_complete = abi.as_ref().is_some_and(super::Evidence::complete);
    let probe = abi
        .as_ref()
        .and_then(|call| serde_json::from_str::<Value>(&call.stdout).ok());
    if !probe_complete || probe.is_none() {
        errors.push("descendant ABI probe failed or malformed".to_owned());
    }
    let probe = probe.unwrap_or(Value::Null);
    let reference = super::super::ruleset_abi::reference(&probe);
    let from_sdk = probe["pfioc_ruleset"]["from_sdk_header"].as_bool();
    let layout_source = probe["pfioc_ruleset"]["layout_source"]
        .as_str()
        .filter(|source| matches!(*source, "sdk-header" | "xnu-published-pin"));
    let [relationship, tag, commit, file, lines, algorithm, checksum] =
        scupper_darwin::PF_RULESET_PROVENANCE;
    let mut evidence = json!({
        "xnu_tag":tag,"xnu_commit":commit,
        "provenance":{"relationship":relationship,"file":file,"lines":lines,
            "checksum_algorithm":algorithm,"struct_checksum":checksum},
        "arch":std::env::consts::ARCH,
        "sdk_version":super::super::ruleset_abi::build_version(env!("SCUPPER_ABI_BUILD_SDK_VERSION")),
        "cc_version":super::super::ruleset_abi::build_version(env!("SCUPPER_ABI_BUILD_CC_VERSION")),
        "rustc_version":super::super::ruleset_abi::build_version(env!("SCUPPER_ABI_BUILD_RUSTC_VERSION")),
        "probe_complete":probe_complete,
        "pfioc_ruleset":{"from_sdk_header":from_sdk,"layout_source":layout_source,
            "size":reference["size"],"alignment":reference["alignment"],"fields":reference["fields"]},
        "raw_probe":probe,
        "reference_kind":if probe["pfioc_ruleset"]["from_sdk_header"] == true {"sdk"} else {"transcription"},
        "reference":reference,"rust":rust_layout(),
        "kdk":"failed","kdk_reference_kind":"kdk","kdk_reference":null,
        "kdk_selection":{"running_build":null,"installed":[],"selected":null,"header":null},
        "anchors_enumerated":0,"anchors_with_children":0,"enumeration_complete":false,
    });
    if let Err(error) = kdk(out, end, &mut evidence, &mut errors) {
        errors.push(format!("KDK measurement failed: {error}"));
    }
    evidence["environment_errors"] = json!(errors);
    evidence
}

// Only a KDK matching the running build is an independent reference. A missing
// directory or a readable list with no matching build is absence; I/O errors are failures.
#[allow(clippy::too_many_lines)]
fn kdk(out: &Path, end: Instant, evidence: &mut Value, errors: &mut Vec<String>) -> Result<()> {
    let running = scupper_darwin::sysctl_string("kern.osversion");
    let Some(headers) = super::super::ruleset_kdk::select(
        Path::new("/Library/Developer/KDKs"),
        running.as_deref().map_err(ToString::to_string),
        evidence,
        errors,
    ) else {
        return Ok(());
    };
    let source = out.join("ruleset-kdk-probe.c");
    let binary = out.join("ruleset-kdk-probe");
    fs::write(
        &source,
        include_str!("../../../scupper-darwin/probe/pf-rulesets-kdk.c"),
    )?;
    fs::write(
        out.join("pf-rulesets-values.h"),
        include_str!("../../../scupper-darwin/probe/pf-rulesets-values.h"),
    )?;
    let compile = invoke_before(
        "/usr/bin/cc",
        &[
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            headers.to_str().ok_or("KDK headers path")?,
            source.to_str().ok_or("KDK source path")?,
            "-o",
            binary.to_str().ok_or("KDK binary path")?,
        ],
        end,
    );
    write_json(out, "ruleset-kdk-compile-command.json", &compile)?;
    if !compile.complete() {
        errors.push("KDK header compile failed".to_owned());
        let _ = fs::remove_file(&binary);
        return Ok(());
    }
    let call = invoke_before(binary.to_str().ok_or("KDK binary path")?, &[], end);
    super::super::ruleset_abi::record_kdk_probe(
        evidence,
        &call.stdout,
        call.complete(),
        errors,
        || write_json(out, "ruleset-kdk-probe-command.json", &call).map_err(|e| e.to_string()),
    );
    if let Err(error) = fs::remove_file(&binary) {
        errors.push(format!("KDK probe removal failed: {error}"));
    }
    Ok(())
}
