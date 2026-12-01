//! Disposable native class controls; no native review flags are granted here.
use super::super::{
    CaseResult, Evidence,
    desc_controls::{self as controls, Io},
    descendant_measure::FixtureNames,
};
use super::{Result, resources, unique, write_json};
use crate::{decode::pftext, platform::SysError};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};

struct Session<'a> {
    out: &'a Path,
    root: String,
    deadline: Instant,
    adapter_reads: Vec<Value>,
    cleanup_seconds: u64,
}
fn append(out: &Path, kind: &str, path: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(out.join("resources.jsonl"))?;
    writeln!(file, "{}", json!({"kind":kind,"path":path}))?;
    file.sync_all()?;
    Ok(())
}
fn belongs(root: &str, path: &str) -> bool {
    controls::fixture_path(path) && (path == root || path.starts_with(&format!("{root}/")))
}
impl Session<'_> {
    fn capture(&self, args: &[&str], source: Option<&str>) -> Result<Evidence> {
        let evidence = super::command(
            "/sbin/pfctl",
            args,
            source,
            self.deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(8)),
        );
        write_json(
            self.out,
            &format!("{}.json", unique("desc-control-call")),
            &evidence,
        )?;
        Ok(evidence)
    }
}
impl Io for Session<'_> {
    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
    fn journal(&mut self, path: &str) -> std::result::Result<(), String> {
        if !belongs(&self.root, path) {
            return Err("control journal escaped fixture subtree".into());
        }
        append(
            self.out,
            if path == self.root {
                "anchor"
            } else {
                "r8-target"
            },
            path,
        )
        .map_err(|e| e.to_string())
    }
    fn raw(
        &mut self,
        args: &[&str],
        source: Option<&str>,
    ) -> std::result::Result<Evidence, String> {
        self.capture(args, source).map_err(|e| e.to_string())
    }
    fn read(
        &mut self,
        root: &str,
        after_steps: Option<usize>,
    ) -> std::result::Result<Option<String>, SysError> {
        let (result, evidence) =
            resources::control_read(self.out, root, self.deadline, after_steps);
        self.adapter_reads.push(evidence);
        result
    }
    fn last_read_call(&self) -> Option<Evidence> {
        serde_json::from_value(
            self.adapter_reads.last()?["calls"]
                .as_array()?
                .last()?
                .clone(),
        )
        .ok()
    }
    fn cleanup(&mut self, root: &str, _: &[String]) -> std::result::Result<Value, String> {
        cleanup(
            self.out,
            root,
            Instant::now() + Duration::from_secs(self.cleanup_seconds),
        )
        .map_err(|e| e.to_string())
    }
}

/// Kernel enumeration is confined to the exact journaled fixture subtree. Its
/// larger recovery cap permits retained empty names from beyond-bound proofs.
fn census(root: &str) -> Result<Vec<String>> {
    let mut pending = vec![root.to_owned()];
    let mut seen = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !belongs(root, &path) || seen.len() >= 256 {
            return Err("control cleanup inventory bound".into());
        }
        if !seen.insert(path.clone()) {
            return Err("duplicate cleanup path".into());
        }
        if let Some(names) = scupper_darwin::qual_pf_rulesets_with_cap(&path, 256)? {
            for name in names {
                pending.push(format!("{path}/{name}"));
            }
        }
    }
    Ok(seen.into_iter().collect())
}
fn class_rows(session: &Session<'_>, path: &str) -> Result<Vec<Evidence>> {
    ["-sr", "-sn", "-sT", "-sA", "-sd"]
        .iter()
        .map(|flag| session.capture(&["-a", path, flag], None))
        .collect()
}
/// All classes are checked independently, including retained empty inventories.
/// This check grants no production absence result and cannot promote a review.
pub(super) fn configuration_absent(
    out: &Path,
    root: &str,
    deadline: Instant,
) -> Result<Vec<String>> {
    let known = census(root)?;
    let session = Session {
        out,
        root: root.into(),
        deadline,
        adapter_reads: vec![],
        cleanup_seconds: 30,
    };
    for path in &known {
        controls::empty_rows(
            &pftext::Build::system()?,
            path,
            &class_rows(&session, path)?,
            &known,
        )?;
    }
    // Enumeration is not a snapshot. A repeated census only mitigates mutation.
    if census(root)? != known {
        return Err("control cleanup census changed".into());
    }
    Ok(known)
}

pub(super) fn cleanup(out: &Path, root: &str, deadline: Instant) -> Result<Value> {
    if root.split('/').count() != 2
        || !controls::fixture_path(root)
        || !resources::entries(out)?
            .iter()
            .any(|e| e.kind == "anchor" && e.path == root)
    {
        return Err("control cleanup lacks root absence journal".into());
    }
    let started = Instant::now();
    let precheck = resources::recheck_foreign_tokens(out, deadline).map_err(|e| e.to_string());
    let mut session = Session {
        out,
        root: root.into(),
        deadline,
        adapter_reads: vec![],
        cleanup_seconds: 30,
    };
    let journaled = resources::entries(out)?
        .into_iter()
        .filter(|e| matches!(e.kind.as_str(), "anchor" | "r8-target") && belongs(root, &e.path))
        .map(|e| e.path)
        .collect::<Vec<_>>();
    let mut record = controls::cleanup_recovery(
        &mut session,
        &pftext::Build::system()?,
        root,
        &journaled,
        precheck,
        || census(root).map_err(|e| e.to_string()),
    );
    record["phase_durations_ms"] = json!({"cleanup":started.elapsed().as_millis()});
    write_json(
        out,
        &format!("{}.json", unique("desc-control-cleanup")),
        &record,
    )?;
    if record["configuration_absent"] == true {
        Ok(record)
    } else {
        Err(format!("control cleanup: {}", record["failures"]).into())
    }
}

fn fresh(session: &Session<'_>, calls: &mut Vec<Evidence>) -> Result<()> {
    let parent = session
        .root
        .split('/')
        .next()
        .ok_or("control namespace missing")?;
    let namespace_journaled = resources::entries(session.out)?
        .iter()
        .any(|entry| entry.kind == "r8-namespace" && entry.path == parent);
    let paths = if namespace_journaled {
        vec![(session.root.as_str(), "anchor")]
    } else {
        vec![(parent, "r8-namespace"), (session.root.as_str(), "anchor")]
    };
    for (path, kind) in paths {
        if scupper_darwin::qual_pf_rulesets_with_cap(path, 256)?.is_some() {
            return Err("control fixture already exists".into());
        }
        let rows = class_rows(session, path)?;
        calls.extend(rows.iter().cloned());
        let absent = super::super::descendant_measure::sample_classes_absent(
            &pftext::Build::system()?,
            path,
            &rows,
            None,
        )?;
        if !absent || scupper_darwin::qual_pf_rulesets_with_cap(path, 256)?.is_some() {
            return Err("control fixture absence disagrees".into());
        }
        append(session.out, kind, path)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Keep reservation checks before fixture setup and preserve per-sample evidence ordering.
fn campaign(out: &Path, result: &mut CaseResult, bounds: bool) -> Result<()> {
    let start = Instant::now();
    let case_deadline = start + Duration::from_secs(180);
    // Class observations share 150 seconds; boundary samples reserve separate slots.
    let observation_deadline = start + Duration::from_secs(150);
    let mut names = FixtureNames::new();
    let mut rows = Vec::new();
    let items = if bounds {
        vec![None; 3]
    } else {
        controls::controls().into_iter().map(Some).collect()
    };
    for (index, control) in items.into_iter().enumerate() {
        let sample_start = Instant::now();
        let boundary = [
            controls::Boundary::Depth,
            controls::Boundary::Count,
            controls::Boundary::Budget,
        ][index.min(2)];
        let (observation_seconds, cleanup_seconds) = if bounds {
            controls::bound_budget(boundary)
        } else {
            (30, 30)
        };
        // Test the whole reservation before naming, journaling or creating fixtures.
        if bounds
            && case_deadline.saturating_duration_since(sample_start)
                < Duration::from_secs(observation_seconds + cleanup_seconds)
        {
            rows.push(json!({"name":format!("{boundary:?}"),"skipped":true,
                "findings":[[false,"insufficient case budget for complete sample and cleanup reserve"]]}));
            continue;
        }
        if !bounds && sample_start + Duration::from_secs(30) >= observation_deadline {
            break;
        }
        let deadline = if bounds {
            sample_start + Duration::from_secs(observation_seconds)
        } else {
            observation_deadline
        };
        let root = controls::fixture_root(&mut names)?;
        let name = control.as_ref().map_or_else(
            || {
                format!(
                    "{:?}",
                    [
                        controls::Boundary::Depth,
                        controls::Boundary::Count,
                        controls::Boundary::Budget
                    ][index]
                )
            },
            |control| control.name.clone(),
        );
        let mut session = Session {
            out,
            root: root.clone(),
            deadline,
            adapter_reads: vec![],
            cleanup_seconds,
        };
        let mut fresh_calls = Vec::new();
        let mut row = match fresh(&session, &mut fresh_calls) {
            Ok(()) => {
                if let Some(control) = control {
                    controls::class_sample(&mut session, &root, &control)
                } else {
                    controls::bound_sample(
                        &mut session,
                        &root,
                        [
                            controls::Boundary::Depth,
                            controls::Boundary::Count,
                            controls::Boundary::Budget,
                        ][index],
                    )
                }
            }
            Err(error) => {
                json!({"name":name,"fixture_path":root,"class":"setup","depth":0,"calls":[],"reads":[],"duration_ms":0,"cleanup":{"not_attempted":"freshness not established; no mutation authorized"},"findings":[[false,error.to_string()]]})
            }
        };
        if row["phase_durations_ms"].is_null() {
            row["phase_durations_ms"] =
                json!({"setup":sample_start.elapsed().as_millis(),"traversal":0,"cleanup":0});
        } else {
            let measured = row["duration_ms"].as_u64().unwrap_or(0);
            let setup = row["phase_durations_ms"]["setup"].as_u64().unwrap_or(0);
            row["phase_durations_ms"]["setup"] = json!(
                u128::from(setup)
                    + sample_start
                        .elapsed()
                        .as_millis()
                        .saturating_sub(u128::from(measured))
            );
        }
        row["reserved_observation_seconds"] = json!(observation_seconds);
        row["reserved_cleanup_seconds"] = json!(cleanup_seconds);
        row["adapter_reads"] = json!(session.adapter_reads);
        row["fresh_calls"] = json!(fresh_calls);
        row["duration_ms"] = json!(sample_start.elapsed().as_millis());
        row["duration_scope"] =
            json!("freshness, setup, traversal and cleanup; excludes this row write");
        rows.push(row.clone());
        result.verdict = controls::verdict(&rows);
        write_json(
            out,
            &format!(
                "desc-{}-{index:02}.json",
                if bounds { "bounds" } else { "classes" }
            ),
            &row,
        )?;
        result.iterations += 1;
        if Instant::now() >= case_deadline {
            break;
        }
    }
    result.verdict = controls::verdict(&rows);
    let expected = if bounds {
        3
    } else {
        controls::controls().len()
    };
    if (rows.len() != expected
        || rows.iter().any(|row| row["skipped"] == true)
        || Instant::now() >= case_deadline)
        && result.verdict != super::super::Verdict::ContractViolation
    {
        result.verdict = super::super::Verdict::Inconclusive;
    }
    result.detail = format!(
        "{} samples; per-control calls, exact adapter errors and durations recorded; elapsed_ms={}; descendant review flags unchanged",
        rows.len(),
        start.elapsed().as_millis()
    );
    write_json(
        out,
        if bounds {
            "desc-bounds.json"
        } else {
            "desc-classes.json"
        },
        &rows,
    )
}
pub(super) fn classes(out: &Path, result: &mut CaseResult) -> Result<()> {
    campaign(out, result, false).map_err(|error| {
        if result.verdict == super::super::Verdict::ContractViolation {
            error
        } else {
            super::environment_issue(error)
        }
    })
}
pub(super) fn bounds(out: &Path, result: &mut CaseResult) -> Result<()> {
    campaign(out, result, true).map_err(|error| {
        if result.verdict == super::super::Verdict::ContractViolation {
            error
        } else {
            super::environment_issue(error)
        }
    })
}

pub(super) fn namespace_absent(
    out: &Path,
    parent: &str,
    roots: &BTreeSet<String>,
    deadline: Instant,
) -> Result<()> {
    let session = Session {
        out,
        root: parent.into(),
        deadline,
        adapter_reads: vec![],
        cleanup_seconds: 30,
    };
    let names = scupper_darwin::qual_pf_rulesets_with_cap(parent, 256)?.unwrap_or_default();
    let known = roots
        .iter()
        .filter(|root| root.split('/').next() == Some(parent))
        .cloned()
        .collect::<Vec<_>>();
    if names
        .iter()
        .any(|name| !known.contains(&format!("{parent}/{name}")))
    {
        return Err("unknown control namespace child".into());
    }
    controls::empty_rows(
        &pftext::Build::system()?,
        parent,
        &class_rows(&session, parent)?,
        &known,
    )
    .map_err(Into::into)
}
