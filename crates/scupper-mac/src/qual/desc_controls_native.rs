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
    fmt::Write as _,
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
    cleanup_deadline: Option<Instant>,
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
            self.cleanup_deadline
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(self.cleanup_seconds)),
        )
        .map_err(|e| e.to_string())
    }
}

/// Kernel enumeration is confined to the exact journaled fixture subtree. Its
/// larger recovery cap permits retained empty names from boundary proofs.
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
    verification: &mut super::super::recovery::VerificationReads,
) -> Result<Vec<String>> {
    let census_before = census(root)?;
    let mut known = census_before.clone();
    // Explicit targets remain required even if the kernel inventory omits _pf.
    known.extend(
        resources::entries(out)?
            .into_iter()
            .filter(|entry| entry.kind == "r8-target" && belongs(root, &entry.path))
            .map(|entry| entry.path),
    );
    known.sort();
    known.dedup();
    let session = Session {
        out,
        root: root.into(),
        deadline,
        adapter_reads: vec![],
        cleanup_seconds: 30,
        cleanup_deadline: None,
    };
    let mut failures = Vec::new();
    for path in &known {
        let rows = super::super::recovery::verification_rows(|flag| {
            session.capture(&["-a", path, flag], None)
        })?;
        verification.record(&rows);
        // Deadline-rejected commands are recovery budget failures, rather than
        // the sample-capture errors used by the measurement cases.
        if rows.iter().any(|row| row.timed_out && row.pid.is_none()) {
            continue;
        }
        if let Err(error) = controls::empty_rows(&pftext::Build::system()?, path, &rows, &known) {
            failures.push(error);
        }
    }
    if let Some(detail) = verification.budget_exhaustion() {
        failures.push(detail);
    }
    if !failures.is_empty() {
        return Err(failures.join("; ").into());
    }
    // Enumeration is not a snapshot. A repeated census only mitigates mutation.
    if census(root)? != census_before {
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
        cleanup_deadline: None,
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
fn campaign(
    out: &Path,
    result: &mut CaseResult,
    boundaries: &[controls::Boundary],
    artifact: &str,
    case_seconds: u64,
) -> Result<()> {
    let bounds = !boundaries.is_empty();
    let start = Instant::now();
    let case_deadline = start + Duration::from_secs(case_seconds);
    // Class observations share 150 seconds; boundary samples reserve separate slots.
    let observation_deadline = start + Duration::from_secs(150);
    let mut names = FixtureNames::new();
    let mut rows = Vec::new();
    let items = if bounds {
        vec![None; boundaries.len()]
    } else {
        controls::controls().into_iter().map(Some).collect()
    };
    for (index, control) in items.into_iter().enumerate() {
        let sample_start = Instant::now();
        let boundary = boundaries
            .get(index)
            .copied()
            .unwrap_or(controls::Boundary::Budget);
        let (observation_seconds, cleanup_seconds) = if bounds {
            controls::bound_budget(boundary)
        } else {
            (30, 30)
        };
        // Reserve before naming, journaling, freshness checks or fixture mutation.
        let root = if bounds {
            match controls::reserve_bound_sample(
                case_deadline.saturating_duration_since(sample_start),
                boundary,
                || controls::fixture_root(&mut names),
            ) {
                Ok(root) => root?,
                Err(row) => {
                    rows.push(row);
                    continue;
                }
            }
        } else {
            controls::fixture_root(&mut names)?
        };
        if !bounds && sample_start + Duration::from_secs(30) >= observation_deadline {
            break;
        }
        let deadline = if bounds {
            sample_start + Duration::from_secs(observation_seconds)
        } else {
            observation_deadline
        };
        let name = control
            .as_ref()
            .map_or_else(|| format!("{boundary:?}"), |control| control.name.clone());
        let mut session = Session {
            out,
            root: root.clone(),
            deadline,
            adapter_reads: vec![],
            cleanup_seconds,
            cleanup_deadline: None,
        };
        let mut fresh_calls = Vec::new();
        let mut row = match fresh(&session, &mut fresh_calls) {
            Ok(()) => {
                if let Some(control) = control {
                    controls::class_sample(&mut session, &root, &control)
                } else {
                    controls::bound_sample(&mut session, &root, boundary)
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
        write_json(out, &format!("desc-{artifact}-{index:02}.json"), &row)?;
        result.iterations += 1;
        if Instant::now() >= case_deadline {
            break;
        }
    }
    result.verdict = controls::verdict(&rows);
    let expected = if bounds {
        boundaries.len()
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
    write_json(out, &format!("desc-{artifact}.json"), &rows)
}
pub(super) fn classes(out: &Path, result: &mut CaseResult) -> Result<()> {
    campaign(out, result, &[], "classes", 180).map_err(|error| {
        if result.verdict == super::super::Verdict::ContractViolation {
            error
        } else {
            super::environment_issue(error)
        }
    })
}
pub(super) fn bounds(out: &Path, result: &mut CaseResult) -> Result<()> {
    campaign(
        out,
        result,
        &[controls::Boundary::Depth, controls::Boundary::Budget],
        "bounds",
        controls::BOUNDS_CASE_SECONDS,
    )
    .map_err(|error| {
        if result.verdict == super::super::Verdict::ContractViolation {
            error
        } else {
            super::environment_issue(error)
        }
    })
}

pub(super) fn count(out: &Path, result: &mut CaseResult) -> Result<()> {
    campaign(
        out,
        result,
        &[controls::Boundary::Count],
        "count",
        controls::COUNT_CASE_SECONDS,
    )
    .map_err(|error| {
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
    verification: &mut super::super::recovery::VerificationReads,
) -> Result<()> {
    let session = Session {
        out,
        root: parent.into(),
        deadline,
        adapter_reads: vec![],
        cleanup_seconds: 30,
        cleanup_deadline: None,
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
    let rows = super::super::recovery::verification_rows(|flag| {
        session.capture(&["-a", parent, flag], None)
    })?;
    verification.record(&rows);
    if rows.iter().any(|row| row.timed_out && row.pid.is_none()) {
        return Err(verification.budget_exhaustion().unwrap_or_default().into());
    }
    controls::empty_rows(&pftext::Build::system()?, parent, &rows, &known).map_err(Into::into)
}

impl super::super::desc_hidden::Io for Session<'_> {
    fn build(&self) -> std::result::Result<pftext::Build, SysError> {
        pftext::Build::system()
    }
    fn enumerate(
        &mut self,
        path: &str,
        cap: u32,
    ) -> std::result::Result<Option<Vec<String>>, String> {
        let result =
            scupper_darwin::qual_pf_rulesets_with_cap(path, cap).map_err(|error| error.to_string());
        write_json(
            self.out,
            &format!("{}.json", unique("desc-hidden-kernel")),
            &json!({"path":path,"cap":cap,"result":result}),
        )
        .map_err(|error| error.to_string())?;
        result
    }
}

/// Each route owns a fresh journaled fixture; the last thirty seconds are
/// reserved for cleanup, including recovery after the observation deadline.
#[allow(clippy::too_many_lines)] // Keep the common case deadline and retained partial evidence together.
fn hidden(out: &Path, result: &mut CaseResult, depth: usize) -> Result<()> {
    use super::super::desc_hidden;
    if out.join("desc-hidden-cleanup-failure.json").exists() {
        result.detail = "environment failure before fixture mutation: prior hidden cleanup failed; Q-RESTORE must recover the retained subtree".into();
        return Ok(());
    }
    let artifact = format!("desc-hidden-d{depth}.json");
    let start = Instant::now();
    let deadline = start
        + Duration::from_secs(
            desc_hidden::observation_seconds(depth) + desc_hidden::CLEANUP_SECONDS,
        );
    let observation_deadline = start + Duration::from_secs(desc_hidden::observation_seconds(depth));
    let mut names = FixtureNames::new();
    let mut rows = Vec::new();
    write_json(out, &artifact, &rows).map_err(|error| {
        super::environment_issue(format!(
            "environment failure before fixture mutation: {error}"
        ))
    })?;
    desc_hidden::campaign(&[depth], |depth, route| -> Result<Option<Value>> {
        if observation_deadline.saturating_duration_since(Instant::now())
            < Duration::from_secs(desc_hidden::sample_reserve(depth, route))
        {
            return Ok(None);
        }
        let root = controls::fixture_root(&mut names)?;
        let mut session = Session {
            out,
            root: root.clone(),
            deadline: observation_deadline,
            adapter_reads: vec![],
            cleanup_seconds: desc_hidden::CLEANUP_SECONDS,
            cleanup_deadline: Some(deadline),
        };
        let mut fresh_calls = Vec::new();
        let sample_start = Instant::now();
        let mut row = match fresh(&session, &mut fresh_calls) {
            Ok(()) => desc_hidden::sample(&mut session, &root, depth, route),
            Err(error) => {
                json!({"root":root,"depth":depth,"route":route.name,"class":route.class,
                    "calls":[],"findings":[[false,format!("hidden fixture freshness: {error}")]]})
            }
        };
        row["fresh_calls"] = json!(fresh_calls);
        row["duration_ms"] = json!(sample_start.elapsed().as_millis());
        row["reserved_sample_seconds"] = json!(desc_hidden::sample_reserve(depth, route));
        row["duration_scope"] = json!("freshness, setup, ancestor inventories, both reads and cleanup; excludes this row write");
        rows.push(row.clone());
        result.iterations += 1;
        result.verdict = desc_hidden::verdict(&rows);
        // A failed cleanup must retain its namespace for independent restore.
        if row["cleanup"].get("Err").is_some() {
            write_json(out, "desc-hidden-cleanup-failure.json", &row)?;
        }
        // Retain aggregate evidence even if a later capture or artifact write fails.
        write_json(out, &artifact, &rows)?;
        write_json(
            out,
            &format!("desc-hidden-d{depth}-{:02}.json", rows.len()),
            &row,
        )?;
        Ok(Some(row))
    })
    .map_err(|error| {
        if result.verdict == super::super::Verdict::ContractViolation {
            error
        } else {
            super::environment_issue(error)
        }
    })?;
    result.verdict = desc_hidden::verdict(&rows);
    if (rows.len() != desc_hidden::routes().len() || Instant::now() >= deadline)
        && result.verdict != super::super::Verdict::ContractViolation
    {
        result.verdict = super::super::Verdict::Inconclusive;
    }
    result.detail = format!(
        "{} hidden child route samples; raw missing rows, parent inventories, direct classes and both read modes retained; descendant review flags unchanged",
        rows.len()
    );
    let findings = rows
        .iter()
        .flat_map(|row| row["findings"].as_array().into_iter().flatten())
        .filter(|finding| finding[0] == true)
        .collect::<Vec<_>>();
    if !findings.is_empty() {
        write!(result.detail, "; findings={findings:?}")?;
    }
    write_json(out, &artifact, &rows).map_err(|error| {
        if result.verdict == super::super::Verdict::ContractViolation {
            error
        } else {
            super::environment_issue(error)
        }
    })
}

pub(super) fn hidden_d1(out: &Path, result: &mut CaseResult) -> Result<()> {
    hidden(out, result, 1)
}
pub(super) fn hidden_d2(out: &Path, result: &mut CaseResult) -> Result<()> {
    hidden(out, result, 2)
}
