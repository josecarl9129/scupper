//! Class controls and traversal boundaries through the recursive absence check.
use super::{Evidence, Verdict, contract_check::with_cleanup, desc_inventory};
use crate::{decode::pfanchor, platform::SysError};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub(super) const FOREIGN: SysError =
    SysError::ForeignAnchorContent(crate::platform::ForeignClass::Filter);
pub(super) const BOUND: SysError = SysError::Failed("descendant bound exceeded");
pub(super) const BUDGET: SysError = SysError::Failed("descendant measurement budget exhausted");
const PASS: &str = "pass quick on lo0 all no state\n";
const TABLE: &str = "table <q> persist { 192.0.2.9 }\n";
const ZERO: &str = "table <q> persist {}\n";
const NAT: &str = "nat on lo0 inet from 192.0.2.0/24 to any -> 198.51.100.9\n";
const RDR: &str =
    "rdr on lo0 inet proto tcp from any to 192.0.2.9 port 80 -> 127.0.0.1 port 18080\n";
const DN: &str = "dummynet in quick proto tcp to 192.0.2.9 pipe 1\n";

/// All fixtures in a run share one short, dedicated namespace. Each read has
/// its own two-component anchor so retained names cannot contaminate a bound.
pub(super) fn fixture_root(
    names: &mut super::descendant_measure::FixtureNames,
) -> Result<String, &'static str> {
    let parent = super::descendant_measure::fixture_parent(names, 18)?;
    let leaf = parent.rsplit('/').next().unwrap_or_default();
    Ok(format!("sq8{}/a{}", &leaf[1..5], &leaf[5..]))
}

pub(super) fn fixture_path(path: &str) -> bool {
    let parts = path.split('/').collect::<Vec<_>>();
    (2..=11).contains(&parts.len())
        && path.len() <= 63
        && parts[0].len() == 7
        && parts[0].starts_with("sq8")
        && parts[0].bytes().all(|c| c.is_ascii_alphanumeric())
        && parts[1]
            .strip_prefix('a')
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit()))
        && parts[2..].iter().all(|part| {
            !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

pub(super) trait Io {
    fn remaining(&self) -> Duration;
    /// Must durably journal before each modifying command, including cleanup.
    fn journal(&mut self, path: &str) -> Result<(), String>;
    fn raw(&mut self, args: &[&str], source: Option<&str>) -> Result<Evidence, String>;
    fn read(&mut self, root: &str, after_steps: Option<usize>) -> Result<Option<String>, SysError>;
    /// Raw final call from the most recent recursive read.
    fn last_read_call(&self) -> Option<Evidence>;
    /// Uses a separate reserved deadline and attempts every recorded target.
    fn cleanup(&mut self, root: &str, paths: &[String]) -> Result<Value, String>;
}

#[derive(Clone)]
pub(super) struct Control {
    pub name: String,
    pub class: &'static str,
    pub suffix: String,
    pub source: String,
    pub optional: bool,
}

pub(super) fn controls() -> Vec<Control> {
    let mut controls = Vec::new();
    for suffix in ["/c", "/p/c"] {
        for (class, source) in [
            ("table-addresses", TABLE),
            ("table-zero", ZERO),
            ("dummynet", DN),
            ("nat", NAT),
            ("rdr", RDR),
        ] {
            controls.push(Control {
                name: format!(
                    "{class}-{}",
                    if suffix == "/c" {
                        "child"
                    } else {
                        "grandchild"
                    }
                ),
                class,
                suffix: suffix.into(),
                source: source.into(),
                optional: false,
            });
        }
    }
    controls.push(Control {
        name: "mixed".into(),
        class: "mixed",
        suffix: "/c".into(),
        source: format!("{TABLE}{NAT}"),
        optional: false,
    });
    controls.push(Control {
        name: "doubled".into(),
        class: "nat",
        suffix: "/x/$last".into(),
        source: NAT.into(),
        optional: false,
    });
    controls.push(Control {
        name: "anonymous-nat".into(),
        class: "nat",
        suffix: "/n/_1".into(),
        source: format!("anchor {{\n {NAT}}}\n"),
        optional: true,
    });
    controls
}

fn command(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    args: &[&str],
    source: Option<&str>,
) -> Result<(), String> {
    assert!(
        fixture_path(path),
        "assertion failed: fixture path exceeds 63 bytes or escapes subtree"
    );
    io.journal(path)?;
    let evidence = io.raw(args, source)?;
    let complete = evidence.complete();
    calls.push(evidence);
    if complete {
        Ok(())
    } else {
        Err("fixture modification refused or incomplete".into())
    }
}
fn load(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    source: &str,
) -> Result<(), String> {
    command(
        io,
        calls,
        path,
        &["-o", "none", "-a", path, "-f", "-"],
        Some(source),
    )
}
fn flush(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    class: &str,
) -> Result<(), String> {
    command(io, calls, path, &["-a", path, "-F", class], None)
}
fn show(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    flag: &str,
) -> Result<String, String> {
    let call = io.raw(&["-a", path, flag], None)?;
    let complete =
        call.complete() && call.stderr.as_bytes() == crate::decode::pftext::ALTQ_PREAMBLE;
    let stdout = call.stdout.clone();
    calls.push(call);
    if complete {
        Ok(stdout)
    } else {
        Err("independent class read incomplete".into())
    }
}
fn present(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    class: &str,
) -> Result<(), String> {
    let flags: &[&str] = match class {
        "table-addresses" | "table-zero" => &["-sT"],
        "nat" | "rdr" => &["-sn"],
        "dummynet" => &["-sd"],
        "mixed" => &["-sT", "-sn"],
        _ => return Err("unknown control class".into()),
    };
    for flag in flags {
        let stdout = show(io, calls, path, flag)?;
        let marker = match *flag {
            "-sT" => "q",
            "-sd" => "dummynet",
            _ => {
                if class == "rdr" {
                    "rdr"
                } else {
                    "nat"
                }
            }
        };
        if !stdout.lines().any(|line| line.trim().starts_with(marker)) {
            return Err(format!("independent {flag} did not verify {class}"));
        }
    }
    if matches!(class, "table-zero" | "table-addresses") {
        let call = io.raw(&["-a", path, "-t", "q", "-T", "show"], None)?;
        let valid = call.complete()
            && call.stderr.as_bytes() == crate::decode::pftext::ALTQ_PREAMBLE
            && if class == "table-zero" {
                call.stdout.is_empty()
            } else {
                call.stdout.contains("192.0.2.9")
            };
        calls.push(call);
        if !valid {
            return Err("table address cardinality unverified".into());
        }
    }
    Ok(())
}

/// Absence has precedence over unrelated environmental problems in other rows.
pub(super) fn classify(
    result: &Result<Option<String>, SysError>,
    expected: &Result<Option<String>, SysError>,
) -> Option<(bool, String)> {
    if result == expected
        || matches!(
            (result, expected),
            (
                Err(SysError::ForeignAnchorContent(_)),
                Err(SysError::ForeignAnchorContent(_))
            )
        )
    {
        None
    } else if result == &Ok(None) {
        Some((true, "control read absent".into()))
    } else if result.is_ok() {
        Some((
            true,
            format!(
                "unexpected configuration: {}",
                super::contract_check::artifact_read_result(result)
            ),
        ))
    } else {
        Some((
            false,
            format!(
                "wrong adapter error: {}; expected {}",
                super::contract_check::artifact_read_result(result),
                super::contract_check::artifact_read_result(expected)
            ),
        ))
    }
}

/// Evidence emitted by the native control read, kept portable for fake reads.
pub(super) fn control_read_evidence(
    root: &str,
    recursive: bool,
    calls: &[Evidence],
    successful_steps: usize,
    after_steps: Option<usize>,
    result: &Result<Option<String>, SysError>,
) -> Value {
    json!({"root":root,"recursive":recursive,"kernel_child_cap":64,"calls":calls,
        "successful_steps":successful_steps,"injected_after":after_steps,
        "adapter_result":super::contract_check::artifact_read_result(result)})
}

fn check(
    io: &mut impl Io,
    root: &str,
    after_steps: Option<usize>,
    expected: &Result<Option<String>, SysError>,
    rows: &mut Vec<Value>,
    findings: &mut Vec<(bool, String)>,
    phase: &str,
) {
    let start = Instant::now();
    let result = io.read(root, after_steps);
    let expired = io.remaining().is_zero();
    if expired {
        findings.push((false, "case deadline expired; control not credited".into()));
    }
    if let Some(finding) = classify(&result, expected) {
        findings.push(finding);
    }
    rows.push(json!({"phase":phase,"adapter_result":super::contract_check::artifact_read_result(&result),
        "expected":super::contract_check::artifact_read_result(expected),"after_successful_steps":after_steps,"case_deadline_expired":expired,"duration_ms":start.elapsed().as_millis()}));
}

/// Pin the actual failing inventory call, rather than crediting any Unknown.
pub(super) fn depth_grammar_call(call: &Evidence, root: &str) -> bool {
    let parent = format!("{root}/a/b/c/d/e/f/g/h");
    root.split('/').count() == 2
        && call.complete()
        && call.command == ["/sbin/pfctl", "-a", &parent, "-sA"]
        && call.stderr.as_bytes() == crate::decode::pftext::ALTQ_PREAMBLE
        && call.stdout == format!("  {parent}/i\n")
}

fn paths_to(root: &str, target: &str) -> Vec<String> {
    let mut paths = vec![root.to_owned()];
    let suffix = target.strip_prefix(&format!("{root}/")).unwrap_or_default();
    let mut path = root.to_owned();
    for part in suffix.split('/').filter(|s| !s.is_empty()) {
        path = format!("{path}/{part}");
        paths.push(path.clone());
    }
    paths
}

/// Replace an anonymous ruleset through its modifiable parent. A parent rule
/// flush alone is insufficient; independent class reads must confirm removal.
pub(super) const fn anonymous_cleanup_sources() -> [&'static str; 1] {
    ["anchor {\n}\n"]
}

#[allow(clippy::too_many_lines)] // Keep each positive, mixed and empty phase inside one cleanup scope.
pub(super) fn class_sample(io: &mut impl Io, root: &str, control: &Control) -> Value {
    let start = Instant::now();
    let target = format!(
        "{root}{}",
        control
            .suffix
            .replace("$last", root.rsplit('/').next().unwrap_or_default())
    );
    let mut paths = paths_to(root, &target);
    let depth = target.split('/').count() - root.split('/').count();
    if control.optional {
        let parent = target.rsplit_once('/').map_or(root, |(parent, _)| parent);
        // Native anchor evidence also recorded a literal doubled chain from anonymous loading.
        paths.extend(paths_to(root, &format!("{parent}/{parent}/_1")));
        paths.sort();
        paths.dedup();
    }
    let mut calls = Vec::new();
    let mut reads = Vec::new();
    let mut findings = Vec::new();
    let mut cleanup_ms = 0;
    let (observation, cleanup) = with_cleanup(
        io,
        |io| -> Result<(), String> {
            if io.remaining() < Duration::from_secs(30) {
                return Err("case deadline reserve reached".into());
            }
            // Journal every implicit parent before the leaf or anonymous source load.
            for path in &paths {
                assert!(fixture_path(path), "assertion failed: invalid fixture path");
                io.journal(path)?;
            }
            let load_path = if control.optional {
                target.rsplit_once('/').map_or(root, |(parent, _)| parent)
            } else {
                &target
            };
            let setup = load(io, &mut calls, load_path, &control.source);
            if setup.is_err()
                && control.optional
                && calls.last().is_some_and(|call| {
                    call.exit_code.is_some_and(|rc| rc != 0) && !call.timed_out && !call.truncated
                })
            {
                return Ok(()); // Only the anonymous class creation may be refused.
            }
            setup?;
            present(io, &mut calls, &target, control.class)?;
            if control.optional {
                flush(io, &mut calls, load_path, "rules")?;
                present(io, &mut calls, &target, control.class)?;
            }
            check(
                io,
                root,
                None,
                &Err(FOREIGN),
                &mut reads,
                &mut findings,
                "populated",
            );
            if control.class == "mixed" {
                flush(io, &mut calls, &target, "nat")?;
                present(io, &mut calls, &target, "table-addresses")?;
                check(
                    io,
                    root,
                    None,
                    &Err(FOREIGN),
                    &mut reads,
                    &mut findings,
                    "translation-removed",
                );
                // Repeat with the other class remaining as well.
                load(io, &mut calls, &target, &control.source)?;
                flush(io, &mut calls, &target, "Tables")?;
                present(io, &mut calls, &target, "nat")?;
                check(
                    io,
                    root,
                    None,
                    &Err(FOREIGN),
                    &mut reads,
                    &mut findings,
                    "table-removed",
                );
            }
            if control.optional {
                // Anonymous children cannot be modified directly. Replace their source
                // through the modifiable parent, then remove the parent's reference.
                for source in anonymous_cleanup_sources() {
                    load(io, &mut calls, load_path, source)?;
                }
                flush(io, &mut calls, load_path, "rules")?;
            } else {
                for class in ["rules", "nat", "Tables", "dummynet"] {
                    flush(io, &mut calls, &target, class)?;
                }
            }
            check(
                io,
                root,
                None,
                &Ok(None),
                &mut reads,
                &mut findings,
                "empty-counterpart",
            );
            Ok(())
        },
        |io| {
            let cleanup_start = Instant::now();
            let result = io.cleanup(root, &paths);
            cleanup_ms = cleanup_start.elapsed().as_millis();
            result
        },
    );
    if let Err(error) = &observation {
        findings.push((false, error.clone()));
    }
    if let Err(error) = &cleanup {
        findings.push((false, format!("cleanup: {error}")));
    }
    json!({"name":control.name,"fixture_path":target,"root":root,"class":control.class,
        "depth":depth,"calls":calls,"reads":reads,"optional":control.optional,
        "refused":control.optional && observation.is_ok() && reads.is_empty(),
        "cleanup":cleanup,"findings":findings,"duration_ms":start.elapsed().as_millis(),
        "phase_durations_ms":phase_durations(start, &reads, cleanup_ms)})
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Boundary {
    Depth,
    Count,
    Budget,
}
/// Depth counts descendants below the read anchor (anchor = depth 0).
/// Count includes that anchor: production starts count at 1.
#[allow(clippy::too_many_lines)] // Keep boundary setup, raw rejection proof and unconditional cleanup in one scope.
pub(super) fn bound_sample(io: &mut impl Io, root: &str, boundary: Boundary) -> Value {
    let start = Instant::now();
    let mut calls = Vec::new();
    let mut reads = Vec::new();
    let mut findings = Vec::new();
    let mut cleanup_ms = 0;
    let paths = match boundary {
        Boundary::Depth => paths_to(root, &format!("{root}/a/b/c/d/e/f/g/h/i")),
        Boundary::Count => std::iter::once(root.to_owned())
            .chain((0..64).map(|n| format!("{root}/c{n:02}")))
            .collect(),
        Boundary::Budget => paths_to(root, &format!("{root}/c")),
    };
    let (observation, cleanup) = with_cleanup(
        io,
        |io| -> Result<(), String> {
            let accepted = match boundary {
                Boundary::Depth => 8,
                Boundary::Count => 63,
                Boundary::Budget => 1,
            };
            for (index, path) in paths.iter().enumerate().skip(1) {
                if io.remaining().is_zero() {
                    return Err("sample observation deadline reached".into());
                }
                for parent in &paths_to(root, path) {
                    io.journal(parent)?;
                }
                load(io, &mut calls, path, PASS)?;
                // Prove successful setup independently before removing its only rule.
                if show(io, &mut calls, path, "-sr")?.is_empty() {
                    return Err("bound setup rule missing".into());
                }
                flush(io, &mut calls, path, "rules")?;
                // The accepted production walk checks every class in its layout.
                // Rejected new nodes need independent reads: the guard stops before
                // visiting them, so an error alone cannot establish empty classes.
                if index > accepted {
                    for flag in ["-sr", "-sn", "-sT", "-sd"] {
                        if !show(io, &mut calls, path, flag)?.is_empty() {
                            return Err("bound class not empty".into());
                        }
                    }
                }
                if index == accepted {
                    check(
                        io,
                        root,
                        None,
                        &Ok(None),
                        &mut reads,
                        &mut findings,
                        "last-accepted",
                    );
                }
                if !matches!(boundary, Boundary::Budget) && index > accepted {
                    check(
                        io,
                        root,
                        None,
                        &Err(if matches!(boundary, Boundary::Depth) {
                            SysError::Unknown
                        } else {
                            BOUND
                        }),
                        &mut reads,
                        &mut findings,
                        "first-rejected",
                    );
                    if matches!(boundary, Boundary::Depth) {
                        let failing_call = io.last_read_call();
                        if !failing_call
                            .as_ref()
                            .is_some_and(|call| depth_grammar_call(call, root))
                        {
                            findings.push((
                                false,
                                "depth grammar rejection lacks the exact failing inventory call"
                                    .into(),
                            ));
                        }
                        if let Some(read) = reads.last_mut() {
                            read["grammar_rejection_call"] = json!(failing_call);
                        }
                    }
                }
            }
            if matches!(boundary, Boundary::Budget) {
                // Eight complete calls include a descendant filter and translation read.
                check(
                    io,
                    root,
                    Some(8),
                    &Err(BUDGET),
                    &mut reads,
                    &mut findings,
                    "injected-budget",
                );
                check(
                    io,
                    root,
                    None,
                    &Ok(None),
                    &mut reads,
                    &mut findings,
                    "uninjected-counterpart",
                );
            }
            Ok(())
        },
        |io| {
            let cleanup_start = Instant::now();
            let result = io.cleanup(root, &paths);
            cleanup_ms = cleanup_start.elapsed().as_millis();
            result
        },
    );
    if let Err(error) = observation {
        findings.push((false, error));
    }
    if let Err(error) = &cleanup {
        findings.push((false, format!("cleanup: {error}")));
    }
    json!({"name":format!("{boundary:?}"),"fixture_path":root,"class":"empty",
        "depth":if matches!(boundary, Boundary::Depth) { 9 } else { 1 },
        "paths":paths,"calls":calls,"reads":reads,"cleanup":cleanup,
        "findings":findings,"duration_ms":start.elapsed().as_millis(),
        "phase_durations_ms":phase_durations(start, &reads, cleanup_ms)})
}

fn phase_durations(start: Instant, reads: &[Value], cleanup_ms: u128) -> Value {
    let traversal_ms: u128 = reads
        .iter()
        .filter_map(|row| row["duration_ms"].as_u64())
        .map(u128::from)
        .sum();
    json!({"setup":start.elapsed().as_millis().saturating_sub(traversal_ms + cleanup_ms),
        "traversal":traversal_ms,"cleanup":cleanup_ms})
}

pub(super) const BOUNDS_CASE_SECONDS: u64 = 90;
pub(super) const COUNT_CASE_SECONDS: u64 = 240;

/// Full observation and cleanup reserves sized from pass-8 runner timings.
pub(super) const fn bound_budget(boundary: Boundary) -> (u64, u64) {
    match boundary {
        Boundary::Count => (150, 60),
        Boundary::Depth => (30, 15),
        Boundary::Budget => (15, 10),
    }
}

/// Check the complete slot before allocating names or touching the fixture.
pub(super) fn reserve_bound_sample<T>(
    remaining: Duration,
    boundary: Boundary,
    setup: impl FnOnce() -> T,
) -> Result<T, Value> {
    let (observation, cleanup) = bound_budget(boundary);
    if remaining < Duration::from_secs(observation + cleanup) {
        Err(json!({"name":format!("{boundary:?}"),"skipped":true,
            "findings":[[false,"insufficient case budget for complete sample and cleanup reserve"]]}))
    } else {
        Ok(setup())
    }
}

pub(super) fn verdict(rows: &[Value]) -> Verdict {
    let findings = rows
        .iter()
        .flat_map(|row| {
            serde_json::from_value::<Vec<(bool, String)>>(row["findings"].clone())
                .unwrap_or_else(|_| vec![(false, "invalid control evidence".into())])
        })
        .collect::<Vec<_>>();
    desc_inventory::verdict(&findings)
}

/// Validate all five raw classes while allowing only known retained children.
/// Missing diagnostics remain the exact reviewed anchor rows; mixed missing/empty is an error.
pub(super) fn empty_rows(
    build: &crate::decode::pftext::Build,
    path: &str,
    rows: &[Evidence],
    known: &[String],
) -> Result<(), String> {
    if rows.len() != 5 {
        return Err("incomplete cleanup class set".into());
    }
    let mut normalized = rows.to_vec();
    for line in rows[3].stdout.lines() {
        let child = line
            .strip_prefix("  ")
            .ok_or("cleanup inventory indentation")?;
        if child.rsplit_once('/').map(|(parent, _)| parent) != Some(path)
            || !known.iter().any(|name| name == child)
        {
            return Err("unaccounted cleanup child".into());
        }
    }
    normalized[3].stdout.clear();
    super::descendant_measure::sample_classes_absent(build, path, &normalized, None).map(|_| ())
}

fn cleanup_rows(
    io: &mut impl Io,
    path: &str,
    calls: &mut Vec<Evidence>,
    failures: &mut Vec<String>,
) -> Vec<Evidence> {
    let mut rows = Vec::new();
    for flag in ["-sr", "-sn", "-sT", "-sA", "-sd"] {
        match io.raw(&["-a", path, flag], None) {
            Ok(call) => {
                calls.push(call.clone());
                rows.push(call);
            }
            Err(error) => failures.push(error),
        }
    }
    rows
}

/// Failure-safe cleanup shared by native and fake commands. Every mutation is
/// journaled, every target is attempted, and populated anonymous children are
/// replaced through their parent. Class reads verify all resulting paths.
pub(super) fn cleanup_paths(
    io: &mut impl Io,
    build: &crate::decode::pftext::Build,
    root: &str,
    paths: &[String],
) -> Value {
    cleanup_paths_mode(io, build, root, paths, false)
}

/// Replace the exact reserved name through its parent. Retain every refused
/// attempt; the final direct class reads decide whether content was removed.
fn cleanup_hidden(io: &mut impl Io, calls: &mut Vec<Evidence>, parent: &str, path: &str) {
    let name = path.rsplit('/').next().unwrap_or_default();
    for class in ["anchor", "nat-anchor", "dummynet-anchor"] {
        let source = format!("{class} \"{name}\" {{\n}}\n");
        let _ = load(io, calls, parent, &source);
    }
    // Table commands have a separate creation/removal route.
    let _ = command(
        io,
        calls,
        path,
        &["-a", path, "-t", "q", "-T", "kill"],
        None,
    );
}

fn cleanup_paths_mode(
    io: &mut impl Io,
    build: &crate::decode::pftext::Build,
    root: &str,
    paths: &[String],
    force: bool,
) -> Value {
    let mut calls = Vec::new();
    let mut failures = Vec::new();
    let valid = fixture_path(root)
        && paths.iter().any(|path| path == root)
        && paths.iter().all(|path| {
            fixture_path(path) && (path == root || path.starts_with(&format!("{root}/")))
        });
    if !valid {
        return json!({"configuration_absent":false,"calls":[],"failures":["invalid cleanup subtree"]});
    }
    let mut changed = false;
    for path in paths.iter().rev() {
        let rows = cleanup_rows(io, path, &mut calls, &mut failures);
        if !force && empty_rows(build, path, &rows, paths).is_ok() {
            continue;
        }
        changed = true;
        if let Some((parent, _)) = path
            .rsplit_once('/')
            .filter(|_| path.split('/').any(|name| matches!(name, "_pf" | "_x")))
        {
            cleanup_hidden(io, &mut calls, parent, path);
        } else if let Some((parent, _)) = path.split_once("/_") {
            for source in anonymous_cleanup_sources() {
                if let Err(error) = load(io, &mut calls, parent, source) {
                    failures.push(error);
                }
            }
        } else {
            for class in ["rules", "nat", "Tables", "dummynet"] {
                if let Err(error) = flush(io, &mut calls, path, class) {
                    failures.push(error);
                }
            }
        }
    }
    // With no mutations, the reads above already verify every class. The native
    // caller also repeats the census to detect a changed set before returning.
    if changed {
        for path in paths {
            let rows = cleanup_rows(io, path, &mut calls, &mut failures);
            if let Err(error) = empty_rows(build, path, &rows, paths) {
                failures.push(error);
            }
        }
    }
    json!({"configuration_absent":failures.is_empty(),"calls":calls,"paths":paths,"failures":failures})
}

/// A failed census or token check must not prevent attempts on known fixtures.
pub(super) fn cleanup_recovery(
    io: &mut impl Io,
    build: &crate::decode::pftext::Build,
    root: &str,
    journaled: &[String],
    precheck: Result<(), String>,
    mut census: impl FnMut() -> Result<Vec<String>, String>,
) -> Value {
    let mut failures = precheck.err().into_iter().collect::<Vec<_>>();
    let mut known = journaled
        .iter()
        .filter(|path| {
            fixture_path(path) && (*path == root || path.starts_with(&format!("{root}/")))
        })
        .cloned()
        .collect::<Vec<_>>();
    match census() {
        Ok(paths) => known.extend(paths),
        Err(error) => failures.push(format!("cleanup census: {error}")),
    }
    known.sort();
    known.dedup();
    let mut record = if failures.is_empty() {
        cleanup_paths(io, build, root, &known)
    } else {
        cleanup_paths_mode(io, build, root, &known, true)
    };
    match census() {
        Ok(after) if after.iter().any(|path| !known.contains(path)) => {
            failures.push("cleanup census changed".into());
        }
        Err(error) => failures.push(format!("cleanup final census: {error}")),
        Ok(_) => (),
    }
    if let Some(recorded) = record["failures"].as_array_mut() {
        recorded.extend(failures.iter().map(|failure| json!(failure)));
    }
    if !failures.is_empty() {
        record["configuration_absent"] = json!(false);
    }
    record
}

/// Harness-only deterministic budget; successful calls, never wall-clock sleeps,
/// advance it. A failed traversal step cannot count toward the injection proof.
pub(super) struct StepBudget<C> {
    pub inner: C,
    pub limit: Option<usize>,
    pub successful: usize,
}
impl<C: pfanchor::Commands> pfanchor::Commands for StepBudget<C> {
    fn build(&self) -> Result<crate::decode::pftext::Build, SysError> {
        self.inner.build()
    }
    fn descendants_reviewed(&self) -> Result<bool, SysError> {
        self.inner.descendants_reviewed()
    }
    fn kernel_census_reviewed(&self) -> Result<bool, SysError> {
        self.inner.kernel_census_reviewed()
    }
    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        self.inner.kernel_children(path)
    }
    fn call(
        &mut self,
        op: pfanchor::Operation,
        args: &[&str],
        input: &[u8],
    ) -> Result<pfanchor::Text, SysError> {
        if self.limit == Some(self.successful) {
            return Err(BUDGET);
        }
        let text = self.inner.call(op, args, input)?;
        self.successful += 1;
        Ok(text)
    }
}

#[cfg(test)]
#[path = "desc_controls_tests.rs"]
mod tests;
