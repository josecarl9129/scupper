//! Reserved-child measurements. These observations never grant a review flag.
use super::{Evidence, Verdict, contract_check::with_cleanup, desc_controls as controls};
use crate::{
    decode::{
        pfanchor::{self, Commands},
        pftext,
    },
    platform::SysError,
};
use serde_json::{Value, json};
use std::time::Duration;

pub(super) fn observation_seconds(depth: usize) -> u64 {
    if depth == 1 { 210 } else { 270 }
}
pub(super) const CLEANUP_SECONDS: u64 = 30;
pub(super) const SAMPLE_RESERVE_SECONDS: u64 = 15;

pub(super) trait Io: controls::Io {
    fn build(&self) -> Result<pftext::Build, SysError>;
    fn enumerate(&mut self, path: &str, cap: u32) -> Result<Option<Vec<String>>, String>;
}

pub(super) struct Route {
    pub name: &'static str,
    pub class: &'static str,
    pub inline: bool,
    pub source: Option<String>,
    pub child: &'static str,
}
pub(super) fn routes() -> Vec<Route> {
    let mut routes = Vec::new();
    for (class, source) in [
        ("filter", "pass quick on lo0 all no state\n"),
        ("table", "table <q> persist { 192.0.2.9 }\n"),
        (
            "nat",
            "nat on lo0 inet from 192.0.2.0/24 to any -> 198.51.100.9\n",
        ),
        (
            "dummynet",
            "dummynet in quick proto tcp to 192.0.2.9 pipe 1\n",
        ),
    ] {
        routes.push(Route {
            name: "direct-load",
            class,
            inline: false,
            source: Some(source.into()),
            child: "_pf",
        });
        if class != "dummynet" {
            routes.push(Route {
                name: "inline-anchor",
                class,
                inline: true,
                source: Some(format!("anchor \"_pf\" {{\n{source}}}\n")),
                child: "_pf",
            });
        }
        if class == "nat" {
            routes.push(Route {
                name: "inline-nat-anchor",
                class,
                inline: true,
                source: Some(format!("nat-anchor \"_pf\" {{\n{source}}}\n")),
                child: "_pf",
            });
        }
    }
    for (name, child) in [
        ("table-add", "_pf"),
        ("table-add-x", "_x"),
        ("table-add-nested", "_pf/_pf"),
        ("table-add-visible", "_pf/c"),
    ] {
        routes.push(Route {
            name,
            class: "table",
            inline: false,
            source: None,
            child,
        });
    }
    routes
}

/// Retain the original slot and allow five seconds per additional ancestor
/// for two text inventories, a kernel census and durable evidence writes.
pub(super) fn sample_reserve(depth: usize, route: &Route) -> u64 {
    SAMPLE_RESERVE_SECONDS + 5 * (depth as u64 - 1 + u64::from(route.child.contains('/')))
}

pub(super) fn captured(call: &Evidence) -> bool {
    call.exit_code.is_some() && !call.timed_out && !call.truncated
}
fn raw(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    args: &[&str],
    source: Option<&str>,
) -> Result<Evidence, String> {
    let call = io.raw(args, source)?;
    calls.push(call.clone());
    Ok(call)
}
fn modify(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    args: &[&str],
    source: Option<&str>,
) -> Result<Evidence, String> {
    if !controls::fixture_path(path) {
        return Err("invalid hidden fixture path".into());
    }
    io.journal(path)?;
    raw(io, calls, args, source)
}
fn load(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    source: &str,
) -> Result<(), String> {
    let call = modify(
        io,
        calls,
        path,
        &["-o", "none", "-a", path, "-f", "-"],
        Some(source),
    )?;
    if call.complete() {
        Ok(())
    } else {
        Err("hidden fixture setup refused".into())
    }
}
fn flush(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
    class: &str,
) -> Result<(), String> {
    let call = modify(io, calls, path, &["-a", path, "-F", class], None)?;
    if call.complete() {
        Ok(())
    } else {
        Err("hidden fixture flush refused".into())
    }
}
fn direct(
    io: &mut impl Io,
    calls: &mut Vec<Evidence>,
    path: &str,
) -> Result<Vec<Evidence>, String> {
    let mut rows = Vec::new();
    // Continue after incomplete calls so missing and partial rows retain all classes.
    let mut issue = None;
    for flag in ["-sr", "-sn", "-sT", "-sA", "-sd"] {
        match raw(io, calls, &["-a", path, flag], None) {
            Ok(call) => rows.push(call),
            Err(error) => issue = Some(error),
        }
    }
    match raw(io, calls, &["-a", path, "-t", "q", "-T", "show"], None) {
        Ok(call) => rows.push(call),
        Err(error) => issue = Some(error),
    }
    issue.map_or(Ok(rows), Err)
}

/// A successful, diagnostic-free direct class read is independent population evidence.
pub(super) fn populated(rows: &[Evidence]) -> Vec<&'static str> {
    [
        ("-sr", "filter"),
        ("-sn", "nat"),
        ("-sT", "table"),
        ("-sd", "dummynet"),
        ("show", "table-addresses"),
        ("-sA", "children"),
    ]
    .into_iter()
    .filter_map(|(flag, class)| {
        rows.iter()
            .any(|call| {
                call.command.last().is_some_and(|arg| arg == flag)
                    && call.complete()
                    && call.stderr.as_bytes() == pftext::ALTQ_PREAMBLE
                    && !call.stdout.trim().is_empty()
            })
            .then_some(class)
    })
    .collect()
}

struct Reader<'a, I> {
    io: &'a mut I,
    recursive: bool,
    calls: Vec<Evidence>,
    kernels: Vec<Value>,
}
impl<I: Io> Commands for Reader<'_, I> {
    fn build(&self) -> Result<pftext::Build, SysError> {
        self.io.build()
    }
    fn descendants_reviewed(&self) -> Result<bool, SysError> {
        Ok(self.recursive || pfanchor::descendants_reviewed(&self.build()?))
    }
    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        let cap = if self.recursive { 256 } else { 64 };
        let kernel = self.io.enumerate(path, cap);
        self.kernels
            .push(json!({"path":path,"cap":cap,"result":kernel}));
        kernel.map_err(|_| SysError::Unknown)
    }
    fn call(
        &mut self,
        op: pfanchor::Operation,
        args: &[&str],
        _: &[u8],
    ) -> Result<pfanchor::Text, SysError> {
        let call = self.io.raw(args, None).map_err(|_| SysError::Unknown)?;
        self.calls.push(call.clone());
        if !captured(&call) {
            return Err(SysError::Unknown);
        }
        let text = pfanchor::qualified(
            &self.build()?,
            op,
            crate::platform::foreign_class(args),
            call.exit_code.ok_or(SysError::Unknown)?,
            call.stdout.as_bytes(),
            call.stderr.as_bytes(),
        )?;
        Ok(text)
    }
}
fn read(io: &mut impl Io, root: &str, recursive: bool) -> Value {
    let mut reader = Reader {
        io,
        recursive,
        calls: vec![],
        kernels: vec![],
    };
    let result =
        pfanchor::AnchorPath::new(root).and_then(|path| pfanchor::read(&mut reader, &path));
    let reviewed_descendants = reader
        .build()
        .ok()
        .map(|build| pfanchor::descendants_reviewed(&build));
    json!({"root":root,"recursive":recursive,"descendants_reviewed":reviewed_descendants,"adapter_result":super::contract_check::artifact_read_result(&result),
        "calls":reader.calls,"kernel_calls":reader.kernels})
}

fn observe(
    io: &mut impl Io,
    root: &str,
    target: &str,
    calls: &mut Vec<Evidence>,
    phase: &str,
) -> Result<Value, String> {
    let mut ancestors = Vec::new();
    let mut path = root.to_owned();
    let relative = target
        .strip_prefix(&format!("{root}/"))
        .ok_or("hidden root missing")?;
    for name in relative.split('/') {
        let text = raw(io, calls, &["-a", &path, "-sA"], None)?;
        let verbose = raw(io, calls, &["-a", &path, "-sA", "-v"], None)?;
        let kernel = io.enumerate(&path, 256);
        let kernel_lists_name = kernel.as_ref().ok().map(|names| {
            names
                .as_ref()
                .is_some_and(|names| names.iter().any(|child| child == name))
        });
        let text_lists_name = super::desc_inventory::text_names(&path, &text)
            .ok()
            .map(|names| names.is_some_and(|names| names.contains(name)));
        ancestors.push(
            json!({"path":path,"name":name,"text":text,"verbose":verbose,
            "kernel":{"path":path,"cap":256,"result":kernel},
            "kernel_lists_name":kernel_lists_name,"text_lists_name":text_lists_name}),
        );
        path = format!("{path}/{name}");
    }
    let parent = ancestors.last().ok_or("hidden parent missing")?;
    let rows = direct(io, calls, target)?;
    let classes = populated(&rows);
    let production = read(io, root, false);
    let recursive = read(io, root, true);
    Ok(
        json!({"phase":phase,"parent_text":parent["text"],"parent_verbose":parent["verbose"],
        "kernel_parent":parent["kernel"],"ancestors":ancestors,"direct":rows,
        "populated_classes":classes,"production":production,"measurement_recursive":recursive}),
    )
}

fn population_finding(
    row: &Value,
    target: &str,
    route: &Route,
    classes: &[Value],
) -> (bool, String) {
    let modes = ["production", "measurement_recursive"]
        .into_iter()
        .filter(|mode| row[mode]["adapter_result"] == "Ok(None)")
        .collect::<Vec<_>>();
    (
        !modes.is_empty(),
        format!(
            "{target}: classes={classes:?}; route={}/{}; phase={}; absent_modes={modes:?}; production={}; recursive={}",
            route.name,
            route.class,
            row["phase"],
            row["production"]["adapter_result"],
            row["measurement_recursive"]["adapter_result"]
        ),
    )
}

/// Stop before another route or depth can create a fixture after failed cleanup.
pub(super) fn campaign<E>(
    depths: &[usize],
    mut run: impl FnMut(usize, &Route) -> Result<Option<Value>, E>,
) -> Result<(), E> {
    for &depth in depths {
        for route in routes() {
            let Some(row) = run(depth, &route)? else {
                return Ok(());
            };
            if row["cleanup"].get("Err").is_some() {
                return Ok(());
            }
        }
    }
    Ok(())
}

pub(super) fn verdict(rows: &[Value]) -> Verdict {
    let verdict = controls::verdict(rows);
    if verdict != Verdict::ContractViolation
        && (rows.len() != routes().len()
            || rows.iter().any(|row| row["cleanup"].get("Err").is_some()))
    {
        Verdict::Inconclusive
    } else {
        verdict
    }
}

#[allow(clippy::too_many_lines)] // Preserve setup, both observations and unconditional scoped cleanup together.
pub(super) fn sample(io: &mut impl Io, root: &str, depth: usize, route: &Route) -> Value {
    let parent = if depth == 1 {
        root.to_owned()
    } else {
        format!("{root}/x")
    };
    let target = format!("{parent}/{}", route.child);
    let reserve = sample_reserve(depth, route);
    let mut paths = vec![root.to_owned(), parent.clone(), target.clone()];
    let mut ancestor = target.as_str();
    while let Some((parent, _)) = ancestor.rsplit_once('/') {
        if parent.len() < root.len() {
            break;
        }
        paths.push(parent.to_owned());
        ancestor = parent;
    }
    if depth == 2 {
        paths.push(format!("{parent}/empty"));
    }
    paths.sort();
    paths.dedup();
    let mut calls = Vec::new();
    let mut missing = Value::Null;
    let mut attempt = Value::Null;
    let mut observations = Vec::new();
    let mut findings = Vec::new();
    let (result, cleanup) = with_cleanup(
        io,
        |io| -> Result<(), String> {
            if io.remaining() < Duration::from_secs(reserve) {
                return Err("hidden observation reserve reached".into());
            }
            for path in &paths {
                io.journal(path)?;
            }
            let empty = if depth == 1 {
                root.to_owned()
            } else {
                format!("{parent}/empty")
            };
            load(io, &mut calls, &empty, "pass quick on lo0 all no state\n")?;
            flush(io, &mut calls, &empty, "rules")?;
            let target_parent = target.rsplit_once('/').ok_or("hidden parent missing")?.0;
            let parent_kernel = io.enumerate(target_parent, 256)?;
            let target_kernel = io.enumerate(&target, 256)?;
            if (target_parent == parent && parent_kernel.is_none()) || target_kernel.is_some() {
                return Err("missing hidden baseline not established".into());
            }
            let rows = direct(io, &mut calls, &target)?;
            missing = json!({"path":target,"parent":target_parent,"parent_kernel":parent_kernel,"target_kernel":target_kernel,"direct":rows});
            let load_path = if route.inline { &parent } else { &target };
            let call = if let Some(source) = &route.source {
                modify(
                    io,
                    &mut calls,
                    load_path,
                    &["-o", "none", "-a", load_path, "-f", "-"],
                    Some(source),
                )?
            } else {
                modify(
                    io,
                    &mut calls,
                    &target,
                    &["-a", &target, "-t", "q", "-T", "add", "192.0.2.9"],
                    None,
                )?
            };
            attempt = json!(call);
            observations.push(observe(io, root, &target, &mut calls, "after-attempt")?);
            if route.inline
                && observations.last().is_some_and(|row| {
                    row["populated_classes"]
                        .as_array()
                        .is_some_and(|classes| !classes.is_empty())
                })
            {
                // Removing the parent's reference may leave hidden configuration behind.
                for class in ["rules", "nat"] {
                    flush(io, &mut calls, &parent, class)?;
                }
                observations.push(observe(
                    io,
                    root,
                    &target,
                    &mut calls,
                    "parent-references-flushed",
                )?);
            }
            Ok(())
        },
        |io| io.cleanup(root, &paths),
    );
    // Retain a conclusive finding even if a later read, flush or cleanup failed.
    for row in &observations {
        if let Some(classes) = row["populated_classes"]
            .as_array()
            .filter(|classes| !classes.is_empty())
        {
            findings.push(population_finding(row, &target, route, classes));
        }
        if row["populated_classes"]
            .as_array()
            .is_some_and(Vec::is_empty)
        {
            let empty = serde_json::from_value::<Vec<Evidence>>(row["direct"].clone())
                .map_err(|error| error.to_string())
                .and_then(|rows| {
                    io.build()
                        .map_err(|error| format!("{error:?}"))
                        .and_then(|build| {
                            super::descendant_measure::sample_classes_absent(
                                &build,
                                &target,
                                &rows[..5],
                                None,
                            )
                        })
                });
            if let Err(error) = empty {
                findings.push((false, format!("hidden population not resolved: {error}")));
            }
        }
        if row["ancestors"].as_array().is_some_and(|ancestors| {
            ancestors
                .iter()
                .any(|ancestor| ancestor["kernel"]["result"].get("Err").is_some())
        }) {
            findings.push((false, "hidden parent kernel enumeration incomplete".into()));
        }
    }
    for row in &observations {
        for mode in ["production", "measurement_recursive"] {
            if !matches!(
                row[mode]["adapter_result"].as_str(),
                Some("Ok(None)" | "Err(Failed(\"foreign content in owned anchor\"))")
            ) {
                findings.push((
                    false,
                    format!(
                        "{mode} read incomplete or unexpected: {}",
                        row[mode]["adapter_result"]
                    ),
                ));
            }
        }
    }
    if calls.iter().any(|call| !captured(call)) {
        findings.push((
            false,
            "hidden route contains incomplete command capture".into(),
        ));
    }
    if observations.iter().any(|row| {
        row["ancestors"].as_array().is_some_and(|ancestors| {
            ancestors.iter().any(|ancestor| {
                ancestor["text_lists_name"].is_null()
                    || ["text", "verbose"].iter().any(|key| {
                        serde_json::from_value::<Evidence>(ancestor[key].clone())
                            .is_ok_and(|call| !call.complete())
                    })
            })
        })
    }) {
        findings.push((false, "hidden parent inventory incomplete".into()));
    }
    if attempt["exit_code"].as_i64().is_none_or(|rc| rc == 0) {
        findings.push((
            false,
            "route was not completely refused; population measurement retained".into(),
        ));
    }
    if let Err(error) = result {
        findings.push((false, error));
    }
    if let Err(error) = &cleanup {
        findings.push((false, format!("hidden cleanup: {error}")));
    }
    if io.remaining().is_zero() {
        findings.push((false, "hidden case observation deadline expired".into()));
    }
    json!({"root":root,"fixture_path":target,"depth":depth,"route":route.name,"class":route.class,
        "calls":calls,"missing":missing,"attempt":attempt,"observations":observations,"cleanup":cleanup,"findings":findings})
}

#[cfg(test)]
#[path = "desc_hidden_tests.rs"]
mod tests;
