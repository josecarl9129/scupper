#![allow(clippy::unwrap_used, clippy::panic)]
use super::super::desc_controls::{Io as ControlIo, cleanup_paths};
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent route, capture and cleanup faults.
struct Fake {
    nodes: BTreeMap<String, String>,
    journal: BTreeSet<String>,
    accept: bool,
    partial: bool,
    timeout: bool,
    keep: bool,
    hide_kernel: bool,
    cleaned: usize,
    reads: Vec<String>,
}
fn evidence(args: &[&str], source: Option<&str>, out: &str, rc: i32) -> Evidence {
    serde_json::from_value(json!({"command":std::iter::once("/sbin/pfctl").chain(args.iter().copied()).collect::<Vec<_>>(),
        "stdin":source,"pid":1,"exit_code":rc,"started_unix_ms":0,"elapsed_ms":0,
        "timed_out":false,"truncated":false,"stdout":out,
        "stderr":String::from_utf8(pftext::ALTQ_PREAMBLE.to_vec()).unwrap()})).unwrap()
}
impl Fake {
    fn create(&mut self, path: &str) {
        let parts: Vec<_> = path.split('/').collect();
        for n in 1..=parts.len() {
            self.nodes.entry(parts[..n].join("/")).or_default();
        }
    }
}
impl ControlIo for Fake {
    fn remaining(&self) -> Duration {
        Duration::from_secs(180)
    }
    fn journal(&mut self, path: &str) -> Result<(), String> {
        assert!(controls::fixture_path(path));
        self.journal.insert(path.into());
        Ok(())
    }
    fn raw(&mut self, args: &[&str], source: Option<&str>) -> Result<Evidence, String> {
        let path = args
            .iter()
            .position(|arg| *arg == "-a")
            .map_or("", |i| args[i + 1]);
        let mut call = evidence(args, source, "", 0);
        if let Some(source) = source {
            assert!(self.journal.contains(path));
            let reserved = path.ends_with("/_pf") || source.contains("\"_pf\"");
            if reserved && !self.accept {
                call.exit_code = Some(1);
                return Ok(call);
            }
            let target = if let Some((_, tail)) = source.split_once("anchor \"") {
                let name = tail.split('"').next().unwrap();
                format!("{path}/{name}")
            } else {
                path.into()
            };
            self.create(&target);
            let retained_table = self
                .nodes
                .get(&target)
                .filter(|previous| previous.contains("table <q>"))
                .cloned();
            self.nodes
                .insert(target, retained_table.unwrap_or_else(|| source.into()));
            if reserved {
                if self.partial {
                    call.exit_code = Some(1);
                }
                call.timed_out = self.timeout;
            }
        } else if args.contains(&"add") {
            assert!(self.journal.contains(path));
            if self.accept {
                self.create(path);
                self.nodes
                    .insert(path.into(), "table <q> persist { 192.0.2.9 }\n".into());
            } else {
                call.exit_code = Some(1);
            }
        } else if args.contains(&"-F") {
            assert!(self.journal.contains(path));
            self.nodes.entry(path.into()).or_default().clear();
        } else if args.contains(&"kill") {
            assert!(self.journal.contains(path));
            if !self.keep {
                self.nodes.entry(path.into()).or_default().clear();
            }
        } else {
            self.reads.push(path.into());
            let flag = if args.contains(&"-sA") {
                "-sA"
            } else {
                args[args.len() - 1]
            };
            let source = self.nodes.get(path).cloned().unwrap_or_default();
            call.stdout = match flag {
                "-sA" => self
                    .nodes
                    .keys()
                    .filter(|child| {
                        child
                            .rsplit_once('/')
                            .is_some_and(|(p, name)| p == path && name != "_pf")
                    })
                    .fold(String::new(), |mut text, child| {
                        text.push_str("  ");
                        text.push_str(child);
                        text.push('\n');
                        text
                    }),
                "-sr" if source.contains("pass quick") => "pass quick on lo0 all no state\n".into(),
                "-sn" if source.contains("nat on") => {
                    "nat on lo0 inet from 192.0.2.0/24 to any -> 198.51.100.9\n".into()
                }
                "-sT" if source.contains("table <q>") => "q\n".into(),
                "-sd" if source.contains("dummynet") => {
                    "dummynet in quick proto tcp to 192.0.2.9 pipe 1\n".into()
                }
                "show" if source.contains("table <q>") => "192.0.2.9\n".into(),
                _ => String::new(),
            };
        }
        Ok(call)
    }
    fn read(&mut self, _: &str, _: Option<usize>) -> Result<Option<String>, SysError> {
        panic!("hidden case must select its read mode explicitly")
    }
    fn last_read_call(&self) -> Option<Evidence> {
        None
    }
    fn cleanup(&mut self, _: &str, paths: &[String]) -> Result<Value, String> {
        self.cleaned += 1;
        for path in paths {
            if !self.keep {
                self.nodes.entry(path.clone()).or_default().clear();
            }
        }
        if self.keep {
            Err("retained hidden content".into())
        } else {
            Ok(json!({"configuration_absent":true}))
        }
    }
}
impl Io for Fake {
    fn build(&self) -> Result<pftext::Build, SysError> {
        Ok(pftext::Build::fixture("24H232"))
    }
    fn enumerate(&mut self, path: &str, cap: u32) -> Result<Option<Vec<String>>, String> {
        let result = self.nodes.contains_key(path).then(|| {
            self.nodes
                .keys()
                .filter_map(|child| {
                    child
                        .rsplit_once('/')
                        .filter(|(p, name)| {
                            *p == path && (!self.hide_kernel || !name.starts_with('_'))
                        })
                        .map(|(_, name)| name.into())
                })
                .collect::<Vec<String>>()
        });
        if result
            .as_ref()
            .is_some_and(|names| names.len() > cap as usize)
        {
            return Err("kernel census child cap exceeded".into());
        }
        Ok(result)
    }
}

#[test]
fn all_routes_at_both_depths_keep_missing_and_refusal_evidence() {
    assert_eq!(routes().len(), 12);
    for depth in [1, 2] {
        for route in routes() {
            let mut io = Fake::default();
            let row = sample(&mut io, "sq80000/a0", depth, &route);
            assert_eq!(
                controls::verdict(std::slice::from_ref(&row)),
                super::super::Verdict::AssumptionHolds,
                "{row}"
            );
            assert_eq!(row["missing"]["direct"].as_array().unwrap().len(), 6);
            assert_eq!(row["attempt"]["exit_code"], 1);
            assert_eq!(io.cleaned, 1);
            assert!(io.journal.contains(row["fixture_path"].as_str().unwrap()));
            assert_eq!(row["observations"][0]["production"]["recursive"], false);
            assert_eq!(
                row["observations"][0]["measurement_recursive"]["recursive"],
                true
            );
        }
    }
}

#[test]
fn accepted_and_partially_failed_loads_are_rejected_and_cleanup_runs() {
    for partial in [false, true] {
        let mut io = Fake {
            accept: true,
            partial,
            ..Fake::default()
        };
        let route = routes().remove(0);
        let row = sample(&mut io, "sq80000/a0", 1, &route);
        assert_eq!(
            controls::verdict(std::slice::from_ref(&row)),
            super::super::Verdict::Inconclusive,
            "{row}"
        );
        let observation = &row["observations"][0];
        assert_eq!(
            observation["production"]["adapter_result"],
            "Err(Failed(\"foreign content in owned anchor\"))"
        );
        assert_eq!(
            observation["measurement_recursive"]["adapter_result"],
            "Err(Failed(\"foreign content in owned anchor\"))"
        );
        assert_eq!(row["findings"][0][0], false);
        assert!(
            row["findings"][0][1]
                .as_str()
                .unwrap()
                .contains("sq80000/a0/_pf")
        );
        assert_eq!(io.cleaned, 1);
    }
}

#[test]
fn depth_two_and_timeout_cannot_promote_a_refusal_result() {
    for (depth, timeout) in [(2, false), (2, true)] {
        let mut io = Fake {
            accept: true,
            timeout,
            ..Fake::default()
        };
        let row = sample(&mut io, "sq80000/a0", depth, &routes().remove(0));
        assert_eq!(
            controls::verdict(std::slice::from_ref(&row)),
            super::super::Verdict::Inconclusive,
            "{row}"
        );
        assert_eq!(io.cleaned, 1);
    }
}

#[test]
fn inline_observations_include_parent_reference_flush_and_restore_failure() {
    let mut io = Fake {
        accept: true,
        keep: true,
        ..Fake::default()
    };
    let route = routes().remove(1);
    let row = sample(&mut io, "sq80000/a0", 1, &route);
    assert_eq!(row["observations"].as_array().unwrap().len(), 2);
    assert_eq!(row["observations"][1]["phase"], "parent-references-flushed");
    assert!(row["cleanup"].get("Err").is_some());
    assert_eq!(io.cleaned, 1);
}

#[test]
fn shared_cleanup_reloads_the_exact_reserved_name_and_reports_residue() {
    let root = "sq80000/a0";
    let hidden = format!("{root}/_pf");
    let paths = vec![root.into(), hidden.clone()];
    for keep in [false, true] {
        let mut io = Fake {
            accept: true,
            keep,
            ..Fake::default()
        };
        io.create(&hidden);
        io.nodes
            .insert(hidden.clone(), "table <q> persist { 192.0.2.9 }\n".into());
        // Parent replacement in this model retains table objects; -T kill
        // removes them unless the injected cleanup fault prevents it.
        let row = cleanup_paths(&mut io, &pftext::Build::fixture("24H232"), root, &paths);
        assert_eq!(row["configuration_absent"], !keep, "{row}");
        assert!(row["calls"].as_array().unwrap().iter().any(|call| {
            call["stdin"]
                .as_str()
                .is_some_and(|s| s.starts_with("anchor \"_pf\""))
        }));
    }
}

#[test]
fn recovery_reads_journaled_hidden_content_when_kernel_omits_the_name() {
    let root = "sq80000/a0";
    let hidden = format!("{root}/_pf");
    let journaled = vec![root.into(), hidden.clone()];
    let mut io = Fake {
        accept: true,
        keep: true,
        ..Fake::default()
    };
    io.create(&hidden);
    io.nodes
        .insert(hidden.clone(), "table <q> persist { 192.0.2.9 }\n".into());
    let record = controls::cleanup_recovery(
        &mut io,
        &pftext::Build::fixture("24H232"),
        root,
        &journaled,
        Ok(()),
        || Ok(vec![root.into()]),
    );
    assert_eq!(record["configuration_absent"], false);
    assert!(record["paths"].as_array().unwrap().contains(&json!(hidden)));
    assert!(io.reads.contains(&hidden));
}

#[test]
fn either_absent_mode_at_each_depth_is_a_violation_with_both_reads_recorded() {
    let foreign = "Err(Failed(\"foreign content in owned anchor\"))";
    for depth in [1, 2] {
        for absent_mode in ["production", "measurement_recursive"] {
            let mut io = Fake {
                accept: true,
                ..Fake::default()
            };
            let route = routes().remove(0);
            let mut row = sample(&mut io, "sq80000/a0", depth, &route);
            let target = row["fixture_path"].as_str().unwrap().to_owned();
            let observation = &mut row["observations"][0];
            for mode in ["production", "measurement_recursive"] {
                observation[mode]["adapter_result"] = json!(if mode == absent_mode {
                    "Ok(None)"
                } else {
                    foreign
                });
                assert_ne!(
                    observation[mode]["calls"].as_array().unwrap().as_slice(),
                    [] as [Value; 0]
                );
            }
            let classes = observation["populated_classes"].as_array().unwrap();
            let finding = population_finding(observation, &target, &route, classes);
            assert!(finding.0);
            assert!(finding.1.contains(absent_mode));
            assert!(finding.1.contains(&target));
            row["findings"] = json!([finding]);
            assert_eq!(verdict(&[row]), super::super::Verdict::ContractViolation);
        }
    }
}

#[test]
fn recursive_only_absence_at_depth_two_is_measured_end_to_end() {
    let mut io = Fake {
        accept: true,
        hide_kernel: true,
        ..Fake::default()
    };
    let row = sample(&mut io, "sq80000/a0", 2, &routes().remove(0));
    assert_eq!(
        row["observations"][0]["production"]["adapter_result"],
        "Err(Failed(\"foreign content in owned anchor\"))"
    );
    assert_eq!(
        row["observations"][0]["measurement_recursive"]["adapter_result"],
        "Ok(None)"
    );
    assert_eq!(verdict(&[row]), super::super::Verdict::ContractViolation);
}

#[test]
fn table_addresses_and_hidden_children_are_independent_population_evidence() {
    let path = "sq80000/a0/_pf";
    for (args, out, class) in [
        (
            vec!["-a", path, "-t", "q", "-T", "show"],
            "192.0.2.9\n",
            "table-addresses",
        ),
        (vec!["-a", path, "-sA"], "  sq80000/a0/_pf/c\n", "children"),
    ] {
        let mut call = evidence(&args, None, out, 0);
        assert_eq!(populated(&[call.clone()]), [class]);
        call.timed_out = true;
        assert_eq!(populated(&[call]), [] as [&str; 0]);
    }
}

#[test]
fn failed_cleanup_stops_every_route_and_depth_and_violation_wins() {
    for accept in [false, true] {
        let mut io = Fake {
            accept,
            // Inject an incomplete kernel observation to retain the verdict
            // precedence check when either read falsely reports absence.
            hide_kernel: accept,
            keep: true,
            ..Fake::default()
        };
        let mut rows = Vec::new();
        campaign(&[1, 2], |depth, route| -> Result<Option<Value>, String> {
            rows.push(sample(&mut io, "sq80000/a0", depth, route));
            Ok(rows.last().cloned())
        })
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["depth"], 1);
        assert_eq!(io.cleaned, 1);
        assert!(rows[0]["cleanup"].get("Err").is_some());
        assert_eq!(
            verdict(&rows),
            if accept {
                super::super::Verdict::ContractViolation
            } else {
                super::super::Verdict::Inconclusive
            }
        );
    }
}

#[test]
fn split_depth_cases_fit_expanded_observation_and_cleanup_reserves() {
    assert_eq!(SAMPLE_RESERVE_SECONDS, 15);
    assert_eq!(CLEANUP_SECONDS, 30);
    for (depth, expected, minutes) in [(1, 190, 4), (2, 250, 5)] {
        let total = routes()
            .iter()
            .map(|route| sample_reserve(depth, route))
            .sum::<u64>();
        assert_eq!(total, expected);
        assert!(total <= observation_seconds(depth));
        assert_eq!(observation_seconds(depth) + CLEANUP_SECONDS, minutes * 60);
    }
}

#[test]
fn new_table_routes_record_every_ancestor_and_both_modes_at_each_depth() {
    for depth in [1, 2] {
        for route in routes()
            .into_iter()
            .filter(|route| route.name.starts_with("table-add"))
        {
            let mut io = Fake {
                accept: true,
                ..Fake::default()
            };
            let row = sample(&mut io, "sq80000/a0", depth, &route);
            let target = row["fixture_path"].as_str().unwrap();
            assert_eq!(
                target,
                format!(
                    "sq80000/a0/{}{}",
                    if depth == 2 { "x/" } else { "" },
                    route.child
                )
            );
            assert_eq!(
                row["attempt"]["command"],
                json!([
                    "/sbin/pfctl",
                    "-a",
                    target,
                    "-t",
                    "q",
                    "-T",
                    "add",
                    "192.0.2.9"
                ])
            );
            let observation = &row["observations"][0];
            let ancestors = observation["ancestors"].as_array().unwrap();
            assert_eq!(
                ancestors.len(),
                depth + usize::from(route.child.contains('/'))
            );
            for ancestor in ancestors {
                assert_eq!(ancestor["kernel_lists_name"], true, "{row}");
                assert_eq!(
                    ancestor["text_lists_name"],
                    ancestor["name"].as_str().unwrap() != "_pf"
                );
                assert!(io.journal.contains(ancestor["path"].as_str().unwrap()));
            }
            assert!(
                observation["populated_classes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("table-addresses"))
            );
            for mode in ["production", "measurement_recursive"] {
                // Listed `_x` now reaches the same content checks as `_pf`.
                assert_eq!(
                    observation[mode]["adapter_result"],
                    "Err(Failed(\"foreign content in owned anchor\"))",
                    "{row}"
                );
                assert_ne!(
                    observation[mode]["calls"].as_array().unwrap().as_slice(),
                    [] as [Value; 0]
                );
                let mut modified = observation.clone();
                modified[mode]["adapter_result"] = json!("Ok(None)");
                let finding = population_finding(
                    &modified,
                    target,
                    &route,
                    modified["populated_classes"].as_array().unwrap(),
                );
                assert!(finding.0);
                assert!(
                    finding.1.contains(target)
                        && finding.1.contains(route.name)
                        && finding.1.contains(mode)
                );
            }
        }
    }
}

#[test]
fn all_hidden_table_paths_are_killed_and_verified_in_shared_recovery() {
    for depth in [1, 2] {
        for route in routes()
            .into_iter()
            .filter(|route| route.name.starts_with("table-add"))
        {
            let root = "sq80000/a0";
            let target = format!(
                "{root}/{}{}",
                if depth == 2 { "x/" } else { "" },
                route.child
            );
            for keep in [false, true] {
                let mut io = Fake {
                    accept: true,
                    keep,
                    ..Fake::default()
                };
                io.create(&target);
                io.nodes
                    .insert(target.clone(), "table <q> persist { 192.0.2.9 }\n".into());
                let paths = io
                    .nodes
                    .keys()
                    .filter(|path| path.starts_with(root))
                    .cloned()
                    .collect::<Vec<_>>();
                let record = controls::cleanup_recovery(
                    &mut io,
                    &pftext::Build::fixture("24H232"),
                    root,
                    &paths,
                    Ok(()),
                    || Ok(vec![root.into()]),
                );
                assert_eq!(record["configuration_absent"], !keep, "{record}");
                let calls = record["calls"].as_array().unwrap();
                assert!(calls.iter().any(|call| call["command"]
                    == json!(["/sbin/pfctl", "-a", target, "-t", "q", "-T", "kill"])));
                for path in &paths {
                    assert!(
                        calls.iter().any(
                            |call| call["command"] == json!(["/sbin/pfctl", "-a", path, "-sT"])
                        )
                    );
                }
                assert!(record["paths"].as_array().unwrap().contains(&json!(target)));
            }
        }
    }
}

#[test]
fn table_add_hidden_at_both_depths_uses_production_census() {
    for depth in [1, 2] {
        let mut io = Fake {
            accept: true,
            ..Fake::default()
        };
        let route = routes()
            .into_iter()
            .find(|route| route.name == "table-add")
            .unwrap();
        let row = sample(&mut io, "sq80000/a0", depth, &route);
        let production = &row["observations"][0]["production"];
        assert_eq!(
            production["adapter_result"],
            "Err(Failed(\"foreign content in owned anchor\"))"
        );
        assert_ne!(production["kernel_calls"], json!([]));
        assert!(
            production["kernel_calls"]
                .as_array()
                .unwrap()
                .iter()
                .all(|call| call["cap"] == 64)
        );
        let measurement = &row["observations"][0]["measurement_recursive"]["kernel_calls"];
        assert_ne!(measurement, &json!([]));
        assert!(
            measurement
                .as_array()
                .unwrap()
                .iter()
                .all(|call| call["cap"] == 256)
        );
        assert!(
            row["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| finding[0] == false)
        );
        assert_eq!(io.cleaned, 1);
    }
}

#[test]
fn production_census_enforces_64_children_while_measurement_allows_256() {
    let root = "sq80000/a0";
    let mut io = Fake::default();
    for index in 0..65 {
        io.create(&format!("{root}/c{index}"));
    }
    let production = read(&mut io, root, false);
    assert_eq!(production["adapter_result"], "Err(Unknown)");
    assert_eq!(
        production["kernel_calls"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["cap"],
        64
    );
    let measurement = read(&mut io, root, true);
    assert_eq!(
        measurement["adapter_result"],
        "Err(Failed(\"descendant bound exceeded\"))"
    );
    assert!(
        measurement["kernel_calls"]
            .as_array()
            .unwrap()
            .iter()
            .all(|call| call["cap"] == 256)
    );
}
