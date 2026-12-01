#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use crate::decode::{
    pfanchor::{AnchorPath, Commands, Operation, Text},
    pftext::{self, Build},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Default)]
struct Node {
    filter: String,
    nat: String,
    table: String,
    addresses: String,
    dn: String,
}
#[derive(Default)]
enum Fault {
    #[default]
    None,
    PartialLoad,
    Timeout,
    Panic,
}
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent command and cleanup fault injection.
struct Fake {
    nodes: BTreeMap<String, Node>,
    last_call: Option<Evidence>,
    events: Vec<String>,
    adapter_reads: Vec<Value>,
    journaled: BTreeSet<String>,
    refuse: bool,
    broken: bool,
    short: bool,
    cleanup_fail: bool,
    expire_after_read: bool,
    expired: bool,
    fault: Fault,
    build: Option<&'static str>,
}
fn evidence(args: &[&str], input: Option<&str>, stdout: &str, rc: i32) -> Evidence {
    serde_json::from_value(json!({"command":std::iter::once("/sbin/pfctl").chain(args.iter().copied()).collect::<Vec<_>>(),
        "stdin":input,"pid":1,"exit_code":rc,"started_unix_ms":0,"elapsed_ms":0,
        "timed_out":false,"truncated":false,"stdout":stdout,
        "stderr":String::from_utf8(pftext::ALTQ_PREAMBLE.to_vec()).unwrap()})).unwrap()
}
impl Fake {
    fn create(&mut self, path: &str) {
        let parts = path.split('/').collect::<Vec<_>>();
        for length in 2..=parts.len() {
            self.nodes.entry(parts[..length].join("/")).or_default();
        }
    }
    fn stdout(&self, path: &str, flag: &str) -> String {
        if flag == "-sA" {
            return self
                .nodes
                .keys()
                .filter(|name| {
                    name.rsplit_once('/')
                        .is_some_and(|(parent, name)| parent == path && !name.starts_with('_'))
                })
                .fold(String::new(), |mut text, name| {
                    text.push_str("  ");
                    text.push_str(name);
                    text.push('\n');
                    text
                });
        }
        let node = self.nodes.get(path).cloned().unwrap_or_default();
        match flag {
            "-sr" => node.filter,
            "-sn" => node.nat,
            "-sT" => node.table,
            "-sd" => node.dn,
            "show" => node.addresses,
            _ => String::new(),
        }
    }
}
impl Commands for Fake {
    fn build(&self) -> Result<Build, SysError> {
        Ok(Build::fixture(self.build.unwrap_or("24H232")))
    }
    fn descendants_reviewed(&self) -> Result<bool, SysError> {
        Ok(true)
    }
    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        if self.broken {
            return Err(SysError::Unknown);
        }
        let children = self
            .nodes
            .keys()
            .filter_map(|name| {
                name.rsplit_once('/')
                    .filter(|(parent, _)| *parent == path)
                    .map(|(_, child)| child.to_owned())
            })
            .collect::<Vec<_>>();
        Ok((self.nodes.contains_key(path) || !children.is_empty()).then_some(children))
    }
    fn call(&mut self, op: Operation, args: &[&str], _: &[u8]) -> Result<Text, SysError> {
        if self.broken {
            return Err(SysError::Unknown);
        }
        let out = self.stdout(args[1], args[2]);
        self.last_call = Some(evidence(args, None, &out, 0));
        pfanchor::proposed(
            &self.build()?,
            op,
            crate::platform::foreign_class(args),
            0,
            out.as_bytes(),
            pftext::ALTQ_PREAMBLE,
        )
    }
}
impl Io for Fake {
    fn remaining(&self) -> Duration {
        Duration::from_secs(if self.expired {
            0
        } else if self.short {
            29
        } else {
            180
        })
    }
    fn journal(&mut self, path: &str) -> Result<(), String> {
        self.events.push(format!("journal:{path}"));
        self.journaled.insert(path.into());
        Ok(())
    }
    fn raw(&mut self, args: &[&str], source: Option<&str>) -> Result<Evidence, String> {
        let path = args[args.iter().position(|arg| *arg == "-a").unwrap() + 1];
        self.events.push(format!("raw:{}", args.join(" ")));
        if let Some(source) = source {
            assert!(
                self.journaled.contains(path),
                "assertion failed: load without journal"
            );
            if self.refuse {
                return Ok(evidence(args, Some(source), "", 1));
            }
            self.create(path);
            let anonymous = source.starts_with("anchor {");
            let target = if anonymous {
                format!("{path}/_1")
            } else {
                path.into()
            };
            self.create(&target);
            let node = self.nodes.get_mut(&target).unwrap();
            node.filter = if source.contains("pass quick") {
                PASS.into()
            } else {
                String::new()
            };
            node.nat = if source.contains("nat on") {
                NAT.into()
            } else if source.contains("rdr on") {
                RDR.into()
            } else {
                String::new()
            };
            node.dn = if source.contains("dummynet") {
                DN.into()
            } else {
                String::new()
            };
            if source.contains("table <q>") {
                node.table = "q\n".into();
                node.addresses = if source.contains("192.0.2.9") {
                    "   192.0.2.9\n".into()
                } else {
                    String::new()
                };
            }
            if anonymous && !source.contains("table <q>") {
                node.table.clear();
                node.addresses.clear();
            }
            match std::mem::take(&mut self.fault) {
                Fault::None => Ok(evidence(args, Some(source), "", 0)),
                Fault::PartialLoad => Ok(evidence(args, Some(source), "", 1)),
                Fault::Timeout => {
                    let mut call = evidence(args, Some(source), "", 0);
                    call.timed_out = true;
                    Ok(call)
                }
                Fault::Panic => panic!("assertion failed: injected partial-load panic"),
            }
        } else if let Some(index) = args.iter().position(|arg| *arg == "-F") {
            assert!(
                self.journaled.contains(path),
                "assertion failed: flush without journal"
            );
            assert!(
                !path.split('/').any(|part| part.starts_with('_')),
                "assertion failed: modified anonymous child"
            );
            let node = self.nodes.entry(path.into()).or_default();
            match args[index + 1] {
                "rules" => node.filter.clear(),
                "nat" => node.nat.clear(),
                "Tables" => {
                    node.table.clear();
                    node.addresses.clear();
                }
                "dummynet" => node.dn.clear(),
                _ => panic!("assertion failed: invalid flush"),
            }
            Ok(evidence(args, None, "", 0))
        } else {
            Ok(evidence(
                args,
                None,
                &self.stdout(path, args[args.len() - 1]),
                0,
            ))
        }
    }
    fn read(&mut self, root: &str, after_steps: Option<usize>) -> Result<Option<String>, SysError> {
        let mut budget = StepBudget {
            inner: &mut *self,
            limit: after_steps,
            successful: 0,
        };
        let result = pfanchor::read(&mut budget, &AnchorPath::new(root)?);
        let successful = budget.successful;
        self.adapter_reads.push(control_read_evidence(
            root,
            true,
            &[],
            successful,
            after_steps,
            &result,
        ));
        self.expired |= self.expire_after_read;
        result
    }
    fn last_read_call(&self) -> Option<Evidence> {
        self.last_call.clone()
    }
    fn cleanup(&mut self, root: &str, paths: &[String]) -> Result<Value, String> {
        self.events.push(format!("cleanup:{root}"));
        let result = cleanup_paths(self, &Build::fixture("24H232"), root, paths);
        self.events.push(format!("cleanup:{root}"));
        if self.cleanup_fail || result["configuration_absent"] != true {
            Err("cleanup failed".into())
        } else {
            Ok(result)
        }
    }
}
impl Commands for &mut Fake {
    fn build(&self) -> Result<Build, SysError> {
        (**self).build()
    }
    fn descendants_reviewed(&self) -> Result<bool, SysError> {
        (**self).descendants_reviewed()
    }
    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        (**self).kernel_children(path)
    }
    fn call(&mut self, op: Operation, args: &[&str], input: &[u8]) -> Result<Text, SysError> {
        (**self).call(op, args, input)
    }
}
#[test]
fn every_class_and_empty_counterpart_use_recursive_production_read() {
    for (build, control) in ["24H232", "25G332"]
        .into_iter()
        .flat_map(|build| controls().into_iter().map(move |control| (build, control)))
    {
        let mut io = Fake {
            build: Some(build),
            ..Fake::default()
        };
        let row = class_sample(&mut io, "sq80000/a0", &control);
        assert_eq!(
            row["findings"],
            json!([]),
            "assertion failed: {}: {row}",
            control.name
        );
        assert_eq!(
            row["reads"].as_array().unwrap().last().unwrap()["adapter_result"],
            "Ok(None)",
            "assertion failed: empty counterpart"
        );
        assert_eq!(
            row["reads"][0]["adapter_result"],
            super::super::contract_check::artifact_read_result(&Err(FOREIGN)),
            "assertion failed: intended foreign-content error"
        );
        assert_eq!(
            io.events.last().unwrap(),
            "cleanup:sq80000/a0",
            "assertion failed: cleanup omitted"
        );
    }
}
#[test]
fn mixed_class_removal_in_either_order_remains_foreign() {
    let control = controls().into_iter().find(|c| c.class == "mixed").unwrap();
    let row = class_sample(&mut Fake::default(), "sq80000/a0", &control);
    assert_eq!(
        row["reads"].as_array().unwrap().len(),
        4,
        "assertion failed: missing mixed phase"
    );
    for read in &row["reads"].as_array().unwrap()[..3] {
        assert_eq!(
            read["adapter_result"],
            super::super::contract_check::artifact_read_result(&Err(FOREIGN)),
            "assertion failed: surviving class must reject"
        );
    }
}
#[test]
fn persistent_zero_address_table_is_an_object() {
    let control = controls()
        .into_iter()
        .find(|c| c.class == "table-zero")
        .unwrap();
    let row = class_sample(&mut Fake::default(), "sq80000/a0", &control);
    assert_eq!(
        row["findings"],
        json!([]),
        "assertion failed: zero-address table accepted or wrong error: {row}"
    );
    assert_eq!(
        row["reads"][0]["adapter_result"],
        super::super::contract_check::artifact_read_result(&Err(FOREIGN)),
        "assertion failed: zero-address table counted empty"
    );
}
#[test]
fn count_boundary_includes_anchor_and_checks_64_65() {
    let row = bound_sample(&mut Fake::default(), "sq80000/a0", Boundary::Count);
    assert_eq!(
        row["findings"],
        json!([]),
        "assertion failed: count boundary: {row}"
    );
    assert_eq!(row["paths"].as_array().unwrap().len(), 65);
    let phases = row["reads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|read| read["phase"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(phases, ["last-accepted", "first-rejected"]);
    let outcomes = row["reads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["adapter_result"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        outcomes,
        ["Ok(None)", "Err(Failed(\"descendant bound exceeded\"))"],
        "assertion failed: count thresholds changed"
    );
}
#[test]
fn depth_boundary_records_exact_grammar_rejection() {
    let row = bound_sample(&mut Fake::default(), "sq80000/a0", Boundary::Depth);
    assert_eq!(
        row["reads"][0]["adapter_result"], "Ok(None)",
        "assertion failed: depth eight rejected"
    );
    // The ten-component inventory grammar is the effective bound.
    assert_eq!(
        row["reads"][1]["adapter_result"], "Err(Unknown)",
        "assertion failed: depth-nine parser outcome changed"
    );
    assert_eq!(
        verdict(&[row]),
        Verdict::AssumptionHolds,
        "assertion failed: exact grammar rejection not credited"
    );
}
#[test]
fn injected_budget_requires_successful_steps_and_has_empty_counterpart() {
    let row = bound_sample(&mut Fake::default(), "sq80000/a0", Boundary::Budget);
    assert_eq!(
        row["findings"],
        json!([]),
        "assertion failed: budget proof: {row}"
    );
    assert_eq!(
        row["reads"][1]["after_successful_steps"], 8,
        "assertion failed: injection moved"
    );
    let mut io = Fake {
        broken: true,
        ..Fake::default()
    };
    let mut budget = StepBudget {
        inner: &mut io,
        limit: Some(2),
        successful: 0,
    };
    assert_eq!(
        pfanchor::read(&mut budget, &AnchorPath::new("sq80000/a0").unwrap()),
        Err(SysError::Unknown),
        "assertion failed: unrelated failure credited"
    );
    assert_eq!(
        budget.successful, 0,
        "assertion failed: failed step consumed successful budget"
    );
}
#[test]
fn absent_control_is_violation_with_precedence_and_refusal_is_optional_only() {
    let finding = classify(&Ok(None), &Err(FOREIGN)).unwrap();
    assert!(
        finding.0,
        "assertion failed: absent control downgraded to measurement"
    );
    let violation = json!({"findings":[finding]});
    let environment = json!({"findings":[[false,"deadline"]]});
    assert_eq!(
        verdict(&[environment, violation]),
        Verdict::ContractViolation,
        "assertion failed: environment hid violation"
    );
    for control in controls() {
        let mut io = Fake {
            refuse: true,
            ..Fake::default()
        };
        let row = class_sample(&mut io, "sq80000/a0", &control);
        assert_eq!(
            verdict(&[row]),
            if control.optional {
                Verdict::AssumptionHolds
            } else {
                Verdict::Inconclusive
            },
            "assertion failed: mandatory refusal exempted"
        );
        assert!(
            io.events.last().unwrap().starts_with("cleanup:"),
            "assertion failed: refusal skipped cleanup"
        );
    }
}
#[test]
fn reserve_wrong_error_and_cleanup_failure_cannot_qualify() {
    for mut io in [
        Fake {
            short: true,
            ..Fake::default()
        },
        Fake {
            broken: true,
            ..Fake::default()
        },
        Fake {
            cleanup_fail: true,
            ..Fake::default()
        },
    ] {
        let row = class_sample(&mut io, "sq80000/a0", &controls()[0]);
        assert_eq!(
            verdict(&[row]),
            Verdict::Inconclusive,
            "assertion failed: incomplete sample qualified"
        );
        assert!(
            io.events.last().unwrap().starts_with("cleanup:"),
            "assertion failed: failure skipped cleanup"
        );
    }
}
#[test]
fn fixture_paths_share_a_short_run_namespace() {
    let mut names = super::super::descendant_measure::FixtureNames::new();
    let mut roots = BTreeSet::new();
    for _ in 0..80 {
        let root = fixture_root(&mut names).unwrap();
        assert!(
            fixture_path(&format!("{root}/a/b/c/d/e/f/g/h/i")),
            "assertion failed: deep path over loader limit"
        );
        roots.insert(root);
    }
    assert_eq!(roots.len(), 80, "assertion failed: repeated fixture root");
    assert_eq!(
        roots
            .iter()
            .map(|r| r.split('/').next().unwrap())
            .collect::<BTreeSet<_>>()
            .len(),
        1,
        "assertion failed: fixtures escaped dedicated subtree"
    );
    for invalid in [
        "scupper-qual/scupper",
        "sq80000/a0/../x",
        "sq80000/a0/x/*",
        "sq80000/a0//x",
    ] {
        assert!(
            !fixture_path(invalid),
            "assertion failed: invalid fixture accepted"
        );
    }
}

#[test]
fn cleanup_uses_reviewed_underscore_bytes_and_retained_empty_listings() {
    for source in [
        include_str!("../../qualification/goldens/24H232/measurement-review.json"),
        include_str!("../../qualification/goldens/25G332/measurement-review.json"),
    ] {
        let review: Value = serde_json::from_str(source).unwrap();
        let observed = &review["inline_multiline"]["normalized_observations"];
        assert_eq!(
            observed["after_parent_flush"]["rule_bearing_child_survives"], true,
            "assertion failed: parent flush does not remove anonymous content"
        );
        let mut io = Fake::default();
        let root = "sq80000/a0";
        let child = format!("{root}/n/_1");
        io.create(&child);
        io.nodes.get_mut(&child).unwrap().filter =
            observed["child_filter_stdout_before_and_after_parent_flush"]
                .as_str()
                .unwrap()
                .into();
        let refusal = &review["underscore_flush_refusal"];
        assert_eq!(
            pfanchor::proposed(
                &Build::fixture(review["build"].as_str().unwrap()),
                Operation::Rules,
                crate::platform::ForeignClass::Filter,
                i32::try_from(refusal["exit_code"].as_i64().unwrap()).unwrap(),
                refusal["stdout"].as_str().unwrap().as_bytes(),
                refusal["stderr"].as_str().unwrap().as_bytes()
            ),
            Err(SysError::Failed("pfctl refuses _-anchor modification")),
            "assertion failed: underscore refusal drift"
        );
        let paths = paths_to(root, &child);
        let result = cleanup_paths(&mut io, &Build::fixture("24H232"), root, &paths);
        assert_eq!(
            result["configuration_absent"], true,
            "assertion failed: populated underscore cleanup: {result}"
        );
        assert!(
            io.nodes[&child].filter.is_empty(),
            "assertion failed: parent flush left anonymous rule"
        );
        assert_eq!(
            io.kernel_children(&format!("{root}/n")),
            Ok(Some(vec!["_1".into()])),
            "assertion failed: retained Darwin listing was removed in fake"
        );
        let mut rows = ["-sr", "-sn", "-sT", "-sA", "-sd"].map(|flag| {
            evidence(
                &["-a", &format!("{root}/n"), flag],
                None,
                &io.stdout(&format!("{root}/n"), flag),
                0,
            )
        });
        assert!(
            empty_rows(
                &Build::fixture("24H232"),
                &format!("{root}/n"),
                &rows,
                &paths
            )
            .is_ok(),
            "assertion failed: retained empty child rejected"
        );
        rows[3].stdout.push_str("  ");
        rows[3].stdout.push_str(root);
        rows[3].stdout.push_str("/n/foreign\n");
        assert!(
            empty_rows(
                &Build::fixture("24H232"),
                &format!("{root}/n"),
                &rows,
                &paths
            )
            .is_err(),
            "assertion failed: unrecorded child accepted"
        );
    }
}

#[test]
fn partial_load_timeout_and_assertion_always_clean() {
    for fault in [Fault::PartialLoad, Fault::Timeout, Fault::Panic] {
        let mut io = Fake {
            fault,
            ..Fake::default()
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            class_sample(&mut io, "sq80000/a0", &controls()[0])
        }));
        if let Ok(row) = result {
            assert_eq!(
                verdict(&[row]),
                Verdict::Inconclusive,
                "assertion failed: partial setup qualified"
            );
        }
        assert!(
            io.events.last().unwrap().starts_with("cleanup:"),
            "assertion failed: partial setup skipped cleanup"
        );
        for path in io.nodes.keys() {
            for flag in ["-sr", "-sn", "-sT", "-sd"] {
                assert!(
                    io.stdout(path, flag).is_empty(),
                    "assertion failed: partial setup retained {path} {flag}"
                );
            }
        }
    }
}

#[test]
fn cleanup_refuses_component_escape_before_any_command() {
    let mut io = Fake::default();
    let result = cleanup_paths(
        &mut io,
        &Build::fixture("24H232"),
        "sq80000/a0",
        &["sq80000/a01/c".into()],
    );
    assert_eq!(
        result["configuration_absent"], false,
        "assertion failed: sibling prefix accepted"
    );
    assert!(
        io.events.is_empty(),
        "assertion failed: invalid cleanup issued command"
    );
}

#[test]
fn cleanup_accepts_all_65_retained_count_fixture_children() {
    let root = "sq80000/a0";
    let mut io = Fake::default();
    for nr in 0..65 {
        io.create(&format!("{root}/c{nr}"));
    }
    let known = io.nodes.keys().cloned().collect::<Vec<_>>();
    let rows = ["-sr", "-sn", "-sT", "-sA", "-sd"]
        .map(|flag| evidence(&["-a", root, flag], None, &io.stdout(root, flag), 0));
    assert!(empty_rows(&Build::fixture("24H232"), root, &rows, &known).is_ok());
    // A recovery census must still account for every raw pfctl child.
    assert!(empty_rows(&Build::fixture("24H232"), root, &rows, &known[..64]).is_err());
}

#[test]
fn expired_case_deadline_cannot_be_credited_as_injected_budget() {
    let mut io = Fake {
        expire_after_read: true,
        ..Fake::default()
    };
    let row = bound_sample(&mut io, "sq80000/a0", Boundary::Budget);
    assert_eq!(
        row["reads"][1]["adapter_result"],
        format!("Err({BUDGET:?})"),
        "assertion failed: injection itself was not exercised"
    );
    assert_eq!(
        row["reads"][1]["case_deadline_expired"], true,
        "assertion failed: expired case deadline not retained"
    );
    assert_eq!(
        verdict(&[row]),
        Verdict::Inconclusive,
        "assertion failed: expired case credited as bound proof"
    );
}

#[test]
fn failed_census_still_flushes_every_journaled_path_and_reports_incomplete() {
    let root = "sq80000/a0";
    let paths = [
        root,
        "sq80000/a0/c",
        "sq80000/a0/n",
        "sq80000/a0/n/_1",
        "sq80000/a1/outside",
    ]
    .map(str::to_owned);
    for precheck in [Ok(()), Err("token recheck failed".into())] {
        let mut io = Fake::default();
        io.create("sq80000/a0/n/_1");
        io.nodes.get_mut("sq80000/a0/n/_1").unwrap().nat = NAT.into();
        let record = cleanup_recovery(
            &mut io,
            &Build::fixture("24H232"),
            root,
            &paths,
            precheck,
            || Err("injected census failure".into()),
        );
        assert_eq!(record["configuration_absent"], false);
        assert!(
            record["failures"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value.as_str().unwrap().contains("injected census failure"))
        );
        for path in &paths[..3] {
            for class in ["rules", "nat", "Tables", "dummynet"] {
                assert!(io.events.contains(&format!("raw:-a {path} -F {class}")));
            }
        }
        assert!(
            io.events
                .iter()
                .any(|event| event.contains("-a sq80000/a0/n -f -"))
        );
        assert!(!io.events.iter().any(|event| event.contains("outside")));
        assert_eq!(io.nodes["sq80000/a0/n/_1"].nat, "");
    }
}

#[test]
fn depth_proof_requires_exact_raw_failure_and_absence_remains_a_violation() {
    let root = "sq80000/a0";
    let parent = format!("{root}/a/b/c/d/e/f/g/h");
    let mut call = evidence(&["-a", &parent, "-sA"], None, &format!("  {parent}/i\n"), 0);
    assert!(depth_grammar_call(&call, root));
    call.stdout.push_str("unexpected\n");
    assert!(!depth_grammar_call(&call, root));
    call.stdout = format!("  {parent}/i\n");
    call.command[2] = root.into();
    assert!(!depth_grammar_call(&call, root));
    assert!(classify(&Ok(None), &Err(SysError::Unknown)).unwrap().0);
    assert!(!classify(&Err(BOUND), &Err(SysError::Unknown)).unwrap().0);
}

#[test]
fn bound_sample_reservations_fit_case_and_count_has_its_own_budget() {
    let budgets = [Boundary::Depth, Boundary::Count, Boundary::Budget].map(bound_budget);
    assert_eq!(budgets, [(30, 15), (150, 60), (15, 10)]);
    assert_eq!(
        budgets
            .iter()
            .map(|(observe, cleanup)| observe + cleanup)
            .sum::<u64>(),
        280
    );
    assert_eq!(COUNT_CASE_SECONDS, 240);
    assert_eq!(BOUNDS_CASE_SECONDS, 90);
    assert!(budgets[1].0 + budgets[1].1 <= COUNT_CASE_SECONDS);
    assert!(budgets[0].0 + budgets[0].1 + budgets[2].0 + budgets[2].1 <= BOUNDS_CASE_SECONDS);
    let manifest = super::super::Manifest::bundled().unwrap();
    for (id, seconds) in [
        ("Q-DESC-BOUNDS", BOUNDS_CASE_SECONDS),
        ("Q-DESC-COUNT", COUNT_CASE_SECONDS),
    ] {
        let case = manifest.cases.iter().find(|case| case.id == id).unwrap();
        assert_eq!(u64::from(case.budget_minutes), seconds.div_ceil(60));
    }
}

#[test]
fn bound_reservation_skips_before_any_setup_unless_the_whole_slot_fits() {
    for (boundary, seconds, case_seconds) in [
        (Boundary::Depth, 45, BOUNDS_CASE_SECONDS),
        (Boundary::Count, 210, COUNT_CASE_SECONDS),
        (Boundary::Budget, 25, BOUNDS_CASE_SECONDS),
    ] {
        let slot = Duration::from_secs(seconds);
        for remaining in [
            Duration::ZERO,
            slot.checked_sub(Duration::from_secs(1)).unwrap(),
            slot.checked_sub(Duration::from_nanos(1)).unwrap(),
        ] {
            let mut io = Fake::default();
            let row = reserve_bound_sample(remaining, boundary, || {
                bound_sample(&mut io, "sq80000/a0", boundary)
            })
            .unwrap_err();
            assert_eq!(row["name"], format!("{boundary:?}"));
            assert_eq!(row["skipped"], true);
            assert_eq!(verdict(&[row]), Verdict::Inconclusive);
            assert_eq!(io.events, Vec::<String>::new());
            assert!(io.journaled.is_empty());
            assert!(io.nodes.is_empty());
        }
        for remaining in [
            slot,
            slot + Duration::from_nanos(1),
            Duration::from_secs(case_seconds),
        ] {
            let mut io = Fake::default();
            let row = reserve_bound_sample(remaining, boundary, || {
                bound_sample(&mut io, "sq80000/a0", boundary)
            })
            .unwrap();
            assert_eq!(verdict(&[row]), Verdict::AssumptionHolds);
            assert_ne!(io.events, Vec::<String>::new());
        }
    }
}

fn assert_typed_class(class: crate::platform::ForeignClass) {
    use crate::platform::ForeignClass;
    for build in ["24H232", "25G332"] {
        let mut io = Fake {
            build: Some(build),
            ..Fake::default()
        };
        let root = "sq80000/a0";
        io.create(root);
        let node = io.nodes.get_mut(root).unwrap();
        match class {
            ForeignClass::Filter => node.filter = "scrub in all\n".into(),
            ForeignClass::Translation => node.nat = NAT.into(),
            ForeignClass::Table => node.table = "q\n".into(),
            ForeignClass::Dummynet => node.dn = DN.into(),
            ForeignClass::Child => {
                // The same populated descendant fixture produces the Child error
                // after its filter read, with recursive review enabled in this fake.
                io.create(&format!("{root}/c"));
                io.nodes.get_mut(&format!("{root}/c")).unwrap().filter = PASS.into();
            }
        }
        let result = Io::read(&mut io, root, None);
        assert_eq!(result, Err(SysError::ForeignAnchorContent(class)));
        assert_eq!(
            super::super::contract_check::artifact_read_result(&result),
            "Err(Failed(\"foreign content in owned anchor\"))"
        );
        assert_eq!(classify(&result, &Err(FOREIGN)), None);
        assert!(super::super::contract_check::cleanup_contradicted(
            &Ok(()),
            &result
        ));
    }
}

#[test]
fn typed_foreign_filter_from_existing_fake() {
    assert_typed_class(crate::platform::ForeignClass::Filter);
}
#[test]
fn typed_foreign_translation_from_existing_fake() {
    assert_typed_class(crate::platform::ForeignClass::Translation);
}
#[test]
fn typed_foreign_table_from_existing_fake() {
    assert_typed_class(crate::platform::ForeignClass::Table);
}
#[test]
fn typed_foreign_dummynet_from_existing_fake() {
    assert_typed_class(crate::platform::ForeignClass::Dummynet);
}
#[test]
fn typed_foreign_child_from_existing_fake() {
    assert_typed_class(crate::platform::ForeignClass::Child);
}

#[test]
fn control_read_and_class_check_independently_preserve_foreign_artifact_spelling() {
    let mut io = Fake::default();
    let root = "sq80000/a0";
    io.create(root);
    io.nodes.get_mut(root).unwrap().nat = NAT.into();
    // Prove the fake produces the typed error before checking the two row builders.
    assert_eq!(
        Io::read(&mut io, root, None),
        Err(SysError::ForeignAnchorContent(
            crate::platform::ForeignClass::Translation
        ))
    );
    io.adapter_reads.clear();
    let mut reads = Vec::new();
    let mut findings = Vec::new();
    check(
        &mut io,
        root,
        None,
        &Err(FOREIGN),
        &mut reads,
        &mut findings,
        "populated",
    );
    assert_eq!(findings, [] as [(bool, String); 0]);
    assert_eq!(reads.len(), 1);
    assert_eq!(io.adapter_reads.len(), 1);
    assert_eq!(
        io.adapter_reads[0]["adapter_result"],
        "Err(Failed(\"foreign content in owned anchor\"))"
    );
    assert_eq!(
        reads[0]["adapter_result"],
        io.adapter_reads[0]["adapter_result"]
    );
}
