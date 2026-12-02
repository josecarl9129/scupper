#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use std::{collections::VecDeque, fmt::Write as _};

#[test]
fn paths_accept_exactly_two_safe_components() {
    for path in ["com.apple/scupper", "scupper-qual/scupper", "A_1/B.2-3"] {
        assert_eq!(AnchorPath::new(path).unwrap().as_str(), path);
    }
    for path in [
        "", "a", "/a", "a/", "a/b/c", "a/*", "./a", "a/..", "a/.", "a//b", "a/b\n", "a/b\0",
        "a/b c", "a/é",
    ] {
        assert!(AnchorPath::new(path).is_err(), "{path:?}");
    }
}
#[test]
#[allow(clippy::too_many_lines)] // Keep the reviewed operation rows and their common rejection checks together.
fn every_proposed_row_is_build_pinned_and_reviewed() {
    for name in pftext::BUILDS {
        let build = Build::fixture(name);
        let rows = [
            (
                Operation::Load,
                b"".as_slice(),
                [LOAD_WARNING, pftext::ALTQ_PREAMBLE].concat(),
            ),
            (
                Operation::Inventory,
                b"  scupper-qual/scupper\n",
                pftext::ALTQ_PREAMBLE.to_vec(),
            ),
            (
                Operation::Inventory,
                b"  com.apple\n",
                pftext::ALTQ_PREAMBLE.to_vec(),
            ),
            (
                Operation::Inventory,
                b"  com.apple/child\n",
                pftext::ALTQ_PREAMBLE.to_vec(),
            ),
            (
                Operation::Inventory,
                b"",
                [pftext::ALTQ_PREAMBLE, b"Anchor 'scupper-qual' not found.\n"].concat(),
            ),
            (
                Operation::Filter,
                b"block drop all\n",
                pftext::ALTQ_PREAMBLE.to_vec(),
            ),
            (
                Operation::Filter,
                b"",
                [
                    pftext::ALTQ_PREAMBLE,
                    b"pfctl: DIOCGETRULES: Invalid argument\n",
                ]
                .concat(),
            ),
            (
                Operation::Rules,
                b"",
                [pftext::ALTQ_PREAMBLE, b"rules cleared\n"].concat(),
            ),
            (
                Operation::Nat,
                b"",
                [pftext::ALTQ_PREAMBLE, b"nat cleared\n"].concat(),
            ),
            (
                Operation::Dummynet,
                b"",
                [pftext::ALTQ_PREAMBLE, b"dummynet cleared\n"].concat(),
            ),
            (
                Operation::Tables,
                b"",
                [pftext::ALTQ_PREAMBLE, b"0 tables deleted.\n"].concat(),
            ),
            (
                Operation::Tables,
                b"",
                [pftext::ALTQ_PREAMBLE, b"4294967295 tables deleted.\n"].concat(),
            ),
            (
                Operation::States,
                b"",
                [pftext::ALTQ_PREAMBLE, b"0 states cleared\n"].concat(),
            ),
            (
                Operation::States,
                b"",
                [pftext::ALTQ_PREAMBLE, b"65535 states cleared\n"].concat(),
            ),
            (Operation::Filter, b"", pftext::ALTQ_PREAMBLE.to_vec()),
            (Operation::DummynetShow, b"", pftext::ALTQ_PREAMBLE.to_vec()),
            (
                Operation::DummynetShow,
                b"",
                [
                    pftext::ALTQ_PREAMBLE,
                    b"pfctl: DIOCGETRULES: Invalid argument\n",
                ]
                .concat(),
            ),
            (Operation::Extra, b"", pftext::ALTQ_PREAMBLE.to_vec()),
            (Operation::Inventory, b"", pftext::ALTQ_PREAMBLE.to_vec()),
        ];
        for (op, out, err) in rows {
            assert!(
                qualified(&build, op, ForeignClass::Translation, 0, out, &err).is_ok(),
                "{op:?} {err:?}"
            );
            assert!(
                qualified(
                    &Build::fixture("unknown"),
                    op,
                    ForeignClass::Translation,
                    0,
                    out,
                    &err
                )
                .is_err()
            );
            assert!(qualified(&build, op, ForeignClass::Translation, 1, out, &err).is_err());
            assert!(qualified(&build, op, ForeignClass::Translation, 0, out, b"").is_err());
            assert!(
                qualified(
                    &build,
                    op,
                    ForeignClass::Translation,
                    0,
                    out,
                    &err[..err.len() - 1]
                )
                .is_err()
            );
            for extra in [b"unexpected\n".as_slice(), b"\0", b"\n"] {
                assert!(
                    qualified(
                        &build,
                        op,
                        ForeignClass::Translation,
                        0,
                        out,
                        &[err.as_slice(), extra].concat()
                    )
                    .is_err()
                );
            }
            if !out.is_empty() {
                assert!(
                    qualified(
                        &build,
                        op,
                        ForeignClass::Translation,
                        0,
                        &out[..out.len() - 1],
                        &err
                    )
                    .is_err()
                );
            }
        }
    }
}
#[test]
fn unknown_counts_inventories_and_foreign_classes_fail() {
    let b = Build::fixture("24H232");
    for count in ["", "-1", "+1", " 1", "1 ", "4294967296", "1.0", "1\n2"] {
        assert!(
            proposed(
                &b,
                Operation::States,
                ForeignClass::Translation,
                0,
                b"",
                [
                    pftext::ALTQ_PREAMBLE,
                    format!("{count} states cleared\n").as_bytes()
                ]
                .concat()
                .as_slice()
            )
            .is_err()
        );
    }
    for text in [
        "scupper\n",
        "  a\n  a\n",
        "  a/b/c/d/e/f/g/h/i/j/k\n",
        "  *\n",
        "  ..\n",
        "  a\n\n",
        "    a\n",
        "  a\0\n",
    ] {
        assert!(
            proposed(
                &b,
                Operation::Inventory,
                ForeignClass::Translation,
                0,
                text.as_bytes(),
                pftext::ALTQ_PREAMBLE
            )
            .is_err()
        );
    }
    for text in ["nat on en0\n", "foreign\n", "  child\n", "\n"] {
        assert_eq!(
            proposed(
                &b,
                Operation::Extra,
                ForeignClass::Translation,
                0,
                text.as_bytes(),
                pftext::ALTQ_PREAMBLE
            ),
            Err(SysError::ForeignAnchorContent(ForeignClass::Translation))
        );
    }
    assert!(source("block all\n").is_ok());
    for text in ["", "block all", "block\0all\n"] {
        assert!(source(text).is_err());
    }
    assert_eq!(selective(true), Ok(()));
    assert_eq!(selective(false), Err(SELECTIVE_UNQUALIFIED));
}
struct Script {
    recursive: bool,
    build: &'static str,
    rows: VecDeque<(Vec<String>, Result<Text, SysError>)>,
    kernel: std::collections::BTreeMap<String, Option<Vec<String>>>,
    last_inventory: Option<String>,
}
impl Script {
    fn new(rows: Vec<(&[&str], Result<Text, SysError>)>) -> Self {
        Self {
            recursive: false,
            kernel: std::collections::BTreeMap::new(),
            last_inventory: None,
            build: "24H232",
            rows: rows
                .into_iter()
                .map(|(a, r)| (a.iter().map(|s| (*s).into()).collect(), r))
                .collect(),
        }
    }
    fn done(&self) {
        assert_eq!(
            self.rows.len(),
            0,
            "skipped required subread/flush: {:?}",
            self.rows
        );
    }
}
impl Commands for Script {
    fn build(&self) -> Result<Build, SysError> {
        Ok(Build::fixture(self.build))
    }
    fn descendants_reviewed(&self) -> Result<bool, SysError> {
        Ok(self.recursive)
    }

    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        if self.last_inventory.as_deref() == Some(path) {
            return Ok(self.kernel.get(path).cloned().unwrap());
        }
        // Existing command fixtures model agreeing inventories; preserve the last
        // inventory for the post-class census after its CLI row is consumed.
        if let Some((_, result)) = self
            .rows
            .iter()
            .find(|(args, _)| args == &["-a", path, "-sA"])
        {
            let names = match result {
                Ok(Text::Present(text)) => Some(
                    inventory_at(text, path)
                        .unwrap_or_default()
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                ),
                Ok(Text::MissingParent(_)) => None,
                _ => Some(vec![]),
            };
            self.kernel.insert(path.into(), names);
        } else if self.rows.front().is_some_and(|(args, result)| {
            args == &["-a", path, "-sr"] && result == &Ok(Text::Missing)
        }) {
            self.kernel.insert(path.into(), None);
        }
        self.kernel.get(path).cloned().ok_or(SysError::Unknown)
    }
    fn call(&mut self, _: Operation, args: &[&str], input: &[u8]) -> Result<Text, SysError> {
        assert_eq!(input, &[] as &[u8]);
        assert!(!self.rows.is_empty());
        let (expected, result) = self
            .rows
            .pop_front()
            .expect("asserted a required command row");
        assert_eq!(args, expected);
        if args.len() == 3 && args[2] == "-sA" {
            let names = match &result {
                Ok(Text::Present(text)) => Some(
                    inventory_at(text, args[1])
                        .unwrap_or_default()
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                ),
                Ok(Text::MissingParent(_)) => None,
                _ => Some(vec![]),
            };
            self.kernel.insert(args[1].into(), names);
            self.last_inventory = Some(args[1].into());
        }

        result
    }
}
#[allow(clippy::unnecessary_wraps)] // Fixture rows use the same Result type for success and injected errors.
fn text(s: &str) -> Result<Text, SysError> {
    Ok(Text::Present(s.into()))
}
fn path() -> AnchorPath {
    AnchorPath::new("scupper-qual/scupper").unwrap()
}
#[test]
fn absence_needs_parent_then_nonexistent_rules_agreement() {
    for filter in [
        Ok(Text::Missing),
        text(""),
        text("block all\n"),
        Err(SysError::Unknown),
    ] {
        let absent = filter == Ok(Text::Missing);
        let mut io = Script::new(vec![
            (
                &["-a", "scupper-qual", "-sA"],
                text("  scupper-qual/other\n"),
            ),
            (&["-a", "scupper-qual/scupper", "-sr"], filter),
        ]);
        io.kernel.insert(path().as_str().into(), None);
        assert_eq!(read(&mut io, &path()).is_ok(), absent);
        io.done();
    }
    let mut io = Script::new(vec![(
        &["-a", "scupper-qual", "-sA"],
        Err(SysError::Unknown),
    )]);
    assert!(read(&mut io, &path()).is_err());
    io.done();
}
#[test]
fn missing_parent_requires_complete_root_lacking_parent() {
    for root in [
        text("  com.apple\n"),
        text("  scupper-qual\n"),
        Err(SysError::Unknown),
        Ok(Text::Missing),
    ] {
        let absent = root == text("  com.apple\n");
        let mut rows = vec![
            (
                &["-a", "scupper-qual", "-sA"][..],
                Ok(Text::MissingParent("scupper-qual".into())),
            ),
            (&["-sA"][..], root),
        ];
        if absent {
            rows.push((&["-a", "scupper-qual/scupper", "-sr"], Ok(Text::Missing)));
        }
        let mut io = Script::new(rows);
        assert_eq!(read(&mut io, &path()).is_ok(), absent);
        io.done();
    }
}
fn present_rows(filter: &str) -> Vec<(&'static [&'static str], Result<Text, SysError>)> {
    vec![
        (
            &["-a", "scupper-qual", "-sA"],
            text("  scupper-qual/scupper\n"),
        ),
        (&["-a", "scupper-qual/scupper", "-sr"], text(filter)),
        (&["-a", "scupper-qual/scupper", "-sn"], text("")),
        (&["-a", "scupper-qual/scupper", "-sT"], text("")),
        (&["-a", "scupper-qual/scupper", "-sA"], text("")),
        (&["-a", "scupper-qual/scupper", "-sd"], text("")),
    ]
}
#[test]
fn present_empty_is_none_and_every_extra_class_is_checked() {
    for filter in ["", "block all\n"] {
        let mut io = Script::new(present_rows(filter));
        assert_eq!(
            read(&mut io, &path()),
            Ok((!filter.is_empty()).then(|| filter.into()))
        );
        io.done();
    }
    for index in 2..6 {
        for bad in [text("foreign\n"), Err(SysError::Unknown), Ok(Text::Missing)] {
            let mut rows = present_rows("block all\n");
            rows.truncate(index + 1);
            rows[index].1 = bad;
            let mut io = Script::new(rows);
            io.kernel.insert(path().as_str().into(), Some(vec![]));
            assert!(read(&mut io, &path()).is_err());
            io.done();
        }
    }
}
#[test]
fn removal_uses_only_scoped_flushes_and_proves_absence() {
    for persists in [false, true] {
        let mut rows = present_rows("block all\n");
        for class in ["rules", "nat", "Tables", "dummynet"] {
            let args: &'static [&'static str] = match class {
                "rules" => &["-a", "scupper-qual/scupper", "-F", "rules"],
                "nat" => &["-a", "scupper-qual/scupper", "-F", "nat"],
                "Tables" => &["-a", "scupper-qual/scupper", "-F", "Tables"],
                _ => &["-a", "scupper-qual/scupper", "-F", "dummynet"],
            };
            rows.push((args, text("")));
        }
        if persists {
            rows.extend(present_rows(""));
        } else {
            rows.extend([
                (&["-a", "scupper-qual", "-sA"][..], text("")),
                (
                    &["-a", "scupper-qual/scupper", "-sr"][..],
                    Ok(Text::Missing),
                ),
            ]);
        }
        let mut io = Script::new(rows);
        assert_eq!(remove(&mut io, &path()), Ok(()));
        io.done();
    }
    let mut io = Script::new(vec![
        (&["-a", "scupper-qual", "-sA"], text("")),
        (&["-a", "scupper-qual/scupper", "-sr"], Ok(Text::Missing)),
    ]);
    assert_eq!(remove(&mut io, &path()), Ok(()));
    io.done();
}

#[test]
fn load_requires_exact_warning_then_altq_and_optimizer_none() {
    assert_eq!(
        load_args(&path()).as_slice(),
        ["-o", "none", "-a", "scupper-qual/scupper", "-f", "-"]
    );
    for name in pftext::BUILDS {
        let build = Build::fixture(name);
        assert_eq!(
            qualified(
                &build,
                Operation::Load,
                ForeignClass::Translation,
                0,
                b"",
                &[LOAD_WARNING, pftext::ALTQ_PREAMBLE].concat()
            ),
            text("")
        );
        for bad in [
            vec![],
            LOAD_WARNING.to_vec(),
            pftext::ALTQ_PREAMBLE.to_vec(),
            [pftext::ALTQ_PREAMBLE, LOAD_WARNING].concat(),
            [LOAD_WARNING, LOAD_WARNING, pftext::ALTQ_PREAMBLE].concat(),
        ] {
            assert!(
                qualified(
                    &build,
                    Operation::Load,
                    ForeignClass::Translation,
                    0,
                    b"",
                    &bad
                )
                .is_err()
            );
        }
    }
}

#[test]
fn removal_skips_flush_only_after_complete_configuration_absence() {
    let mut io = Script::new(present_rows(""));
    assert_eq!(remove(&mut io, &path()), Ok(()));
    io.done();
    for first in [
        Err(SysError::Unknown),
        Err(SysError::ForeignAnchorContent(ForeignClass::Filter)),
    ] {
        let mut rows = vec![(&["-a", "scupper-qual", "-sA"][..], first)];
        for args in [
            &["-a", "scupper-qual/scupper", "-F", "rules"][..],
            &["-a", "scupper-qual/scupper", "-F", "nat"],
            &["-a", "scupper-qual/scupper", "-F", "Tables"],
            &["-a", "scupper-qual/scupper", "-F", "dummynet"],
        ] {
            rows.push((args, text("")));
        }
        rows.extend(present_rows(""));
        let mut io = Script::new(rows);
        assert_eq!(remove(&mut io, &path()), Ok(()));
        io.done();
    }
}

#[test]
fn parent_scope_and_named_absence_must_agree() {
    for observed in [
        text("  com.apple/scupper\n"),
        text("  scupper\n"),
        Ok(Text::MissingParent("com.apple".into())),
        Ok(Text::Missing),
    ] {
        let mut io = Script::new(vec![(&["-a", "scupper-qual", "-sA"], observed)]);
        assert!(read(&mut io, &path()).is_err());
        io.done();
    }
    let build = Build::fixture("24H232");
    for parent in ["com.apple", "scupper-qual"] {
        assert_eq!(
            proposed(
                &build,
                Operation::Inventory,
                ForeignClass::Translation,
                0,
                b"",
                [
                    pftext::ALTQ_PREAMBLE,
                    format!("Anchor '{parent}' not found.\n").as_bytes()
                ]
                .concat()
                .as_slice()
            ),
            Ok(Text::MissingParent(parent.into()))
        );
    }
    assert!(
        proposed(
            &build,
            Operation::Filter,
            ForeignClass::Translation,
            1,
            b"",
            b"pfctl: DIOCGETRULES: Invalid argument\n"
        )
        .is_err()
    );
}

#[test]
fn production_grammar_excludes_harness_syntax() {
    let build = Build::fixture("24H232");
    for row in [
        "pass quick on lo0 inet proto udp from 127.0.0.1 to 127.0.0.1 port = 45678 keep state label \"scupper-qual\"\n",
        "anchor \"child\" all\n",
        "pass quick on lo0 inet proto udp from 127.0.0.1 to 127.0.0.1 port = 45678 keep state\n",
    ] {
        assert!(
            proposed(
                &build,
                Operation::Filter,
                ForeignClass::Translation,
                0,
                row.as_bytes(),
                pftext::ALTQ_PREAMBLE
            )
            .is_err(),
            "{row}"
        );
        assert!(
            proposed(
                &build,
                Operation::HarnessFilter,
                ForeignClass::Translation,
                0,
                row.as_bytes(),
                pftext::ALTQ_PREAMBLE
            )
            .is_ok(),
            "{row}"
        );
    }
}

#[test]
fn filter_foreign_classes_have_exact_error() {
    for name in pftext::BUILDS {
        for line in [
            "scrub in all\n",
            "scrub-anchor \"x\" all\n",
            "anchor \"x\" all\n",
            "block from <q> to any\n",
        ] {
            assert_eq!(
                proposed(
                    &Build::fixture(name),
                    Operation::Filter,
                    ForeignClass::Translation,
                    0,
                    line.as_bytes(),
                    pftext::ALTQ_PREAMBLE
                ),
                Err(SysError::ForeignAnchorContent(ForeignClass::Filter))
            );
        }
    }
}

#[test]
fn unsupported_build_load_and_remove_spawn_no_commands() {
    let mut io = Script::new(vec![]);
    io.build = "unreviewed";
    assert_eq!(
        load(&mut io, &path(), "block all\n"),
        Err(UNSUPPORTED_BUILD)
    );
    assert_eq!(remove(&mut io, &path()), Err(UNSUPPORTED_BUILD));
    io.done();
    for name in pftext::BUILDS {
        assert!(reviewed(&Build::fixture(name)));
        assert!(!descendants_reviewed(&Build::fixture(name)));
    }
}

type Census = Result<Option<Vec<String>>, SysError>;

#[derive(Default)]
struct Tree {
    recursive: bool,
    build: Option<&'static str>,
    census_reviewed: Option<bool>,
    tables: BTreeSet<String>,
    missing: BTreeSet<String>,
    cli: std::collections::BTreeMap<String, Text>,
    censuses: std::collections::BTreeMap<String, VecDeque<Census>>,
    kernel_calls: Vec<String>,
    nodes: std::collections::BTreeMap<String, (String, Vec<String>)>,
    calls: Vec<Vec<String>>,
    bad: Option<(&'static str, Result<Text, SysError>)>,
}
impl Commands for Tree {
    fn build(&self) -> Result<Build, SysError> {
        Ok(Build::fixture(self.build.unwrap_or("24H232")))
    }
    fn descendants_reviewed(&self) -> Result<bool, SysError> {
        Ok(self.recursive)
    }
    fn kernel_census_reviewed(&self) -> Result<bool, SysError> {
        Ok(self
            .census_reviewed
            .unwrap_or(kernel_census_reviewed(&self.build()?)))
    }
    fn kernel_children(&mut self, path: &str) -> Result<Option<Vec<String>>, SysError> {
        self.kernel_calls.push(path.into());
        if let Some(rows) = self.censuses.get_mut(path)
            && let Some(result) = rows.pop_front()
        {
            return result;
        }
        self.nodes
            .get(path)
            .map(|(_, children)| {
                Some(
                    children
                        .iter()
                        .map(|name| {
                            name.strip_prefix(&format!("{path}/"))
                                .unwrap_or(name)
                                .to_owned()
                        })
                        .collect(),
                )
            })
            .ok_or(SysError::Unknown)
    }
    fn call(&mut self, op: Operation, args: &[&str], _: &[u8]) -> Result<Text, SysError> {
        self.calls.push(args.iter().map(|s| (*s).into()).collect());
        let path = args[1];
        let flag = args[2];
        if flag == "-sA"
            && let Some(text) = self.cli.get(path)
        {
            return Ok(text.clone());
        }
        if path.ends_with("/child")
            && let Some((bad_flag, result)) = &self.bad
            && flag == *bad_flag
        {
            return result.clone();
        }
        if self.missing.contains(path) {
            return if flag == "-sr" {
                Ok(Text::Missing)
            } else {
                Err(SysError::Unknown)
            };
        }
        let (filter, children) = self.nodes.get(path).cloned().ok_or(SysError::Unknown)?;
        let out = match flag {
            "-sA" => children
                .iter()
                .filter(|child| child.rsplit('/').next().unwrap() != "_pf")
                .fold(String::new(), |mut text, child| {
                    text.push_str("  ");
                    text.push_str(child);
                    text.push('\n');
                    text
                }),
            "-sT" if self.tables.contains(path) => "q\n".into(),
            "-sr" => filter,
            "-F" => {
                self.nodes.entry(path.into()).or_default().0.clear();
                return text("");
            }
            _ => String::new(),
        };
        proposed(
            &Build::fixture("24H232"),
            op,
            crate::platform::foreign_class(args),
            0,
            out.as_bytes(),
            pftext::ALTQ_PREAMBLE,
        )
    }
}
fn tree(recursive: bool, chain: usize) -> Tree {
    let mut io = Tree {
        recursive,
        ..Tree::default()
    };
    io.nodes
        .entry(path().parent().into())
        .or_default()
        .1
        .push(path().as_str().into());
    let mut parent = path().as_str().to_owned();
    for _ in 0..chain {
        let child = format!("{parent}/child");
        io.nodes.entry(parent).or_default().1.push(child.clone());
        parent = child;
    }
    io.nodes.entry(parent).or_default();
    io
}
#[test]
fn descendant_absence_requires_review_and_complete_empty_subtree() {
    for recursive in [false, true] {
        for length in [1, 2, 8] {
            let mut io = tree(recursive, length);
            assert_eq!(read(&mut io, &path()).is_ok(), recursive);
            io.nodes.entry(path().as_str().into()).or_default().0 = "block all\n".into();
            assert_eq!(
                read(&mut io, &path()).is_ok(),
                recursive,
                "own policy also checks children"
            );
        }
        let mut io = tree(recursive, 2);
        io.nodes
            .entry("scupper-qual/scupper/child/child".into())
            .or_default()
            .0 = "block all\n".into();
        assert!(read(&mut io, &path()).is_err());
        assert!(remove(&mut io, &path()).is_err());
        assert!(
            io.calls
                .iter()
                .filter(|a| a.contains(&"-F".into()))
                .all(|a| a[1] == path().as_str())
        );
        for escape in [
            "scupper-qual/scupper2/child",
            "scupper-qual/foreign",
            "scupper-qual/scupper/../escape",
            "scupper-qual/scupper/child/grandchild",
        ] {
            let mut io = tree(recursive, 0);
            io.nodes
                .entry(path().as_str().into())
                .or_default()
                .1
                .push(escape.into());
            assert!(read(&mut io, &path()).is_err());
            assert!(!io.calls.iter().any(|a| a[1] == escape));
        }
        let mut io = tree(recursive, 9);
        assert!(read(&mut io, &path()).is_err());
        for count in [63, 64] {
            let mut io = tree(recursive, 0);
            let children = (0..count)
                .map(|n| format!("scupper-qual/scupper/c{n}"))
                .collect::<Vec<_>>();
            for child in &children {
                io.nodes.entry(child.clone()).or_default();
            }
            io.nodes.entry(path().as_str().into()).or_default().1 = children;
            assert_eq!(read(&mut io, &path()).is_ok(), recursive && count == 63);
        }
    }
    for policy in ["", "block all\n"] {
        let mut io = tree(true, 2);
        io.nodes.entry(path().as_str().into()).or_default().0 = policy.into();
        assert_eq!(remove(&mut io, &path()), Ok(()));
        let flushes = io
            .calls
            .iter()
            .filter(|a| a.contains(&"-F".into()))
            .collect::<Vec<_>>();
        assert_eq!(flushes.len(), if policy.is_empty() { 0 } else { 4 });
        assert!(flushes.iter().all(|a| a[1] == path().as_str()));
    }
    for flag in ["-sr", "-sn", "-sd", "-sT", "-sA"] {
        for bad in [
            text("foreign\n"),
            Err(SysError::TimedOut),
            Err(SysError::Unknown),
            Ok(Text::Missing),
        ] {
            let mut io = tree(true, 1);
            io.bad = Some((flag, bad));
            assert!(read(&mut io, &path()).is_err(), "{flag}");
        }
    }
}

#[test]
fn unsupported_build_only_canonical_owned_lockdown_attempts_one_load() {
    struct LoadIo {
        calls: usize,
        status: Result<i32, SysError>,
    }
    impl Commands for LoadIo {
        fn build(&self) -> Result<Build, SysError> {
            Ok(Build::fixture("unreviewed"))
        }
        fn kernel_children(&mut self, _: &str) -> Result<Option<Vec<String>>, SysError> {
            panic!("unexpected kernel census");
        }
        fn call(&mut self, _: Operation, _: &[&str], _: &[u8]) -> Result<Text, SysError> {
            panic!("unexpected qualified command");
        }
        fn emergency_load(&mut self, args: &[&str], input: &[u8]) -> Result<i32, SysError> {
            self.calls += 1;
            assert_eq!(
                args,
                ["-o", "none", "-a", "scupper-qual/scupper", "-f", "-"]
            );
            assert_eq!(
                input,
                scupper_core::mac::policy::render_lockdown()
                    .as_str()
                    .as_bytes()
            );
            self.status.clone()
        }
    }
    for status in [
        Ok(0),
        Ok(1),
        Err(SysError::Unknown),
        Err(SysError::TimedOut),
    ] {
        let mut io = LoadIo { calls: 0, status };
        assert_eq!(
            load(
                &mut io,
                &path(),
                scupper_core::mac::policy::render_lockdown().as_str()
            ),
            Err(SysError::Unknown)
        );
        assert_eq!(io.calls, 1);
        assert_eq!(
            load(
                &mut io,
                &path(),
                crate::platform::tests::pretunnel_fixture()
                    .unwrap()
                    .as_str()
            ),
            Err(UNSUPPORTED_BUILD)
        );
        assert_eq!(
            load(
                &mut io,
                &AnchorPath::new("other/anchor").unwrap(),
                scupper_core::mac::policy::render_lockdown().as_str()
            ),
            Err(UNSUPPORTED_BUILD)
        );
        assert_eq!(remove(&mut io, &path()), Err(UNSUPPORTED_BUILD));
        assert_eq!(io.calls, 1);
    }
}

#[test]
fn descendant_depth_bound_precedes_component_limit() {
    // Start at depth eight on a short path: the inventory parser accepts every
    // component, so only the recursion bound can reject this next child.
    let mut io = tree(true, 1);
    let mut count = 1;
    assert_eq!(
        empty_classes(
            &mut io,
            path().as_str(),
            8,
            &mut count,
            true,
            &BTreeSet::from(["child".into()])
        ),
        Err(SysError::Failed("descendant bound exceeded"))
    );
    assert!(!io.calls.iter().any(|args| args[1].ends_with("/child")));
}

#[test]
fn nonempty_descendant_each_configuration_class_is_err_with_review_flag_true() {
    for (flag, value) in [
        ("-sr", "pass quick on lo0 all no state\n"),
        ("-sn", "nat on lo0 from any to any -> 127.0.0.1\n"),
        ("-sT", "qtable\n"),
        ("-sd", "dummynet in all pipe 1\n"),
    ] {
        let mut io = tree(true, 1);
        io.bad = Some((flag, Ok(Text::Present(value.into()))));
        assert!(read(&mut io, &path()).is_err(), "{flag}");
        assert!(remove(&mut io, &path()).is_err(), "{flag}");
    }
}

const UNDERSCORE_FLUSH_REFUSAL: &[u8] =
    b"pfctl: anchor names beginning with '_' cannot be modified from the command line\n";

#[test]
fn underscore_flush_refusal_is_distinct_error_never_success() {
    for name in ["24H232", "25G332"] {
        let build = Build::fixture(name);
        let stderr = [pftext::ALTQ_PREAMBLE, UNDERSCORE_FLUSH_REFUSAL].concat();
        for op in [
            Operation::Rules,
            Operation::Nat,
            Operation::Tables,
            Operation::Dummynet,
        ] {
            assert_eq!(
                proposed(&build, op, ForeignClass::Translation, 1, b"", &stderr),
                Err(SysError::Failed("pfctl refuses _-anchor modification"))
            );
            for (rc, stdout, err) in [
                (0, b"".as_slice(), stderr.clone()),
                (1, b"extra".as_slice(), stderr.clone()),
                (1, b"".as_slice(), [stderr.as_slice(), b"extra\n"].concat()),
            ] {
                assert_eq!(
                    proposed(&build, op, ForeignClass::Translation, rc, stdout, &err),
                    Err(SysError::Unknown)
                );
            }
        }
        assert_eq!(
            proposed(
                &build,
                Operation::Load,
                ForeignClass::Translation,
                1,
                b"",
                &stderr
            ),
            Err(SysError::Unknown)
        );
        assert_eq!(
            proposed(
                &Build::fixture("unreviewed"),
                Operation::Rules,
                ForeignClass::Translation,
                1,
                b"",
                &stderr
            ),
            Err(SysError::Unknown)
        );
    }
}

#[test]
fn underscore_refusal_literal_matches_both_reviewed_rows() {
    for review in [
        include_str!("../../qualification/goldens/24H232/measurement-review.json"),
        include_str!("../../qualification/goldens/25G332/measurement-review.json"),
    ] {
        let review: serde_json::Value = serde_json::from_str(review).unwrap();
        let build = Build::fixture(review["build"].as_str().unwrap());
        let row = &review["underscore_flush_refusal"];
        assert_eq!(row["reviewed"], true);
        assert_eq!(
            row["stderr"].as_str().unwrap().as_bytes(),
            [pftext::ALTQ_PREAMBLE, UNDERSCORE_FLUSH_REFUSAL].concat()
        );
        for op in [
            Operation::Rules,
            Operation::Nat,
            Operation::Tables,
            Operation::Dummynet,
        ] {
            // Acceptance requires equality with proposed's Rust refusal literal.
            assert_eq!(
                proposed(
                    &build,
                    op,
                    ForeignClass::Translation,
                    i32::try_from(row["exit_code"].as_i64().unwrap()).unwrap(),
                    row["stdout"].as_str().unwrap().as_bytes(),
                    row["stderr"].as_str().unwrap().as_bytes()
                ),
                Err(SysError::Failed("pfctl refuses _-anchor modification"))
            );
        }
    }
}

#[test]
fn owned_two_component_depth_is_limited_by_inventory_grammar() {
    assert_eq!(path().as_str().split('/').count(), 2);
    let mut accepted = tree(true, 8);
    assert_eq!(read(&mut accepted, &path()), Ok(None));
    let mut rejected = tree(true, 9);
    assert_eq!(read(&mut rejected, &path()), Err(SysError::Unknown));
    let last = rejected.calls.last().unwrap();
    assert_eq!(last[2], "-sA");
    assert_eq!(last[1].split('/').count(), 10);
    assert_eq!(
        inventory(&format!("  {}/child\n", last[1])),
        Err(SysError::Unknown)
    );
}

/// The kernel census closes the hidden-filter gap measured by Q-DESC-HIDDEN.
#[test]
fn hidden_filter_child_is_rejected_despite_empty_text_inventory() {
    for recursive in [false, true] {
        for depth in [1, 2] {
            let mut io = tree(recursive, depth - 1);
            let parent = if depth == 1 {
                path().as_str().to_owned()
            } else {
                format!("{}/child", path().as_str())
            };
            let hidden = format!("{parent}/_pf");
            // The CLI hides _pf while the kernel reports it.
            io.nodes.entry(parent).or_default().1.push(hidden.clone());
            io.nodes.entry(hidden.clone()).or_default().0 = "block all\n".into();
            assert_eq!(
                read(&mut io, &path()),
                Err(SysError::ForeignAnchorContent(ForeignClass::Child))
            );
            assert_eq!(
                io.calls.iter().any(|args| args.get(1) == Some(&hidden)),
                recursive
            );
            assert_eq!(
                io.call(Operation::Filter, &["-a", &hidden, "-sr"], &[]),
                text("block all\n")
            );
        }
    }
}

#[test]
fn hidden_table_at_both_depths_never_reports_success() {
    for build in ["24H232", "25G332"] {
        for recursive in [false, true] {
            for depth in [1, 2] {
                for policy in ["", "block all\n"] {
                    let mut io = hidden_tree(recursive, depth);
                    io.build = Some(build);
                    io.nodes.entry(path().as_str().into()).or_default().0 = policy.into();
                    let target = if depth == 1 {
                        "scupper-qual/scupper/_pf"
                    } else {
                        "scupper-qual/scupper/child/_pf"
                    };
                    io.tables.insert(target.into());
                    assert_eq!(
                        read(&mut io, &path()),
                        Err(SysError::ForeignAnchorContent(if recursive {
                            ForeignClass::Table
                        } else {
                            ForeignClass::Child
                        }))
                    );
                    if recursive {
                        assert!(io.calls.iter().any(|args| args == &["-a", target, "-sT"]));
                    }
                }
            }
        }
    }
}
fn hidden_tree(recursive: bool, depth: usize) -> Tree {
    let mut io = tree(recursive, depth - 1);
    let parent = if depth == 1 {
        path().as_str().to_owned()
    } else {
        format!("{}/child", path().as_str())
    };
    io.nodes.entry(format!("{parent}/_pf")).or_default();
    io.nodes
        .entry(parent.clone())
        .or_default()
        .1
        .push(format!("{parent}/_pf"));
    io
}
#[test]
fn hidden_empty_child_requires_review_and_is_read_recursively() {
    for depth in [1, 2] {
        let mut io = hidden_tree(false, depth);
        assert_eq!(
            read(&mut io, &path()),
            Err(SysError::ForeignAnchorContent(ForeignClass::Child))
        );
        let mut io = hidden_tree(true, depth);
        assert_eq!(read(&mut io, &path()), Ok(None));
        let target = if depth == 1 {
            "scupper-qual/scupper/_pf"
        } else {
            "scupper-qual/scupper/child/_pf"
        };
        for flag in ["-sr", "-sn", "-sT", "-sA", "-sd"] {
            assert!(io.calls.iter().any(|args| args == &["-a", target, flag]));
        }
        assert_eq!(
            io.kernel_calls
                .iter()
                .filter(|path| *path == target)
                .count(),
            2
        );
    }
}
#[test]
fn visible_inventory_disagreement_and_missing_in_one_parent_are_unknown() {
    for parent in [
        "scupper-qual",
        "scupper-qual/scupper",
        "scupper-qual/scupper/child",
    ] {
        for cli in ["", "  wrong/name\n"] {
            let mut io = tree(true, 2);
            io.cli.insert(parent.into(), Text::Present(cli.into()));
            assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
        }
    }
    for cli_missing in [false, true] {
        let mut io = tree(false, 0);
        if cli_missing {
            io.cli.insert(
                "scupper-qual".into(),
                Text::MissingParent("scupper-qual".into()),
            );
        } else {
            io.censuses
                .insert("scupper-qual".into(), VecDeque::from([Ok(None)]));
        }
        assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
    }
    // A listed `_pf` is a disagreement: the reviewed CLI hides exactly that name.
    let mut io = hidden_tree(true, 1);
    io.cli.insert(
        path().as_str().into(),
        Text::Present("  scupper-qual/scupper/_pf\n".into()),
    );
    assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
}
#[test]
fn owned_census_change_after_class_reads_is_unknown() {
    for after in [None, Some(vec!["_pf".into()]), Some(vec!["visible".into()])] {
        let mut io = tree(false, 0);
        io.censuses.insert(
            path().as_str().into(),
            VecDeque::from([Ok(Some(vec![])), Ok(after)]),
        );
        assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
        assert!(
            io.calls
                .iter()
                .any(|args| args == &["-a", path().as_str(), "-sd"])
        );
    }
    let mut io = tree(true, 1);
    io.censuses.insert(
        "scupper-qual/scupper/child".into(),
        VecDeque::from([Ok(Some(vec![])), Ok(Some(vec!["_pf".into()]))]),
    );
    assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
}
#[test]
fn census_errno_overflow_and_invalid_names_are_unknown() {
    for parent in ["scupper-qual", "scupper-qual/scupper"] {
        // The command boundary maps ioctl errno and child-cap overflow to Unknown.
        for failure in [
            Err(SysError::Unknown),
            Ok(Some(vec!["bad/name".into()])),
            Ok(Some(vec!["x".into(), "x".into()])),
            Ok(Some(vec!["..".into()])),
            Ok(Some(vec!["x".repeat(64)])),
        ] {
            let mut io = tree(false, 0);
            io.censuses.insert(parent.into(), VecDeque::from([failure]));
            assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
        }
    }
    let mut io = tree(false, 0);
    io.censuses.insert(
        path().as_str().into(),
        VecDeque::from([Ok(Some(vec![])), Err(SysError::Unknown)]),
    );
    assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
}
#[test]
fn text_review_precedes_census_review_before_commands_or_census() {
    for (build, census_reviewed, expected) in [
        ("unreviewed", None, UNSUPPORTED_BUILD),
        ("unreviewed", Some(false), UNSUPPORTED_BUILD),
        ("unreviewed", Some(true), UNSUPPORTED_BUILD),
        ("24H232", Some(false), SysError::Unknown),
        ("25G332", Some(false), SysError::Unknown),
    ] {
        let mut io = tree(false, 0);
        io.build = Some(build);
        io.census_reviewed = census_reviewed;
        assert_eq!(read(&mut io, &path()), Err(expected));
        assert_eq!(io.calls, Vec::<Vec<String>>::new());
        assert_eq!(io.kernel_calls, Vec::<String>::new());
    }
}

#[test]
fn owned_underscore_name_presence_requires_cli_and_kernel_parent_agreement() {
    let hidden = AnchorPath::new("scupper-qual/_owned").unwrap();
    for populated in [false, true] {
        let mut io = tree(false, 0);
        io.cli.insert(
            "scupper-qual".into(),
            Text::Present("  scupper-qual/_owned\n".into()),
        );
        io.censuses.insert(
            "scupper-qual".into(),
            VecDeque::from([Ok(Some(vec!["_owned".into()]))]),
        );
        io.nodes.entry(hidden.as_str().into()).or_default();
        if populated {
            io.tables.insert(hidden.as_str().into());
        }
        assert_eq!(
            read(&mut io, &hidden),
            if populated {
                Err(SysError::ForeignAnchorContent(ForeignClass::Table))
            } else {
                Ok(None)
            }
        );
        io.cli
            .insert("scupper-qual".into(), Text::Present(String::new()));
        io.censuses.insert(
            "scupper-qual".into(),
            VecDeque::from([Ok(Some(vec!["_owned".into()]))]),
        );
        assert_eq!(read(&mut io, &hidden), Err(SysError::Unknown));
    }
}

#[test]
fn absent_owned_path_rejects_kernel_presence_on_either_take() {
    for (first, second, takes) in [
        (Some(vec![]), None, 1),
        (None, Some(vec![]), 2),
        (None, None, 2),
    ] {
        let expected = if first.is_some() || second.is_some() {
            Err(SysError::Unknown)
        } else {
            Ok(None)
        };
        let mut io = tree(false, 0);
        io.cli
            .insert("scupper-qual".into(), Text::Present(String::new()));
        io.censuses
            .insert("scupper-qual".into(), VecDeque::from([Ok(Some(vec![]))]));
        io.missing.insert(path().as_str().into());
        io.censuses.insert(
            path().as_str().into(),
            VecDeque::from([Ok(first), Ok(second)]),
        );
        assert_eq!(read(&mut io, &path()), expected);
        assert_eq!(
            io.kernel_calls
                .iter()
                .filter(|p| *p == path().as_str())
                .count(),
            takes
        );
        assert_eq!(io.calls.last().unwrap(), &["-a", path().as_str(), "-sr"]);
    }
}

#[test]
fn cli_only_child_is_unknown_at_each_inventory_level() {
    for parent in [
        "scupper-qual",
        "scupper-qual/scupper",
        "scupper-qual/scupper/child",
    ] {
        let mut io = tree(true, 2);
        let Text::Present(mut listing) = io
            .call(Operation::Inventory, &["-a", parent, "-sA"], &[])
            .unwrap()
        else {
            panic!("expected modelled inventory");
        };
        writeln!(&mut listing, "  {parent}/cli-only").unwrap();
        io.calls.clear();
        io.cli.insert(parent.into(), Text::Present(listing));
        assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
        assert!(!io.calls.iter().any(|args| args[1].ends_with("/cli-only")));
    }
}

#[test]
fn unmodelled_paths_are_errors_in_test_commands_and_censuses() {
    let mut io = tree(true, 0);
    assert_eq!(
        io.kernel_children("scupper-qual/unmodelled"),
        Err(SysError::Unknown)
    );
    assert_eq!(
        io.call(
            Operation::Filter,
            &["-a", "scupper-qual/unmodelled", "-sr"],
            &[]
        ),
        Err(SysError::Unknown)
    );
    let mut io = Script::new(vec![]);
    assert_eq!(
        io.kernel_children("scupper-qual/unmodelled"),
        Err(SysError::Unknown)
    );
}

fn named_child_tree(build: &'static str, recursive: bool, name: &str) -> Tree {
    let mut io = tree(recursive, 0);
    io.build = Some(build);
    let child = format!("{}/{name}", path().as_str());
    io.nodes
        .entry(path().as_str().into())
        .or_default()
        .1
        .push(child.clone());
    io.nodes.entry(child).or_default();
    io
}

#[test]
fn listed_x_parent_sibling_matches_plain_foreign_sibling() {
    for build in ["24H232", "25G332"] {
        for policy in ["", "block all\n"] {
            let mut plain = tree(false, 0);
            plain.build = Some(build);
            plain.nodes.entry(path().as_str().into()).or_default().0 = policy.into();
            plain
                .nodes
                .entry(path().parent().into())
                .or_default()
                .1
                .push("scupper-qual/foreign".into());
            let expected = read(&mut plain, &path());
            assert_eq!(expected, Ok((!policy.is_empty()).then(|| policy.into())));

            let mut io = tree(false, 0);
            io.build = Some(build);
            io.nodes.entry(path().as_str().into()).or_default().0 = policy.into();
            io.nodes
                .entry(path().parent().into())
                .or_default()
                .1
                .push("scupper-qual/_x".into());
            assert_eq!(read(&mut io, &path()), expected, "{build}: {policy:?}");
        }
    }
}

#[test]
fn omitted_kernel_x_parent_sibling_is_unknown() {
    for build in ["24H232", "25G332"] {
        let mut io = tree(false, 0);
        io.build = Some(build);
        io.nodes
            .entry(path().parent().into())
            .or_default()
            .1
            .push("scupper-qual/_x".into());
        io.cli.insert(
            path().parent().into(),
            Text::Present("  scupper-qual/scupper\n".into()),
        );
        assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
        assert_eq!(io.calls, vec![vec!["-a", "scupper-qual", "-sA"]]);
        assert_eq!(io.kernel_calls, vec!["scupper-qual"]);
    }
}

#[test]
fn listed_x_child_matches_plain_foreign_child_without_recursion() {
    for build in ["24H232", "25G332"] {
        let mut plain = named_child_tree(build, false, "foreign");
        let expected = read(&mut plain, &path());
        assert_eq!(
            expected,
            Err(SysError::ForeignAnchorContent(ForeignClass::Child))
        );
        for name in ["_x", "_pf2", "_PF", "_"] {
            let mut io = named_child_tree(build, false, name);
            assert_eq!(read(&mut io, &path()), expected, "{build}: {name}");
            let child = format!("{}/{name}", path().as_str());
            assert!(
                !io.calls
                    .iter()
                    .any(|args| args.get(1).map(String::as_str) == Some(child.as_str()))
            );
        }
    }
}

#[test]
fn omitted_kernel_x_child_is_unknown() {
    for build in ["24H232", "25G332"] {
        let mut io = named_child_tree(build, false, "_x");
        io.cli
            .insert(path().as_str().into(), Text::Present(String::new()));
        assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
    }
}

#[test]
fn omitted_kernel_pf_child_passes_agreement() {
    for build in ["24H232", "25G332"] {
        let mut io = named_child_tree(build, false, "_pf");
        assert_eq!(
            read(&mut io, &path()),
            Err(SysError::ForeignAnchorContent(ForeignClass::Child))
        );
    }
}

#[test]
fn listed_kernel_pf_child_is_unknown() {
    for build in ["24H232", "25G332"] {
        let mut io = named_child_tree(build, true, "_pf");
        io.cli.insert(
            path().as_str().into(),
            Text::Present(format!("  {}/_pf\n", path().as_str())),
        );
        assert_eq!(read(&mut io, &path()), Err(SysError::Unknown));
    }
}

#[test]
fn recursive_populated_x_table_is_foreign_content() {
    for build in ["24H232", "25G332"] {
        let mut io = named_child_tree(build, true, "_x");
        let child = format!("{}/_x", path().as_str());
        io.tables.insert(child.clone());
        assert_eq!(
            read(&mut io, &path()),
            Err(SysError::ForeignAnchorContent(ForeignClass::Table))
        );
        assert!(io.calls.iter().any(|args| args == &["-a", &child, "-sT"]));
    }
}

#[test]
fn recursive_empty_retained_x_matches_empty_retained_pf() {
    for build in ["24H232", "25G332"] {
        let mut pf = named_child_tree(build, true, "_pf");
        let expected = read(&mut pf, &path());
        assert_eq!(expected, Ok(None));
        let mut io = named_child_tree(build, true, "_x");
        assert_eq!(read(&mut io, &path()), expected);
        for flag in ["-sr", "-sn", "-sT", "-sA", "-sd"] {
            assert!(
                io.calls
                    .iter()
                    .any(|args| args == &["-a", "scupper-qual/scupper/_x", flag])
            );
        }
        assert_eq!(
            io.kernel_calls
                .iter()
                .filter(|p| *p == "scupper-qual/scupper/_x")
                .count(),
            2
        );
    }
}
