//! Independent Q-FLUSH outcomes and their verdict precedence.
use super::Verdict;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Ok,
    EnvironmentIssue,
    ContractViolation,
    NotRun,
}

#[derive(Debug, Serialize)]
pub(super) struct Outcome {
    pub status: Status,
    pub detail: String,
}

impl Outcome {
    pub fn catch<T>(call: impl FnOnce() -> T) -> Result<T, Self> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).map_err(|panic| Self {
            status: Status::ContractViolation,
            detail: format!(
                "panic: {}",
                panic.downcast_ref::<String>().map_or_else(
                    || panic
                        .downcast_ref::<&str>()
                        .copied()
                        .unwrap_or("non-text panic"),
                    String::as_str,
                )
            ),
        })
    }

    fn attempt<T, E: std::fmt::Display>(
        call: impl FnOnce() -> Result<T, E>,
        is_environment: impl FnOnce(&E) -> bool,
    ) -> Result<T, Self> {
        Self::catch(call)?.map_err(|error| Self::capture(Err(error), is_environment))
    }

    pub fn checks(checks: impl IntoIterator<Item = Self>) -> Self {
        let mut status = Status::Ok;
        let mut details = Vec::new();
        for check in checks {
            if check.status == Status::ContractViolation
                || (status != Status::ContractViolation && check.status != Status::Ok)
            {
                status = check.status;
            }
            details.push(format!("{:?}: {}", check.status, check.detail));
        }
        Self {
            status,
            detail: details.join("; "),
        }
    }

    pub fn capture<E: std::fmt::Display>(
        result: Result<(), E>,
        is_environment: impl FnOnce(&E) -> bool,
    ) -> Self {
        match result {
            Ok(()) => Self {
                status: Status::Ok,
                detail: "completed".into(),
            },
            Err(error) => Self {
                status: if is_environment(&error) {
                    Status::EnvironmentIssue
                } else {
                    Status::ContractViolation
                },
                detail: error.to_string(),
            },
        }
    }

    pub fn not_run(reason: &str) -> Self {
        Self {
            status: Status::NotRun,
            detail: reason.into(),
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Outcomes {
    pub main: Outcome,
    pub selector: Outcome,
    pub cleanup: Outcome,
}

impl Default for Outcomes {
    fn default() -> Self {
        Self {
            main: Outcome::not_run("main prerequisites not established"),
            selector: Outcome::not_run("selector prerequisites not established"),
            cleanup: Outcome::not_run("fixture setup not entered"),
        }
    }
}

impl Outcomes {
    pub fn run<I, E: std::fmt::Display>(
        setup: impl FnOnce() -> Result<I, E>,
        measure: impl FnOnce(&mut I) -> Result<Self, E>,
        cleanup: impl FnOnce(&mut I) -> Result<(), E>,
        is_environment: impl Fn(&E) -> bool,
    ) -> Self {
        let mut outcomes = Self::default();
        match Outcome::attempt(setup, &is_environment) {
            Ok(mut io) => {
                match Outcome::attempt(|| measure(&mut io), &is_environment) {
                    Ok(measured) => outcomes = measured,
                    Err(error) => outcomes.main = error,
                }
                outcomes.cleanup = Outcome::attempt(|| cleanup(&mut io), &is_environment)
                    .map_or_else(
                        |error| error,
                        |()| Outcome::capture(Ok::<(), E>(()), &is_environment),
                    );
            }
            Err(error) => outcomes.main = error,
        }
        outcomes
    }

    // Neither callback can return early from the other. The caller retains the
    // sockets and platform until both outcomes have been captured.
    pub fn measure<I>(
        io: &mut I,
        main: impl FnOnce(&mut I) -> Outcome,
        selector: impl FnOnce(&mut I) -> Outcome,
    ) -> Self {
        let main = Outcome::catch(|| main(io)).unwrap_or_else(|error| error);
        let selector = Outcome::catch(|| selector(io)).unwrap_or_else(|error| error);
        Self {
            main,
            selector,
            ..Self::default()
        }
    }

    pub fn verdict(&self) -> Verdict {
        let statuses = [self.main.status, self.selector.status, self.cleanup.status];
        if statuses.contains(&Status::ContractViolation) {
            Verdict::ContractViolation
        } else if statuses.iter().any(|status| *status != Status::Ok) {
            Verdict::Inconclusive
        } else {
            Verdict::AssumptionHolds
        }
    }

    pub fn detail(&self) -> String {
        format!(
            "main: {:?}: {}; selector: {:?}: {}; cleanup: {:?}: {}",
            self.main.status,
            self.main.detail,
            self.selector.status,
            self.selector.detail,
            self.cleanup.status,
            self.cleanup.detail,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum Error {
        Environment,
        Contract,
    }
    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }
    fn capture(result: Result<(), Error>) -> Outcome {
        Outcome::capture(result, |error| matches!(error, Error::Environment))
    }

    #[test]
    fn failed_flush_and_unseen_tuple_retain_every_check_and_violation() {
        for failures in [
            [Error::Environment, Error::Contract, Error::Environment],
            [Error::Contract, Error::Environment, Error::Environment],
        ] {
            let mut checked = Vec::new();
            let main = Outcome::checks(failures.into_iter().enumerate().map(|(index, error)| {
                checked.push(index);
                capture(Err(error))
            }));
            assert_eq!(checked, [0, 1, 2]);
            assert_eq!(main.status, Status::ContractViolation);
            assert_eq!(main.detail.matches("Environment").count(), 4);
            assert!(main.detail.contains("ContractViolation: Contract"));
            let outcomes = Outcomes {
                main,
                selector: capture(Ok(())),
                cleanup: capture(Ok(())),
            };
            assert_eq!(outcomes.verdict(), Verdict::ContractViolation);
        }
    }

    #[test]
    fn selector_panic_preserves_main_runs_cleanup_and_serializes_detail()
    -> Result<(), serde_json::Error> {
        for main in [Ok(()), Err(Error::Environment), Err(Error::Contract)] {
            let mut calls = Vec::new();
            let outcomes = Outcomes::run(
                || Ok::<_, Error>(&mut calls),
                |calls| {
                    Ok(Outcomes::measure(
                        calls,
                        |calls| {
                            calls.push("main");
                            capture(main)
                        },
                        |calls| {
                            calls.push("selector");
                            std::panic::panic_any(String::from("selector failed"));
                        },
                    ))
                },
                |calls| {
                    calls.push("cleanup");
                    Ok(())
                },
                |error| matches!(error, Error::Environment),
            );
            assert_eq!(calls, ["main", "selector", "cleanup"]);
            assert_eq!(outcomes.main.status, capture(main).status);
            assert_eq!(outcomes.cleanup.status, Status::Ok);
            assert_eq!(outcomes.verdict(), Verdict::ContractViolation);
            let saved = serde_json::to_value(&outcomes)?;
            assert_eq!(saved["selector"]["status"], "contract_violation");
            assert_eq!(saved["selector"]["detail"], "panic: selector failed");
        }
        Ok(())
    }

    #[test]
    fn setup_measurement_and_cleanup_failures_produce_outcomes() -> Result<(), serde_json::Error> {
        for stage in ["setup", "measurement", "main", "cleanup"] {
            for panics in [false, true] {
                let mut calls = Vec::new();
                let fail = || -> Result<(), Error> {
                    if panics {
                        std::panic::panic_any("fixture failed");
                    }
                    Err(Error::Environment)
                };
                let outcomes = Outcomes::run(
                    || {
                        if stage == "setup" {
                            fail()?;
                        }
                        Ok(&mut calls)
                    },
                    |calls| {
                        if stage == "measurement" {
                            fail()?;
                        }
                        Ok(Outcomes::measure(
                            calls,
                            |calls| {
                                calls.push("main");
                                capture(if stage == "main" { fail() } else { Ok(()) })
                            },
                            |calls| {
                                calls.push("selector");
                                capture(Ok(()))
                            },
                        ))
                    },
                    |calls| {
                        calls.push("cleanup");
                        if stage == "cleanup" { fail() } else { Ok(()) }
                    },
                    |error| matches!(error, Error::Environment),
                );
                assert_eq!(calls.contains(&"cleanup"), stage != "setup");
                assert_eq!(
                    calls.contains(&"selector"),
                    matches!(stage, "main" | "cleanup")
                );
                assert_eq!(
                    outcomes.verdict(),
                    if panics {
                        Verdict::ContractViolation
                    } else {
                        Verdict::Inconclusive
                    }
                );
                let failed = if stage == "cleanup" {
                    &outcomes.cleanup
                } else {
                    &outcomes.main
                };
                assert!(failed.detail.contains(if panics {
                    "fixture failed"
                } else {
                    "Environment"
                }));
                let saved = serde_json::to_value(&outcomes)?;
                for name in ["main", "selector", "cleanup"] {
                    assert!(
                        saved[name]["detail"]
                            .as_str()
                            .is_some_and(|detail| !detail.is_empty())
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn main_and_selector_are_both_recorded_before_aggregation() -> Result<(), serde_json::Error> {
        for (main, selector, verdict) in [
            (
                Err(Error::Contract),
                Err(Error::Environment),
                Verdict::ContractViolation,
            ),
            (Ok(()), Err(Error::Environment), Verdict::Inconclusive),
            (Ok(()), Ok(()), Verdict::AssumptionHolds),
            (
                Err(Error::Environment),
                Err(Error::Environment),
                Verdict::Inconclusive,
            ),
            (Ok(()), Err(Error::Contract), Verdict::ContractViolation),
            (
                Err(Error::Environment),
                Err(Error::Contract),
                Verdict::ContractViolation,
            ),
        ] {
            let mut calls = Vec::new();
            let mut outcomes = Outcomes::measure(
                &mut calls,
                |calls| {
                    calls.push("main");
                    capture(main)
                },
                |calls| {
                    calls.push("selector");
                    capture(selector)
                },
            );
            calls.push("cleanup");
            outcomes.cleanup = capture(Ok(()));
            assert_eq!(calls, ["main", "selector", "cleanup"]);
            assert_eq!(outcomes.verdict(), verdict);
            let detail = outcomes.detail();
            assert!(detail.contains(&format!("main: {:?}", outcomes.main.status)));
            assert!(detail.contains(&format!("selector: {:?}", outcomes.selector.status)));
            let saved = serde_json::to_value(&outcomes)?;
            assert_eq!(
                saved["main"]["detail"],
                main.map_or_else(|e| e.to_string(), |()| "completed".into())
            );
            assert_eq!(
                saved["selector"]["detail"],
                selector.map_or_else(|e| e.to_string(), |()| "completed".into())
            );
        }
        Ok(())
    }

    #[test]
    fn selector_not_run_is_explicit_and_cannot_hide_a_violation() {
        for (main, verdict) in [
            (Ok(()), Verdict::Inconclusive),
            (Err(Error::Contract), Verdict::ContractViolation),
        ] {
            let mut outcomes = Outcomes::measure(
                &mut (),
                |()| capture(main),
                |()| Outcome::not_run("fixture unavailable"),
            );
            outcomes.cleanup = capture(Ok(()));
            assert_eq!(outcomes.verdict(), verdict);
            assert_eq!(outcomes.selector.status, Status::NotRun);
            assert_eq!(outcomes.selector.detail, "fixture unavailable");
        }
        let outcomes = Outcomes::default();
        assert_eq!(outcomes.main.status, Status::NotRun);
        assert_ne!(outcomes.main.detail, "");
        assert_eq!(outcomes.verdict(), Verdict::Inconclusive);
    }

    #[test]
    fn cleanup_failure_preserves_established_violation_and_both_measurements() -> Result<(), Error>
    {
        for cleanup in [Err(Error::Environment), Err(Error::Contract)] {
            let mut calls = Vec::new();
            let (measured, cleaned) = super::super::contract_check::with_cleanup(
                &mut calls,
                |calls| -> Result<Outcomes, Error> {
                    Ok(Outcomes::measure(
                        calls,
                        |calls| {
                            calls.push("main");
                            capture(Err(Error::Contract))
                        },
                        |calls| {
                            calls.push("selector");
                            capture(Ok(()))
                        },
                    ))
                },
                |calls| {
                    calls.push("cleanup");
                    cleanup
                },
            );
            let mut outcomes = measured?;
            outcomes.cleanup = capture(cleaned);
            assert_eq!(calls, ["main", "selector", "cleanup"]);
            assert_eq!(outcomes.verdict(), Verdict::ContractViolation);
            assert_eq!(outcomes.main.status, Status::ContractViolation);
            assert_eq!(outcomes.selector.status, Status::Ok);
            assert_ne!(outcomes.cleanup.status, Status::Ok);
        }
        Ok(())
    }
}
