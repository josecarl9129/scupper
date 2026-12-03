//! Live case summaries, including results published by a launchd worker.
use super::{CaseResult, redact};
use std::collections::BTreeSet;

pub(super) fn child_failure(record: &serde_json::Value) -> String {
    let reason = record["main_error"].as_str().unwrap_or("none");
    format!(
        "child qualification failed main_error={}",
        redact(reason)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    )
}

pub(super) fn line(result: &CaseResult) -> String {
    if result.case.starts_with("Q-CHILD-") || result.case.starts_with("Q-UAPI-") {
        let status = match result.verdict {
            super::Verdict::AssumptionHolds => "pass",
            super::Verdict::ContractViolation => "fail",
            _ => "env_error",
        };
        return format!(
            "{} {status} {}",
            result.case,
            redact(&result.detail)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    let detail = redact(&result.detail)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let short = detail.chars().take(240).collect::<String>();
    format!("{}: {:?}: {short}", result.case, result.verdict)
}

pub(super) struct Progress {
    pending: BTreeSet<String>,
}
impl Progress {
    pub(super) fn new(cases: impl IntoIterator<Item = String>) -> Self {
        Self {
            pending: cases.into_iter().collect(),
        }
    }

    /// The publisher atomically renames each completed case file. Missing files
    /// remain pending; consume every available result once, in any finish order.
    pub(super) fn poll<E>(
        &mut self,
        mut read: impl FnMut(&str) -> Result<Option<CaseResult>, E>,
    ) -> Result<Vec<String>, E> {
        let mut ready = Vec::new();
        for id in &self.pending {
            if let Some(result) = read(id)? {
                ready.push((id.clone(), line(&result)));
            }
        }
        for (id, _) in &ready {
            self.pending.remove(id);
        }
        Ok(ready.into_iter().map(|(_, line)| line).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qual::Verdict;

    fn result(id: &str, detail: &str) -> CaseResult {
        CaseResult {
            case: id.into(),
            binary_sha256: String::new(),
            verdict: Verdict::ContractViolation,
            iterations: 0,
            elapsed_ms: None,
            detail: detail.into(),
            evidence: vec![],
        }
    }

    #[test]
    fn summary_is_one_line_redacted_and_bounded() {
        let summary = line(&result(
            "Q-DESC-BOUNDS",
            &format!(
                "Count failed\nprivate_key=fixture-secret\n{}",
                "é".repeat(300)
            ),
        ));
        assert!(summary.starts_with("Q-DESC-BOUNDS: ContractViolation: Count failed "));
        assert!(!summary.contains("fixture-secret"));
        assert!(!summary.contains('\n'));
        assert_eq!(summary.split(": ").last().unwrap().chars().count(), 240);
    }

    #[test]
    fn child_summary_has_compact_status_and_redacts_values() {
        let mut row = result("Q-CHILD-G", "attempts=1000\nprivate_key=fixture-secret");
        row.verdict = super::super::Verdict::AssumptionHolds;
        let summary = line(&row);
        assert!(summary.starts_with("Q-CHILD-G pass attempts=1000 "));
        assert!(!summary.contains("fixture-secret") && !summary.contains('\n'));
    }

    #[test]
    fn child_errors_include_redacted_prerequisite_and_worker_reasons() {
        let reason = "pfctl proc_fds: permission denied\nprivate_key=fixture-secret";
        let mut row = result(
            "Q-CHILD-F",
            &super::super::child_check::prerequisite_detail(reason),
        );
        row.verdict = Verdict::Inconclusive;
        let summary = line(&row);
        assert!(summary.starts_with(
            "Q-CHILD-F env_error prerequisite=unavailable reason=pfctl proc_fds: permission denied"
        ));
        let failure = child_failure(&serde_json::json!({"failed":true,"main_error":reason}));
        assert!(failure.starts_with(
            "child qualification failed main_error=pfctl proc_fds: permission denied"
        ));
        for text in [summary, failure] {
            assert!(!text.contains("fixture-secret") && !text.contains('\n'));
        }
    }

    #[test]
    fn finished_cases_are_reported_before_the_worker_finishes_and_only_once() {
        let mut progress = Progress::new(["Q-DESC-CLASSES".into(), "Q-DESC-BOUNDS".into()]);
        for (polls, expected) in [0, 1, 0, 1, 0].into_iter().enumerate() {
            let lines = progress
                .poll::<()>(|id| {
                    Ok((polls >= if id == "Q-DESC-CLASSES" { 1 } else { 3 })
                        .then(|| result(id, "fixture detail")))
                })
                .unwrap();
            assert_eq!(lines.len(), expected);
        }
    }
}
