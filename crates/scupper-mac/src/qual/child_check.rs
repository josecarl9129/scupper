//! Independent lifetime observations with a mandatory reap before release.
use super::redact;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    F,
    E,
    Terminate,
    D,
}
impl Step {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::F => "F",
            Self::E => "E",
            Self::Terminate | Self::D => "D",
        }
    }
}

pub(super) fn prerequisite_detail(reason: &str) -> String {
    format!("prerequisite=unavailable reason={}", redact(reason))
}

// Recording failures must not skip termination either. The owner remains
// responsible for cleanup when termination cannot be confirmed here.
pub(super) fn finish<S>(
    state: &mut S,
    mut measure: impl FnMut(&mut S, Step) -> Result<()>,
    mut record_error: impl FnMut(&mut S, &str, &str) -> Result<()>,
) -> Result<()> {
    let mut errors = Vec::new();
    for step in [Step::F, Step::E, Step::Terminate, Step::D] {
        if let Err(error) = measure(state, step) {
            let reason = redact(&format!("Q-CHILD-{} {step:?}: {error}", step.id()));
            if let Err(error) = record_error(state, step.id(), &reason) {
                errors.push(redact(&format!("record Q-CHILD-{}: {error}", step.id())));
            }
            errors.push(reason);
            if step == Step::Terminate {
                break;
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; ").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct State {
        steps: Vec<Step>,
        rows: Vec<(String, String)>,
    }

    #[test]
    fn observation_errors_preserve_later_cases_and_reap_before_release() {
        for failures in [vec![Step::F], vec![Step::E], vec![Step::F, Step::E]] {
            let mut state = State::default();
            let outcome = finish(
                &mut state,
                |state, step| {
                    state.steps.push(step);
                    if failures.contains(&step) {
                        Err("measurement unavailable".into())
                    } else {
                        Ok(())
                    }
                },
                |state, id, reason| {
                    state.rows.push((id.into(), reason.into()));
                    Ok(())
                },
            );
            assert_eq!(state.steps, [Step::F, Step::E, Step::Terminate, Step::D]);
            assert_eq!(state.rows.len(), failures.len());
            for ((id, reason), step) in state.rows.iter().zip(&failures) {
                assert_eq!(id, step.id());
                assert!(reason.contains("measurement unavailable"));
            }
            let error = outcome.unwrap_err().to_string();
            assert!(error.contains("measurement unavailable"));
        }
    }

    #[test]
    fn record_error_still_allows_cleanup_and_failed_reap_prevents_release() {
        for failed_reap in [false, true] {
            let mut state = State::default();
            let outcome = finish(
                &mut state,
                |state, step| {
                    state.steps.push(step);
                    if step == Step::F || (failed_reap && step == Step::Terminate) {
                        Err("unavailable".into())
                    } else {
                        Ok(())
                    }
                },
                |_, _, _| Err("write failed".into()),
            );
            assert_eq!(state.steps.contains(&Step::D), !failed_reap);
            assert!(state.steps.contains(&Step::Terminate));
            assert!(outcome.unwrap_err().to_string().contains("write failed"));
        }
    }
}
