//! Disposable-runner qualification, compiled only with `qualification`.
//!
//! Environment checks are an accident guard, not a security property. The
//! bootstrap commands preflight/arm cannot require the acknowledgement they
//! create; run/capture require a fresh acknowledgement from a separate launchd
//! job. Restore remains available after expiry. Capability probes mutate only
//! journaled fixture resources; they never qualify a production adapter.

#[cfg(any(target_os = "macos", test))]
mod base_check;
#[cfg(any(target_os = "macos", test))]
mod child_artifact_oracle;
#[cfg(any(target_os = "macos", test))]
mod child_check;
#[cfg(any(target_os = "macos", test))]
mod child_stage;
#[cfg(any(target_os = "macos", test))]
mod desc_controls;
#[cfg(any(target_os = "macos", test))]
mod desc_hidden;
#[cfg(any(target_os = "macos", test))]
mod desc_inventory;
#[cfg(any(target_os = "macos", test))]
mod descendant_measure;
#[cfg(any(target_os = "macos", test))]
mod evidence_path;
#[cfg(any(target_os = "macos", test))]
mod flush_check;
#[cfg(any(target_os = "macos", test))]
mod guard;
#[cfg(any(target_os = "macos", test))]
mod jobs;
#[cfg(any(target_os = "macos", test))]
mod journal;
mod model;
#[cfg(any(target_os = "macos", test))]
mod pf_check;
#[cfg(any(target_os = "macos", test))]
mod probe;
#[cfg(any(target_os = "macos", test))]
mod progress;
#[cfg(any(target_os = "macos", test))]
mod recovery;
#[cfg(any(target_os = "macos", test))]
#[path = "resources/undo.rs"]
mod resources;
#[cfg(any(target_os = "macos", test))]
mod restore_check;
#[cfg(any(target_os = "macos", test))]
mod ruleset_abi;
#[cfg(any(target_os = "macos", test))]
mod ruleset_kdk;
#[cfg(any(target_os = "macos", test))]
mod store_check;
pub use model::{Case, CaseResult, Evidence, Manifest, Verdict, redact};

#[cfg(any(target_os = "macos", test))]
mod command;
#[cfg(any(target_os = "macos", test))]
mod contract_check;
#[cfg(any(target_os = "macos", test))]
mod detach;
#[cfg(target_os = "macos")]
mod native;
#[cfg(any(target_os = "macos", test))]
mod state_measure;

/// Dispatch the qualification CLI, returning an exit code.
#[must_use]
pub fn main_entry() -> u8 {
    #[cfg(target_os = "macos")]
    {
        match native::dispatch(&std::env::args().skip(1).collect::<Vec<_>>()) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!(
                    "qualification refused/failed: {}",
                    redact(&error.to_string())
                );
                1
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!(
            "qualification refused: native qualification requires macOS on a disposable GitHub-hosted runner"
        );
        1
    }
}

// Exercise the exact qualification census implementation with portable fake ioctls.
#[cfg(test)]
#[path = "../../../scupper-darwin/src/pf_rulesets.rs"]
mod ruleset_census;
