#!/usr/bin/env python3
"""Linux PF reference mutants: require an assertion failure, restore exact bytes and retest.

All builds enable qualification. Native wiring is cross-linted separately; these
mutants exercise the actual portable protocols called by the Darwin boundary.
"""
from pathlib import Path
import hashlib
import json
import os
import subprocess

ROOT = Path(__file__).resolve().parents[3]
TOKEN = ROOT / 'crates/scupper-mac/src/decode/pftoken.rs'
TEXT = ROOT / 'crates/scupper-mac/src/decode/pftext.rs'
ENGINE = ROOT / 'crates/scupper-mac/src/engine/reference.rs'
RULES = ROOT / 'crates/scupper-darwin/src/rules.rs'
CORE = ROOT / 'crates/scupper-core/src/mac/parse.rs'
NATIVE = ROOT / 'crates/scupper-mac/src/native/mod.rs'
NATIVE_PF = ROOT / 'crates/scupper-mac/src/native/pf.rs'
RESOURCES = ROOT / 'crates/scupper-mac/src/qual/resources.rs'
RESTORE = ROOT / 'crates/scupper-mac/src/qual/restore_check.rs'
JOURNAL = ROOT / 'crates/scupper-mac/src/qual/journal.rs'
CHECK = ROOT / 'crates/scupper-mac/src/qual/pf_check.rs'
CAMPAIGN = ROOT / 'crates/scupper-mac/src/qual/pf.rs'
LAUNCH = ROOT / 'crates/scupper-mac/src/qual/tool.rs'
CAPTURE = ROOT / 'crates/scupper-mac/src/decode/pfcapture.rs'
MODEL = ROOT / 'crates/scupper-mac/src/qual/model.rs'
WORKFLOW = ROOT / '.github/workflows/ci.yml'
OUT = ROOT / 'target/r6-mutants'
ENV = dict(os.environ, CARGO_BUILD_JOBS='2', RUST_TEST_THREADS='2',
           CARGO_TARGET_DIR=str(ROOT / 'target'))
MUTANTS = [
    ('references-empty-raw-stderr', TEXT,
     'pub fn references_empty(build: &Build, stdout: &[u8], stderr: &[u8]) -> bool {\n    let stderr = self::stderr(build, stderr);',
     'pub fn references_empty(_build: &Build, stdout: &[u8], stderr: &[u8]) -> bool {\n    let stderr = stderr;',
     'scupper-mac', 'references_require_exactly_one_stream_and_disable_requires_exact_streams'),
    ('references-empty-both-streams', TEXT,
     '(stdout.is_empty() && empty_row(stderr)) || (stderr.is_empty() && empty_row(stdout))',
     'empty_row(stderr) || empty_row(stdout)',
     'scupper-mac', 'references_require_exactly_one_stream_and_disable_requires_exact_streams'),
    ('disable-ignores-stdout', TEXT,
     '&& stdout.is_empty()\n        && self::stderr(build, stderr) == b"pf disabled\\n"',
     '&& self::stderr(build, stderr) == b"pf disabled\\n"',
     'scupper-mac', 'references_require_exactly_one_stream_and_disable_requires_exact_streams'),
    ('disable-ignores-stderr', TEXT,
     '&& self::stderr(build, stderr) == b"pf disabled\\n"', '&& true',
     'scupper-mac', 'references_require_exactly_one_stream_and_disable_requires_exact_streams'),
    ('pf-status-lenient-scan', RESTORE,
     '    match crate::decode::pftext::info(',
     '    return info.stdout.lines().find_map(|line| match line.split_whitespace().collect::<Vec<_>>().as_slice() { ["Status:", "Enabled", ..] => Some(true), ["Status:", "Disabled", ..] => Some(false), _ => None });\n    match crate::decode::pftext::info(',
     'scupper-mac', 'restore_decision_requires_build_and_disables_enabled_pf'),
    ('pf-build-ignores-completeness', TEXT,
     'observations.get("osversion").filter(|e| e.complete())?',
     'observations.get("osversion")?',
     'scupper-mac', 'pf_build_requires_complete_nonempty_osversion'),
    ('live-tokens-ignores-stderr', JOURNAL,
     'if !crate::decode::pftext::stderr(build, evidence.stderr.as_bytes()).is_empty() {',
     'if false && !crate::decode::pftext::stderr(build, evidence.stderr.as_bytes()).is_empty() {',
     'scupper-mac', 'live_tokens_requires_qualified_complete_stderr'),
    ('native-pf-info-empty-build', NATIVE,
     'let attempt = self.pf_attempt(&[crate::engine::PFCTL, "-s", "info"], deadline);',
     'let attempt = self.pf_tool(&[crate::engine::PFCTL, "-s", "info"], deadline).map(|result| (String::new(), result));',
     'scupper-mac', 'every_native_parser_uses_system_build_attempt'),
    ('native-shared-attempt-empty-build', NATIVE_PF,
     'let build = crate::decode::pftext::Build::system()?;',
     'let build = String::new();',
     'scupper-mac', 'every_native_parser_uses_system_build_attempt'),
    ('restore-missing-build', RESOURCES,
     ', ("osversion".into(), osversion)', '',
     'scupper-mac', 'restore_decision_requires_build_and_disables_enabled_pf'),
    ('restore-skips-disable-action', RESOURCES,
     'Ok(true) => {\n            if let Err(error) = action(out, "/sbin/pfctl", &["-d"], deadline, actions, failures) {',
     'Ok(true) => {\n            if let Err(error) = Ok::<(), Box<dyn std::error::Error>>(()) {',
     'scupper-mac', 'restore_decision_requires_build_and_disables_enabled_pf'),
    ('restore-skips-disable', RESTORE,
     'pf_status(observations).ok_or("restore pf status unknown (including OS build evidence)")',
     'pf_status(observations).map(|_| false).ok_or("restore pf status unknown (including OS build evidence)")',
     'scupper-mac', 'restore_decision_requires_build_and_disables_enabled_pf'),
    ('capture-selects-argv0', CAPTURE,
     'matches!(args.get(1),', 'matches!(args.first(),',
     'scupper-mac', 'capture_selects_argument_and_preserves_command_once'),
    ('capture-duplicates-pfctl', CAPTURE,
     'args.iter().map(|arg| (*arg).to_owned()).collect()',
     'std::iter::once(crate::engine::PFCTL).chain(args.iter().copied()).map(str::to_owned).collect()',
     'scupper-mac', 'capture_selects_argument_and_preserves_command_once'),
    ('capture-failure-loses-reason', CAPTURE,
     '*io_failed = true;', '*io_failed = true; return;',
     'scupper-mac', 'capture_failure_after_successful_acquire_retains_unknown_and_reason'),

    ('altq-strip-anywhere', TEXT,
     'bytes.strip_prefix(ALTQ_PREAMBLE).unwrap_or(bytes)',
     'bytes.windows(ALTQ_PREAMBLE.len()).position(|w| w == ALTQ_PREAMBLE).map_or(bytes, |offset| &bytes[offset + ALTQ_PREAMBLE.len()..])',
     'scupper-mac', 'altq_prefix_is_exact_once_build_qualified_for_every_row'),
    ('altq-strip-repeatedly', TEXT,
     'bytes.strip_prefix(ALTQ_PREAMBLE).unwrap_or(bytes)',
     '{ let mut tail = bytes; while let Some(rest) = tail.strip_prefix(ALTQ_PREAMBLE) { tail = rest; } tail }',
     'scupper-mac', 'altq_prefix_is_exact_once_build_qualified_for_every_row'),
    ('altq-accept-any-remainder', TEXT,
     'if rc != 0 || !self::stderr(build, stderr).is_empty() {',
     'if rc != 0 || (!stderr.starts_with(ALTQ_PREAMBLE) && !self::stderr(build, stderr).is_empty()) {',
     'scupper-mac', 'altq_prefix_is_exact_once_build_qualified_for_every_row'),
    ('altq-strip-unsupported-build', TEXT,
     '    if supported(build) {\n        bytes.strip_prefix',
     '    if true {\n        bytes.strip_prefix',
     'scupper-mac', 'altq_prefix_is_exact_once_build_qualified_for_every_row'),
    ('native-mapping-drops-stdout-truncation', TEXT,
     'stdout_truncated: stdout.truncated,', 'stdout_truncated: false,',
     'scupper-mac', 'native_output_mapping_preserves_each_stream_truncation_flag'),
    ('native-mapping-drops-stderr-truncation', TEXT,
     'stderr_truncated: stderr.truncated,', 'stderr_truncated: false,',
     'scupper-mac', 'native_output_mapping_preserves_each_stream_truncation_flag'),
    ('accept-full', TOKEN, 'returned <= capacity - stride', 'returned <= capacity',
     'scupper-mac', 'full_copy_and_subrecord_buffers_never_prove_absence'),
    ('use-allocation-capacity', TOKEN, 'let mut bytes = allocate(capacity);',
     'let mut bytes = allocate(capacity); bytes.resize(bytes.capacity(), 0);',
     'scupper-mac', 'allocation_capacity_is_never_the_ioctl_length'),
    ('zero-is-empty', TOKEN,
     '    if stride == 0 || returned > capacity || !returned.is_multiple_of(stride) {',
     '    if returned == 0 { return Classification::Complete; }\n'
     '    if stride == 0 || returned > capacity || !returned.is_multiple_of(stride) {',
     'scupper-mac', 'full_copy_and_subrecord_buffers_never_prove_absence'),
    ('unaligned-less-than-capacity', TOKEN, 'returned <= capacity - stride', 'returned < capacity',
     'scupper-mac', 'classify_matches_xnu_copy_loop'),
    ('stride-88', TOKEN, 'pub const STRIDE: usize = 84;', 'pub const STRIDE: usize = 88;',
     'scupper-mac', 'literal_two_record_fixture_pins_byte_84_boundary'),
    ('read-size-after-error', RULES, 'if success { Some(read()) } else { None }',
     'let size = read(); if success { Some(size) } else { None }',
     'scupper-darwin', 'failed_ioctl_never_reads_size'),
    ('ungated-eexist', TEXT,
     'if gates.eexist_establishes_anonymous == Assumption::Established =>', 'if true =>',
     'scupper-mac', 'every_build_row_and_eexist_gate'),
    ('no-fingerprint-match', ENGINE, 'if !qualification.fingerprints\n                || !e',
     'if !qualification.fingerprints\n                || false && !e',
     'scupper-mac', 'numeric_release_requires_qualified_matching_fingerprint'),
    ('unqualified-release', ENGINE, 'if !qualification.fingerprints\n                || !e', 'if !e',
     'scupper-mac', 'numeric_release_requires_qualified_matching_fingerprint'),
    ('unknown-x-is-acknowledged', TEXT,
     '        Err(SysError::Unknown)\n    }\n}\n/// Parse all pf-info',
     '        Ok(Release::Requested)\n    }\n}\n/// Parse all pf-info',
     'scupper-mac', 'unknown_text_status_streams_and_builds_grant_nothing'),
    ('acquire-unknown-notstarted', TEXT,
     '        Ok(token) => ToolOutcome::Ok((token, result.pid)),\n'
     '        Err(_) => ToolOutcome::Unknown {\n'
     '            reaped: result.reap.settled(),\n        },',
     '        Ok(token) => ToolOutcome::Ok((token, result.pid)),\n'
     '        Err(_) => ToolOutcome::NotStarted(SysError::Unknown),',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-ignores-truncation', TEXT, '        || result.stdout_truncated\n        || result.stderr_truncated\n', '',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-ignores-timeout', TEXT, 'result.timed_out\n        || result.io_failed', 'result.io_failed',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('qualification-drops-layout-fingerprints', TOKEN,
     'fingerprints: self.pf_token_layout == Assumption::Established\n                && self.fingerprints',
     'fingerprints: self.fingerprints',
     'scupper-mac', 'mixed_assumptions_require_layout_and_each_individual_gate'),
    ('qualification-drops-layout-disable', TOKEN,
     'disable_voids_references: self.pf_token_layout == Assumption::Established\n                && self.disable_voids_references',
     'disable_voids_references: self.disable_voids_references',
     'scupper-mac', 'mixed_assumptions_require_layout_and_each_individual_gate'),
    ('pf-starters-direct-size', RULES,
     'successful_size(success, read).ok_or(StarterSizeError::Ioctl)?', 'read()',
     'scupper-darwin', 'starter_decision_requires_success_and_valid_size'),
    ('duplicate-token-values', TOKEN, '!seen.insert(token)', '!seen.insert(token) && false',
     'scupper-mac', 'malformed_copy_replies_and_duplicates_never_complete'),
    ('copy-noent-empty', TOKEN,
     '        let Ok(returned) = read(&mut bytes) else {\n            continue;\n        };',
     '        let returned = match read(&mut bytes) { Ok(n) => n, '
     'Err(ReadError::Noent) => return Ok(vec![]), Err(_) => continue };',
     'scupper-mac', 'retry_errors_ignore_size_and_buffers_have_exact_initialized_length'),

    ('release-unknown-notstarted', TEXT,
     '        Ok(released) => ToolOutcome::Ok(released),\n'
     '        Err(_) => ToolOutcome::Unknown {\n'
     '            reaped: result.reap.settled(),\n        },',
     '        Ok(released) => ToolOutcome::Ok(released),\n'
     '        Err(_) => ToolOutcome::NotStarted(SysError::Unknown),',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-nochild-is-zero', TEXT, '        _ => Err(SysError::Unknown),\n    }\n}',
     '        Reap::NoChild => Ok(0),\n        _ => Err(SysError::Unknown),\n    }\n}',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-pending-is-zero', TEXT, '        _ => Err(SysError::Unknown),\n    }\n}',
     '        Reap::Pending => Ok(0),\n        _ => Err(SysError::Unknown),\n    }\n}',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-ignores-io-failure', TEXT, '        || result.io_failed\n', '',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-ignores-unsent-stdin', TEXT, '        || result.stdin_unsent != 0\n', '',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('status-ignores-stderr-truncation', TEXT, '        || result.stderr_truncated\n', '',
     'scupper-mac', 'portable_outcomes_require_complete_post_spawn_evidence'),
    ('debug-only-accepts-enabled', CORE, '!enabled && valid_debug_level(level)', 'valid_debug_level(level)',
     'scupper-core', 'source_derived_disabled_info_accepts_only_documented_debug_suffix'),
    ('debug-only-accepts-any-level', CORE, '!enabled && valid_debug_level(level)', '!enabled',
     'scupper-core', 'source_derived_disabled_info_accepts_only_documented_debug_suffix'),
    ('info-ignores-completeness', TEXT, 'info(build, status(&e)?, e.stdout, e.stderr)', 'info(build, 0, e.stdout, e.stderr)',
     'scupper-mac', 'info_outcome_requires_complete_evidence'),
    ('enumerate-ignores-spare', TOKEN,
     '        spare,\n        |classification, capacity, bytes|', '        16,\n        |classification, capacity, bytes|',
     'scupper-mac', 'small_spare_retries_full_copies_then_completes_without_losing_oldest'),
    ('retry-alone-claims-growth', TOKEN,
     '.is_some_and(|capacity| need > capacity)',
     '.is_some()',
     'scupper-mac', 'small_spare_retries_full_copies_then_completes_without_losing_oldest'),
    ('discard-release-reread', ENGINE,
     '            lines = match self.platform.references(d) {',
     '            let _discarded = match self.platform.references(d) {',
     'scupper-mac', 'each_numeric_release_requires_a_read_after_the_previous_release'),
    ('drop-release-reread', ENGINE,
     '            lines = match self.platform.references(d) {\n                Enumeration::Complete(lines) => lines,\n                Enumeration::Incomplete(error) => {\n                    self.platform.report_safety(\n                        crate::platform::SafetyEvent::ReferenceReleaseUnknown {\n                            token,\n                            reason: "post-release references incomplete",\n                        },\n                    );\n                    return Err(error);\n                }\n            };', '',
     'scupper-mac', 'each_numeric_release_requires_a_read_after_the_previous_release'),
    ('release-without-post-read', ENGINE,
     '            lines = match self.platform.references(d) {\n                Enumeration::Complete(lines) => lines,\n                Enumeration::Incomplete(error) => {\n                    self.platform.report_safety(\n                        crate::platform::SafetyEvent::ReferenceReleaseUnknown {\n                            token,\n                            reason: "post-release references incomplete",\n                        },\n                    );\n                    return Err(error);\n                }\n            };', '            lines.clear();',
     'scupper-mac', 'release_requires_fresh_complete_post_read_and_never_retries_reissued_number'),
    ('release-ignores-present-fingerprint', ENGINE,
     'if acknowledged && !lines.iter().any(ours) {', 'if acknowledged {',
     'scupper-mac', 'release_requires_fresh_complete_post_read_and_never_retries_reissued_number'),
    ('release-accepts-zero-remaining', TEXT,
     "!n.is_empty() && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())",
     "!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())",
     'scupper-mac', 'release_real_text_is_only_a_request_acknowledgement'),
    ('release-accepts-pf-not-enabled', TEXT,
     'let stderr = self::stderr(build, stderr);\n    let count =',
     'let stderr = self::stderr(build, stderr);\n    if rc == 1 && stderr == b"pfctl: pf not enabled\\n" { return Ok(Release::Requested); }\n    let count =',
     'scupper-mac', 'release_real_text_is_only_a_request_acknowledgement'),
    ('release-reuses-pre-call-read', ENGINE,
     'Enumeration::Complete(lines) => lines,\n                Enumeration::Incomplete(error) => {',
     'Enumeration::Complete(_) => before.clone(),\n                Enumeration::Incomplete(error) => {',
     'scupper-mac', 'release_requires_fresh_complete_post_read_and_never_retries_reissued_number'),



    ('sole-without-post-read', ENGINE,
     '            lines = match self.platform.references(d) {\n                Enumeration::Complete(lines) => lines,\n                Enumeration::Incomplete(error) => {\n                    self.platform.report_safety(\n                        crate::platform::SafetyEvent::ReferenceReleaseUnknown {\n                            token,\n                            reason: "post-release references incomplete",\n                        },\n                    );\n                    return Err(error);\n                }\n            };',
     '            lines.clear();',
     'scupper-mac', 'sole_ack_uses_fingerprints_and_later_enabled_status_is_diagnostic'),
    ('sole-nonempty-stdout', TEXT,
     '        && stdout.is_empty()\n        && stderr == [ALTQ_PREAMBLE, b"pf disabled\\n"].concat()',
     '        && stderr == [ALTQ_PREAMBLE, b"pf disabled\\n"].concat()',
     'scupper-mac', 'sole_release_raw_per_build_rows_fail_closed'),
    ('sole-from-disable-argv', NATIVE,
     'self.pf_attempt(&[crate::engine::PFCTL, "-X", &token.to_string()], deadline)',
     'self.pf_attempt(&[crate::engine::PFCTL, "-d"], deadline)',
     'scupper-mac', 'release_invocation_is_exact_x_without_disable_fallback'),
    ('sole-unqualified-build', TEXT,
     '    if supported(build)\n        && token != 0\n        && rc == 0\n        && stdout.is_empty()\n        && stderr ==',
     '    if token != 0\n        && rc == 0\n        && stdout.is_empty()\n        && stderr ==',
     'scupper-mac', 'sole_release_raw_per_build_rows_fail_closed'),
    ('injection-exact-fit-complete', TOKEN,
     'returned <= capacity - stride',
     'returned <= capacity',
     'scupper-mac', 'scripted_same_table_injection_covers_every_spare_boundary'),
    ('injection-checker-exact-fit-complete', CHECK,
     'let expected = if k < spare {', 'let expected = if k <= spare {',
     'scupper-mac', 'scripted_same_table_injection_covers_every_spare_boundary'),
    ('injection-hook-noop', TOKEN,
     '        if let Some(inject) = inject.take() {\n            inject()?;\n        }',
     '        if let Some(_inject) = inject.take() {}',
     'scupper-mac', 'scripted_same_table_injection_covers_every_spare_boundary'),
    ('injection-drops-oldest-check', CHECK,
     '        require(\n            !records.contains(&held[0]),\n            "first copy must omit oldest held fingerprint",\n        )?;',
     '        let _ = records;',
     'scupper-mac', 'injection_checks_require_actual_oldest_omission'),
    ('injection-release-too-early', CHECK,
     '    let result = enumerate()?;\n    release()?;',
     '    release()?;\n    let result = enumerate()?;',
     'scupper-mac', 'injected_references_are_released_after_enumeration_returns'),
    ('deadline-expired-again', CHECK,
     'if left.as_secs() < 2 {',
     'if left.is_zero() {',
     'scupper-mac', 'deadline_never_hands_out_expired_seconds_and_timeout_keeps_detail'),
    ('release-ignores-acknowledgement', ENGINE,
     'if acknowledged && !lines.iter().any(ours) {',
     'if !lines.iter().any(ours) {',
     'scupper-mac', 'unrecognized_release_keeps_debt_until_independent_read'),
    ('drop-foreign-vanished-event', ENGINE,
     '                    self.platform.report_safety(\n                        crate::platform::SafetyEvent::ForeignReferenceVanished {\n                            reference: foreign.clone(),\n                        },\n                    );',
     '                    let _ = foreign;',
     'scupper-mac', 'release_requires_fresh_complete_post_read_and_never_retries_reissued_number'),
    ('pf-deadman-too-short', WORKFLOW,
     'then after=1800; fi',
     'then after=1500; fi',
     'scupper-mac', 'pf_deadman_exceeds_cases_restore_and_run_step'),
    ('enable-unreaped-timeout', TEXT,
     'if result.timed_out && result.reap.settled() {',
     'if result.timed_out {',
     'scupper-mac', 'enable_timeout_requires_settled_reap'),
    ('qualification-drops-timeout-evidence', CHECK,
     'if timed_out || actual == &Err(SysError::TimedOut) {',
     'if actual == &Err(SysError::TimedOut) {',
     'scupper-mac', 'unreaped_enable_timeout_retains_deadline_detail_in_qualification'),
    ('injection-window-fixed-eight', CHECK,
     '.min(8 + u64::try_from(k).unwrap_or(u64::MAX - 16).div_ceil(2))',
     '.min(8)',
     'scupper-mac', 'injection_windows_scale_cap_and_fit_q_refs'),
    ('injection-window-mislabels-timeout', CHECK,
     'Err(format!("{timeout_label}: references TimedOut"))',
     'Err("pf case deadline expired: references TimedOut".into())',
     'scupper-mac', 'injection_windows_scale_cap_and_fit_q_refs'),
    ('deadline-one-second-again', CHECK,
     'if left.as_secs() < 2 {',
     'if left.as_secs() == 0 {',
     'scupper-mac', 'deadline_never_hands_out_expired_seconds_and_timeout_keeps_detail'),
    ('diagnostic-inside-release-loop', ENGINE,
     '                released.push(token);',
     '                let d = self.deadline();\n                let _ = self.platform.pf_info(d);\n                released.push(token);',
     'scupper-mac', 'diagnostic_runs_after_all_releases_and_skips_an_open_pfctl_fence'),
    ('diagnostic-ignores-open-fence', ENGINE,
     '            if self.unreaped_pfctl() > 0 {\n                break;\n            }',
     '',
     'scupper-mac', 'diagnostic_runs_after_all_releases_and_skips_an_open_pfctl_fence'),
    ('sole-runner-accepts-other-release-row', CHECK,
     '        && stderr == [pftext::ALTQ_PREAMBLE, b"pf disabled\\n"].concat()',
     '',
     'scupper-mac', 'sole_runner_requires_exact_bytes_and_inventory_contradictions_are_contract_errors'),
    ('release-contradiction-inconclusive', CHECK,
     '            false,\n            "acknowledged release fingerprint/inventory contradiction",',
     '            true,\n            "acknowledged release fingerprint/inventory contradiction",',
     'scupper-mac', 'sole_runner_requires_exact_bytes_and_inventory_contradictions_are_contract_errors'),
    ('injection-scope-leaves-armed-hook', CHECK,
     '                disarm(self.state);',
     '                let _ = disarm;',
     'scupper-mac', 'unfired_injection_disarms_on_deadline_error_and_scope_exit'),
    ('first-copy-error-becomes-later-copy', TOKEN,
     'if !bytes.is_empty() && result.is_err() && first.replace(false) {',
     'if false && !bytes.is_empty() && result.is_err() && first.replace(false) {',
     'scupper-mac', 'first_copy_failure_never_reports_later_resized_copy_as_first'),
    ('first-copy-error-is-contract-violation', CHECK,
     'if events.contains(&EnumerationEvent::FirstCopyFailed) {',
     'if false && events.contains(&EnumerationEvent::FirstCopyFailed) {',
     'scupper-mac', 'first_copy_failure_never_reports_later_resized_copy_as_first'),
    ('unmeasured-duration-serialized', MODEL,
     '#[serde(default, skip_serializing_if = "Option::is_none")]',
     '#[serde(default)]',
     'scupper-mac', 'unmeasured_duration_is_absent_and_measured_zero_is_preserved'),

    ('unqualified-enable-drops-observation', CAMPAIGN,
     'let (outcome, timed_out) = unknown.enable_pf_observed(deadline(end)?);',
     'let outcome = unknown.enable_pf(deadline(end)?);\n            let timed_out = false;',
     'scupper-mac', 'native_qualification_wires_real_injection_and_budget_checks'),
    ('injection-hook-error-loses-detail', CHECK,
     'return Err(detail.to_owned());',
     'return Err("injection window exceeded read deadline: references TimedOut".into());',
     'scupper-mac', 'injection_errors_keep_hook_detail_and_save_failed_measurements'),
    ('injection-hook-error-not-saved', CAMPAIGN,
     '*failure = Some(error.to_string());',
     '*failure = None;',
     'scupper-mac', 'injection_errors_keep_hook_detail_and_save_failed_measurements'),
    ('injection-failed-measurement-lost', CAMPAIGN,
     '"error":complete.as_ref().err()',
     '"error":null',
     'scupper-mac', 'injection_errors_keep_hook_detail_and_save_failed_measurements'),
    ('injection-failed-budget-lost', CAMPAIGN,
     '"read_budget_seconds":seconds', '"lost_read_budget_seconds":seconds',
     'scupper-mac', 'injection_errors_keep_hook_detail_and_save_failed_measurements'),
    ('injection-failed-elapsed-lost', CAMPAIGN,
     '"elapsed_ms":scenario_started.elapsed().as_millis()',
     '"lost_elapsed_ms":scenario_started.elapsed().as_millis()',
     'scupper-mac', 'injection_errors_keep_hook_detail_and_save_failed_measurements'),
    ('run-timeout-omits-restore-margin', WORKFLOW,
     "matrix.group == 'pf' && 24", "matrix.group == 'pf' && 25",
     'scupper-mac', 'pf_deadman_exceeds_cases_restore_and_run_step'),
    ('launchd-wait-loses-restore-margin', LAUNCH,
     '"pf" => 23 * 60', '"pf" => 24 * 60',
     'scupper-mac', 'reference_cells_fit_their_case_and_restore_budgets'),
    ('release-wiring-contradiction-inconclusive', CAMPAIGN,
     'fn check_release(acknowledged: bool, absent: bool) -> Result<()> {\n    super::super::pf_check::release_result(acknowledged, absent).map_err(|(environment, detail)| {\n        if environment {\n            environment_issue(detail)\n        } else {\n            detail.into()\n        }\n    })\n}',
     'fn check_release(acknowledged: bool, absent: bool) -> Result<()> {\n    super::super::pf_check::release_result(acknowledged, absent).map_err(|(environment, detail)| {\n        if environment {\n            environment_issue(detail)\n        } else {\n            environment_issue(detail)\n        }\n    })\n}',
     'scupper-mac', 'sole_runner_requires_exact_bytes_and_inventory_contradictions_are_contract_errors'),
    ('observed-enable-copies-production', NATIVE_PF,
     '        self.enable_pf_attempt(deadline)\n',
     '        let attempt = self.pf_attempt(&[crate::engine::PFCTL, "-e"], deadline);\n        let timed_out = attempt.as_ref().is_ok_and(|(_, result)| result.timed_out);\n        (crate::decode::pftext::enable_outcome(evidence(&attempt), self.pf_assumptions.assumptions()), timed_out)\n',
     'scupper-mac', 'production_and_observed_enable_share_decisions_and_x_deadlines_are_environmental'),
    ('x-anonymous-deadline-contract-violation', CAMPAIGN,
     'if scenario == "X1-anonymous" {\n                enable_expected(p, end, PfEnable::AlreadyRunning)?;',
     'if scenario == "X1-anonymous" {\n                ensure(p.enable_pf(deadline(end)?) == Ok(PfEnable::AlreadyRunning), "X1 anonymous enable")?;',
     'scupper-mac', 'production_and_observed_enable_share_decisions_and_x_deadlines_are_environmental'),

    ('injection-disarm-keeps-stale-callback', NATIVE_PF,
     'if self.pf_reference_injection.take().is_some() {',
     'if self.pf_reference_injection.as_ref().is_some() {',
     'scupper-mac', 'native_qualification_wires_real_injection_and_budget_checks'),

]


def run(crate, test):
    target = ['--test', 'mac'] if crate == 'scupper-core' else ['--lib']
    return subprocess.run(['cargo', 'test', '--offline', '-p', crate, '--all-features', *target, test],
                          cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=300)


if __name__ == '__main__':
    OUT.mkdir(parents=True, exist_ok=True)
    regression_root = ROOT / "crates/scupper-mac/proptest-regressions"
    regressions = {p: p.read_bytes() for p in regression_root.rglob("*") if p.is_file()}
    originals = {path: path.read_bytes() for path in [TOKEN, TEXT, ENGINE, RULES, CORE, NATIVE, NATIVE_PF, RESOURCES, RESTORE, JOURNAL, CAPTURE, CHECK, MODEL, WORKFLOW, CAMPAIGN, LAUNCH]}
    results = []
    try:
        for crate, test in [('scupper-mac', 'pf_deadman_exceeds_cases_restore_and_run_step'),
                            ('scupper-mac', 'reference_cells_fit_their_case_and_restore_budgets'),
                            ('scupper-mac', 'diagnostic_runs_after_all_releases_and_skips_an_open_pfctl_fence'),
                            ('scupper-mac', 'unmeasured_duration_is_absent_and_measured_zero_is_preserved'),
                            ('scupper-mac', 'decode::pf'),
                            ('scupper-mac', 'qual::pf_check::tests'),
                            ('scupper-mac', 'sole_ack_uses_fingerprints_and_later_enabled_status_is_diagnostic'),
                            ('scupper-mac', 'release_invocation_is_exact_x_without_disable_fallback'),
                            ('scupper-mac', 'qual::guard::tests'),
                            ('scupper-mac', 'qual::restore_check::tests'),
                            ('scupper-mac', 'qual::journal::tests'),
                            ('scupper-mac', 'release_requires_fresh_complete_post_read_and_never_retries_reissued_number'),
                            ('scupper-mac', 'numeric_release_requires_qualified_matching_fingerprint'),
                            ('scupper-mac', 'each_numeric_release_requires_a_read_after_the_previous_release'),
                            ('scupper-core', 'source_derived_disabled_info_accepts_only_documented_debug_suffix'),
                            ('scupper-darwin', 'failed_ioctl_never_reads_size')]:
            baseline = run(crate, test)
            (OUT / f'baseline-{test.replace(":", "-")}.log').write_text(baseline.stdout + baseline.stderr)
            assert baseline.returncode == 0, baseline.stdout + baseline.stderr
        for name, path, before, after, crate, test in MUTANTS:
            source = originals[path].decode()
            assert source.count(before) == 1, (name, 'mutation anchor not unique')
            path.write_text(source.replace(before, after))
            try:
                result = run(crate, test)
                output = result.stdout + result.stderr
                (OUT / f'{name}.log').write_text(output)
                killed = (result.returncode == 101 and 'test result: FAILED' in output
                          and ('assertion' in output or 'reference released without qualified matching fingerprint' in output)
                          and 'error[E' not in output)
                results.append(dict(mutant=name, test=test, killed_by_assertion=killed))
                assert killed, (name, output)
                print(f'KILLED by assertion: {name} / {test}', flush=True)
            finally:
                path.write_bytes(originals[path])
        for crate, test in [('scupper-mac', 'pf_deadman_exceeds_cases_restore_and_run_step'),
                            ('scupper-mac', 'reference_cells_fit_their_case_and_restore_budgets'),
                            ('scupper-mac', 'diagnostic_runs_after_all_releases_and_skips_an_open_pfctl_fence'),
                            ('scupper-mac', 'unmeasured_duration_is_absent_and_measured_zero_is_preserved'),
                            ('scupper-mac', 'decode::pf'),
                            ('scupper-mac', 'qual::pf_check::tests'),
                            ('scupper-mac', 'sole_ack_uses_fingerprints_and_later_enabled_status_is_diagnostic'),
                            ('scupper-mac', 'release_invocation_is_exact_x_without_disable_fallback'),
                            ('scupper-mac', 'qual::guard::tests'),
                            ('scupper-mac', 'qual::restore_check::tests'),
                            ('scupper-mac', 'qual::journal::tests'),
                            ('scupper-mac', 'release_requires_fresh_complete_post_read_and_never_retries_reissued_number'),
                            ('scupper-mac', 'numeric_release_requires_qualified_matching_fingerprint'),
                            ('scupper-mac', 'each_numeric_release_requires_a_read_after_the_previous_release'),
                            ('scupper-core', 'source_derived_disabled_info_accepts_only_documented_debug_suffix'),
                            ('scupper-darwin', 'failed_ioctl_never_reads_size')]:
            restored = run(crate, test)
            (OUT / f'restored-{test.replace(":", "-")}.log').write_text(restored.stdout + restored.stderr)
            assert restored.returncode == 0, restored.stdout + restored.stderr
    finally:
        # Mutant counterexamples are not baseline regressions. Preserve existing
        # files and remove only persistence files introduced by this campaign.
        for path in regression_root.rglob("*"):
            if path.is_file() and path not in regressions:
                path.unlink()
        for path, data in regressions.items():
            path.write_bytes(data)
        if regression_root.exists():
            for directory in sorted((p for p in regression_root.rglob("*") if p.is_dir()), reverse=True):
                if not any(directory.iterdir()):
                    directory.rmdir()
            if not any(regression_root.iterdir()):
                regression_root.rmdir()
        for path, original in originals.items():
            path.write_bytes(original)
        assert all(path.read_bytes() == original for path, original in originals.items())
        for path, original in originals.items():
            backup = OUT / ('original-' + path.parent.name + '-' + path.name)
            backup.write_bytes(original)
            diff = subprocess.run(['git', 'diff', '--no-index', '--', str(backup), str(path)],
                                  cwd=ROOT, capture_output=True, text=True)
            assert diff.returncode == 0, diff.stdout + diff.stderr
        diff = subprocess.run(['git', 'diff', '--', *map(str, originals)], cwd=ROOT,
                              capture_output=True, text=True, check=True)
        (OUT / 'restored.diff').write_text(diff.stdout)
        (OUT / 'results.json').write_text(json.dumps(dict(results=results,
            restored_sha256={str(p.relative_to(ROOT)): hashlib.sha256(b).hexdigest()
                             for p, b in originals.items()}), indent=2) + '\n')
    print('RESTORED: exact bytes, git diff comparisons and baseline assertions passed', flush=True)
