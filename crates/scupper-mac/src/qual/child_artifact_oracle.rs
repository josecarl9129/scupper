//! Portable socket qualification oracle, checked against the Python fixture.
use serde_json::{Value, json};

fn measured_paths(id: &str, raw: &Value) -> bool {
    match id {
        "I" => [
            "real_child",
            "econnrefused",
            "listed",
            "cleaned",
            "empty",
            "path_absent",
        ]
        .iter()
        .all(|k| raw[k] == true),
        "J" => {
            raw["contract_ok"] == true
                && raw["incomplete"] == true
                && raw["cleanup_refused"] == true
                && raw["retained"] == true
                && raw["bytes"] == 0
                && raw["closed"].as_u64().is_some_and(|n| n >= 2)
                && raw["reason"] == "Failed(\"foreign process listening at recorded name\")"
        }
        "K" => {
            raw["contract_ok"] == true
                && raw["listed_only_ours"] == true
                && raw["untouched"] == true
                && raw["empty"] == true
                && raw["unrelated_count"] == 4
        }
        "L" => {
            raw["refused"] == 4
                && raw["retained"] == 4
                && raw["target_untouched"] == true
                && raw["stale_target_untouched"] == true
                && raw["socket_symlink_listed"] == false
                && raw["reasons"]
                    == json!([
                        "Failed(\"artifact: symlink\")",
                        "Failed(\"artifact: regular file\")",
                        "Failed(\"artifact: directory\")",
                        "Failed(\"artifact: symlink\")"
                    ])
        }
        "M" => {
            raw["different_inode"] == true
                && raw["refused"] == true
                && raw["replacement_untouched"] == true
                && raw["reason"] == "Err(Failed(\"artifact: path changed before unlink\"))"
        }
        "RESTORE" => {
            [
                "before",
                "left_after_death",
                "group_absent",
                "absent",
                "idempotent",
                "target_untouched",
                "guards",
            ]
            .iter()
            .all(|key| raw[key] == true)
                && raw["fixture_count"] == 6
                && raw["failures"] == json!([])
        }
        _ => false,
    }
}
pub(super) fn measured(id: &str, raw: &Value) -> bool {
    match id {
        "N" => {
            raw["scope"] == "adapter cleanup in engine order"
                && raw["stopped"] == true
                && raw["swept"] == true
                && raw["interface_lingers"].is_boolean()
                && raw["ordered"] == true
                && raw["empty"] == true
                && raw["linger_ms"].as_u64().is_some()
        }
        "O" => {
            raw["reused"] == true
                && raw["stale_refused"] == true
                && raw["startup_removed"] == true
                && raw["authenticated_new"] == true
                && raw["new_generation"] == 2
                && raw["new_path_exists"] == true
                && raw["cleanup_removed"] == false
        }
        "P" => [
            "flow_interrupted",
            "stale_socket",
            "journal_known",
            "listed",
            "cleaned",
            "empty",
            "journal_dropped",
            "path_absent",
        ]
        .iter()
        .all(|key| raw[key] == true),
        "P-CORRUPT" => {
            raw["incomplete"] == true
                && raw["cleanup_refused"] == true
                && raw["retained"] == true
                && raw["complete_empty"] == false
                && raw["reason"] == "Failed(\"artifact names: journal unreadable\")"
        }
        "OWNED-LIVE" => {
            raw["incomplete"] == true
                && raw["cleanup_refused"] == true
                && raw["retained"] == true
                && raw["reason"] == "Failed(\"owned child still listening\")"
        }
        "BUSY" => [
            "unheld",
            "no_interface",
            "refused",
            "removed",
            "bound_unlisted",
            "bound_pruned",
            "bound_retained",
            "bound_unprobed",
            "backlog_full",
            "backlog_unlisted",
            "backlog_pruned",
            "backlog_retained",
            "backlog_unprobed",
            "race_retained",
            "race_pruned",
        ]
        .iter()
        .all(|k| raw[k] == true),
        "ALL" => [
            "inventory_incomplete",
            "cleanup_refused",
            "stale_removed",
            "blocked_retained",
            "all_traced",
            "first_reason",
        ]
        .iter()
        .all(|k| raw[k] == true),
        "ERROR" => {
            raw["incomplete"] == true
                && raw["cleanup_refused"] == true
                && raw["retained"] == true
                && raw["nlink"] == 2
                && raw["read_incomplete"] == true
                && raw["read_cleanup_refused"] == true
                && raw["read_retained"] == true
                && raw["read_reason"] == "Failed(\"artifact: socket metadata error\")"
                && raw["reason"] == "Failed(\"artifact: extra links\")"
        }
        _ => measured_paths(id, raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_required_observation_is_checked() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../qualification/child-cleanup-oracle.json"
        ))
        .unwrap();
        for (id, raw) in fixtures.as_object().unwrap() {
            assert!(measured(id, raw), "{id}");
            for key in raw.as_object().unwrap().keys() {
                if matches!(key.as_str(), "interface_lingers" | "linger_ms") {
                    continue;
                }
                let mut bad = raw.clone();
                bad[key] = Value::Null;
                assert!(!measured(id, &bad), "{id}:{key}");
            }
        }
    }
}
