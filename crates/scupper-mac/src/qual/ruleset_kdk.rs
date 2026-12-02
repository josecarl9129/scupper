//! Optional matching-build header selection, shared with portable tests.
use serde_json::{Value, json};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

fn installations(directory: &Path) -> io::Result<Option<Vec<PathBuf>>> {
    match fs::read_dir(directory) {
        Ok(entries) => entries
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()
            .map(Some),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && fs::symlink_metadata(directory)
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn select(
    directory: &Path,
    running: Result<&str, String>,
    evidence: &mut Value,
    errors: &mut Vec<String>,
) -> Option<PathBuf> {
    choose(installations(directory), running, evidence, errors)
}

fn choose(
    entries: io::Result<Option<Vec<PathBuf>>>,
    running: Result<&str, String>,
    evidence: &mut Value,
    errors: &mut Vec<String>,
) -> Option<PathBuf> {
    evidence["kdk"] = json!("failed");
    evidence["kdk_selection"] = json!({"running_build":running.as_ref().ok(),
        "installed":[],"selected":null,"header":null});
    let entries = match entries {
        Ok(Some(entries)) => entries,
        Ok(None) => {
            evidence["kdk"] = json!("absent");
            if let Err(error) = running {
                errors.push(format!("running build unavailable: {error}"));
            }
            return None;
        }
        Err(error) => {
            errors.push(format!("KDK directory unreadable: {error}"));
            return None;
        }
    };
    let mut installed = Vec::new();
    for path in entries {
        if path.extension().is_none_or(|extension| extension != "kdk") {
            continue;
        }
        let Some((path_text, build)) = path.to_str().zip(
            path.file_stem()
                .and_then(|name| name.to_str())
                .and_then(|name| name.rsplit_once('_').map(|(_, build)| build))
                .filter(|build| !build.is_empty()),
        ) else {
            errors.push("KDK path/build unreadable".to_owned());
            return None;
        };
        installed.push(json!({"build":build,"path":path_text}));
    }
    installed.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    evidence["kdk_selection"]["installed"] = json!(installed);
    let running = match running {
        Ok(running) => running,
        Err(error) => {
            errors.push(format!("running build unavailable: {error}"));
            return None;
        }
    };
    let Some(selected) = installed.iter().find(|entry| entry["build"] == running) else {
        evidence["kdk"] = json!("absent");
        return None;
    };
    evidence["kdk_selection"]["selected"] = selected.clone();
    let headers = Path::new(selected["path"].as_str()?)
        .join("System/Library/Frameworks/Kernel.framework/Headers");
    let header = headers.join("net/pfvar.h");
    evidence["kdk_selection"]["header"] = json!(header);
    if let Err(error) = fs::read(&header) {
        errors.push(format!("KDK header unreadable: {error}"));
        return None;
    }
    Some(headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "kdk-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn kdk(&self, name: &str, header: bool) -> PathBuf {
            let path = self.0.join(name);
            let headers = path.join("System/Library/Frameworks/Kernel.framework/Headers/net");
            fs::create_dir_all(&headers).unwrap();
            if header {
                fs::write(headers.join("pfvar.h"), "test header").unwrap();
            }
            path
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn no_installations_or_no_matching_build_is_absent() {
        let directory = Directory::new();
        let mut value = json!({});
        let mut errors = Vec::new();
        for path in [directory.0.clone(), directory.0.join("missing")] {
            assert!(select(&path, Ok("24H232"), &mut value, &mut errors).is_none());
            assert_eq!(value["kdk"], "absent");
            assert_eq!(value["kdk_selection"]["installed"], json!([]));
        }
        directory.kdk("KDK_15.3_24D60.kdk", true);
        assert!(select(&directory.0, Ok("24H232"), &mut value, &mut errors).is_none());
        assert_eq!(value["kdk"], "absent");
        assert_eq!(
            value["kdk_selection"]["installed"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(errors, Vec::<String>::new());
    }

    #[test]
    fn several_installations_select_only_the_matching_build_in_path_order() {
        let directory = Directory::new();
        directory.kdk("KDK_15.3_24D60.kdk", true);
        let selected = directory.kdk("KDK_15.7_24H232.kdk", true);
        directory.kdk("KDK_26.1_25B78.kdk", true);
        let mut value = json!({});
        let mut errors = Vec::new();
        let headers = select(&directory.0, Ok("24H232"), &mut value, &mut errors).unwrap();
        assert!(headers.starts_with(&selected));
        assert_eq!(value["kdk_selection"]["selected"]["path"], json!(selected));
        let installed = value["kdk_selection"]["installed"].as_array().unwrap();
        assert_eq!(installed.len(), 3);
        assert!(
            installed
                .windows(2)
                .all(|pair| pair[0]["path"].as_str() < pair[1]["path"].as_str())
        );
        directory.kdk("KDK_15.8_24H232.kdk", true);
        assert_eq!(
            select(&directory.0, Ok("24H232"), &mut value, &mut errors),
            Some(headers)
        );
        assert_eq!(errors, Vec::<String>::new());
    }

    #[test]
    fn unreadable_directory_and_missing_header_are_failures() {
        let mut value = json!({});
        let mut errors = Vec::new();
        assert!(
            choose(
                Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                Ok("24H232"),
                &mut value,
                &mut errors
            )
            .is_none()
        );
        assert_eq!(value["kdk"], "failed");
        assert!(errors[0].contains("directory unreadable"));
        let directory = Directory::new();
        directory.kdk("KDK_15.7_24H232.kdk", false);
        errors.clear();
        assert!(select(&directory.0, Ok("24H232"), &mut value, &mut errors).is_none());
        assert_eq!(value["kdk"], "failed");
        assert_eq!(value["kdk_selection"]["selected"]["build"], "24H232");
        assert!(errors[0].contains("header unreadable"));
    }

    #[test]
    fn malformed_name_and_unavailable_running_build_are_failures() {
        let directory = Directory::new();
        directory.kdk("invalid.kdk", true);
        let mut value = json!({});
        let mut errors = Vec::new();
        assert!(select(&directory.0, Ok("24H232"), &mut value, &mut errors).is_none());
        assert_eq!(value["kdk"], "failed");
        assert!(errors[0].contains("path/build unreadable"));
        errors.clear();
        assert!(
            choose(
                Ok(Some(Vec::new())),
                Err("sysctl failed".to_owned()),
                &mut value,
                &mut errors
            )
            .is_none()
        );
        assert_eq!(value["kdk"], "failed");
        assert!(errors[0].contains("running build unavailable"));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_directory_symlink_is_a_failure() {
        let directory = Directory::new();
        let link = directory.0.join("link");
        std::os::unix::fs::symlink(directory.0.join("missing"), &link).unwrap();
        let mut value = json!({});
        let mut errors = Vec::new();
        assert!(select(&link, Ok("24H232"), &mut value, &mut errors).is_none());
        assert_eq!(value["kdk"], "failed");
        assert_ne!(errors, Vec::<String>::new());
    }
}
