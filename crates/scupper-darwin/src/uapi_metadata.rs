//! Metadata clauses shared by the native connector and portable checks.
#[derive(Clone, Copy)]
pub(crate) struct Metadata {
    pub(crate) directory: bool,
    pub(crate) socket: bool,
    pub(crate) uid: u32,
    pub(crate) mode: u32,
    pub(crate) links: u64,
}
pub(crate) fn trusted(directory: Metadata, socket: Metadata) -> bool {
    directory.directory
        && directory.uid == 0
        && directory.mode & 0o022 == 0
        && socket.socket
        && socket.uid == 0
        && socket.links == 1
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_metadata_clause_is_required() {
        let directory = Metadata {
            directory: true,
            socket: false,
            uid: 0,
            mode: 0o755,
            links: 1,
        };
        let socket = Metadata {
            directory: false,
            socket: true,
            uid: 0,
            mode: 0o600,
            links: 1,
        };
        assert!(trusted(directory, socket));
        for bad in [
            Metadata {
                directory: false,
                ..directory
            },
            Metadata {
                uid: 501,
                ..directory
            },
            Metadata {
                mode: 0o775,
                ..directory
            },
            Metadata {
                mode: 0o757,
                ..directory
            },
        ] {
            assert!(!trusted(bad, socket));
        }
        for bad in [
            Metadata {
                socket: false,
                ..socket
            },
            Metadata { uid: 501, ..socket },
            Metadata { links: 2, ..socket },
            Metadata { links: 0, ..socket },
        ] {
            assert!(!trusted(directory, bad));
        }
    }
}
