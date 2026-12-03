//! Strict codec for the pinned wireguard-go UAPI. Set frames contain, in order:
//! `set`, `private_key`, `listen_port`, `replace_peers`, `public_key`, `endpoint`,
//! `persistent_keepalive_interval`, `replace_allowed_ips`, and repeated
//! `allowed_ip`, followed by a blank line. No preshared key or fwmark is sent.
//! Get grammar follows `device/uapi.go` `IpcGetOperation` in wireguard-go
//! f333402 (<https://github.com/WireGuard/wireguard-go/blob/f333402/device/uapi.go>).
//! The emitter omits zero private keys and zero listen ports. An absent port
//! represents zero; a nonzero port intent requires an explicit equal port.
//! Key-bearing allocations are zeroized; errors contain only static reasons.
//! Zeroizing does not erase old stack slots left by Rust moves or temporary
//! array copies. This residual is accepted; no guarantee of stack erasure is made.

use std::{
    collections::BTreeSet,
    io::Write,
    net::{IpAddr, SocketAddr},
};
use zeroize::{Zeroize, Zeroizing};

/// Maximum get frame size (the boundary itself is refused).
pub const GET_CAP: usize = 16 * 1024;
/// Maximum errno frame size (the boundary itself is refused).
pub const ERRNO_CAP: usize = 64;

/// Static, non-secret codec failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("uapi: {0}")]
pub struct UapiError(&'static str);

/// Qualification-supplied key material. It cannot be formatted or copied.
///
/// ```compile_fail
/// fn cannot_debug(material: &scupper_mac::decode::uapi::UapiMaterial) {
///     println!("{material:?}");
/// }
/// ```
pub struct UapiMaterial {
    private_key: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
    endpoint: SocketAddr,
    allowed_ips: BTreeSet<(IpAddr, u8)>,
    keepalive: u16,
    listen_port: u16,
}
impl UapiMaterial {
    /// Validate canonical networks and reject duplicate entries.
    ///
    /// # Errors
    /// Invalid network prefix, host bits, or duplicate network.
    pub fn new(
        private_key: Zeroizing<[u8; 32]>,
        public_key: [u8; 32],
        endpoint: SocketAddr,
        allowed_ips: Vec<(IpAddr, u8)>,
        persistent_keepalive_interval: u16,
        listen_port: u16,
    ) -> Result<Self, UapiError> {
        let mut networks = BTreeSet::new();
        for network in allowed_ips {
            validate_network(network)?;
            if !networks.insert(network) {
                return Err(UapiError("duplicate network"));
            }
        }
        Ok(Self {
            private_key,
            public_key,
            endpoint,
            allowed_ips: networks,
            keepalive: persistent_keepalive_interval,
            listen_port,
        })
    }
}
fn validate_network((ip, prefix): (IpAddr, u8)) -> Result<(), UapiError> {
    let valid = match ip {
        IpAddr::V4(ip) => {
            prefix <= 32 && (prefix == 32 || u32::from(ip) & (u32::MAX >> prefix) == 0)
        }
        IpAddr::V6(ip) => {
            prefix <= 128 && (prefix == 128 || u128::from(ip) & (u128::MAX >> prefix) == 0)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(UapiError("invalid network"))
    }
}
fn hex_into(out: &mut Vec<u8>, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)]);
        out.push(HEX[usize::from(byte & 15)]);
    }
}
/// Render one complete set request into an allocation zeroized on drop.
#[must_use]
pub fn render_set(material: &UapiMaterial) -> Zeroizing<Vec<u8>> {
    // The bound prevents reallocating after writing the private key.
    let mut out = Zeroizing::new(Vec::with_capacity(512 + material.allowed_ips.len() * 64));
    out.extend_from_slice(b"set=1\nprivate_key=");
    hex_into(&mut out, &material.private_key);
    let _ = write!(
        &mut *out,
        "\nlisten_port={}\nreplace_peers=true\npublic_key=",
        material.listen_port
    );
    hex_into(&mut out, &material.public_key);
    let _ = write!(
        &mut *out,
        "\nendpoint={}\npersistent_keepalive_interval={}\nreplace_allowed_ips=true\n",
        material.endpoint, material.keepalive
    );
    for (ip, prefix) in &material.allowed_ips {
        let _ = writeln!(&mut *out, "allowed_ip={ip}/{prefix}");
    }
    out.push(b'\n');
    out
}
fn frame(bytes: &[u8], cap: usize) -> Result<&str, UapiError> {
    if bytes.len() >= cap {
        return Err(UapiError("frame cap"));
    }
    if !bytes.is_ascii() || bytes.contains(&b'\r') {
        return Err(UapiError("frame encoding"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UapiError("frame encoding"))?;
    let body = text
        .strip_suffix("\n\n")
        .ok_or(UapiError("frame terminator"))?;
    if body.contains("\n\n") || body.is_empty() {
        return Err(UapiError("embedded frame"));
    }
    Ok(body)
}
fn unsigned<T: std::str::FromStr>(text: &str) -> Result<T, UapiError> {
    if text.is_empty()
        || text.len() > 20
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UapiError("invalid number"));
    }
    text.parse().map_err(|_| UapiError("number range"))
}
/// Parse exactly one terminal errno reply, with no trailing bytes.
///
/// # Errors
/// Encoding, framing, integer syntax, length or range failure.
pub fn parse_errno(bytes: &[u8]) -> Result<i64, UapiError> {
    let value = frame(bytes, ERRNO_CAP)?
        .strip_prefix("errno=")
        .ok_or(UapiError("errno expected"))?;
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty()
        || digits.len() > 19
        || (digits.len() > 1 && digits.starts_with('0'))
        || value == "-0"
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UapiError("invalid errno"));
    }
    value.parse().map_err(|_| UapiError("errno range"))
}
fn key(text: &str) -> Result<Zeroizing<[u8; 32]>, UapiError> {
    if text.len() != 64 {
        return Err(UapiError("key length"));
    }
    let mut out = Zeroizing::new([0; 32]);
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(UapiError("key encoding")),
        };
        out[i] = nibble(pair[0])? * 16 + nibble(pair[1])?;
    }
    Ok(out)
}
#[derive(Default)]
struct Peer {
    public_key: Zeroizing<[u8; 32]>,
    preshared_key: Option<Zeroizing<[u8; 32]>>,
    endpoint: Option<SocketAddr>,
    allowed_ips: BTreeSet<(IpAddr, u8)>,
    keepalive: Option<u16>,
    handshake: u64,
    rx: u64,
}
/// Parsed get reply. Key buffers are owned and zeroized on every return path.
/// No formatting implementation exposes its contents.
pub struct GetView {
    private_key: Zeroizing<[u8; 32]>,
    listen_port: Option<u16>,
    peers: Vec<Peer>,
}
impl GetView {
    /// Whether the emitter reported a bound port.
    #[must_use]
    pub fn listen_port_present(&self) -> bool {
        self.listen_port.is_some()
    }
}
impl Drop for GetView {
    fn drop(&mut self) {
        for peer in &mut self.peers {
            peer.public_key.zeroize();
        }
    }
}
/// Parse the pinned per-interface/per-peer grammar and terminal `errno=0`.
///
/// # Errors
/// Unknown, misplaced, duplicate, malformed or oversized fields and frames.
#[allow(clippy::too_many_lines)]
pub fn parse_get(bytes: &[u8]) -> Result<GetView, UapiError> {
    let body = frame(bytes, GET_CAP)?;
    let body = body
        .strip_suffix("errno=0")
        .ok_or(UapiError("terminal errno"))?;
    if !body.is_empty() && !body.ends_with('\n') {
        return Err(UapiError("terminal errno"));
    }
    let mut private = None;
    let mut listen = None;
    // Reserve before holding keys so Vec growth cannot leave key copies behind.
    // Every peer consumes at least 64 key bytes in the bounded input frame.
    let mut peers: Vec<Peer> = Vec::with_capacity(bytes.len() / 64 + 1);
    let mut seen = BTreeSet::new();
    for line in body.lines() {
        let (name, value) = line.split_once('=').ok_or(UapiError("field syntax"))?;
        if name == "public_key" {
            peers.push(Peer {
                public_key: key(value)?,
                ..Peer::default()
            });
            seen.clear();
        }
        if name != "allowed_ip" && !seen.insert(name) {
            return Err(UapiError("duplicate field"));
        }
        if let Some(peer) = peers.last_mut() {
            match name {
                "public_key" => {}
                "preshared_key" => peer.preshared_key = Some(key(value)?),
                "protocol_version" => {
                    if unsigned::<u32>(value)? != 1 {
                        return Err(UapiError("protocol version"));
                    }
                }
                "endpoint" => {
                    peer.endpoint = Some(value.parse().map_err(|_| UapiError("endpoint"))?);
                }
                "last_handshake_time_sec" => peer.handshake = unsigned(value)?,
                "last_handshake_time_nsec" => {
                    if unsigned::<u32>(value)? >= 1_000_000_000 {
                        return Err(UapiError("nanoseconds"));
                    }
                }
                "tx_bytes" => {
                    unsigned::<u64>(value)?;
                }
                "rx_bytes" => peer.rx = unsigned(value)?,
                "persistent_keepalive_interval" => peer.keepalive = Some(unsigned(value)?),
                "allowed_ip" => {
                    let (ip, prefix) = value.split_once('/').ok_or(UapiError("network syntax"))?;
                    let network = (
                        ip.parse().map_err(|_| UapiError("network address"))?,
                        unsigned(prefix)?,
                    );
                    validate_network(network)?;
                    if !peer.allowed_ips.insert(network) {
                        return Err(UapiError("duplicate network"));
                    }
                }
                _ => return Err(UapiError("peer field")),
            }
        } else {
            match name {
                "private_key" => private = Some(key(value)?),
                "listen_port" => listen = Some(unsigned(value)?),
                "fwmark" => {
                    unsigned::<u32>(value)?;
                }
                _ => return Err(UapiError("interface field")),
            }
        }
    }
    Ok(GetView {
        private_key: private.unwrap_or_else(|| Zeroizing::new([0; 32])),
        listen_port: listen,
        peers,
    })
}
/// Compare intent with readback; endpoint roaming is accepted after inbound traffic.
#[must_use]
pub fn matches(view: &GetView, material: &UapiMaterial) -> bool {
    if view.private_key != material.private_key
        || view.peers.len() != 1
        || (material.listen_port != 0 && Some(material.listen_port) != view.listen_port)
    {
        return false;
    }
    let peer = &view.peers[0];
    *peer.public_key == material.public_key
        && peer.allowed_ips == material.allowed_ips
        && peer.keepalive == Some(material.keepalive)
        && peer
            .preshared_key
            .as_ref()
            .is_none_or(|key| key.iter().all(|b| *b == 0))
        && ((peer.handshake != 0 || peer.rx != 0) || peer.endpoint == Some(material.endpoint))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    fn material() -> UapiMaterial {
        UapiMaterial::new(
            Zeroizing::new([0x11; 32]),
            [0x22; 32],
            "127.0.0.1:1234".parse().unwrap(),
            vec![("10.0.0.0".parse().unwrap(), 8), ("::".parse().unwrap(), 0)],
            25,
            0,
        )
        .unwrap()
    }
    fn get() -> Vec<u8> {
        format!("private_key={}\nlisten_port=49152\nfwmark=0\npublic_key={}\npreshared_key={}\nprotocol_version=1\nendpoint=127.0.0.1:1234\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\ntx_bytes=0\nrx_bytes=0\npersistent_keepalive_interval=25\nallowed_ip=::/0\nallowed_ip=10.0.0.0/8\nerrno=0\n\n", "11".repeat(32), "22".repeat(32), "00".repeat(32)).into_bytes()
    }
    // An implementation of any listed trait creates a second possible marker,
    // making inference ambiguous. This checks the actual types, without paths
    // inside a compile-fail snippet that could fail for unrelated reasons.
    #[test]
    fn key_views_have_no_render_copy_or_equality_traits() {
        trait AmbiguousIfImpl<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
        struct DebugMarker;
        struct CloneMarker;
        struct EqMarker;
        impl<T: ?Sized + std::fmt::Debug> AmbiguousIfImpl<DebugMarker> for T {}
        impl<T: Clone> AmbiguousIfImpl<CloneMarker> for T {}
        impl<T: PartialEq> AmbiguousIfImpl<EqMarker> for T {}
        let _ = <UapiMaterial as AmbiguousIfImpl<_>>::check;
        let _ = <GetView as AmbiguousIfImpl<_>>::check;
    }
    #[test]
    fn pinned_down_device_get_omits_listen_port() {
        // IpcGetOperation: private key, then peers; no port or fwmark at zero.
        let frame = format!(
            "private_key={}\npublic_key={}\npreshared_key={}\nprotocol_version=1\nendpoint=127.0.0.1:1234\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\ntx_bytes=0\nrx_bytes=0\npersistent_keepalive_interval=25\nallowed_ip=10.0.0.0/8\nallowed_ip=::/0\nerrno=0\n\n",
            "11".repeat(32),
            "22".repeat(32),
            "00".repeat(32)
        );
        let view = parse_get(frame.as_bytes()).unwrap();
        assert!(!view.listen_port_present());
        let mut intent = material();
        assert!(matches(&view, &intent));
        intent.listen_port = 51820;
        assert!(!matches(&view, &intent));
        for port in [0, 51820, 1234] {
            let frame = frame.replacen(
                "public_key=",
                &format!("listen_port={port}\npublic_key="),
                1,
            );
            let view = parse_get(frame.as_bytes()).unwrap();
            assert!(view.listen_port_present());
            assert_eq!(matches(&view, &intent), port == 51820);
            intent.listen_port = 0;
            assert!(matches(&view, &intent));
            intent.listen_port = 51820;
        }
        assert!(parse_get(b"errno=0\n\n").is_ok());
    }
    #[test]
    fn numbers_require_canonical_decimal() {
        for frame in [
            b"errno=-0\n\n".as_slice(),
            b"errno=00\n\n",
            b"errno=-01\n\n",
        ] {
            assert!(parse_errno(frame).is_err());
        }
        let frame = String::from_utf8(get()).unwrap();
        for (old, new) in [
            ("listen_port=49152", "listen_port=049152"),
            ("10.0.0.0/8", "10.0.0.0/08"),
            ("rx_bytes=0", "rx_bytes=00"),
        ] {
            assert!(parse_get(frame.replace(old, new).as_bytes()).is_err());
        }
    }
    #[test]
    fn render_and_readback() {
        let m = material();
        let set = render_set(&m);
        let expected = format!(
            "set=1\nprivate_key={}\nlisten_port=0\nreplace_peers=true\npublic_key={}\nendpoint=127.0.0.1:1234\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=10.0.0.0/8\nallowed_ip=::/0\n\n",
            "11".repeat(32),
            "22".repeat(32)
        );
        assert_eq!(&**set, expected.as_bytes());
        // Model the pinned daemon's set-to-get normalization.
        let readback = expected
            .replace("set=1\n", "")
            .replace("replace_peers=true\n", "")
            .replace("replace_allowed_ips=true\n", "");
        assert!(matches(
            &parse_get(readback.replace("\n\n", "\nerrno=0\n\n").as_bytes()).unwrap(),
            &m
        ));
        assert!(matches(&parse_get(&get()).unwrap(), &m));
    }
    #[test]
    fn framing_and_every_truncation() {
        for bytes in [get(), b"errno=0\n\n".to_vec()] {
            for end in 0..bytes.len() {
                assert!(if bytes.starts_with(b"private") {
                    parse_get(&bytes[..end]).is_err()
                } else {
                    parse_errno(&bytes[..end]).is_err()
                });
            }
        }
        for bad in [
            b"errno=0\r\n\r\n".as_slice(),
            b"errno=0\n",
            b"errno=0\nx=1\n\n",
            b"errno=0\n\nerrno=0\n\n",
            b"errno=999999999999999999999\n\n",
            b"errno=\xff\n\n",
        ] {
            assert!(parse_errno(bad).is_err());
        }
        assert_eq!(parse_errno(b"errno=-1\n\n"), Ok(-1));
        assert!(parse_get(&vec![b'a'; GET_CAP]).is_err());
        assert!(parse_errno(&[b'a'; ERRNO_CAP]).is_err());
        for suffix in ["errno=0\n\n", "x", "\n"] {
            let mut bad = get();
            bad.extend_from_slice(suffix.as_bytes());
            assert!(parse_get(&bad).is_err());
        }
        assert!(
            parse_get(
                &get()
                    .iter()
                    .flat_map(|b| if *b == b'\n' {
                        vec![b'\r', b'\n']
                    } else {
                        vec![*b]
                    })
                    .collect::<Vec<_>>()
            )
            .is_err()
        );
    }
    #[test]
    fn section_grammar_and_peer_count() {
        let text = String::from_utf8(get()).unwrap();
        for line in text
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with("errno=") && !l.starts_with("public_key="))
        {
            let bad = text.replacen(line, &format!("{line}\n{line}"), 1);
            assert!(parse_get(bad.as_bytes()).is_err());
        }
        for field in [
            "listen_port=1",
            "private_key=00",
            "fwmark=0",
            "unknown=0",
            "errno=0",
        ] {
            let bad = text.replace("errno=0\n\n", &format!("{field}\nerrno=0\n\n"));
            assert!(parse_get(bad.as_bytes()).is_err());
        }
        assert!(parse_get(text.replacen("private_key=", "rx_bytes=", 1).as_bytes()).is_err());
        let zero = format!(
            "private_key={}\nlisten_port=1\nerrno=0\n\n",
            "11".repeat(32)
        );
        assert!(!matches(&parse_get(zero.as_bytes()).unwrap(), &material()));
        let two = text.replace(
            "errno=0\n\n",
            &format!("public_key={}\nerrno=0\n\n", "33".repeat(32)),
        );
        assert!(!matches(&parse_get(two.as_bytes()).unwrap(), &material()));
        assert!(
            UapiMaterial::new(
                Zeroizing::new([0; 32]),
                [0; 32],
                "127.0.0.1:1".parse().unwrap(),
                vec![("10.1.0.0".parse().unwrap(), 8)],
                0,
                0
            )
            .is_err()
        );
    }
    #[test]
    fn roaming_psk_and_intent_differences() {
        let text = String::from_utf8(get()).unwrap();
        let moved = text.replace("127.0.0.1:1234", "127.0.0.1:4567");
        assert!(!matches(&parse_get(moved.as_bytes()).unwrap(), &material()));
        for traffic in ["last_handshake_time_sec=1", "rx_bytes=1"] {
            let old = if traffic.starts_with("rx") {
                "rx_bytes=0"
            } else {
                "last_handshake_time_sec=0"
            };
            assert!(matches(
                &parse_get(moved.replace(old, traffic).as_bytes()).unwrap(),
                &material()
            ));
        }
        for (old, new) in [
            (
                "persistent_keepalive_interval=25",
                "persistent_keepalive_interval=24",
            ),
            ("allowed_ip=::/0", "allowed_ip=::/128"),
        ] {
            assert!(!matches(
                &parse_get(text.replace(old, new).as_bytes()).unwrap(),
                &material()
            ));
        }
        assert!(!matches(
            &parse_get(text.replace(&"00".repeat(32), &"01".repeat(32)).as_bytes()).unwrap(),
            &material()
        ));
    }
    proptest! {
        #[test]
        fn arbitrary_bytes_never_escape_static_errors(bytes in prop::collection::vec(any::<u8>(), 0..17000)) {
            if let Err(error)=parse_get(&bytes) { prop_assert!(error.to_string().len() < 64); }
            if let Err(error)=parse_errno(&bytes) { prop_assert!(error.to_string().len() < 64); }
        }
        #[test]
        fn generated_errno_and_truncations(value in any::<i64>()) {
            let frame=format!("errno={value}\n\n");
            prop_assert_eq!(parse_errno(frame.as_bytes()),Ok(value));
            for end in 0..frame.len() { prop_assert!(parse_errno(&frame.as_bytes()[..end]).is_err()); }
        }
        #[test]
        fn structured_section_and_frame_rejections(port in any::<u16>(), extra in GET_CAP..GET_CAP+1024, field in 0usize..6) {
            let text=String::from_utf8(get()).unwrap().replace("listen_port=49152", &format!("listen_port={port}"));
            for end in 0..text.len() { prop_assert!(parse_get(&text.as_bytes()[..end]).is_err()); }
            let fields=["listen_port=", "endpoint=", "rx_bytes=", "allowed_ip=", "preshared_key=", "protocol_version="];
            let line=text.lines().find(|l|l.starts_with(fields[field])).unwrap();
            let duplicated=text.replacen(line,&format!("{line}\n{line}"),1);
            prop_assert!(parse_get(duplicated.as_bytes()).is_err());
            prop_assert!(parse_get(text.replace("errno=0\n\n", "errno=0\nrx_bytes=0\n\n").as_bytes()).is_err());
            prop_assert!(parse_get(text.replace("errno=0\n\n", "listen_port=0\nerrno=0\n\n").as_bytes()).is_err());
            let embedded=format!("{text}{text}");
            prop_assert!(parse_get(embedded.as_bytes()).is_err());
            prop_assert!(parse_get(&text.as_bytes()[..text.len()-1]).is_err());
            let mut large=text.clone(); large.insert_str(0,&"a".repeat(extra));
            prop_assert!(parse_get(large.as_bytes()).is_err());
            let interface=text.split("public_key=").next().unwrap();
            let zero=format!("{interface}errno=0\n\n");
            prop_assert!(!matches(&parse_get(zero.as_bytes()).unwrap(),&material()));
            let two=text.replace("errno=0\n\n", &format!("public_key={}\nerrno=0\n\n", "33".repeat(32)));
            prop_assert!(!matches(&parse_get(two.as_bytes()).unwrap(),&material()));
        }
        #[test]
        fn generated_get_mutations(port in 1u16..65535, cut in any::<usize>()) {
            let text=String::from_utf8(get()).unwrap().replace("listen_port=49152", &format!("listen_port={port}"));
            prop_assert!(parse_get(text.as_bytes()).is_ok());
            prop_assert!(parse_get(&text.as_bytes()[..cut % text.len()]).is_err());
            prop_assert!(parse_get(text.replace('\n', "\r\n").as_bytes()).is_err());
        }
    }
}
