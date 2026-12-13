pub mod bundle;
pub mod cert;
pub mod error;
pub mod ipc;
pub mod service;
pub mod suite;
pub mod ext;
pub mod types;

pub use error::{ApiError, ApiResult};
pub use service::{
    Connection, DhtEntry, Listener, ListenerOptions, PortMode, ServiceApi,
    MAX_CONNECTION_MESSAGE_BYTES,
};
pub use types::{DhtId, NodeStatus, PeerId, ServiceId};

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a hex string (either case). `None` if the length is odd or a
/// character is not a hex digit.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        (c as char).to_digit(16).map(|d| d as u8)
    }
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks(2)
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

#[cfg(test)]
mod hex_tests {
    use super::{hex, hex_decode};

    #[test]
    fn hex_roundtrip_and_rejects_bad_input() {
        assert_eq!(hex(&[0x00, 0xab, 0xFF]), "00abff");
        assert_eq!(hex_decode("00abFF"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(hex_decode(""), Some(Vec::new()));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(hex_decode("+1"), None);
        assert_eq!(hex_decode("é"), None);
    }
}
