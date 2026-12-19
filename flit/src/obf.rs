use std::sync::atomic::{Ordering, compiler_fence};

#[allow(dead_code)]
pub mod assets {
    include!(concat!(env!("OUT_DIR"), "/obf_assets.rs"));
}

pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.0)
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn decode_zeroizing(cipher: &[u8]) -> ZeroizingBytes {
    let mask = assets::OBF_MASK;
    let out = cipher
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i % mask.len()])
        .collect();
    ZeroizingBytes(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscated_assets_roundtrip_without_exposing_plaintext_slices() {
        let packets = decode_zeroizing(assets::OBF_PACKETS_NFT);
        assert!(packets.as_str().unwrap().contains("table inet flit_packets"));
        assert!(
            !assets::OBF_PACKETS_NFT
                .windows(12)
                .any(|w| w == b"flit_packets")
        );

        let quic = decode_zeroizing(assets::OBF_QUIC_NFT);
        let quic_str = quic.as_str().unwrap();
        assert!(quic_str.contains("table inet flit_quic"));
        assert!(quic_str.contains("@cn_v4"));
        assert!(
            !assets::OBF_QUIC_NFT
                .windows(9)
                .any(|w| w == b"flit_quic")
        );
        assert!(
            !assets::OBF_QUIC_NFT
                .windows(13)
                .any(|w| w == b"udp dport 443")
        );

        let root = decode_zeroizing(assets::OBF_ROOT_MATERIAL);
        assert_eq!(root.as_bytes().len(), 32);

        let mut buf = vec![0xAAu8; 16];
        zeroize_slice(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }
}
