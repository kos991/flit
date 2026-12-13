//! Binary long-frame encoding for the projection UDS main path.
//!
//! Frame layout (all integers big-endian):
//!
//! ```text
//! magic([u8;4]="FLP2") | version(u16) | flags(u16) | payload_len(u32) | crc32(u32) | payload
//! ```
//!
//! `payload` is compact JSON: one [`ProjectionEventV2`] object for a single
//! frame, or a JSON array when [`FRAME_FLAG_BATCH`] is set.  JSON is used
//! deliberately — it is already a hard dependency of `flit-core`, and wire
//! framing keeps it well away from the hot path while avoiding a hand-written
//! schema migration for the frozen contract.
//!
//! The frame layer is intentionally dependency-free (no `crc32fast`) and
//! independent from Tokio, so it can be unit-tested as pure data transformation
//! and reused by any future transport.

// Exported for M2 consumers and tests; the binary only uses the UDS path.
#![allow(dead_code)]

use crate::contracts::{
    PROJECTION_UDS_MAGIC, PROJECTION_UDS_VERSION, ProjectionEventV2,
};

/// Fixed header size in bytes.
pub const FRAME_HEADER_LEN: usize = 16;

/// Hard ceiling on the JSON payload of one frame (anti memory-bomb).
pub const MAX_FRAME_PAYLOAD: usize = 256 * 1024;

/// Payload is a JSON array of events instead of a single object.
pub const FRAME_FLAG_BATCH: u16 = 0x0001;
/// Sender requests a one-line JSON ACK once the frame has been applied.
pub const FRAME_FLAG_ACK: u16 = 0x0002;
/// All flags defined by this version.
pub const FRAME_FLAG_MASK: u16 = FRAME_FLAG_BATCH | FRAME_FLAG_ACK;

/// IEEE 802.3 reflected CRC-32 (`poly 0xEDB88320`), zlib-compatible.
///
/// Table-free bitwise implementation: one frame is at most 256 KiB and the
/// frame layer is not the datapath hot path.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Frame-level failure with enough detail for an operator to diagnose it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    TruncatedHeader { got: usize },
    TruncatedPayload { expected: usize, got: usize },
    BadMagic { got: [u8; 4] },
    UnsupportedVersion { got: u16, expected: u16 },
    UnsupportedFlags { got: u16 },
    PayloadTooLarge { len: usize, max: usize },
    CrcMismatch { expected: u32, got: u32 },
    TrailingBytes { extra: usize },
    UnexpectedBatch,
    Json(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TruncatedHeader { got } => {
                write!(f, "truncated frame header: {got} of {FRAME_HEADER_LEN} bytes")
            }
            Self::TruncatedPayload { expected, got } => {
                write!(f, "truncated frame payload: {got} of {expected} bytes")
            }
            Self::BadMagic { got } => write!(f, "bad frame magic: {got:?}"),
            Self::UnsupportedVersion { got, expected } => {
                write!(f, "unsupported frame version {got} (expected {expected})")
            }
            Self::UnsupportedFlags { got } => write!(f, "unsupported frame flags {got:#06x}"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "frame payload {len} exceeds limit {max}")
            }
            Self::CrcMismatch { expected, got } => {
                write!(f, "frame CRC mismatch: header {expected:#010x}, payload {got:#010x}")
            }
            Self::TrailingBytes { extra } => write!(f, "{extra} trailing bytes after frame"),
            Self::UnexpectedBatch => write!(f, "expected a single-event frame, got a batch frame"),
            Self::Json(err) => write!(f, "invalid frame JSON payload: {err}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Parsed and validated fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub flags: u16,
    pub payload_len: u32,
    pub crc32: u32,
}

impl FrameHeader {
    /// Validate the 16-byte header (magic, version, flags, length ceiling).
    ///
    /// CRC is *not* checked here because the payload is not available yet; use
    /// [`Self::parse_events`] or [`decode_frame`] for a complete validation.
    pub fn parse(bytes: &[u8; FRAME_HEADER_LEN]) -> Result<Self, WireError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PROJECTION_UDS_MAGIC {
            return Err(WireError::BadMagic { got: magic });
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != PROJECTION_UDS_VERSION {
            return Err(WireError::UnsupportedVersion {
                got: version,
                expected: PROJECTION_UDS_VERSION,
            });
        }
        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        if flags & !FRAME_FLAG_MASK != 0 {
            return Err(WireError::UnsupportedFlags { got: flags });
        }
        let payload_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if payload_len as usize > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge {
                len: payload_len as usize,
                max: MAX_FRAME_PAYLOAD,
            });
        }
        let crc32 = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Ok(Self {
            version,
            flags,
            payload_len,
            crc32,
        })
    }

    pub fn is_batch(&self) -> bool {
        self.flags & FRAME_FLAG_BATCH != 0
    }

    pub fn wants_ack(&self) -> bool {
        self.flags & FRAME_FLAG_ACK != 0
    }

    pub fn verify_crc(&self, payload: &[u8]) -> Result<(), WireError> {
        let got = crc32_ieee(payload);
        if got != self.crc32 {
            return Err(WireError::CrcMismatch {
                expected: self.crc32,
                got,
            });
        }
        Ok(())
    }

    /// Verify CRC and decode the payload into events (batch or single).
    pub fn parse_events(&self, payload: &[u8]) -> Result<Vec<ProjectionEventV2>, WireError> {
        self.verify_crc(payload)?;
        if self.is_batch() {
            serde_json::from_slice::<Vec<ProjectionEventV2>>(payload)
                .map_err(|err| WireError::Json(err.to_string()))
        } else {
            let event = serde_json::from_slice::<ProjectionEventV2>(payload)
                .map_err(|err| WireError::Json(err.to_string()))?;
            Ok(vec![event])
        }
    }
}

/// Encode a raw payload with the given flags into a complete frame.
pub fn encode_payload(flags: u16, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(WireError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_FRAME_PAYLOAD,
        });
    }
    if flags & !FRAME_FLAG_MASK != 0 {
        return Err(WireError::UnsupportedFlags { got: flags });
    }
    let crc = crc32_ieee(payload);
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&PROJECTION_UDS_MAGIC);
    frame.extend_from_slice(&PROJECTION_UDS_VERSION.to_be_bytes());
    frame.extend_from_slice(&flags.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&crc.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Encode one event. `flags` may carry [`FRAME_FLAG_ACK`]; the batch bit is
/// masked off because a single event is never a batch.
pub fn encode_event_frame(
    event: &ProjectionEventV2,
    flags: u16,
) -> Result<Vec<u8>, WireError> {
    let payload =
        serde_json::to_vec(event).map_err(|err| WireError::Json(err.to_string()))?;
    encode_payload(flags & !FRAME_FLAG_BATCH, &payload)
}

/// Encode one event with default flags.
pub fn encode_event(event: &ProjectionEventV2) -> Result<Vec<u8>, WireError> {
    encode_event_frame(event, 0)
}

/// Encode a batch frame. The batch bit is always set; `flags` may add ACK.
pub fn encode_events_frame(
    events: &[ProjectionEventV2],
    flags: u16,
) -> Result<Vec<u8>, WireError> {
    let payload =
        serde_json::to_vec(events).map_err(|err| WireError::Json(err.to_string()))?;
    encode_payload(flags | FRAME_FLAG_BATCH, &payload)
}

/// Encode a batch frame with default flags.
pub fn encode_events(events: &[ProjectionEventV2]) -> Result<Vec<u8>, WireError> {
    encode_events_frame(events, 0)
}

/// Borrowed view of one validated frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedFrame<'a> {
    pub header: FrameHeader,
    pub payload: &'a [u8],
}

impl DecodedFrame<'_> {
    pub fn events(&self) -> Result<Vec<ProjectionEventV2>, WireError> {
        self.header.parse_events(self.payload)
    }
}

/// Decode exactly one frame (no trailing bytes allowed).
pub fn decode_frame(bytes: &[u8]) -> Result<DecodedFrame<'_>, WireError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(WireError::TruncatedHeader { got: bytes.len() });
    }
    let mut header_bytes = [0u8; FRAME_HEADER_LEN];
    header_bytes.copy_from_slice(&bytes[..FRAME_HEADER_LEN]);
    let header = FrameHeader::parse(&header_bytes)?;
    let expected = FRAME_HEADER_LEN + header.payload_len as usize;
    if bytes.len() < expected {
        return Err(WireError::TruncatedPayload {
            expected,
            got: bytes.len(),
        });
    }
    if bytes.len() > expected {
        return Err(WireError::TrailingBytes {
            extra: bytes.len() - expected,
        });
    }
    let payload = &bytes[FRAME_HEADER_LEN..];
    header.verify_crc(payload)?;
    Ok(DecodedFrame { header, payload })
}

/// Decode a single-event frame; batch frames are rejected.
pub fn decode_event(bytes: &[u8]) -> Result<ProjectionEventV2, WireError> {
    let frame = decode_frame(bytes)?;
    if frame.header.is_batch() {
        return Err(WireError::UnexpectedBatch);
    }
    let event = serde_json::from_slice::<ProjectionEventV2>(frame.payload)
        .map_err(|err| WireError::Json(err.to_string()))?;
    Ok(event)
}

/// Decode a frame carrying either one event or a batch.
pub fn decode_events(bytes: &[u8]) -> Result<Vec<ProjectionEventV2>, WireError> {
    let frame = decode_frame(bytes)?;
    frame.events()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{DnssecState, ProjectionOp};
    use std::net::{IpAddr, Ipv4Addr};

    fn event(sequence: u64) -> ProjectionEventV2 {
        ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 1,
            sequence,
            operation: ProjectionOp::Upsert,
            qname: format!("h{sequence}.example.cn"),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 1,
            rrset: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, sequence as u8))],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 60,
            dnssec_state: DnssecState::Secure,
            upstream_id: Some("dot-cn".to_string()),
        }
    }

    fn header_of(frame: &[u8]) -> [u8; FRAME_HEADER_LEN] {
        let mut bytes = [0u8; FRAME_HEADER_LEN];
        bytes.copy_from_slice(&frame[..FRAME_HEADER_LEN]);
        bytes
    }

    #[test]
    fn crc32_matches_ieee_reference_vectors() {
        assert_eq!(crc32_ieee(b""), 0);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32_ieee(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn single_event_frame_round_trips() {
        let event = event(7);
        let frame = encode_event(&event).unwrap();
        assert_eq!(&frame[..4], &PROJECTION_UDS_MAGIC);
        assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), PROJECTION_UDS_VERSION);
        assert_eq!(u16::from_be_bytes([frame[6], frame[7]]), 0);
        let decoded = decode_event(&frame).unwrap();
        assert_eq!(decoded, event);
        assert_eq!(decode_events(&frame).unwrap(), vec![event]);
    }

    #[test]
    fn batch_frame_round_trips() {
        let events: Vec<_> = (0..8).map(event).collect();
        let frame = encode_events(&events).unwrap();
        assert!(FrameHeader::parse(&header_of(&frame)).unwrap().is_batch());
        assert_eq!(decode_events(&frame).unwrap(), events);
        assert_eq!(decode_event(&frame), Err(WireError::UnexpectedBatch));
    }

    #[test]
    fn bad_magic_is_rejected() {
        let mut frame = encode_event(&event(1)).unwrap();
        frame[0] ^= 0xFF;
        assert!(matches!(decode_frame(&frame), Err(WireError::BadMagic { .. })));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let mut frame = encode_event(&event(1)).unwrap();
        frame[4..6].copy_from_slice(&(PROJECTION_UDS_VERSION + 1).to_be_bytes());
        assert!(matches!(
            decode_frame(&frame),
            Err(WireError::UnsupportedVersion { got, .. }) if got == PROJECTION_UDS_VERSION + 1
        ));
    }

    #[test]
    fn unsupported_flags_are_rejected() {
        let payload = serde_json::to_vec(&event(1)).unwrap();
        assert!(matches!(
            encode_payload(0x8000, &payload),
            Err(WireError::UnsupportedFlags { got: 0x8000 })
        ));
        let mut frame = encode_event(&event(1)).unwrap();
        frame[6..8].copy_from_slice(&0x8000u16.to_be_bytes());
        assert_eq!(
            FrameHeader::parse(&header_of(&frame)),
            Err(WireError::UnsupportedFlags { got: 0x8000 })
        );
    }

    #[test]
    fn crc_tamper_is_rejected() {
        let mut frame = encode_event(&event(2)).unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        assert!(matches!(
            decode_frame(&frame),
            Err(WireError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn truncated_header_and_payload_are_rejected() {
        let frame = encode_event(&event(3)).unwrap();
        assert_eq!(
            decode_frame(&frame[..FRAME_HEADER_LEN - 6]),
            Err(WireError::TruncatedHeader {
                got: FRAME_HEADER_LEN - 6
            })
        );
        let truncated = &frame[..frame.len() - 1];
        assert_eq!(
            decode_frame(truncated),
            Err(WireError::TruncatedPayload {
                expected: frame.len(),
                got: frame.len() - 1
            })
        );
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let payload = vec![b'x'; MAX_FRAME_PAYLOAD + 1];
        assert_eq!(
            encode_payload(0, &payload),
            Err(WireError::PayloadTooLarge {
                len: MAX_FRAME_PAYLOAD + 1,
                max: MAX_FRAME_PAYLOAD
            })
        );

        // A hostile header claims an oversized payload without sending it.
        let mut frame = [0u8; FRAME_HEADER_LEN];
        frame[..4].copy_from_slice(&PROJECTION_UDS_MAGIC);
        frame[4..6].copy_from_slice(&PROJECTION_UDS_VERSION.to_be_bytes());
        frame[8..12].copy_from_slice(&((MAX_FRAME_PAYLOAD + 1) as u32).to_be_bytes());
        assert_eq!(
            decode_frame(&frame),
            Err(WireError::PayloadTooLarge {
                len: MAX_FRAME_PAYLOAD + 1,
                max: MAX_FRAME_PAYLOAD
            })
        );
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut frame = encode_event(&event(4)).unwrap();
        frame.push(0xAA);
        assert_eq!(decode_frame(&frame), Err(WireError::TrailingBytes { extra: 1 }));
    }

    #[test]
    fn flag_round_trip_preserves_batch_and_ack_bits() {
        let events = vec![event(1), event(2)];
        let frame = encode_events_frame(&events, FRAME_FLAG_ACK).unwrap();
        let header = decode_frame(&frame).unwrap().header;
        assert!(header.is_batch());
        assert!(header.wants_ack());

        let single = encode_event_frame(&event(1), FRAME_FLAG_ACK).unwrap();
        let header = decode_frame(&single).unwrap().header;
        assert!(!header.is_batch());
        assert!(header.wants_ack());
    }

    #[test]
    fn empty_batch_is_valid_and_decodes_to_empty_vec() {
        let frame = encode_events(&[]).unwrap();
        assert_eq!(decode_events(&frame).unwrap(), Vec::<ProjectionEventV2>::new());
    }

    #[test]
    fn malformed_json_is_rejected_with_context() {
        let frame = encode_payload(0, b"not-json").unwrap();
        assert!(matches!(decode_event(&frame), Err(WireError::Json(_))));
    }
}
