use bytes::{BufMut, Bytes, BytesMut};
use log::warn;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const DOH_HEADER_LEN: usize = 7;
pub const DOH_LEGACY_HEADER_LEN: usize = 10;
pub const MAX_DNS_FQDN_LEN: usize = 253;
pub const MAX_DNS_LABEL_LEN: usize = 63;
/// Leading marker byte for Raw 8-bit binary DNS TXT downlink frames.
/// Guaranteed disjoint from ASCII `'OK:'`, `'ACK'`, and Base64 `[A-Za-z0-9+/=]`.
pub const RAW_TXT_FRAME_MAGIC: u8 = 0xFE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DohChunkHeader {
    pub session_id: u32,
    pub sequence: u32,
    pub chunk_index: u8,
    pub total_chunks: u8,
}

impl DohChunkHeader {
    /// Compact 7-byte wire header supporting up to 16 chunks:
    /// `[session_id: u32 BE (4B)] [0x8000 | (seq & 0x7FFF): u16 BE (2B)] [((chunk_idx & 0x0F) << 4) | ((total_chunks - 1) & 0x0F) (1B)]`
    pub fn encode(&self) -> [u8; DOH_HEADER_LEN] {
        let mut buf = [0u8; DOH_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.session_id.to_be_bytes());
        let seq_flagged = 0x8000u16 | ((self.sequence as u16) & 0x7FFF);
        buf[4..6].copy_from_slice(&seq_flagged.to_be_bytes());
        let idx_bits = (self.chunk_index & 0x0F) << 4;
        let total_bits = self.total_chunks.saturating_sub(1) & 0x0F;
        buf[6] = idx_bits | total_bits;
        buf
    }

    pub fn decode_with_len(bytes: &[u8]) -> anyhow::Result<(Self, usize)> {
        if bytes.len() < DOH_HEADER_LEN {
            anyhow::bail!(
                "Buffer too short for DohChunkHeader: {} < {}",
                bytes.len(),
                DOH_HEADER_LEN
            );
        }
        let session_id = u32::from_be_bytes(bytes[0..4].try_into()?);
        if (bytes[4] & 0x80) != 0 {
            let sequence = (u16::from_be_bytes([bytes[4], bytes[5]]) & 0x7FFF) as u32;
            let chunk_index = (bytes[6] >> 4) & 0x0F;
            let total_chunks = (bytes[6] & 0x0F) + 1;
            if total_chunks == 0 || chunk_index >= total_chunks {
                anyhow::bail!(
                    "Invalid compact16 chunk indexing: index {} / total {}",
                    chunk_index,
                    total_chunks
                );
            }
            return Ok((
                Self {
                    session_id,
                    sequence,
                    chunk_index,
                    total_chunks,
                },
                DOH_HEADER_LEN,
            ));
        }
        if (bytes[6] & 0x80) != 0 {
            let sequence = u16::from_be_bytes([bytes[4], bytes[5]]) as u32;
            let chunk_index = (bytes[6] >> 4) & 0x07;
            let total_chunks = (bytes[6] & 0x0F) + 1;
            if total_chunks == 0 || chunk_index >= total_chunks {
                anyhow::bail!(
                    "Invalid compact chunk indexing: index {} / total {}",
                    chunk_index,
                    total_chunks
                );
            }
            return Ok((
                Self {
                    session_id,
                    sequence,
                    chunk_index,
                    total_chunks,
                },
                DOH_HEADER_LEN,
            ));
        }

        if bytes.len() < DOH_LEGACY_HEADER_LEN {
            anyhow::bail!("Buffer too short for legacy DohChunkHeader");
        }
        let sequence = u32::from_be_bytes(bytes[4..8].try_into()?);
        let chunk_index = bytes[8];
        let total_chunks = bytes[9];

        if total_chunks == 0 || chunk_index >= total_chunks {
            anyhow::bail!(
                "Invalid chunk indexing: index {} / total {}",
                chunk_index,
                total_chunks
            );
        }

        Ok((
            Self {
                session_id,
                sequence,
                chunk_index,
                total_chunks,
            },
            DOH_LEGACY_HEADER_LEN,
        ))
    }

    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(Self::decode_with_len(bytes)?.0)
    }
}

/// Calculates the exact maximum payload bytes per Base36 salted DNS chunk that fits strictly within
/// `max_fqdn_len` (clamped to `MAX_DNS_FQDN_LEN` = 253).
pub fn max_chunk_payload_for_fqdn_limit(domain_zone: &str, max_fqdn_len: usize) -> usize {
    let clean_zone = domain_zone.trim_matches('.');
    let zone_overhead = clean_zone.len() + 1;
    let limit = max_fqdn_len.min(MAX_DNS_FQDN_LEN);

    let mut low = 32usize;
    let mut high = 148usize;
    let mut best = 32usize;
    let probe_buf = vec![0xFFu8; DOH_HEADER_LEN + high];

    while low <= high {
        let mid = (low + high) / 2;
        let b36_str = crate::base32::encode_base36(&probe_buf[..DOH_HEADER_LEN + mid]);
        let salted = crate::base32::split_into_salted_labels(&b36_str, MAX_DNS_LABEL_LEN, 0xA55A);
        let total_fqdn = salted.len() + zone_overhead;
        if total_fqdn <= limit {
            best = mid;
            low = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }

    best.clamp(32, 145)
}

/// Dynamically calculates the maximum payload bytes that fit inside a single Base36 DNS chunk,
/// ensuring the fully-qualified domain name stays strictly below 253 bytes.
pub fn calculate_max_chunk_payload(domain_zone: &str) -> usize {
    max_chunk_payload_for_fqdn_limit(domain_zone, MAX_DNS_FQDN_LEN)
}

/// Splits a raw IP packet (or payload) into chunk buffers ready for Base36/Base32 encoding.
pub fn split_into_chunks(session_id: u32, sequence: u32, payload: &[u8], max_payload_per_chunk: usize) -> Vec<Vec<u8>> {
    let chunk_size = max_payload_per_chunk.max(32);
    let total_chunks = ((payload.len() + chunk_size - 1) / chunk_size).max(1);

    if total_chunks > 16 {
        // Fallback if more than 16 chunks needed
        return vec![];
    }

    let total_u8 = total_chunks as u8;
    let mut chunks = Vec::with_capacity(total_chunks);

    for idx in 0..total_chunks {
        let start = idx * chunk_size;
        let end = (start + chunk_size).min(payload.len());
        let slice = if start < payload.len() { &payload[start..end] } else { &[] };

        let header = DohChunkHeader {
            session_id,
            sequence: sequence & 0x7FFF,
            chunk_index: idx as u8,
            total_chunks: total_u8,
        };

        let mut chunk_buf = Vec::with_capacity(DOH_HEADER_LEN + slice.len());
        chunk_buf.extend_from_slice(&header.encode());
        chunk_buf.extend_from_slice(slice);
        chunks.push(chunk_buf);
    }

    chunks
}

/// Modulus for 15-bit DoH uplink data sequences (`1..=32766`).
pub const DOH_UPLINK_SEQ_MOD: u32 = 32766;
pub const DOH_UPLINK_SEQ_HALF: u32 = DOH_UPLINK_SEQ_MOD / 2;

#[inline]
pub fn uplink_seq_next(seq: u32) -> u32 {
    if seq == 0 || seq >= DOH_UPLINK_SEQ_MOD {
        1
    } else {
        seq + 1
    }
}

#[inline]
pub fn uplink_seq_forward_dist(from: u32, to: u32) -> u32 {
    if from == 0 {
        return to;
    }
    if to >= from {
        to - from
    } else {
        DOH_UPLINK_SEQ_MOD - from + to
    }
}

#[inline]
pub fn uplink_seq_backward_dist(old: u32, cur: u32) -> u32 {
    if old == 0 || cur == 0 {
        return 0;
    }
    if cur >= old {
        cur - old
    } else {
        DOH_UPLINK_SEQ_MOD - old + cur
    }
}

#[inline]
pub fn uplink_seq_is_ahead(candidate: u32, reference: u32) -> bool {
    if candidate == 0 {
        return false;
    }
    if reference == 0 {
        return true;
    }
    if candidate == reference {
        return false;
    }
    let dist = uplink_seq_forward_dist(reference, candidate);
    dist > 0 && dist < DOH_UPLINK_SEQ_HALF
}

struct PartialPacket {
    total_chunks: u8,
    received_count: u8,
    chunks: Vec<Option<Bytes>>,
    created_at: Instant,
}

/// Reassembly queue for multi-chunk DNS packets with selective repeat tracking, deduplication,
/// and wrap-safe 15-bit uplink sequence progression (`1..=32766`).
pub struct DohReassemblyQueue {
    packets: HashMap<(u32, u32), PartialPacket>,
    completed: HashMap<(u32, u32), Instant>,
    gap_seen_at: HashMap<(u32, u32), Instant>,
    highest_contiguous: HashMap<u32, u32>,
    highest_seen: HashMap<u32, u32>,
    timeout: Duration,
    gap_skip_timeout: Duration,
    wrapping: bool,
}

impl DohReassemblyQueue {
    /// Non-wrapping queue (suitable for handshake sequences starting at `0`).
    pub fn new(timeout: Duration) -> Self {
        Self {
            packets: HashMap::new(),
            completed: HashMap::new(),
            gap_seen_at: HashMap::new(),
            highest_contiguous: HashMap::new(),
            highest_seen: HashMap::new(),
            timeout,
            gap_skip_timeout: Duration::from_millis(
                crate::consts::DOH_DEFAULT_UPLINK_GAP_SKIP_TIMEOUT_MS,
            ),
            wrapping: false,
        }
    }

    /// Wrap-aware uplink data queue (`1..=32766`) with configurable gap skip timeout.
    pub fn with_gap_timeout(timeout: Duration, gap_skip_timeout: Duration) -> Self {
        Self {
            packets: HashMap::new(),
            completed: HashMap::new(),
            gap_seen_at: HashMap::new(),
            highest_contiguous: HashMap::new(),
            highest_seen: HashMap::new(),
            timeout,
            gap_skip_timeout: gap_skip_timeout.max(Duration::from_millis(100)),
            wrapping: true,
        }
    }

    #[inline]
    fn seq_is_ahead(&self, candidate: u32, reference: u32) -> bool {
        if self.wrapping {
            uplink_seq_is_ahead(candidate, reference)
        } else {
            candidate > reference
        }
    }

    #[inline]
    fn seq_next(&self, seq: u32) -> u32 {
        if self.wrapping {
            uplink_seq_next(seq)
        } else {
            seq.wrapping_add(1)
        }
    }

    #[inline]
    fn prune_stale_window_entries(&mut self, session_id: u32, high_seq: u32) {
        if !self.wrapping || high_seq == 0 {
            return;
        }
        // Keep a generous +/- window around high_seq so rapid rollovers (< TTL)
        // never collide with stale `completed` keys from the previous wrap epoch.
        let keep_seq = |seq: u32| -> bool {
            seq > 0
                && (uplink_seq_backward_dist(seq, high_seq) <= 4096
                    || uplink_seq_forward_dist(high_seq, seq) <= 2048)
        };
        self.completed
            .retain(|&(sid, seq), _| sid != session_id || keep_seq(seq));
        self.packets
            .retain(|&(sid, seq), _| sid != session_id || keep_seq(seq));
        self.gap_seen_at
            .retain(|&(sid, seq), _| sid != session_id || keep_seq(seq));
    }

    pub fn is_completed(&self, session_id: u32, sequence: u32) -> bool {
        self.completed.contains_key(&(session_id, sequence))
    }

    fn advance_contiguous(&mut self, session_id: u32) {
        let now = Instant::now();
        let high_seen = self.highest_seen.get(&session_id).copied().unwrap_or(0);
        let wrapping = self.wrapping;
        if wrapping && high_seen == 0 {
            return;
        }
        let cur = self.highest_contiguous.entry(session_id).or_insert(0);
        let max_steps = if wrapping { DOH_UPLINK_SEQ_MOD } else { 4096 };
        for _ in 0..max_steps {
            let next = if wrapping {
                uplink_seq_next(*cur)
            } else {
                cur.wrapping_add(1)
            };
            if self.completed.contains_key(&(session_id, next)) {
                self.gap_seen_at.remove(&(session_id, next));
                *cur = next;
                continue;
            }
            let next_past_high = if wrapping {
                *cur == high_seen || uplink_seq_is_ahead(next, high_seen)
            } else {
                next > high_seen
            };
            if next_past_high {
                break;
            }
            // Wait up to `gap_skip_timeout` for client NACK/RTO retransmission
            // before ever skipping a missing or partially received sequence number.
            if let Some(partial) = self.packets.get(&(session_id, next)) {
                if now.duration_since(partial.created_at) < self.gap_skip_timeout {
                    break;
                }
            } else {
                let first_gap_ts = *self
                    .gap_seen_at
                    .entry((session_id, next))
                    .or_insert(now);
                if now.duration_since(first_gap_ts) < self.gap_skip_timeout {
                    break;
                }
            }
            // Gap has timed out while higher sequences were received: advance past dead gap
            self.gap_seen_at.remove(&(session_id, next));
            let had_partial = self.packets.remove(&(session_id, next)).is_some();
            warn!(
                "[DoH Chunking] Session {:08x} uplink gap seq={} skipped after {:?} timeout (high_seen={}, had_partial={})",
                session_id, next, self.gap_skip_timeout, high_seen, had_partial
            );
            *cur = next;
        }
    }

    /// Feeds an incoming raw chunk (header + chunk data).
    /// Returns `Some((session_id, sequence, full_payload))` if the packet is now fully assembled.
    pub fn feed(&mut self, chunk_raw: &[u8]) -> anyhow::Result<Option<(u32, u32, Bytes)>> {
        let (header, hdr_len) = DohChunkHeader::decode_with_len(chunk_raw)?;
        let key = (header.session_id, header.sequence);

        let cur_high = self.highest_seen.get(&header.session_id).copied().unwrap_or(0);
        if self.seq_is_ahead(header.sequence, cur_high) {
            self.highest_seen.insert(header.session_id, header.sequence);
            // Periodically prune ancient sequence entries from previous epochs as high_seq moves forward
            if self.wrapping && (header.sequence & 0xFF) == 0 {
                self.prune_stale_window_entries(header.session_id, header.sequence);
            }
        }

        // Ignore duplicate chunks for packets that were already reassembled recently
        if self.completed.contains_key(&key) {
            self.advance_contiguous(header.session_id);
            return Ok(None);
        }

        let payload = Bytes::copy_from_slice(&chunk_raw[hdr_len..]);

        let entry = self.packets.entry(key).or_insert_with(|| PartialPacket {
            total_chunks: header.total_chunks,
            received_count: 0,
            chunks: vec![None; header.total_chunks as usize],
            created_at: Instant::now(),
        });

        let idx = header.chunk_index as usize;
        if idx >= entry.chunks.len() {
            warn!(
                "[DoH Chunking] Session {:08x} seq={} chunk_idx={} out of bounds (chunks_len={})",
                header.session_id,
                header.sequence,
                idx,
                entry.chunks.len()
            );
        } else if entry.chunks[idx].is_none() {
            entry.chunks[idx] = Some(payload);
            entry.received_count += 1;
        }

        if entry.received_count == entry.total_chunks {
            let completed = self.packets.remove(&key).unwrap();
            self.gap_seen_at.remove(&key);
            self.completed.insert(key, Instant::now());
            self.advance_contiguous(header.session_id);
            let mut assembled = BytesMut::new();
            for chunk_opt in completed.chunks {
                if let Some(c) = chunk_opt {
                    assembled.put(c);
                }
            }
            return Ok(Some((header.session_id, header.sequence, assembled.freeze())));
        }

        self.advance_contiguous(header.session_id);
        Ok(None)
    }

    /// Returns `(cum_ack_seq, partial_nacks)` for a session, where each entry in `partial_nacks`
    /// is `(pkt_seq, received_chunk_bitmask_u16)` for up to 4 incomplete or missing packets above `cum_ack_seq`.
    pub fn get_session_feedback(&mut self, session_id: u32) -> (u32, Vec<(u32, u16)>) {
        self.advance_contiguous(session_id);
        let cum_ack = self.highest_contiguous.get(&session_id).copied().unwrap_or(0);
        let high_seen = self.highest_seen.get(&session_id).copied().unwrap_or(cum_ack);
        let mut nacks = Vec::new();

        if self.seq_is_ahead(high_seen, cum_ack) {
            let scan_steps = if self.wrapping {
                uplink_seq_forward_dist(cum_ack, high_seen).min(32)
            } else {
                high_seen.saturating_sub(cum_ack).min(32)
            };
            let mut seq = cum_ack;
            for _ in 0..scan_steps {
                seq = self.seq_next(seq);
                if self.completed.contains_key(&(session_id, seq)) {
                    continue;
                }
                if let Some(partial) = self.packets.get(&(session_id, seq)) {
                    let mut mask = 0u16;
                    for (i, c) in partial.chunks.iter().enumerate().take(16) {
                        if c.is_some() {
                            mask |= 1u16 << i;
                        }
                    }
                    nacks.push((seq, mask));
                } else {
                    // Completely missing sequence (e.g. lost 1-chunk packet while higher seq arrived): mask = 0
                    nacks.push((seq, 0));
                }
                if nacks.len() >= 12 {
                    break;
                }
            }
        }

        (cum_ack, nacks)
    }

    /// Garbage-collects incomplete packets and completed deduplication entries older than the configured timeout.
    pub fn cleanup(&mut self) {
        let now = Instant::now();
        let timeout = self.timeout;
        let before_pkts = self.packets.len();
        self.packets.retain(|&(sid, seq), v| {
            let keep = now.duration_since(v.created_at) <= timeout;
            if !keep {
                warn!(
                    "[DoH Chunking] Dropping expired incomplete uplink packet sid={:08x} seq={} ({}/{} chunks) after {:?}",
                    sid, seq, v.received_count, v.total_chunks, timeout
                );
            }
            keep
        });
        let _ = before_pkts;
        self.completed.retain(|_, created_at| now.duration_since(*created_at) <= timeout);
        self.gap_seen_at.retain(|_, created_at| now.duration_since(*created_at) <= timeout);
    }

    /// Returns a list of missing chunk indices for a specific in-progress packet (used for Selective Repeat ARQ).
    pub fn missing_chunks(&self, session_id: u32, sequence: u32) -> Option<Vec<u8>> {
        self.packets.get(&(session_id, sequence)).map(|p| {
            p.chunks
                .iter()
                .enumerate()
                .filter_map(|(i, c)| if c.is_none() { Some(i as u8) } else { None })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunking_and_reassembly() {
        let session_id = 0xA1B2C3D4;
        let sequence = 42;
        let payload = vec![0xAB; 300]; // 300 bytes

        let chunks = split_into_chunks(session_id, sequence, &payload, 100);
        assert_eq!(chunks.len(), 3);

        let mut queue = DohReassemblyQueue::new(Duration::from_secs(5));

        // Feed chunks 0 and 2 first (out of order)
        let r0 = queue.feed(&chunks[0]).unwrap();
        assert!(r0.is_none());

        let r2 = queue.feed(&chunks[2]).unwrap();
        assert!(r2.is_none());

        // Check missing chunks
        let missing = queue.missing_chunks(session_id, sequence).unwrap();
        assert_eq!(missing, vec![1]);

        // Feed missing chunk 1
        let r1 = queue.feed(&chunks[1]).unwrap();
        assert!(r1.is_some());

        let (sid, seq, full) = r1.unwrap();
        assert_eq!(sid, session_id);
        assert_eq!(seq, sequence);
        assert_eq!(full.as_ref(), payload.as_slice());

        // Feeding duplicate chunks after completion must be ignored
        assert!(queue.feed(&chunks[1]).unwrap().is_none());
        assert!(queue.feed(&chunks[0]).unwrap().is_none());
    }

    #[test]
    fn test_15bit_uplink_sequence_rollover() {
        assert!(uplink_seq_is_ahead(1, DOH_UPLINK_SEQ_MOD));
        assert!(uplink_seq_is_ahead(10, 32760));
        assert!(!uplink_seq_is_ahead(32760, 10));
        assert!(!uplink_seq_is_ahead(DOH_UPLINK_SEQ_MOD, 1));

        let sid = 0xCAFEBABE;
        let mut q = DohReassemblyQueue::with_gap_timeout(
            Duration::from_secs(10),
            Duration::from_millis(500),
        );

        // Simulate fast packets jumping across sequence 32765 -> 32766 -> 1 -> 2
        for s in 1..=32764 {
            if s % 4000 == 0 || s == 1 {
                let c = split_into_chunks(sid, s, b"warmup", 100);
                let _ = q.feed(&c[0]).unwrap();
            }
        }
        // Jump cum_ack by skipping ahead to 32765 via direct sequence near boundary
        let mut q2 = DohReassemblyQueue::with_gap_timeout(
            Duration::from_secs(10),
            Duration::from_millis(500),
        );
        // Set baseline near 32765
        let c_32765 = split_into_chunks(sid, 32765, b"p32765", 100);
        assert!(q2.feed(&c_32765[0]).unwrap().is_some());
        q2.highest_contiguous.insert(sid, 32765);

        // Lose 32766 temporarily, receive 1 and 2
        let c_1 = split_into_chunks(sid, 1, b"p1", 100);
        let c_2 = split_into_chunks(sid, 2, b"p2", 100);
        assert!(q2.feed(&c_1[0]).unwrap().is_some());
        assert!(q2.feed(&c_2[0]).unwrap().is_some());

        let (cum_ack, nacks) = q2.get_session_feedback(sid);
        assert_eq!(cum_ack, 32765);
        assert_eq!(nacks, vec![(32766, 0)]);

        // Now deliver missing 32766: cum_ack must roll smoothly past 32766 -> 2!
        let c_32766 = split_into_chunks(sid, 32766, b"p32766", 100);
        assert!(q2.feed(&c_32766[0]).unwrap().is_some());
        let (cum_ack2, nacks2) = q2.get_session_feedback(sid);
        assert_eq!(cum_ack2, 2);
        assert!(nacks2.is_empty());
    }
}

