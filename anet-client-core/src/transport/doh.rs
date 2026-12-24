use super::{ClientTransport, ConnectionResult};
use crate::auth::{AuthChannel, AuthHandler};
use crate::config::{CoreConfig, ServerConfig};
use anet_common::astp_lite::AstpLiteCipher;
use anet_common::base32;
use anet_common::dns_proto::{
    build_doh_query, build_ul_probe_qname, parse_dns_txt_response, verify_dl_probe_payload,
    DNS_PROBE_DL_QNAME_MARGIN, DNS_PROBE_MAX_DL_B64, DNS_PROBE_MAX_DL_RAW,
    DNS_PROBE_MIN_DL_B64, DNS_PROBE_MIN_DL_RAW,
};
use anet_common::doh_chunking::{
    calculate_max_chunk_payload, max_chunk_payload_for_fqdn_limit, split_into_chunks,
    MAX_DNS_FQDN_LEN, RAW_TXT_FRAME_MAGIC,
};
use anet_common::handshake_fragmentation::FragmentConfig;
use anet_common::http_help::BrowserProfile;
use anet_common::stream_framing::{frame_packet_into, read_next_packet};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use log::{debug, info, warn};
use reqwest::{Client, Url};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::{Mutex, Notify, Semaphore};

const RESOLVER_COOLDOWN_MS: u64 = 800;
const DOH_TCP_MAX_MSS: u16 = 260;
const CODEL_MAX_SOJOURN: Duration = Duration::from_secs(15);
const MAX_BULK_QUEUE_LEN: usize = 1024;
const MAX_PRIO_QUEUE_LEN: usize = 256;
const MAX_POOLED_UDP_SOCKETS_PER_RESOLVER: usize = 32;
const UDP_SOCKET_MAX_AGE: Duration = Duration::from_secs(90);
const UDP_RX_BUF_SIZE: usize = 4096;
const PROBE_ATTEMPT_TIMEOUT_MS: u64 = 750;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        if i != 10 {
            sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        }
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Inspects an outbound IP packet from the TUN interface before queuing into DoH:
/// 1. Drops IPv6 packets (`version == 6`) since the tunnel is IPv4-only.
/// 2. Intercepts IPv4 UDP packets to ports 443/853 (QUIC / HTTP/3 / DoT) and returns a synthetic
///    ICMPv4 Port Unreachable (Type 3, Code 3) reply so browsers immediately fall back to TCP (`MSS=240`)
///    without flooding the DNS tunnel with 1250B QUIC datagrams.
/// 3. Intercepts IPv4 UDP:53 DNS queries for `AAAA` (28), `HTTPS` (65), and `SVCB` (64) and returns
///    an instant synthetic DNS `NOERROR, ANCOUNT=0` (NODATA) reply so browsers only send `A` queries
///    over the DoH tunnel and never attempt HTTP/3 via `HTTPS` records.
enum TunnelPacketAction {
    Forward,
    Drop,
    SyntheticReply(Vec<u8>),
}

fn inspect_outbound_tunnel_packet(pkt: &[u8]) -> TunnelPacketAction {
    if pkt.len() < 20 {
        return TunnelPacketAction::Drop;
    }
    let version = pkt[0] >> 4;
    if version == 6 {
        return TunnelPacketAction::Drop;
    }
    if version != 4 {
        return TunnelPacketAction::Drop;
    }

    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return TunnelPacketAction::Drop;
    }
    let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
    let proto = pkt[9];

    if proto == 17 && frag_off == 0 && pkt.len() >= ihl + 8 {
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);

        // Block QUIC (UDP:443) and DoT/QUIC-DNS (UDP:853) with immediate ICMP Port Unreachable
        if dst_port == 443 || dst_port == 853 {
            let quoted_len = (ihl + 8).min(pkt.len());
            let icmp_len = 8 + quoted_len;
            let total_len = 20 + icmp_len;
            let mut reply = vec![0u8; total_len];

            reply[0] = 0x45;
            reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            reply[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            reply[8] = 64; // TTL
            reply[9] = 1; // ICMP
            reply[12..16].copy_from_slice(&pkt[16..20]); // src = original dst
            reply[16..20].copy_from_slice(&pkt[12..16]); // dst = original src
            let ip_csum = ipv4_header_checksum(&reply[0..20]);
            reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // ICMP Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
            reply[20] = 3;
            reply[21] = 3;
            reply[28..28 + quoted_len].copy_from_slice(&pkt[..quoted_len]);

            let mut sum: u32 = 0;
            let icmp_slice = &reply[20..];
            let mut i = 0;
            while i + 1 < icmp_slice.len() {
                sum += u16::from_be_bytes([icmp_slice[i], icmp_slice[i + 1]]) as u32;
                i += 2;
            }
            if i < icmp_slice.len() {
                sum += (icmp_slice[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let icmp_csum = !(sum as u16);
            reply[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

            return TunnelPacketAction::SyntheticReply(reply);
        }

        // Synthesize instant NODATA (NOERROR, ANCOUNT=0) for in-tunnel AAAA (28), SVCB (64), HTTPS (65) DNS queries
        if dst_port == 53 && pkt.len() > ihl + 8 {
            let dns_req = &pkt[ihl + 8..];
            if let Some(parsed) = anet_common::dns_proto::parse_dns_query(dns_req) {
                if matches!(
                    parsed.qtype,
                    anet_common::dns_proto::DNS_QTYPE_AAAA
                        | anet_common::dns_proto::DNS_QTYPE_SVCB
                        | anet_common::dns_proto::DNS_QTYPE_HTTPS
                ) && parsed.question_end <= dns_req.len()
                {
                    let q_section = &dns_req[12..parsed.question_end];
                    let dns_resp_len = 12 + q_section.len();
                    let udp_len = 8 + dns_resp_len;
                    let total_len = 20 + udp_len;
                    let mut reply = vec![0u8; total_len];

                    reply[0] = 0x45;
                    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                    reply[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
                    reply[8] = 64;
                    reply[9] = 17; // UDP
                    reply[12..16].copy_from_slice(&pkt[16..20]);
                    reply[16..20].copy_from_slice(&pkt[12..16]);
                    let ip_csum = ipv4_header_checksum(&reply[0..20]);
                    reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());

                    // UDP header (checksum 0 is valid for IPv4 UDP)
                    reply[20..22].copy_from_slice(&dst_port.to_be_bytes());
                    reply[22..24].copy_from_slice(&src_port.to_be_bytes());
                    reply[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());

                    // DNS Header: QR=1, RD=preserved, RA=1, RCODE=0, QDCOUNT=1, AN/NS/AR=0
                    let rd_bit = parsed.flags & 0x0100;
                    let dns_flags: u16 = 0x8080 | rd_bit;
                    reply[28..30].copy_from_slice(&parsed.tx_id.to_be_bytes());
                    reply[30..32].copy_from_slice(&dns_flags.to_be_bytes());
                    reply[32..34].copy_from_slice(&1u16.to_be_bytes());
                    reply[40..40 + q_section.len()].copy_from_slice(q_section);

                    return TunnelPacketAction::SyntheticReply(reply);
                }
            }
        }
    }

    TunnelPacketAction::Forward
}

/// Returns true if the IP packet is latency-sensitive (ICMP ping/probe, DNS port 53, or small TCP SYN/ACK/control).
fn is_priority_packet(pkt: &[u8]) -> bool {
    if pkt.len() < 20 {
        return true;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let proto = pkt[9];
        // ICMPv4 (in-tunnel RTT probe and user `ping`)
        if proto == 1 {
            return true;
        }
        // UDP DNS (port 53)
        if proto == 17 && pkt.len() >= ihl + 4 {
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            if src_port == 53 || dst_port == 53 {
                return true;
            }
        }
        // Small TCP control packets (SYN, ACK, FIN, RST)
        if proto == 6 && pkt.len() <= 100 {
            return true;
        }
    } else if version == 6 && pkt.len() >= 40 {
        let next_hdr = pkt[6];
        if next_hdr == 58 {
            return true;
        }
        if next_hdr == 17 && pkt.len() >= 44 {
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            if src_port == 53 || dst_port == 53 {
                return true;
            }
        }
        if next_hdr == 6 && pkt.len() <= 120 {
            return true;
        }
    }
    false
}

/// Clamps TCP MSS option on IPv4/IPv6 SYN / SYN-ACK packets so TCP segments fit cleanly inside DoH chunks/responses.
fn clamp_tcp_mss(pkt: &mut [u8], max_mss: u16) {
    if pkt.len() < 40 {
        return;
    }
    let version = pkt[0] >> 4;
    let tcp_start = if version == 4 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt[9] != 6 {
            return;
        }
        let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
        if frag_off != 0 {
            return;
        }
        ihl
    } else if version == 6 {
        if pkt.len() < 60 || pkt[6] != 6 {
            return;
        }
        40
    } else {
        return;
    };

    if pkt.len() < tcp_start + 20 {
        return;
    }
    let flags = pkt[tcp_start + 13];
    if (flags & 0x02) == 0 || (flags & 0x04) != 0 {
        return;
    }
    let doff = ((pkt[tcp_start + 12] >> 4) as usize) * 4;
    if doff <= 20 || pkt.len() < tcp_start + doff {
        return;
    }

    let opts_end = tcp_start + doff;
    let mut idx = tcp_start + 20;
    let mut modified = false;

    while idx < opts_end {
        let kind = pkt[idx];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= opts_end {
            break;
        }
        let opt_len = pkt[idx + 1] as usize;
        if opt_len < 2 || idx + opt_len > opts_end {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let old_mss = u16::from_be_bytes([pkt[idx + 2], pkt[idx + 3]]);
            if old_mss > max_mss {
                let new_bytes = max_mss.to_be_bytes();
                pkt[idx + 2] = new_bytes[0];
                pkt[idx + 3] = new_bytes[1];
                modified = true;
            }
            break;
        }
        idx += opt_len;
    }

    if !modified {
        return;
    }

    pkt[tcp_start + 16] = 0;
    pkt[tcp_start + 17] = 0;
    let tcp_len = pkt.len() - tcp_start;
    let mut sum: u32 = 0;

    if version == 4 {
        for i in (12..20).step_by(2) {
            sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        }
        sum += 6u32;
        sum += tcp_len as u32;
    } else {
        for i in (8..40).step_by(2) {
            sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        }
        sum += 6u32;
        sum += tcp_len as u32;
    }

    let tcp_slice = &pkt[tcp_start..];
    let mut i = 0;
    while i + 1 < tcp_slice.len() {
        sum += u16::from_be_bytes([tcp_slice[i], tcp_slice[i + 1]]) as u32;
        i += 2;
    }
    if i < tcp_slice.len() {
        sum += (tcp_slice[i] as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    let csum_bytes = csum.to_be_bytes();
    pkt[tcp_start + 16] = csum_bytes[0];
    pkt[tcp_start + 17] = csum_bytes[1];
}

struct UplinkQueueInner {
    prio: VecDeque<(Bytes, Instant)>,
    bulk: VecDeque<(Bytes, Instant)>,
    closed: bool,
}

struct DohUplinkQueue {
    inner: std::sync::Mutex<UplinkQueueInner>,
    notify: Notify,
}

impl DohUplinkQueue {
    fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(UplinkQueueInner {
                prio: VecDeque::new(),
                bulk: VecDeque::new(),
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    fn push(&self, raw_pkt: Bytes) {
        let mut vec = raw_pkt.to_vec();
        clamp_tcp_mss(&mut vec, DOH_TCP_MAX_MSS);
        let pkt = Bytes::from(vec);
        let now = Instant::now();
        let is_prio = is_priority_packet(&pkt);

        {
            let mut guard = self.inner.lock().unwrap();
            if is_prio {
                if guard.prio.len() >= MAX_PRIO_QUEUE_LEN {
                    guard.prio.pop_front();
                }
                guard.prio.push_back((pkt, now));
            } else {
                while let Some((_, ts)) = guard.bulk.front() {
                    if now.duration_since(*ts) > CODEL_MAX_SOJOURN {
                        guard.bulk.pop_front();
                    } else {
                        break;
                    }
                }
                if guard.bulk.len() >= MAX_BULK_QUEUE_LEN {
                    guard.bulk.pop_front();
                }
                guard.bulk.push_back((pkt, now));
            }
        }
        self.notify.notify_one();
    }

    fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.notify.notify_waiters();
    }

    /// Pops either a single packet or a coalesced `0x00` batch of small packets (fitting in 1 chunk `<= max_payload`).
    /// Returns `Some((payload_bytes, is_priority))` or `None` when closed and empty.
    async fn pop_batch(&self, max_payload: usize) -> Option<(Vec<u8>, bool)> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.inner.lock().unwrap();
                let now = Instant::now();

                while let Some((_, ts)) = guard.bulk.front() {
                    if now.duration_since(*ts) > CODEL_MAX_SOJOURN {
                        guard.bulk.pop_front();
                    } else {
                        break;
                    }
                }

                let first_opt = if let Some((pkt, _)) = guard.prio.pop_front() {
                    Some((pkt, true))
                } else {
                    guard.bulk.pop_front().map(|(pkt, _)| (pkt, false))
                };

                if let Some((first_pkt, mut is_prio)) = first_opt {
                    // If the first packet is small enough that another packet might fit inside a single chunk (`max_payload`),
                    // greedily coalesce waiting packets so multiple small packets (ACKs, pings, DNS) use just 1 DNS query!
                    if 1 + 2 + first_pkt.len() + 22 <= max_payload {
                        let mut packets: Vec<Bytes> = Vec::with_capacity(4);
                        let mut total_raw = first_pkt.len();
                        packets.push(first_pkt);

                        while packets.len() < 6 {
                            let next_opt = if let Some((p, _)) = guard.prio.pop_front() {
                                Some((p, true))
                            } else {
                                guard.bulk.pop_front().map(|(p, _)| (p, false))
                            };

                            let Some((next_pkt, next_prio)) = next_opt else {
                                break;
                            };

                            let needed = if packets.len() == 1 {
                                1 + 2 + total_raw + 2 + next_pkt.len()
                            } else {
                                total_raw + 2 + next_pkt.len()
                            };

                            if needed <= max_payload {
                                total_raw = needed;
                                is_prio = is_prio || next_prio;
                                packets.push(next_pkt);
                            } else {
                                if next_prio {
                                    guard.prio.push_front((next_pkt, now));
                                } else {
                                    guard.bulk.push_front((next_pkt, now));
                                }
                                break;
                            }
                        }

                        if packets.len() == 1 {
                            return Some((packets[0].to_vec(), is_prio));
                        } else {
                            let mut buf = Vec::with_capacity(total_raw);
                            buf.push(0x00);
                            for p in &packets {
                                buf.extend_from_slice(&(p.len() as u16).to_be_bytes());
                                buf.extend_from_slice(p);
                            }
                            return Some((buf, is_prio));
                        }
                    } else {
                        return Some((first_pkt.to_vec(), is_prio));
                    }
                }

                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct PartialDownlinkPacket {
    total_frags: u8,
    received: u8,
    frags: Vec<Option<Bytes>>,
    created_at: Instant,
}

const REORDER_GAP_TIMEOUT: Duration = Duration::from_millis(2400);
const REORDER_MAX_WINDOW: usize = 512;

struct DohDownlinkState {
    seen_seqs: VecDeque<u32>,
    partials: HashMap<u16, PartialDownlinkPacket>,
    cum_ack_seq: u32,
    reorder_buf: std::collections::BTreeMap<u32, (BytesMut, Instant)>,
    dl_feedback: Arc<AtomicU64>,
}

impl DohDownlinkState {
    fn new(dl_feedback: Arc<AtomicU64>) -> Self {
        Self {
            seen_seqs: VecDeque::with_capacity(1024),
            partials: HashMap::new(),
            cum_ack_seq: 0,
            reorder_buf: std::collections::BTreeMap::new(),
            dl_feedback,
        }
    }

    fn check_and_record_seq(&mut self, seq: u32) -> bool {
        if self.seen_seqs.contains(&seq) || seq.saturating_add(1024) <= self.cum_ack_seq {
            self.update_feedback_atomic();
            return false;
        }
        if self.seen_seqs.len() >= 1024 {
            self.seen_seqs.pop_front();
        }
        self.seen_seqs.push_back(seq);
        true
    }

    fn update_feedback_atomic(&self) {
        let mut sack_bitmap = 0u16;
        for bit in 0..16u32 {
            let target = self.cum_ack_seq.wrapping_add(1 + bit);
            if self.reorder_buf.contains_key(&target) || self.seen_seqs.contains(&target) {
                sack_bitmap |= 1u16 << bit;
            }
        }
        let packed = ((self.cum_ack_seq as u64) << 16) | (sack_bitmap as u64);
        self.dl_feedback.store(packed, Ordering::Release);
    }

    fn insert_and_drain_ordered(&mut self, seq: u32, framed_bytes: BytesMut) -> BytesMut {
        let now = Instant::now();
        // If a late frame arrives after a gap flush (`seq <= self.cum_ack_seq`) and was not in `seen_seqs`,
        // deliver it immediately rather than buffering or discarding it!
        if self.cum_ack_seq > 0 && seq <= self.cum_ack_seq {
            self.update_feedback_atomic();
            return framed_bytes;
        }

        if self.cum_ack_seq == 0 && seq == 1 {
            self.cum_ack_seq = 1;
            let mut out = framed_bytes;
            while let Some((&next_seq, _)) = self.reorder_buf.iter().next() {
                if next_seq == self.cum_ack_seq + 1 {
                    let (buf, _) = self.reorder_buf.remove(&next_seq).unwrap();
                    out.extend_from_slice(&buf);
                    self.cum_ack_seq = next_seq;
                } else {
                    break;
                }
            }
            self.update_feedback_atomic();
            return out;
        }

        if seq == self.cum_ack_seq + 1 {
            self.cum_ack_seq = seq;
            let mut out = framed_bytes;
            while let Some((&next_seq, _)) = self.reorder_buf.iter().next() {
                if next_seq == self.cum_ack_seq + 1 {
                    let (buf, _) = self.reorder_buf.remove(&next_seq).unwrap();
                    out.extend_from_slice(&buf);
                    self.cum_ack_seq = next_seq;
                } else {
                    break;
                }
            }
            self.update_feedback_atomic();
            return out;
        }

        // Out-of-order frame (seq > cum_ack_seq + 1): store in reorder_buf
        self.reorder_buf.insert(seq, (framed_bytes, now));

        // If any gap is older than REORDER_GAP_TIMEOUT or buffer exceeds REORDER_MAX_WINDOW, flush past the gap
        let mut out = BytesMut::new();
        loop {
            let should_flush_gap = if self.reorder_buf.len() >= REORDER_MAX_WINDOW {
                true
            } else if let Some((_, (_, first_ts))) = self.reorder_buf.iter().next() {
                now.duration_since(*first_ts) >= REORDER_GAP_TIMEOUT
            } else {
                false
            };

            if !should_flush_gap {
                break;
            }

            let Some((&first_seq, _)) = self.reorder_buf.iter().next() else {
                break;
            };
            let (buf, _) = self.reorder_buf.remove(&first_seq).unwrap();
            out.extend_from_slice(&buf);
            if first_seq > self.cum_ack_seq {
                self.cum_ack_seq = first_seq;
            }

            while let Some((&next_seq, _)) = self.reorder_buf.iter().next() {
                if next_seq <= self.cum_ack_seq + 1 {
                    let (nbuf, _) = self.reorder_buf.remove(&next_seq).unwrap();
                    out.extend_from_slice(&nbuf);
                    if next_seq > self.cum_ack_seq {
                        self.cum_ack_seq = next_seq;
                    }
                } else {
                    break;
                }
            }
        }

        self.update_feedback_atomic();
        out
    }

    fn feed_fragment(&mut self, pkt_id: u16, frag_idx: u8, total_frags: u8, data: &[u8]) -> Option<Bytes> {
        if total_frags == 0 || frag_idx >= total_frags || total_frags > 16 {
            return None;
        }
        let now = Instant::now();
        self.partials
            .retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(8));

        let entry = self
            .partials
            .entry(pkt_id)
            .or_insert_with(|| PartialDownlinkPacket {
                total_frags,
                received: 0,
                frags: vec![None; total_frags as usize],
                created_at: now,
            });

        let idx = frag_idx as usize;
        if idx < entry.frags.len() && entry.frags[idx].is_none() {
            entry.frags[idx] = Some(Bytes::copy_from_slice(data));
            entry.received += 1;
        }

        if entry.received == entry.total_frags {
            let done = self.partials.remove(&pkt_id).unwrap();
            let mut full = BytesMut::new();
            for f in done.frags.into_iter().flatten() {
                full.extend_from_slice(&f);
            }
            return Some(full.freeze());
        }
        None
    }
}

const UPLINK_ARQ_RTO: Duration = Duration::from_millis(320);
const UPLINK_NACK_FAST_DELAY: Duration = Duration::from_millis(90);
const UPLINK_MAX_INFLIGHT_PKTS: usize = 256;
const UPLINK_MAX_CHUNK_RETRIES: u8 = 6;

struct InflightUplinkPacket {
    chunks: Vec<Vec<u8>>,
    acked_mask: u16,
    last_sent: Vec<Instant>,
    retries: Vec<u8>,
}

struct UplinkArqState {
    enabled: bool,
    cum_ack: u32,
    inflight: std::collections::BTreeMap<u32, InflightUplinkPacket>,
    retransmit_chunks: VecDeque<Vec<u8>>,
}

impl UplinkArqState {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            cum_ack: 0,
            inflight: std::collections::BTreeMap::new(),
            retransmit_chunks: VecDeque::new(),
        }
    }

    fn record_sent_packet(&mut self, seq: u32, chunks: &[Vec<u8>]) {
        if !self.enabled || chunks.is_empty() || chunks.len() > 16 {
            return;
        }
        while self.inflight.len() >= UPLINK_MAX_INFLIGHT_PKTS {
            if let Some(&oldest) = self.inflight.keys().next() {
                self.inflight.remove(&oldest);
            } else {
                break;
            }
        }
        let now = Instant::now();
        let n = chunks.len();
        self.inflight.insert(
            seq,
            InflightUplinkPacket {
                chunks: chunks.to_vec(),
                acked_mask: 0,
                last_sent: vec![now; n],
                retries: vec![0; n],
            },
        );
    }

    fn process_ack_txt(&mut self, txt_str: &str) {
        if !self.enabled {
            return;
        }
        // Format: "OK:<ul_cum_ack_hex>[:<pkt_seq_hex>:<recv_mask_hex>...]"
        let Some(rest) = txt_str.strip_prefix("OK:") else {
            return;
        };
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.is_empty() {
            return;
        }
        let Ok(cum_ack) = u32::from_str_radix(parts[0], 16) else {
            return;
        };
        if cum_ack > self.cum_ack {
            self.cum_ack = cum_ack;
        }
        let c_ack = self.cum_ack;
        if c_ack > 0 {
            self.inflight.retain(|&seq, _| seq > c_ack);
        }

        let now = Instant::now();
        let mut idx = 1;
        while idx + 1 < parts.len() {
            if let (Ok(pkt_seq), Ok(recv_mask)) = (
                u32::from_str_radix(parts[idx], 16),
                u16::from_str_radix(parts[idx + 1], 16),
            ) {
                if let Some(entry) = self.inflight.get_mut(&pkt_seq) {
                    entry.acked_mask |= recv_mask;
                    let total = entry.chunks.len();
                    let full_mask = if total >= 16 {
                        0xFFFF
                    } else {
                        (1u16 << total) - 1
                    };
                    if (entry.acked_mask & full_mask) == full_mask {
                        self.inflight.remove(&pkt_seq);
                    } else {
                        for c_idx in 0..total {
                            if (entry.acked_mask & (1u16 << c_idx)) == 0
                                && now.duration_since(entry.last_sent[c_idx])
                                    >= UPLINK_NACK_FAST_DELAY
                                && entry.retries[c_idx] < UPLINK_MAX_CHUNK_RETRIES
                            {
                                entry.last_sent[c_idx] = now;
                                entry.retries[c_idx] += 1;
                                if self.retransmit_chunks.len() < 128 {
                                    self.retransmit_chunks
                                        .push_back(entry.chunks[c_idx].clone());
                                }
                            }
                        }
                    }
                }
            }
            idx += 2;
        }
    }

    fn collect_rto_retransmits(&mut self) -> Vec<Vec<u8>> {
        if !self.enabled {
            return Vec::new();
        }
        let now = Instant::now();
        let mut expired_pkts = Vec::new();

        for (&seq, entry) in self.inflight.iter_mut() {
            let total = entry.chunks.len();
            let mut all_dead = true;
            for c_idx in 0..total {
                if (entry.acked_mask & (1u16 << c_idx)) != 0 {
                    continue;
                }
                if entry.retries[c_idx] >= UPLINK_MAX_CHUNK_RETRIES {
                    continue;
                }
                all_dead = false;
                if now.duration_since(entry.last_sent[c_idx]) >= UPLINK_ARQ_RTO {
                    entry.last_sent[c_idx] = now;
                    entry.retries[c_idx] += 1;
                    if self.retransmit_chunks.len() < 128 {
                        self.retransmit_chunks
                            .push_back(entry.chunks[c_idx].clone());
                    }
                }
            }
            if all_dead {
                expired_pkts.push(seq);
            }
        }

        for seq in expired_pkts {
            self.inflight.remove(&seq);
        }

        let mut out = Vec::with_capacity(self.retransmit_chunks.len().min(16));
        while out.len() < 16 {
            let Some(chunk) = self.retransmit_chunks.pop_front() else {
                break;
            };
            out.push(chunk);
        }
        out
    }
}

/// Processes a DNS response body (from either a `poll.` query or a piggybacked Uplink chunk query).
/// Returns `Ok(true)` if downlink tunnel packet(s) were received (including buffered out-of-order frames).
async fn process_downlink_dns_body(
    body: &[u8],
    cipher: &AstpLiteCipher,
    session_id: u32,
    dl_state: &Mutex<DohDownlinkState>,
    ul_arq: &std::sync::Mutex<UplinkArqState>,
    tunnel_write: &Mutex<WriteHalf<tokio::io::DuplexStream>>,
    poll_burst_notify: &Notify,
) -> Result<bool> {
    let Some(txt_data) = parse_dns_txt_response(body) else {
        return Ok(false);
    };
    if txt_data.is_empty() {
        return Ok(false);
    }
    let mut raw_payload = if txt_data.first() == Some(&RAW_TXT_FRAME_MAGIC) {
        txt_data[1..].to_vec()
    } else {
        if txt_data == b"OK" || txt_data == b"ACK" {
            return Ok(false);
        }
        if txt_data.starts_with(b"OK:") {
            if let Ok(txt_str) = std::str::from_utf8(&txt_data) {
                ul_arq.lock().unwrap().process_ack_txt(txt_str);
            }
            return Ok(false);
        }
        let Ok(decoded) = BASE64_STANDARD.decode(&txt_data) else {
            return Ok(false);
        };
        decoded
    };
    if raw_payload.len() < 4 {
        return Ok(false);
    }

    let wire_seq = u32::from_be_bytes(raw_payload[0..4].try_into().unwrap());
    let more_data_pending = (wire_seq & 0x8000_0000) != 0;
    let seq = wire_seq & 0x7FFF_FFFF;
    let ciphertext = &mut raw_payload[4..];

    if more_data_pending {
        poll_burst_notify.notify_waiters();
    }

    let ready_to_write = {
        let mut state = dl_state.lock().await;
        if !state.check_and_record_seq(seq) {
            return Ok(more_data_pending);
        }

        cipher.apply_keystream(seq, session_id, ciphertext);

        let mut frame_buf = BytesMut::new();
        match ciphertext.first().copied() {
            Some(0x00) => {
                // Batched packets: [0x00, len_be16, pkt1, len_be16, pkt2, ...]
                let mut pos = 1;
                while pos + 2 <= ciphertext.len() {
                    let pkt_len =
                        u16::from_be_bytes([ciphertext[pos], ciphertext[pos + 1]]) as usize;
                    pos += 2;
                    if pos + pkt_len <= ciphertext.len() {
                        let mut pkt_vec = ciphertext[pos..pos + pkt_len].to_vec();
                        clamp_tcp_mss(&mut pkt_vec, DOH_TCP_MAX_MSS);
                        frame_packet_into(&mut frame_buf, &pkt_vec);
                        pos += pkt_len;
                    } else {
                        break;
                    }
                }
            }
            Some(0x01) => {
                // Fragmented oversized packet: [0x01, pkt_id_be16, frag_idx, total_frags, data...]
                if ciphertext.len() > 5 {
                    let pkt_id = u16::from_be_bytes([ciphertext[1], ciphertext[2]]);
                    let frag_idx = ciphertext[3];
                    let total_frags = ciphertext[4];
                    if let Some(full_pkt) =
                        state.feed_fragment(pkt_id, frag_idx, total_frags, &ciphertext[5..])
                    {
                        let mut pkt_vec = full_pkt.to_vec();
                        clamp_tcp_mss(&mut pkt_vec, DOH_TCP_MAX_MSS);
                        frame_packet_into(&mut frame_buf, &pkt_vec);
                    }
                }
            }
            Some(_) => {
                clamp_tcp_mss(ciphertext, DOH_TCP_MAX_MSS);
                frame_packet_into(&mut frame_buf, ciphertext);
            }
            None => {}
        }

        state.insert_and_drain_ordered(seq, frame_buf)
    };

    if !ready_to_write.is_empty() {
        let mut guard = tunnel_write.lock().await;
        guard
            .write_all(&ready_to_write)
            .await
            .context("Tunnel stream closed")?;
    }

    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolverCaps {
    raw_txt_supported: bool,
    max_dl_bytes: usize,
    max_ul_fqdn: usize,
}

impl Default for ResolverCaps {
    fn default() -> Self {
        Self {
            raw_txt_supported: false,
            max_dl_bytes: 310,
            max_ul_fqdn: MAX_DNS_FQDN_LEN,
        }
    }
}

impl ResolverCaps {
    fn encode_poll_cap_hex(&self) -> String {
        let flags: u8 = if self.raw_txt_supported { 0x01 } else { 0x00 };
        let dl_u16 = self.max_dl_bytes.clamp(128, 1150) as u16;
        format!("{:02x}{:04x}", flags, dl_u16)
    }
}

struct PooledUdpSocket {
    sock: Arc<tokio::net::UdpSocket>,
    remote_addr: std::net::SocketAddr,
    created_at: Instant,
}

struct ResolverPool {
    urls: Vec<String>,
    dns_targets: Vec<Option<std::net::SocketAddr>>,
    caps: Vec<ResolverCaps>,
    udp_pools: Vec<std::sync::Mutex<VecDeque<PooledUdpSocket>>>,
    profile: BrowserProfile,
    cooldown_until_ms: Vec<AtomicU64>,
    consec_failures: Vec<AtomicU32>,
    ema_rtt_ms: Vec<AtomicU64>,
    total_sent: Vec<AtomicU64>,
    total_failed: Vec<AtomicU64>,
    cursor: AtomicUsize,
}

impl ResolverPool {
    fn new(
        urls: Vec<String>,
        dns_targets: Vec<Option<std::net::SocketAddr>>,
        caps: Vec<ResolverCaps>,
        initial_rtts: Option<&[u64]>,
        profile: BrowserProfile,
    ) -> Self {
        let n = urls.len();
        let cooldown_until_ms = (0..n).map(|_| AtomicU64::new(0)).collect();
        let consec_failures = (0..n).map(|_| AtomicU32::new(0)).collect();
        let ema_rtt_ms = (0..n)
            .map(|i| {
                let seed = initial_rtts
                    .and_then(|v| v.get(i).copied())
                    .unwrap_or(120)
                    .clamp(5, 2000);
                AtomicU64::new(seed)
            })
            .collect();
        let total_sent = (0..n).map(|_| AtomicU64::new(0)).collect();
        let total_failed = (0..n).map(|_| AtomicU64::new(0)).collect();
        let udp_pools = (0..n)
            .map(|_| std::sync::Mutex::new(VecDeque::with_capacity(MAX_POOLED_UDP_SOCKETS_PER_RESOLVER)))
            .collect();
        Self {
            urls,
            dns_targets,
            caps,
            udp_pools,
            profile,
            cooldown_until_ms,
            consec_failures,
            ema_rtt_ms,
            total_sent,
            total_failed,
            cursor: AtomicUsize::new(0),
        }
    }

    fn checkout_udp_socket(
        &self,
        idx: usize,
        remote_addr: std::net::SocketAddr,
    ) -> Option<PooledUdpSocket> {
        let mut guard = self.udp_pools[idx].lock().unwrap();
        let mut drain_buf = [0u8; 64];
        while let Some(candidate) = guard.pop_front() {
            if candidate.remote_addr != remote_addr
                || candidate.created_at.elapsed() >= UDP_SOCKET_MAX_AGE
            {
                continue;
            }
            let mut clean = true;
            for _ in 0..16 {
                match candidate.sock.try_recv(&mut drain_buf) {
                    Ok(_) => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        clean = false;
                        break;
                    }
                }
            }
            if clean {
                return Some(candidate);
            }
        }
        None
    }

    fn return_udp_socket(&self, idx: usize, pooled: PooledUdpSocket) {
        if pooled.created_at.elapsed() >= UDP_SOCKET_MAX_AGE {
            return;
        }
        let mut guard = self.udp_pools[idx].lock().unwrap();
        if guard.len() < MAX_POOLED_UDP_SOCKETS_PER_RESOLVER {
            guard.push_back(pooled);
        }
    }

    /// Computes a composite Least-Loss / Least-Latency score (`ema_rtt_ms * (1 + 8 * loss_rate)`).
    fn resolver_score(&self, idx: usize) -> u64 {
        let sent = self.total_sent[idx].load(Ordering::Relaxed).max(1);
        let failed = self.total_failed[idx].load(Ordering::Relaxed).min(sent);
        let rtt = self.ema_rtt_ms[idx].load(Ordering::Relaxed).clamp(10, 2000);
        let loss_permille = (failed * 1000) / sent;
        (rtt * (1000 + loss_permille * 8)) / 1000
    }

    /// Selects the next healthy resolver using BalancingLeastLoss with round-robin tie-breaking.
    fn next_healthy(&self) -> (usize, &str) {
        let n = self.urls.len();
        let now = now_epoch_ms();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);

        let mut best_idx = None;
        let mut best_score = u64::MAX;

        for offset in 0..n {
            let idx = (start + offset) % n;
            let until = self.cooldown_until_ms[idx].load(Ordering::Relaxed);
            if now >= until {
                let score = self.resolver_score(idx);
                // Allow a 25ms band for round-robin rotation among similarly performing resolvers
                if best_idx.is_none() || score + 25 < best_score {
                    best_score = score;
                    best_idx = Some(idx);
                }
            }
        }

        if let Some(idx) = best_idx {
            return (idx, &self.urls[idx]);
        }

        // All resolvers are in cooldown: pick the one whose cooldown expires soonest
        let mut fallback_idx = start % n;
        let mut best_until = u64::MAX;
        for idx in 0..n {
            let until = self.cooldown_until_ms[idx].load(Ordering::Relaxed);
            if until < best_until {
                best_until = until;
                fallback_idx = idx;
            }
        }
        (fallback_idx, &self.urls[fallback_idx])
    }

    /// Selects up to `count` distinct healthy resolvers ordered by BalancingLeastLoss score.
    fn select_distinct_healthy(&self, count: usize) -> Vec<(usize, String)> {
        let n = self.urls.len();
        let target = count.clamp(1, n.max(1));
        let now = now_epoch_ms();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);

        let mut candidates: Vec<(usize, bool, u64)> = (0..n)
            .map(|offset| {
                let idx = (start + offset) % n;
                let healthy = now >= self.cooldown_until_ms[idx].load(Ordering::Relaxed);
                let score = self.resolver_score(idx);
                (idx, healthy, score)
            })
            .collect();

        candidates.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| (a.2 / 25).cmp(&(b.2 / 25)))
        });

        candidates
            .into_iter()
            .take(target)
            .map(|(idx, _, _)| (idx, self.urls[idx].clone()))
            .collect()
    }

    fn mark_failed(&self, idx: usize) {
        self.total_failed[idx].fetch_add(1, Ordering::Relaxed);
        let streak = self.consec_failures[idx].fetch_add(1, Ordering::Relaxed) + 1;
        if streak >= 2 {
            let until = now_epoch_ms() + RESOLVER_COOLDOWN_MS;
            self.cooldown_until_ms[idx].store(until, Ordering::Relaxed);
        }
    }

    fn mark_success(&self, idx: usize, rtt_ms: u64) {
        self.consec_failures[idx].store(0, Ordering::Relaxed);
        self.cooldown_until_ms[idx].store(0, Ordering::Relaxed);
        let prev = self.ema_rtt_ms[idx].load(Ordering::Relaxed);
        let updated = ((prev * 7) + rtt_ms.clamp(5, 2000)) / 8;
        self.ema_rtt_ms[idx].store(updated, Ordering::Relaxed);
    }

    /// Sends a single attempt to a specific resolver index (supporting both `doh://`/`https://` and `dns://`)
    /// using pooled UDP sockets for `dns://` and validating DNS RCODE == 0 and TC == 0.
    async fn send_once_to_resolver(
        &self,
        client: &Client,
        idx: usize,
        resolver_url: &str,
        query_bytes: &[u8],
        attempt_timeout: Duration,
    ) -> Result<Bytes> {
        self.total_sent[idx].fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();

        if let Some(dns_rest) = resolver_url.strip_prefix("dns://") {
            let pre_resolved = self.dns_targets.get(idx).copied().flatten();
            let host_port = dns_rest.trim_end_matches('/');
            let target_str = if host_port.contains(':') {
                host_port.to_string()
            } else {
                format!("{}:53", host_port)
            };

            let remote_addr = if let Some(addr) = pre_resolved {
                addr
            } else {
                let mut addrs = tokio::net::lookup_host(&target_str)
                    .await
                    .context("DNS resolver lookup failed")?;
                addrs
                    .find(|a| a.is_ipv4())
                    .or_else(|| addrs.next())
                    .context("No socket address resolved for DNS resolver")?
            };

            let pooled = match self.checkout_udp_socket(idx, remote_addr) {
                Some(p) => p,
                None => {
                    let bind_addr = if remote_addr.is_ipv6() {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    };
                    let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
                    sock.connect(remote_addr).await?;
                    PooledUdpSocket {
                        sock: Arc::new(sock),
                        remote_addr,
                        created_at: Instant::now(),
                    }
                }
            };

            let sock = pooled.sock.clone();
            let io_fut = async {
                sock.send(query_bytes).await?;
                let mut rx_buf = vec![0u8; UDP_RX_BUF_SIZE];
                for _ in 0..8 {
                    let n = sock.recv(&mut rx_buf).await?;
                    if n >= 12 && (query_bytes.len() < 2 || rx_buf[0..2] == query_bytes[0..2]) {
                        rx_buf.truncate(n);
                        return Ok::<Vec<u8>, anyhow::Error>(rx_buf);
                    }
                }
                bail!("DNS resolver {} txid mismatch", resolver_url)
            };

            match tokio::time::timeout(attempt_timeout, io_fut).await {
                Ok(Ok(body)) => {
                    let flags = u16::from_be_bytes([body[2], body[3]]);
                    let rcode = flags & 0x000F;
                    let truncated = (flags & 0x0200) != 0;
                    if !truncated {
                        self.return_udp_socket(idx, pooled);
                    }
                    if truncated {
                        self.mark_failed(idx);
                        bail!("DNS resolver {} truncated response (TC=1)", resolver_url);
                    }
                    if rcode == 0 {
                        self.mark_success(idx, started.elapsed().as_millis() as u64);
                        return Ok(Bytes::from(body));
                    } else {
                        self.mark_failed(idx);
                        bail!("DNS resolver {} DNS RCODE {}", resolver_url, rcode);
                    }
                }
                Ok(Err(e)) => {
                    self.mark_failed(idx);
                    return Err(e);
                }
                Err(_) => {
                    self.mark_failed(idx);
                    bail!("DNS resolver {} timed out", resolver_url);
                }
            }
        }

        let http_url = if let Some(rest) = resolver_url.strip_prefix("doh://") {
            format!("https://{}", rest)
        } else {
            resolver_url.to_string()
        };

        let req = self
            .profile
            .apply_to_reqwest(client.post(&http_url), None, None)
            .timeout(attempt_timeout)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(query_bytes.to_vec());

        match req.send().await {
            Ok(res) if res.status().is_success() => match res.bytes().await {
                Ok(body) => {
                    if body.len() >= 12 {
                        let flags = u16::from_be_bytes([body[2], body[3]]);
                        let rcode = flags & 0x000F;
                        let truncated = (flags & 0x0200) != 0;
                        if rcode == 0 && !truncated {
                            self.mark_success(idx, started.elapsed().as_millis() as u64);
                            Ok(body)
                        } else {
                            self.mark_failed(idx);
                            bail!(
                                "Resolver {} DNS RCODE {} (TC={})",
                                resolver_url,
                                rcode,
                                truncated as u8
                            )
                        }
                    } else {
                        self.mark_failed(idx);
                        bail!("Resolver {} short DNS body", resolver_url)
                    }
                }
                Err(e) => {
                    self.mark_failed(idx);
                    Err(anyhow::Error::from(e))
                }
            },
            Ok(res) => {
                self.mark_failed(idx);
                bail!("Resolver {} HTTP {}", resolver_url, res.status())
            }
            Err(e) => {
                self.mark_failed(idx);
                Err(anyhow::Error::from(e))
            }
        }
    }

    /// Sends `dup_count` copies of the DNS query in parallel across distinct resolvers (MasterDnsVPN-style hedging).
    /// Returns immediately as soon as the fastest copy succeeds, while any remaining in-flight copy continues in background.
    async fn send_query_hedged(
        self: &Arc<Self>,
        client: &Client,
        query_bytes: &[u8],
        attempt_timeout: Duration,
        dup_count: usize,
    ) -> Result<Bytes> {
        let targets = self.select_distinct_healthy(dup_count);
        if targets.len() <= 1 {
            return self
                .send_query_reliable(client, query_bytes, attempt_timeout)
                .await;
        }

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(targets.len());
        for (idx, url) in targets {
            let pool = self.clone();
            let c = client.clone();
            let q = query_bytes.to_vec();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let res = pool
                    .send_once_to_resolver(&c, idx, &url, &q, attempt_timeout)
                    .await;
                let _ = tx_c.send(res).await;
            });
        }
        drop(tx);

        let mut last_err = None;
        while let Some(res) = rx.recv().await {
            match res {
                Ok(body) => return Ok(body),
                Err(e) => last_err = Some(e),
            }
        }

        if let Ok(fallback) = self
            .send_query_reliable(client, query_bytes, attempt_timeout)
            .await
        {
            return Ok(fallback);
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("All hedged DoH resolvers failed")))
    }

    /// Sends a handshake chunk with distinct salted QNAMEs across hedged copies and retries
    /// so recursive resolvers never coalesce copies or return cached SERVFAIL.
    async fn send_hs_chunk_hedged(
        self: &Arc<Self>,
        client: &Client,
        temp_session_id: u32,
        idx: usize,
        total: usize,
        chunk: &[u8],
        domain_zone: &str,
        attempt_timeout: Duration,
        dup_count: usize,
    ) -> Result<Bytes> {
        let targets = self.select_distinct_healthy(dup_count);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(targets.len().max(1));

        for (copy_idx, (res_idx, url)) in targets.into_iter().enumerate() {
            let salt = if copy_idx == 0 {
                0
            } else {
                rand::random::<u16>() | 1
            };
            let q = build_salted_hs_query(temp_session_id, idx, total, chunk, domain_zone, salt);
            let pool = self.clone();
            let c = client.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let res = pool
                    .send_once_to_resolver(&c, res_idx, &url, &q, attempt_timeout)
                    .await;
                let _ = tx_c.send(res).await;
            });
        }
        drop(tx);

        let mut last_err = None;
        while let Some(res) = rx.recv().await {
            match res {
                Ok(body) => return Ok(body),
                Err(e) => last_err = Some(e),
            }
        }

        // Reliable failover with fresh salted QNAME per attempt
        let max_attempts = self.urls.len().clamp(2, 4);
        for _ in 0..max_attempts {
            let (res_idx, resolver_url) = self.next_healthy();
            let salt = rand::random::<u16>() | 1;
            let q = build_salted_hs_query(temp_session_id, idx, total, chunk, domain_zone, salt);
            match self
                .send_once_to_resolver(client, res_idx, resolver_url, &q, attempt_timeout)
                .await
            {
                Ok(body) => return Ok(body),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("All hedged DoH resolvers failed")))
    }

    /// Sends an Uplink Data Chunk across `dup_count` distinct resolvers using unique salted QNAMEs
    /// and processes EVERY successful response body through `process_downlink_dns_body` so no
    /// piggybacked downlink frame from a secondary hedged copy is ever discarded.
    #[allow(clippy::too_many_arguments)]
    async fn send_data_chunk_hedged(
        self: &Arc<Self>,
        client: &Client,
        chunk: &[u8],
        domain_zone: &str,
        attempt_timeout: Duration,
        dup_count: usize,
        initial_salt: bool,
        cipher: &Arc<AstpLiteCipher>,
        session_id: u32,
        dl_state: &Arc<Mutex<DohDownlinkState>>,
        ul_arq: &Arc<std::sync::Mutex<UplinkArqState>>,
        tunnel_write: &Arc<Mutex<WriteHalf<tokio::io::DuplexStream>>>,
        burst_notify: &Arc<Notify>,
    ) -> Result<()> {
        // Always plan for at least 2 candidate resolvers so if dup_count == 1 and the primary takes > 165ms,
        // we can fire a staggered speculative backup copy without waiting for a full timeout!
        let candidate_count = dup_count.max(2);
        let targets = self.select_distinct_healthy(candidate_count);
        let immediate_count = dup_count.clamp(1, targets.len().max(1));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<()>>(targets.len().max(1));

        for (copy_idx, &(res_idx, ref url)) in targets.iter().take(immediate_count).enumerate() {
            let salt = if copy_idx == 0 && !initial_salt {
                0
            } else {
                rand::random::<u16>() | 1
            };
            let q = build_salted_data_query(chunk, domain_zone, salt);
            let pool = self.clone();
            let c = client.clone();
            let url_c = url.clone();
            let cip = cipher.clone();
            let dl = dl_state.clone();
            let ul = ul_arq.clone();
            let tw = tunnel_write.clone();
            let bn = burst_notify.clone();
            let tx_c = tx.clone();

            tokio::spawn(async move {
                match pool
                    .send_once_to_resolver(&c, res_idx, &url_c, &q, attempt_timeout)
                    .await
                {
                    Ok(body) => {
                        let _ = process_downlink_dns_body(
                            &body,
                            &cip,
                            session_id,
                            &dl,
                            &ul,
                            &tw,
                            &bn,
                        )
                        .await;
                        let _ = tx_c.send(Ok(())).await;
                    }
                    Err(e) => {
                        let _ = tx_c.send(Err(e)).await;
                    }
                }
            });
        }

        // If dup_count == 1 and we have a second candidate resolver, wait up to 165ms for the primary
        // before launching a speculative backup copy on the second resolver.
        if immediate_count == 1 && targets.len() >= 2 {
            tokio::select! {
                first_res = rx.recv() => {
                    if let Some(Ok(())) = first_res {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(165)) => {}
            }

            // Launch staggered backup copy on second resolver
            let (backup_idx, ref backup_url) = targets[1];
            let salt = rand::random::<u16>() | 1;
            let q = build_salted_data_query(chunk, domain_zone, salt);
            let pool = self.clone();
            let c = client.clone();
            let url_c = backup_url.clone();
            let cip = cipher.clone();
            let dl = dl_state.clone();
            let ul = ul_arq.clone();
            let tw = tunnel_write.clone();
            let bn = burst_notify.clone();
            let tx_c = tx.clone();

            tokio::spawn(async move {
                match pool
                    .send_once_to_resolver(&c, backup_idx, &url_c, &q, attempt_timeout)
                    .await
                {
                    Ok(body) => {
                        let _ = process_downlink_dns_body(
                            &body,
                            &cip,
                            session_id,
                            &dl,
                            &ul,
                            &tw,
                            &bn,
                        )
                        .await;
                        let _ = tx_c.send(Ok(())).await;
                    }
                    Err(e) => {
                        let _ = tx_c.send(Err(e)).await;
                    }
                }
            });
        }
        drop(tx);

        let mut last_err = None;
        while let Some(res) = rx.recv().await {
            match res {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }

        // All initial hedged copies failed: retry sequentially across healthy resolvers with fresh salt
        let max_attempts = self.urls.len().clamp(2, 3);
        for _ in 0..max_attempts {
            let (res_idx, resolver_url) = self.next_healthy();
            let salt = rand::random::<u16>() | 1;
            let q = build_salted_data_query(chunk, domain_zone, salt);
            match self
                .send_once_to_resolver(client, res_idx, resolver_url, &q, attempt_timeout)
                .await
            {
                Ok(body) => {
                    let _ = process_downlink_dns_body(
                        &body,
                        cipher,
                        session_id,
                        dl_state,
                        ul_arq,
                        tunnel_write,
                        burst_notify,
                    )
                    .await;
                    return Ok(());
                }
                Err(e) => {
                    debug!("[DoH] Resolver {} failed on retry: {}", resolver_url, e);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("All DoH resolvers failed for data chunk")))
    }

    /// Sends a DoH DNS wire query with a fast per-attempt timeout, checking DNS RCODE and failing over across resolvers.
    async fn send_query_reliable(
        &self,
        client: &Client,
        query_bytes: &[u8],
        attempt_timeout: Duration,
    ) -> Result<Bytes> {
        let max_attempts = self.urls.len().clamp(2, 4);
        let mut last_err = None;

        for _ in 0..max_attempts {
            let (idx, resolver_url) = self.next_healthy();
            match self
                .send_once_to_resolver(client, idx, resolver_url, query_bytes, attempt_timeout)
                .await
            {
                Ok(body) => return Ok(body),
                Err(e) => {
                    debug!("[DoH] Resolver {} failed: {}", resolver_url, e);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("All DoH resolvers failed")))
    }

    /// Sends a resolver-capability-aware `poll.` query across resolvers, tailoring `raw_txt` and `max_dl_bytes`
    /// to whichever resolver handles the attempt.
    async fn send_poll_reliable<F>(
        &self,
        client: &Client,
        build_query: F,
        attempt_timeout: Duration,
    ) -> Result<Bytes>
    where
        F: Fn(usize, &ResolverCaps) -> Vec<u8>,
    {
        let max_attempts = self.urls.len().clamp(2, 4);
        let mut last_err = None;

        for _ in 0..max_attempts {
            let (idx, resolver_url) = self.next_healthy();
            let q = build_query(idx, &self.caps[idx]);
            match self
                .send_once_to_resolver(client, idx, resolver_url, &q, attempt_timeout)
                .await
            {
                Ok(body) => return Ok(body),
                Err(e) => {
                    debug!("[DoH] Resolver {} poll failed: {}", resolver_url, e);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("All DoH resolvers failed for poll")))
    }
}

struct ProbedResolverResult {
    url: String,
    dns_target: Option<std::net::SocketAddr>,
    caps: ResolverCaps,
    rtt_ms: u64,
}

async fn probe_dl_once(
    pool: &ResolverPool,
    client: &Client,
    idx: usize,
    url: &str,
    domain_zone: &str,
    raw_mode: bool,
    size: usize,
) -> Option<u64> {
    let attempt_timeout = Duration::from_millis(PROBE_ATTEMPT_TIMEOUT_MS);
    for _ in 0..2 {
        let nonce = rand::random::<u32>();
        let mode_ch = if raw_mode { 'r' } else { 'b' };
        let qname = format!("pr.d.{}.{}.{:08x}.{}", mode_ch, size, nonce, domain_zone);
        let query = build_doh_query(&qname, rand::random::<u16>());
        let started = Instant::now();
        let Ok(body) = pool
            .send_once_to_resolver(client, idx, url, &query, attempt_timeout)
            .await
        else {
            continue;
        };
        let Some(txt_data) = parse_dns_txt_response(&body) else {
            continue;
        };
        let valid = if raw_mode {
            txt_data.len() == 1 + size
                && txt_data.first() == Some(&RAW_TXT_FRAME_MAGIC)
                && verify_dl_probe_payload(&txt_data[1..], nonce, size)
        } else {
            BASE64_STANDARD
                .decode(&txt_data)
                .map(|dec| verify_dl_probe_payload(&dec, nonce, size))
                .unwrap_or(false)
        };
        if valid {
            return Some((started.elapsed().as_millis() as u64).max(1));
        }
    }
    None
}

async fn probe_ul_once(
    pool: &ResolverPool,
    client: &Client,
    idx: usize,
    url: &str,
    domain_zone: &str,
    target_fqdn_len: usize,
) -> Option<u64> {
    let attempt_timeout = Duration::from_millis(PROBE_ATTEMPT_TIMEOUT_MS);
    for _ in 0..2 {
        let nonce = rand::random::<u32>();
        let qname = build_ul_probe_qname(nonce, target_fqdn_len, domain_zone);
        let expected = format!("OK:{:08x}:{}", nonce, qname.len());
        let query = build_doh_query(&qname, rand::random::<u16>());
        let started = Instant::now();
        let Ok(body) = pool
            .send_once_to_resolver(client, idx, url, &query, attempt_timeout)
            .await
        else {
            continue;
        };
        let Some(txt_data) = parse_dns_txt_response(&body) else {
            continue;
        };
        if txt_data == expected.as_bytes() {
            return Some((started.elapsed().as_millis() as u64).max(1));
        }
    }
    None
}

async fn probe_single_resolver(
    pool: &ResolverPool,
    client: &Client,
    idx: usize,
    url: &str,
    domain_zone: &str,
) -> Option<(ResolverCaps, u64)> {
    // 1. Download MTU + Raw 8-bit TXT capability check
    let (raw_txt_supported, passed_dl, dl_rtt) =
        if let Some(rtt) = probe_dl_once(pool, client, idx, url, domain_zone, true, DNS_PROBE_MAX_DL_RAW).await {
            (true, DNS_PROBE_MAX_DL_RAW, rtt)
        } else if let Some(rtt_min) =
            probe_dl_once(pool, client, idx, url, domain_zone, true, DNS_PROBE_MIN_DL_RAW).await
        {
            let mut left = DNS_PROBE_MIN_DL_RAW + 32;
            let mut right = DNS_PROBE_MAX_DL_RAW - 1;
            let mut best = DNS_PROBE_MIN_DL_RAW;
            let mut best_rtt = rtt_min;
            while left <= right {
                let mid = (left + right) / 2;
                if let Some(rtt) = probe_dl_once(pool, client, idx, url, domain_zone, true, mid).await {
                    best = mid;
                    best_rtt = rtt;
                    left = mid + 32;
                } else {
                    if mid < 32 {
                        break;
                    }
                    right = mid - 32;
                }
            }
            (true, best, best_rtt)
        } else if let Some(rtt) =
            probe_dl_once(pool, client, idx, url, domain_zone, false, DNS_PROBE_MAX_DL_B64).await
        {
            (false, DNS_PROBE_MAX_DL_B64, rtt)
        } else if let Some(rtt_min) =
            probe_dl_once(pool, client, idx, url, domain_zone, false, DNS_PROBE_MIN_DL_B64).await
        {
            let mut left = DNS_PROBE_MIN_DL_B64 + 32;
            let mut right = DNS_PROBE_MAX_DL_B64 - 1;
            let mut best = DNS_PROBE_MIN_DL_B64;
            let mut best_rtt = rtt_min;
            while left <= right {
                let mid = (left + right) / 2;
                if let Some(rtt) = probe_dl_once(pool, client, idx, url, domain_zone, false, mid).await {
                    best = mid;
                    best_rtt = rtt;
                    left = mid + 32;
                } else {
                    if mid < 32 {
                        break;
                    }
                    right = mid - 32;
                }
            }
            (false, best, best_rtt)
        } else {
            return None;
        };

    // 2. Upload QNAME MTU capability check
    let clean_zone = domain_zone.trim_matches('.');
    let min_fqdn = (14 + 1 + clean_zone.len() + 64).min(MAX_DNS_FQDN_LEN);
    let (max_ul_fqdn, ul_rtt) =
        if let Some(rtt) = probe_ul_once(pool, client, idx, url, domain_zone, MAX_DNS_FQDN_LEN).await {
            (MAX_DNS_FQDN_LEN, rtt)
        } else if let Some(rtt_min) = probe_ul_once(pool, client, idx, url, domain_zone, min_fqdn).await {
            let mut left = min_fqdn + 8;
            let mut right = MAX_DNS_FQDN_LEN - 1;
            let mut best = min_fqdn;
            let mut best_rtt = rtt_min;
            while left <= right {
                let mid = (left + right) / 2;
                if let Some(rtt) = probe_ul_once(pool, client, idx, url, domain_zone, mid).await {
                    best = mid;
                    best_rtt = rtt;
                    left = mid + 8;
                } else {
                    if mid < 8 {
                        break;
                    }
                    right = mid - 8;
                }
            }
            (best, best_rtt)
        } else {
            return None;
        };

    let max_dl_bytes = passed_dl
        .saturating_sub(DNS_PROBE_DL_QNAME_MARGIN)
        .clamp(200, 1024);
    let avg_rtt = ((dl_rtt + ul_rtt) / 2).clamp(5, 2000);

    Some((
        ResolverCaps {
            raw_txt_supported,
            max_dl_bytes,
            max_ul_fqdn,
        },
        avg_rtt,
    ))
}

async fn probe_resolvers_startup(
    resolvers: &[String],
    dns_targets: &[Option<std::net::SocketAddr>],
    profile: &BrowserProfile,
    client: &Client,
    domain_zone: &str,
) -> (Vec<String>, Vec<Option<std::net::SocketAddr>>, Vec<ResolverCaps>, Vec<u64>, usize) {
    let default_caps = vec![ResolverCaps::default(); resolvers.len()];
    let probe_pool = Arc::new(ResolverPool::new(
        resolvers.to_vec(),
        dns_targets.to_vec(),
        default_caps.clone(),
        None,
        profile.clone(),
    ));

    let (tx, mut rx) = tokio::sync::mpsc::channel::<(usize, Option<(ResolverCaps, u64)>)>(
        resolvers.len().max(1),
    );

    for (idx, url) in resolvers.iter().enumerate() {
        let p = probe_pool.clone();
        let c = client.clone();
        let u = url.clone();
        let z = domain_zone.to_string();
        let tx_c = tx.clone();
        tokio::spawn(async move {
            let res = probe_single_resolver(&p, &c, idx, &u, &z).await;
            let _ = tx_c.send((idx, res)).await;
        });
    }
    drop(tx);

    let mut probed: Vec<Option<(ResolverCaps, u64)>> = vec![None; resolvers.len()];
    while let Some((idx, outcome)) = rx.recv().await {
        if idx < probed.len() {
            probed[idx] = outcome;
        }
    }

    let mut healthy: Vec<ProbedResolverResult> = Vec::new();
    for (idx, outcome_opt) in probed.into_iter().enumerate() {
        if let Some((caps, rtt_ms)) = outcome_opt {
            healthy.push(ProbedResolverResult {
                url: resolvers[idx].clone(),
                dns_target: dns_targets[idx],
                caps,
                rtt_ms,
            });
        } else {
            debug!(
                "[DoH] Startup probe failed for resolver {} (will be excluded if others passed)",
                resolvers[idx]
            );
        }
    }

    if healthy.is_empty() {
        let fallback_ul = calculate_max_chunk_payload(domain_zone);
        warn!(
            "[DoH] Startup MTU/Raw-TXT probe received no valid replies; falling back to all {} resolvers (Base64, UL={}B, DL=310B)",
            resolvers.len(),
            fallback_ul
        );
        return (
            resolvers.to_vec(),
            dns_targets.to_vec(),
            default_caps,
            vec![120; resolvers.len()],
            fallback_ul,
        );
    }

    // Optional outlier trim if 1 low-upload resolver severely caps the pool (>= 4 healthy resolvers)
    if healthy.len() >= 4 {
        let mut by_ul: Vec<(usize, usize)> = healthy
            .iter()
            .enumerate()
            .map(|(i, r)| (i, r.caps.max_ul_fqdn))
            .collect();
        by_ul.sort_by_key(|&(_, fqdn)| fqdn);
        let cur_payload = max_chunk_payload_for_fqdn_limit(domain_zone, by_ul[0].1);
        let next_payload = max_chunk_payload_for_fqdn_limit(domain_zone, by_ul[1].1);
        if next_payload * 10 >= cur_payload * 13 {
            let drop_idx = by_ul[0].0;
            warn!(
                "[DoH] Dropping low upload-MTU outlier resolver {} (FQDN {} chars -> payload {}B vs {}B)",
                healthy[drop_idx].url, by_ul[0].1, cur_payload, next_payload
            );
            healthy.remove(drop_idx);
        }
    }

    let min_ul_fqdn = healthy
        .iter()
        .map(|r| r.caps.max_ul_fqdn)
        .min()
        .unwrap_or(MAX_DNS_FQDN_LEN);
    let max_payload = max_chunk_payload_for_fqdn_limit(domain_zone, min_ul_fqdn);

    let raw_cnt = healthy.iter().filter(|r| r.caps.raw_txt_supported).count();
    let b64_cnt = healthy.len() - raw_cnt;
    let dl_min = healthy.iter().map(|r| r.caps.max_dl_bytes).min().unwrap_or(310);
    let dl_max = healthy.iter().map(|r| r.caps.max_dl_bytes).max().unwrap_or(310);
    info!(
        "[DoH] Startup probe: {}/{} resolvers healthy | Upload MTU: {}B (FQDN {}) | Download: {}x Raw-TXT, {}x Base64 ({}..{}B)",
        healthy.len(),
        resolvers.len(),
        max_payload,
        min_ul_fqdn,
        raw_cnt,
        b64_cnt,
        dl_min,
        dl_max
    );

    let out_urls = healthy.iter().map(|r| r.url.clone()).collect();
    let out_targets = healthy.iter().map(|r| r.dns_target).collect();
    let out_caps = healthy.iter().map(|r| r.caps).collect();
    let out_rtts = healthy.iter().map(|r| r.rtt_ms).collect();

    (out_urls, out_targets, out_caps, out_rtts, max_payload)
}

fn build_salted_data_query(chunk: &[u8], domain_zone: &str, salt: u16) -> Vec<u8> {
    let b36_str = base32::encode_base36(chunk);
    let labels = base32::split_into_salted_labels(&b36_str, 63, salt);
    let qname = format!("{}.{}", labels, domain_zone);
    build_doh_query(&qname, rand::random::<u16>())
}

fn build_salted_hs_query(
    temp_session_id: u32,
    idx: usize,
    total: usize,
    chunk: &[u8],
    domain_zone: &str,
    salt: u16,
) -> Vec<u8> {
    let b32_str = base32::encode(chunk);
    let labels = base32::split_into_salted_labels(&b32_str, 63, salt);
    let qname = format!(
        "hs.{:08x}.{}.{}.{}.{}",
        temp_session_id, idx, total, labels, domain_zone
    );
    build_doh_query(&qname, rand::random::<u16>())
}

/// Converts any DoH/HTTPS/DNS resolver URL into a `dns://host:port` string when the outer DSN scheme is `dns://`.
fn coerce_resolver_to_dns(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.starts_with("dns://") {
        return trimmed.to_string();
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("doh://") {
        format!("https://{}", rest)
    } else if !trimmed.contains("://") {
        format!("http://{}", trimmed)
    } else {
        trimmed.to_string()
    };
    if let Ok(parsed) = Url::parse(&normalized) {
        if let Some(host) = parsed.host_str() {
            let port = match parsed.port() {
                Some(p) if p != 443 && p != 80 => p,
                _ => 53,
            };
            return format!("dns://{}:{}", host, port);
        }
    }
    trimmed.to_string()
}

struct DohAuthChannel {
    client: Client,
    pool: Arc<ResolverPool>,
    domain_zone: String,
    temp_session_id: u32,
    hs_seq: AtomicU32,
    max_payload: usize,
    pending_response: Mutex<Option<Bytes>>,
    dup_hs: bool,
}

#[async_trait]
impl AuthChannel for DohAuthChannel {
    async fn send(&self, data: Bytes, _frag: &FragmentConfig) -> Result<()> {
        *self.pending_response.lock().await = None;
        let seq = self.hs_seq.fetch_add(1, Ordering::Relaxed);
        let chunks = split_into_chunks(self.temp_session_id, seq, &data, self.max_payload);
        if chunks.is_empty() {
            bail!("Empty handshake payload");
        }

        let total = chunks.len();
        let hs_dup = if self.dup_hs { 3 } else { 1 };
        for (idx, chunk) in chunks.into_iter().enumerate() {
            match self
                .pool
                .send_hs_chunk_hedged(
                    &self.client,
                    self.temp_session_id,
                    idx,
                    total,
                    &chunk,
                    &self.domain_zone,
                    Duration::from_millis(1000),
                    hs_dup,
                )
                .await
            {
                Ok(body) => {
                    if let Some(txt_data) = parse_dns_txt_response(&body) {
                        if txt_data != b"ACK" && txt_data != b"OK" && !txt_data.starts_with(b"OK:")
                        {
                            if let Ok(decoded) = BASE64_STANDARD.decode(&txt_data) {
                                if !decoded.is_empty() {
                                    *self.pending_response.lock().await =
                                        Some(Bytes::from(decoded));
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "[DoH Auth] All resolvers failed for handshake chunk {}/{}: {}",
                        idx + 1,
                        total,
                        e
                    );
                }
            }
        }

        Ok(())
    }

    async fn recv(&self, timeout: Duration) -> Result<Bytes> {
        let deadline = tokio::time::Instant::now() + timeout;

        if let Some(resp) = self.pending_response.lock().await.take() {
            return Ok(resp);
        }

        let hs_dup = if self.dup_hs { 2 } else { 1 };
        while tokio::time::Instant::now() < deadline {
            let nonce = rand::random::<u32>();
            let qname = format!(
                "poll.{:08x}.{:08x}.{}",
                self.temp_session_id, nonce, self.domain_zone
            );
            let query_bytes = build_doh_query(&qname, rand::random::<u16>());

            if let Ok(body) = self
                .pool
                .send_query_hedged(&self.client, &query_bytes, Duration::from_millis(900), hs_dup)
                .await
            {
                if let Some(txt_data) = parse_dns_txt_response(&body) {
                    if txt_data != b"ACK" && txt_data != b"OK" && !txt_data.starts_with(b"OK:") {
                        if let Ok(decoded) = BASE64_STANDARD.decode(&txt_data) {
                            if !decoded.is_empty() {
                                return Ok(Bytes::from(decoded));
                            }
                        }
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        bail!("Handshake receive timed out over DoH")
    }
}

pub struct DohTransport {
    config: CoreConfig,
    server: ServerConfig,
}

impl DohTransport {
    pub fn new(config: CoreConfig, server: ServerConfig) -> Self {
        Self { config, server }
    }
}

#[async_trait]
impl ClientTransport for DohTransport {
    async fn connect(&self) -> Result<ConnectionResult> {
        let dsn_url = Url::parse(&self.server.dsn).context("Failed to parse DoH DSN")?;
        let is_dns_dsn = dsn_url.scheme() == "dns";
        let domain_zone = dsn_url
            .host_str()
            .context("No domain zone in DoH DSN")?
            .trim_matches('.')
            .to_ascii_lowercase();

        let mut resolvers = Vec::new();
        let mut arq_enabled = true;
        let mut dup_count = 2usize;
        let mut dup_hs = true;
        let mut hold_ms = 25u64;

        for (k, v) in dsn_url.query_pairs() {
            match k.as_ref() {
                "resolver" => resolvers.push(v.into_owned()),
                "arq" => arq_enabled = v.parse().unwrap_or(true),
                "dup" => dup_count = v.parse::<usize>().unwrap_or(2).clamp(1, 3),
                "dup_hs" => dup_hs = v.parse().unwrap_or(true),
                "hold_ms" => hold_ms = v.parse().unwrap_or(25),
                _ => {}
            }
        }

        if resolvers.is_empty() {
            if is_dns_dsn {
                resolvers.push("dns://77.88.8.7:53".to_string());
                resolvers.push("dns://77.88.8.8:53".to_string());
                resolvers.push("dns://77.88.8.1:53".to_string());
            } else {
                resolvers.push("doh://77.88.8.7/dns-query".to_string());
                resolvers.push("doh://dns.adguard-dns.com/dns-query".to_string());
            }
        } else if is_dns_dsn {
            resolvers = resolvers
                .into_iter()
                .map(|r| coerce_resolver_to_dns(&r))
                .collect();
        }

        info!(
            "[DoH] Initializing transport ({}) for domain '{}' via {} resolvers (ARQ: {}, Hold: {}ms)",
            if is_dns_dsn { "DNS-53" } else { "DoH-HTTPS" },
            domain_zone,
            resolvers.len(),
            arq_enabled,
            hold_ms
        );

        // Pre-resolve all DoH (`doh://`) and raw DNS (`dns://`) resolver hostnames BEFORE TUN setup or HTTP client creation:
        // 1. Collect IPv4 bypass IPs so RouteManager and Windows AppFilter never fail on IPv6-over-IPv4-gateway routes or hijack DoH packets.
        // 2. Pin hostname -> IPv4 SocketAddrs in reqwest and ResolverPool so runtime queries never depend on system DNS after TUN is up.
        let mut bypass_ips: Vec<std::net::IpAddr> = Vec::new();
        let mut dns_targets: Vec<Option<std::net::SocketAddr>> = Vec::with_capacity(resolvers.len());
        let mut pinned_hosts: HashMap<String, Vec<std::net::SocketAddr>> = HashMap::new();

        for res_url in &resolvers {
            let mut resolved_dns: Option<std::net::SocketAddr> = None;
            let is_dns_scheme = res_url.starts_with("dns://");
            let normalized_url = if let Some(rest) = res_url.strip_prefix("doh://") {
                format!("https://{}", rest)
            } else if let Some(rest) = res_url.strip_prefix("dns://") {
                format!("http://{}", rest)
            } else {
                res_url.clone()
            };

            if let Ok(parsed) = Url::parse(&normalized_url) {
                if let Some(host) = parsed.host_str() {
                    let default_port = if is_dns_scheme { 53 } else { 443 };
                    let port = parsed.port().unwrap_or(default_port);

                    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                        if ip.is_ipv4() && !bypass_ips.contains(&ip) {
                            bypass_ips.push(ip);
                        }
                        if is_dns_scheme {
                            resolved_dns = Some(std::net::SocketAddr::new(ip, port));
                        }
                    } else if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
                        let all_addrs: Vec<std::net::SocketAddr> = addrs.collect();
                        let v4_addrs: Vec<std::net::SocketAddr> = all_addrs
                            .iter()
                            .copied()
                            .filter(|a| a.is_ipv4())
                            .collect();
                        let chosen = if !v4_addrs.is_empty() {
                            v4_addrs
                        } else {
                            all_addrs
                        };

                        for addr in &chosen {
                            let ip = addr.ip();
                            if ip.is_ipv4() && !bypass_ips.contains(&ip) {
                                bypass_ips.push(ip);
                            }
                        }
                        if is_dns_scheme {
                            resolved_dns = chosen.first().copied();
                        } else if !chosen.is_empty() {
                            pinned_hosts.insert(host.to_string(), chosen);
                        }
                    }
                }
            }
            dns_targets.push(resolved_dns);
        }

        let tls_cfg = self.server.effective_tls_config(&self.config.stealth);
        anet_common::boring_tls::set_default_tls_config(tls_cfg.clone());
        let profile = BrowserProfile::with_tls_config(tls_cfg);

        let tx_cookie_jar = Arc::new(reqwest::cookie::Jar::default());
        let mut tx_builder = profile
            .build_reqwest_builder(tx_cookie_jar)
            .context("Failed to initialize BoringSSL TX client builder for DoH")?
            .pool_max_idle_per_host(32)
            .pool_idle_timeout(Some(Duration::from_secs(60)))
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_millis(1200))
            .timeout(Duration::from_millis(2200))
            .http2_adaptive_window(true)
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        let rx_cookie_jar = Arc::new(reqwest::cookie::Jar::default());
        let mut rx_builder = profile
            .build_reqwest_builder(rx_cookie_jar)
            .context("Failed to initialize BoringSSL RX client builder for DoH")?
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Some(Duration::from_secs(60)))
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_millis(1200))
            .timeout(Duration::from_millis(2200))
            .http2_adaptive_window(true)
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        for (host, addrs) in &pinned_hosts {
            tx_builder = tx_builder.resolve_to_addrs(host, addrs);
            rx_builder = rx_builder.resolve_to_addrs(host, addrs);
        }

        let tx_http_client = tx_builder
            .build()
            .context("Failed to build TX HTTP/2 client for DoH")?;

        let rx_http_client = rx_builder
            .build()
            .context("Failed to build RX HTTP/2 client for DoH")?;

        let (active_resolvers, active_targets, active_caps, active_rtts, max_payload) =
            probe_resolvers_startup(
                &resolvers,
                &dns_targets,
                &profile,
                &tx_http_client,
                &domain_zone,
            )
            .await;
        let hs_max_payload = max_payload.saturating_sub(24).max(32);
        let temp_session_id = rand::random::<u32>() | 0x80000000;

        let resolver_pool = Arc::new(ResolverPool::new(
            active_resolvers,
            active_targets,
            active_caps,
            Some(&active_rtts),
            profile,
        ));

        let auth_channel = DohAuthChannel {
            client: tx_http_client.clone(),
            pool: resolver_pool.clone(),
            domain_zone: domain_zone.clone(),
            temp_session_id,
            hs_seq: AtomicU32::new(0),
            max_payload: hs_max_payload,
            pending_response: Mutex::new(None),
            dup_hs,
        };

        info!("[DoH] Starting Phase I-IV ASTP handshake over DoH...");
        let auth = AuthHandler::new(&self.config, self.server.server_pub_key.as_deref())?;
        let (auth_response, shared_key) = auth.authenticate_once(&auth_channel).await?;

        let nonce_prefix_bytes: [u8; 4] = auth_response
            .nonce_prefix
            .as_slice()
            .try_into()
            .context("Invalid nonce_prefix length in AuthResponse")?;
        let session_id = u32::from_be_bytes(nonce_prefix_bytes);

        info!(
            "[DoH] Authenticated successfully. Assigned session ID: {:08x} (bypass IPs: {:?})",
            session_id, bypass_ips
        );

        let cipher = Arc::new(AstpLiteCipher::new(&shared_key));
        let sequence = Arc::new(AtomicU32::new(1));
        let health_pause = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let (client_stream, internal_router) = tokio::io::duplex(64 * 1024);
        let (mut tunnel_read, tunnel_write) = tokio::io::split(internal_router);
        let tunnel_write_mutex = Arc::new(Mutex::new(tunnel_write));
        let uplink_queue = Arc::new(DohUplinkQueue::new());

        let queue_writer = uplink_queue.clone();
        let reader_tunnel_write = tunnel_write_mutex.clone();
        let reader_shutdown_flag = shutdown_flag.clone();
        let reader_shutdown_notify = shutdown_notify.clone();
        let tunnel_reader_task = tokio::spawn(async move {
            while let Ok(Some(packet)) = read_next_packet(&mut tunnel_read).await {
                match inspect_outbound_tunnel_packet(&packet) {
                    TunnelPacketAction::Forward => {
                        queue_writer.push(packet);
                    }
                    TunnelPacketAction::Drop => {}
                    TunnelPacketAction::SyntheticReply(reply_pkt) => {
                        let mut frame_buf = BytesMut::with_capacity(4 + reply_pkt.len());
                        frame_packet_into(&mut frame_buf, &reply_pkt);
                        let mut guard = reader_tunnel_write.lock().await;
                        if guard.write_all(&frame_buf).await.is_err() {
                            break;
                        }
                    }
                }
            }
            reader_shutdown_flag.store(true, Ordering::Release);
            reader_shutdown_notify.notify_waiters();
            queue_writer.close();
        });

        let dl_feedback = Arc::new(AtomicU64::new(0));
        let downlink_state = Arc::new(Mutex::new(DohDownlinkState::new(dl_feedback.clone())));
        let uplink_arq = Arc::new(std::sync::Mutex::new(UplinkArqState::new(arq_enabled)));
        let poll_burst_notify = Arc::new(Notify::new());

        // 1. Uplink Loop: Prioritizes ICMP/DNS/ACKs, coalesces small packets, records ARQ state, and processes piggybacked replies
        {
            let http_client = tx_http_client.clone();
            let cipher = cipher.clone();
            let sequence = sequence.clone();
            let domain_zone = domain_zone.clone();
            let pool = resolver_pool.clone();
            let uplink_q = uplink_queue.clone();
            let dl_state = downlink_state.clone();
            let ul_arq = uplink_arq.clone();
            let tunnel_write = tunnel_write_mutex.clone();
            let burst_notify = poll_burst_notify.clone();
            let tx_sem = Arc::new(Semaphore::new(28));
            let prio_sem = Arc::new(Semaphore::new(8));
            let tx_shutdown_flag = shutdown_flag.clone();
            let tx_shutdown_notify = shutdown_notify.clone();

            // Background Uplink ARQ / NACK retransmission worker (runs every 60ms)
            if arq_enabled {
                let rto_client = http_client.clone();
                let rto_cipher = cipher.clone();
                let rto_zone = domain_zone.clone();
                let rto_pool = pool.clone();
                let rto_dl = dl_state.clone();
                let rto_ul = ul_arq.clone();
                let rto_tw = tunnel_write.clone();
                let rto_burst = burst_notify.clone();
                let rto_sem = prio_sem.clone();
                let rto_shutdown_flag = shutdown_flag.clone();
                let rto_shutdown_notify = shutdown_notify.clone();

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(60)) => {}
                            _ = rto_shutdown_notify.notified() => break,
                        }
                        if rto_shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let retransmits = rto_ul.lock().unwrap().collect_rto_retransmits();
                        for chunk in retransmits {
                            let c = rto_client.clone();
                            let p = rto_pool.clone();
                            let z = rto_zone.clone();
                            let cip = rto_cipher.clone();
                            let dl = rto_dl.clone();
                            let ul = rto_ul.clone();
                            let tw = rto_tw.clone();
                            let bn = rto_burst.clone();
                            let sem = rto_sem.clone();

                            tokio::spawn(async move {
                                let _permit = sem.try_acquire_owned().ok();
                                let _ = p
                                    .send_data_chunk_hedged(
                                        &c,
                                        &chunk,
                                        &z,
                                        Duration::from_millis(550),
                                        dup_count.max(2),
                                        true, // always salt retransmissions so cached SERVFAIL is bypassed
                                        &cip,
                                        session_id,
                                        &dl,
                                        &ul,
                                        &tw,
                                        &bn,
                                    )
                                    .await;
                            });
                        }
                    }
                });
            }

            tokio::spawn(async move {
                info!("[DoH TX] Uplink dispatcher loop active (dup={})", dup_count);
                while let Some((mut packet_buf, is_prio)) = uplink_q.pop_batch(max_payload).await {
                    if tx_shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let raw_seq = sequence.fetch_add(1, Ordering::Relaxed);
                    let seq = ((raw_seq - 1) % 32766) + 1;
                    cipher.apply_keystream(seq, session_id, &mut packet_buf);

                    let chunks = split_into_chunks(session_id, seq, &packet_buf, max_payload);
                    let total_chunks = chunks.len();
                    ul_arq.lock().unwrap().record_sent_packet(seq, &chunks);

                    // Wake poll workers immediately when we send an uplink packet (e.g. ICMP Echo Request, DNS query, HTTP GET)
                    // so a poll query is already in-flight to catch the server's reply with minimal latency!
                    burst_notify.notify_one();

                    let pkt_dup = if is_prio || total_chunks == 1 {
                        dup_count
                    } else {
                        1
                    };

                    for chunk in chunks {
                        let client = http_client.clone();
                        let pool_clone = pool.clone();
                        let zone_c = domain_zone.clone();
                        let cipher_c = cipher.clone();
                        let dl_state_c = dl_state.clone();
                        let ul_arq_c = ul_arq.clone();
                        let tunnel_write_c = tunnel_write.clone();
                        let burst_notify_c = burst_notify.clone();

                        // Priority packets (ICMP probes, pings, DNS, TCP SYN/ACK) can grab from `prio_sem` immediately
                        // without waiting behind bulk traffic permits.
                        let permit = if is_prio {
                            match prio_sem.clone().try_acquire_owned() {
                                Ok(p) => p,
                                Err(_) => match tx_sem.clone().acquire_owned().await {
                                    Ok(p) => p,
                                    Err(_) => break,
                                },
                            }
                        } else {
                            match tx_sem.clone().acquire_owned().await {
                                Ok(p) => p,
                                Err(_) => break,
                            }
                        };

                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = pool_clone
                                .send_data_chunk_hedged(
                                    &client,
                                    &chunk,
                                    &zone_c,
                                    Duration::from_millis(550),
                                    pkt_dup,
                                    false,
                                    &cipher_c,
                                    session_id,
                                    &dl_state_c,
                                    &ul_arq_c,
                                    &tunnel_write_c,
                                    &burst_notify_c,
                                )
                                .await
                            {
                                debug!(
                                    "[DoH TX] Uplink chunk failed across all resolvers: {}",
                                    e
                                );
                            }
                        });
                    }
                }
                tx_shutdown_flag.store(true, Ordering::Release);
                tx_shutdown_notify.notify_waiters();
                tunnel_reader_task.abort();
                info!("[DoH TX] Uplink loop exited");
            });
        }

        // 2. Downlink Poller: Adaptive Poll Pacer with 10 concurrent poll workers and immediate MORE_DATA_PENDING burst wakeup
        {
            let poll_concurrency = 10;
            for worker_id in 0..poll_concurrency {
                let http_client = rx_http_client.clone();
                let cipher = cipher.clone();
                let domain_zone = domain_zone.clone();
                let pool = resolver_pool.clone();
                let tunnel_write = tunnel_write_mutex.clone();
                let dl_state = downlink_state.clone();
                let ul_arq = uplink_arq.clone();
                let dl_fb = dl_feedback.clone();
                let burst_notify = poll_burst_notify.clone();
                let rx_shutdown_flag = shutdown_flag.clone();
                let rx_shutdown_notify = shutdown_notify.clone();

                tokio::spawn(async move {
                    debug!("[DoH RX-{}] Adaptive poll worker initialized", worker_id);
                    let mut backoff_ms = 8;

                    loop {
                        if rx_shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }

                        let fb = dl_fb.load(Ordering::Acquire);
                        let dl_ack_seq = (fb >> 16) as u32;
                        let dl_sack_mask = (fb & 0xFFFF) as u16;
                        let nonce_hex = format!("{:08x}", rand::random::<u32>());

                        let query_res = tokio::select! {
                            res = pool.send_poll_reliable(
                                &http_client,
                                |_res_idx, caps| {
                                    let cap_hex = caps.encode_poll_cap_hex();
                                    let qname = format!(
                                        "poll.{:08x}.{:x}.{:x}.{}.{}.{}",
                                        session_id,
                                        dl_ack_seq,
                                        dl_sack_mask,
                                        nonce_hex,
                                        cap_hex,
                                        domain_zone
                                    );
                                    build_doh_query(&qname, rand::random::<u16>())
                                },
                                Duration::from_millis(550),
                            ) => res,
                            _ = rx_shutdown_notify.notified() => break,
                        };

                        match query_res {
                            Ok(body) => {
                                backoff_ms = 8;
                                match process_downlink_dns_body(
                                    &body,
                                    &cipher,
                                    session_id,
                                    &dl_state,
                                    &ul_arq,
                                    &tunnel_write,
                                    &burst_notify,
                                )
                                .await
                                {
                                    Ok(true) => {
                                        // Received data or MORE_DATA_PENDING: immediately poll again for next batch
                                    }
                                    Ok(false) => {
                                        // Empty poll: sleep up to 8ms or wake immediately on MORE_DATA_PENDING / uplink send signal
                                        tokio::select! {
                                            _ = tokio::time::sleep(Duration::from_millis(8)) => {}
                                            _ = burst_notify.notified() => {}
                                            _ = rx_shutdown_notify.notified() => break,
                                        }
                                    }
                                    Err(_) => {
                                        rx_shutdown_flag.store(true, Ordering::Release);
                                        rx_shutdown_notify.notify_waiters();
                                        warn!("[DoH RX] Tunnel stream closed; exiting poller.");
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                debug!("[DoH RX-{}] Poll request failed: {}", worker_id, e);
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                                    _ = rx_shutdown_notify.notified() => break,
                                }
                                backoff_ms = (backoff_ms * 2).min(200);
                            }
                        }
                    }
                    debug!("[DoH RX-{}] Poll worker exited", worker_id);
                });
            }
        }

        info!("[DoH] Transport session fully established.");

        let hook_flag = shutdown_flag.clone();
        let hook_notify = shutdown_notify.clone();
        let hook_queue = uplink_queue.clone();
        let shutdown_hook: super::ShutdownHook = Box::pin(async move {
            hook_flag.store(true, Ordering::Release);
            hook_notify.notify_waiters();
            hook_queue.close();
        });

        Ok(ConnectionResult {
            auth_response,
            vpn_stream: Box::new(client_stream),
            endpoint: None,
            connection: None,
            health_pause: Some(health_pause),
            remote_ip: None,
            bypass_ips,
            effective_mode: None,
            shutdown_hook: Some(shutdown_hook),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anet_common::dns_proto::{build_dl_probe_payload, build_dns_txt_response, parse_dns_query};

    #[test]
    fn test_resolver_caps_poll_hex() {
        let def = ResolverCaps::default();
        assert_eq!(def.encode_poll_cap_hex(), "000136");
        let raw_big = ResolverCaps {
            raw_txt_supported: true,
            max_dl_bytes: 986,
            max_ul_fqdn: 253,
        };
        assert_eq!(raw_big.encode_poll_cap_hex(), "0103da");
    }

    #[tokio::test]
    async fn test_udp_socket_pool_reuse_and_probe() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let saw_ports = Arc::new(std::sync::Mutex::new(Vec::<u16>::new()));
        let saw_ports_srv = saw_ports.clone();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            for _ in 0..8 {
                let Ok(Ok((n, peer))) =
                    tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                saw_ports_srv.lock().unwrap().push(peer.port());
                let raw_q = &buf[..n];
                let Some(parsed) = parse_dns_query(raw_q) else {
                    continue;
                };
                let prefix = parsed
                    .qname
                    .trim_end_matches("t1.anet-project.org")
                    .trim_end_matches('.');
                let parts: Vec<&str> = prefix.split('.').collect();
                if parts.len() >= 3 && parts[0] == "pr" && parts[1] == "u" {
                    let nonce = u32::from_str_radix(parts[2], 16).unwrap();
                    let txt = format!("OK:{:08x}:{}", nonce, parsed.qname.len());
                    let resp = build_dns_txt_response(raw_q, &parsed, Some(txt.as_bytes()), 0);
                    let _ = server.send_to(&resp, peer).await;
                } else if parts.len() == 5 && parts[0] == "pr" && parts[1] == "d" {
                    let size: usize = parts[3].parse().unwrap();
                    let nonce = u32::from_str_radix(parts[4], 16).unwrap();
                    let payload = build_dl_probe_payload(nonce, size);
                    let mut raw_txt = Vec::with_capacity(1 + payload.len());
                    raw_txt.push(RAW_TXT_FRAME_MAGIC);
                    raw_txt.extend_from_slice(&payload);
                    let resp = build_dns_txt_response(raw_q, &parsed, Some(&raw_txt), 0);
                    let _ = server.send_to(&resp, peer).await;
                }
            }
        });

        let profile = BrowserProfile::with_tls_config(Default::default());
        let client = profile
            .build_reqwest_builder(Arc::new(reqwest::cookie::Jar::default()))
            .unwrap()
            .build()
            .unwrap();
        let urls = vec![format!("dns://{}", addr)];
        let targets = vec![Some(addr)];

        let (out_urls, _out_targets, out_caps, _out_rtts, max_payload) =
            probe_resolvers_startup(&urls, &targets, &profile, &client, "t1.anet-project.org")
                .await;

        assert_eq!(out_urls.len(), 1);
        assert!(out_caps[0].raw_txt_supported);
        assert_eq!(out_caps[0].max_dl_bytes, DNS_PROBE_MAX_DL_RAW - DNS_PROBE_DL_QNAME_MARGIN);
        assert_eq!(out_caps[0].max_ul_fqdn, 253);
        assert!(max_payload >= 130);

        let ports = saw_ports.lock().unwrap().clone();
        assert_eq!(ports.len(), 2);
        // Sequential probe queries reuse the exact same pooled local UDP socket/port!
        assert_eq!(ports[0], ports[1]);

        srv_task.abort();
    }
}
