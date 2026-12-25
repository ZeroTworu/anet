use super::{ClientTransport, ConnectionResult};
use crate::auth::{AuthChannel, AuthHandler};
use crate::config::{CoreConfig, DohConfig, ServerConfig};
use anet_common::astp_lite::AstpLiteCipher;
use anet_common::base32;
use anet_common::dns_proto::{
    build_doh_query, build_ul_probe_qname, parse_dns_txt_response, verify_dl_probe_payload,
    DNS_PROBE_DL_QNAME_MARGIN, DNS_PROBE_MAX_DL_B64, DNS_PROBE_MAX_DL_RAW,
    DNS_PROBE_MIN_DL_B64, DNS_PROBE_MIN_DL_RAW,
};
use anet_common::doh_chunking::{
    calculate_max_chunk_payload, max_chunk_payload_for_fqdn_limit, split_into_chunks,
    uplink_seq_backward_dist, uplink_seq_is_ahead, DOH_UPLINK_SEQ_MOD, MAX_DNS_FQDN_LEN,
    RAW_TXT_FRAME_MAGIC,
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
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpFlowKey {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketPriorityClass {
    /// Latency-critical control traffic (ICMP probes/echo, DNS queries, TCP SYN/FIN/RST, small TCP payload).
    Critical,
    /// IPv4 header-only pure TCP ACK (zero payload); prioritized for RTT, coalesced per-flow, 1x QPS by default.
    PureTcpAck(TcpFlowKey),
    /// Normal data payload traffic subject to AIMD pacing and CoDel sojourn pruning.
    Bulk,
}

/// Classifies an outbound IP packet for fast-lane prioritization, pure TCP ACK coalescing, and duplication policy.
fn classify_outbound_packet(pkt: &[u8]) -> PacketPriorityClass {
    if pkt.len() < 20 {
        return PacketPriorityClass::Critical;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return PacketPriorityClass::Critical;
        }
        let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
        let proto = pkt[9];
        // ICMPv4 (in-tunnel RTT probe and user `ping`)
        if proto == 1 {
            return PacketPriorityClass::Critical;
        }
        // UDP DNS (port 53)
        if proto == 17 && frag_off == 0 && pkt.len() >= ihl + 4 {
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            if src_port == 53 || dst_port == 53 {
                return PacketPriorityClass::Critical;
            }
        }
        // TCP classification
        if proto == 6 && frag_off == 0 && pkt.len() >= ihl + 20 {
            let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
            let flags = pkt[ihl + 13];
            let has_syn_fin_rst = (flags & 0x07) != 0;
            if has_syn_fin_rst {
                return PacketPriorityClass::Critical;
            }
            // Pure header-only ACK (zero TCP payload, handles options such as TSopt/SACK)
            if doff >= 20 && pkt.len() == ihl + doff && (flags & 0x10) != 0 {
                let flow = TcpFlowKey {
                    src_ip: [pkt[12], pkt[13], pkt[14], pkt[15]],
                    dst_ip: [pkt[16], pkt[17], pkt[18], pkt[19]],
                    src_port: u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                    dst_port: u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
                };
                return PacketPriorityClass::PureTcpAck(flow);
            }
            if pkt.len() <= 100 {
                return PacketPriorityClass::Critical;
            }
        }
    } else if version == 6 && pkt.len() >= 40 {
        let next_hdr = pkt[6];
        if next_hdr == 58 {
            return PacketPriorityClass::Critical;
        }
        if next_hdr == 17 && pkt.len() >= 44 {
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            if src_port == 53 || dst_port == 53 {
                return PacketPriorityClass::Critical;
            }
        }
        if next_hdr == 6 && pkt.len() <= 120 {
            return PacketPriorityClass::Critical;
        }
    }
    PacketPriorityClass::Bulk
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

struct QueuedUplinkPacket {
    pkt: Bytes,
    enqueued_at: Instant,
    needs_dup: bool,
    pure_ack_flow: Option<TcpFlowKey>,
}

struct UplinkQueueInner {
    prio: VecDeque<QueuedUplinkPacket>,
    bulk: VecDeque<QueuedUplinkPacket>,
    closed: bool,
    dropped_prio_overflow: u64,
    dropped_bulk_overflow: u64,
    dropped_codel_expired: u64,
}

struct DohUplinkQueue {
    inner: std::sync::Mutex<UplinkQueueInner>,
    prio_notify: Notify,
    bulk_notify: Notify,
    cfg: DohConfig,
}

impl DohUplinkQueue {
    fn new(cfg: DohConfig) -> Self {
        Self {
            inner: std::sync::Mutex::new(UplinkQueueInner {
                prio: VecDeque::new(),
                bulk: VecDeque::new(),
                closed: false,
                dropped_prio_overflow: 0,
                dropped_bulk_overflow: 0,
                dropped_codel_expired: 0,
            }),
            prio_notify: Notify::new(),
            bulk_notify: Notify::new(),
            cfg,
        }
    }

    fn snapshot_stats(&self) -> (usize, usize, u64, u64, u64) {
        let guard = self.inner.lock().unwrap();
        (
            guard.prio.len(),
            guard.bulk.len(),
            guard.dropped_prio_overflow,
            guard.dropped_bulk_overflow,
            guard.dropped_codel_expired,
        )
    }

    fn push(&self, raw_pkt: Bytes) {
        let mut vec = raw_pkt.to_vec();
        clamp_tcp_mss(&mut vec, self.cfg.tcp_max_mss.max(64));
        let pkt = Bytes::from(vec);
        let now = Instant::now();
        let class = classify_outbound_packet(&pkt);
        let max_prio = self.cfg.max_prio_queue_len.max(16);
        let max_bulk = self.cfg.max_bulk_queue_len.max(32);
        let codel_max = self.cfg.effective_codel_max_sojourn();
        let dup_pure_acks = self.cfg.dup_pure_tcp_acks;
        let coalesce_pure_acks = self.cfg.coalesce_pure_tcp_acks;

        let mut prio_drop_total: Option<u64> = None;
        let mut bulk_drop_total: Option<u64> = None;
        let mut codel_drops: u64 = 0;
        let mut codel_total: u64 = 0;

        let wake_prio = match class {
            PacketPriorityClass::Critical => {
                let mut guard = self.inner.lock().unwrap();
                if guard.prio.len() >= max_prio {
                    guard.prio.pop_front();
                    guard.dropped_prio_overflow += 1;
                    prio_drop_total = Some(guard.dropped_prio_overflow);
                }
                guard.prio.push_back(QueuedUplinkPacket {
                    pkt,
                    enqueued_at: now,
                    needs_dup: true,
                    pure_ack_flow: None,
                });
                true
            }
            PacketPriorityClass::PureTcpAck(flow) => {
                let mut guard = self.inner.lock().unwrap();
                let mut superseded = false;
                if coalesce_pure_acks {
                    for existing in guard.prio.iter_mut().rev() {
                        if existing.pure_ack_flow == Some(flow) {
                            existing.pkt = pkt.clone();
                            existing.enqueued_at = now;
                            superseded = true;
                            break;
                        }
                    }
                }
                if !superseded {
                    if guard.prio.len() >= max_prio {
                        guard.prio.pop_front();
                        guard.dropped_prio_overflow += 1;
                        prio_drop_total = Some(guard.dropped_prio_overflow);
                    }
                    guard.prio.push_back(QueuedUplinkPacket {
                        pkt,
                        enqueued_at: now,
                        needs_dup: dup_pure_acks,
                        pure_ack_flow: Some(flow),
                    });
                }
                true
            }
            PacketPriorityClass::Bulk => {
                let mut guard = self.inner.lock().unwrap();
                while let Some(front) = guard.bulk.front() {
                    if now.duration_since(front.enqueued_at) > codel_max {
                        guard.bulk.pop_front();
                        codel_drops += 1;
                    } else {
                        break;
                    }
                }
                if codel_drops > 0 {
                    guard.dropped_codel_expired += codel_drops;
                    codel_total = guard.dropped_codel_expired;
                }
                if guard.bulk.len() >= max_bulk {
                    guard.bulk.pop_front();
                    guard.dropped_bulk_overflow += 1;
                    bulk_drop_total = Some(guard.dropped_bulk_overflow);
                }
                guard.bulk.push_back(QueuedUplinkPacket {
                    pkt,
                    enqueued_at: now,
                    needs_dup: false,
                    pure_ack_flow: None,
                });
                false
            }
        };
        if let Some(total) = prio_drop_total {
            if total == 1 || total % 25 == 0 {
                warn!(
                    "[DoH TX] Uplink PRIO queue overflow (cap={}, total_prio_drops={})",
                    max_prio, total
                );
            }
        }
        if codel_drops > 0 {
            warn!(
                "[DoH TX] CoDel dropped {} expired uplink bulk packet(s) on push (sojourn > {:?}, total_codel_drops={})",
                codel_drops, codel_max, codel_total
            );
        }
        if let Some(total) = bulk_drop_total {
            if total == 1 || total % 50 == 0 {
                warn!(
                    "[DoH TX] Uplink BULK queue overflow (cap={}, total_bulk_drops={})",
                    max_bulk, total
                );
            }
        }
        if wake_prio {
            self.prio_notify.notify_one();
        } else {
            self.bulk_notify.notify_one();
        }
    }

    fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.prio_notify.notify_waiters();
        self.bulk_notify.notify_waiters();
    }

    fn pack_coalesced(
        queue: &mut VecDeque<QueuedUplinkPacket>,
        first: QueuedUplinkPacket,
        max_payload: usize,
        batch_max: usize,
    ) -> (Vec<u8>, bool) {
        let mut needs_dup = first.needs_dup;
        if batch_max > 1 && 1 + 2 + first.pkt.len() + 22 <= max_payload {
            let mut packets: Vec<Bytes> = Vec::with_capacity(batch_max.min(8));
            let mut total_raw = first.pkt.len();
            packets.push(first.pkt);

            while packets.len() < batch_max {
                let Some(next_item) = queue.pop_front() else {
                    break;
                };
                let needed = if packets.len() == 1 {
                    1 + 2 + total_raw + 2 + next_item.pkt.len()
                } else {
                    total_raw + 2 + next_item.pkt.len()
                };
                if needed <= max_payload {
                    total_raw = needed;
                    needs_dup = needs_dup || next_item.needs_dup;
                    packets.push(next_item.pkt);
                } else {
                    queue.push_front(next_item);
                    break;
                }
            }

            if packets.len() == 1 {
                (packets[0].to_vec(), needs_dup)
            } else {
                let mut buf = Vec::with_capacity(total_raw);
                buf.push(0x00);
                for p in &packets {
                    buf.extend_from_slice(&(p.len() as u16).to_be_bytes());
                    buf.extend_from_slice(p);
                }
                (buf, needs_dup)
            }
        } else {
            (first.pkt.to_vec(), needs_dup)
        }
    }

    /// Pops only priority packets (Critical / PureTcpAck) so bulk throttling never head-of-line blocks control traffic.
    async fn pop_prio_batch(&self, max_payload: usize) -> Option<(Vec<u8>, bool)> {
        let batch_max = self.cfg.uplink_batch_max_packets.max(1);
        loop {
            let notified = self.prio_notify.notified();
            {
                let mut guard = self.inner.lock().unwrap();
                if let Some(first) = guard.prio.pop_front() {
                    return Some(Self::pack_coalesced(
                        &mut guard.prio,
                        first,
                        max_payload,
                        batch_max,
                    ));
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Pops only bulk packets with CoDel sojourn expiry and coalescing.
    async fn pop_bulk_batch(&self, max_payload: usize) -> Option<Vec<u8>> {
        let codel_max = self.cfg.effective_codel_max_sojourn();
        let batch_max = self.cfg.uplink_batch_max_packets.max(1);
        loop {
            let notified = self.bulk_notify.notified();
            let mut codel_drops = 0u64;
            let mut codel_total = 0u64;
            let popped = {
                let mut guard = self.inner.lock().unwrap();
                let now = Instant::now();
                while let Some(front) = guard.bulk.front() {
                    if now.duration_since(front.enqueued_at) > codel_max {
                        guard.bulk.pop_front();
                        codel_drops += 1;
                    } else {
                        break;
                    }
                }
                if codel_drops > 0 {
                    guard.dropped_codel_expired += codel_drops;
                    codel_total = guard.dropped_codel_expired;
                }
                if let Some(first) = guard.bulk.pop_front() {
                    let (buf, _) =
                        Self::pack_coalesced(&mut guard.bulk, first, max_payload, batch_max);
                    Ok(Some(buf))
                } else if guard.closed {
                    Ok(None)
                } else {
                    Err(())
                }
            };
            if codel_drops > 0 {
                warn!(
                    "[DoH TX] CoDel dropped {} expired uplink bulk packet(s) on pop (sojourn > {:?}, total_codel_drops={})",
                    codel_drops, codel_max, codel_total
                );
            }
            match popped {
                Ok(res) => return res,
                Err(()) => {}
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

struct DohDownlinkState {
    seen_seqs: VecDeque<u32>,
    partials: HashMap<u16, PartialDownlinkPacket>,
    cum_ack_seq: u32,
    highest_rx_seq: u32,
    missing_gaps: BTreeMap<u32, Instant>,
    received_ahead: BTreeSet<u32>,
    dl_feedback: Arc<AtomicU64>,
    reorder_gap_timeout: Duration,
    reorder_max_window: usize,
    dl_partial_ttl: Duration,
    seen_seq_window: usize,
    dropped_gap_skips: u64,
    dropped_window_skips: u64,
    dropped_frag_ttl: u64,
    dropped_frag_invalid: u64,
}

impl DohDownlinkState {
    fn new(dl_feedback: Arc<AtomicU64>, cfg: &DohConfig) -> Self {
        let seen_seq_window = cfg.dl_seen_seq_window.max(32);
        Self {
            seen_seqs: VecDeque::with_capacity(seen_seq_window),
            partials: HashMap::new(),
            cum_ack_seq: 0,
            highest_rx_seq: 0,
            missing_gaps: BTreeMap::new(),
            received_ahead: BTreeSet::new(),
            dl_feedback,
            reorder_gap_timeout: cfg.effective_reorder_gap_timeout(),
            reorder_max_window: cfg.reorder_max_window.max(16),
            dl_partial_ttl: cfg.effective_dl_partial_ttl(),
            seen_seq_window,
            dropped_gap_skips: 0,
            dropped_window_skips: 0,
            dropped_frag_ttl: 0,
            dropped_frag_invalid: 0,
        }
    }

    fn check_and_record_seq(&mut self, seq: u32) -> bool {
        if self.seen_seqs.contains(&seq)
            || seq.saturating_add(self.seen_seq_window as u32) <= self.cum_ack_seq
        {
            self.update_feedback_atomic();
            return false;
        }
        if self.seen_seqs.len() >= self.seen_seq_window {
            self.seen_seqs.pop_front();
        }
        self.seen_seqs.push_back(seq);
        true
    }

    fn update_feedback_atomic(&self) {
        let mut sack_bitmap = 0u16;
        for bit in 0..16u32 {
            let target = self.cum_ack_seq.wrapping_add(1 + bit);
            if self.received_ahead.contains(&target) || self.seen_seqs.contains(&target) {
                sack_bitmap |= 1u16 << bit;
            }
        }
        let packed = ((self.cum_ack_seq as u64) << 16) | (sack_bitmap as u64);
        self.dl_feedback.store(packed, Ordering::Release);
    }

    /// Delivers every decrypted TUN IP frame immediately (zero cross-flow head-of-line blocking)
    /// while maintaining `cum_ack_seq`, `missing_gaps`, and `sack_bitmap` for server Downlink ARQ.
    fn insert_and_drain_ordered(&mut self, seq: u32, framed_bytes: BytesMut) -> BytesMut {
        let now = Instant::now();
        if self.cum_ack_seq > 0 && seq <= self.cum_ack_seq {
            self.update_feedback_atomic();
            return framed_bytes;
        }

        if (self.cum_ack_seq == 0 && seq == 1) || seq == self.cum_ack_seq + 1 {
            self.cum_ack_seq = seq;
            self.missing_gaps.remove(&seq);
            while self.received_ahead.remove(&(self.cum_ack_seq + 1)) {
                self.cum_ack_seq += 1;
            }
            if self.cum_ack_seq > self.highest_rx_seq {
                self.highest_rx_seq = self.cum_ack_seq;
            }
            self.missing_gaps.retain(|&s, _| s > self.cum_ack_seq);
            self.update_feedback_atomic();
            return framed_bytes;
        }

        // Out-of-order frame (`seq > cum_ack_seq + 1`): bound gap window, record missing holes for ARQ,
        // and still return `framed_bytes` immediately so other TCP/UDP flows never stall on a single gap.
        let max_win = self.reorder_max_window as u32;
        if seq.saturating_sub(self.cum_ack_seq) > max_win {
            let prev_cum = self.cum_ack_seq;
            let target_cum = seq.saturating_sub(max_win);
            if target_cum > self.cum_ack_seq {
                self.cum_ack_seq = target_cum;
            }
            self.missing_gaps.retain(|&s, _| s > self.cum_ack_seq);
            self.received_ahead.retain(|&s| s > self.cum_ack_seq);
            while self.received_ahead.remove(&(self.cum_ack_seq + 1)) {
                self.cum_ack_seq += 1;
            }
            self.missing_gaps.retain(|&s, _| s > self.cum_ack_seq);
            self.dropped_window_skips += 1;
            warn!(
                "[DoH DL] Reorder window overflow (max_win={}): seq={} jumped cum_ack {} -> {} (total_win_skips={})",
                max_win, seq, prev_cum, self.cum_ack_seq, self.dropped_window_skips
            );
        }

        if seq > self.highest_rx_seq {
            let start_gap = self.highest_rx_seq.max(self.cum_ack_seq).saturating_add(1);
            for gap_s in start_gap..seq {
                self.missing_gaps.entry(gap_s).or_insert(now);
            }
            self.highest_rx_seq = seq;
        } else {
            self.missing_gaps.remove(&seq);
        }

        if seq > self.cum_ack_seq {
            self.received_ahead.insert(seq);
        }

        loop {
            let Some((&first_gap, &first_ts)) = self.missing_gaps.iter().next() else {
                break;
            };
            let timed_out = now.duration_since(first_ts) >= self.reorder_gap_timeout;
            if self.missing_gaps.len() < self.reorder_max_window && !timed_out {
                break;
            }
            self.missing_gaps.remove(&first_gap);
            self.dropped_gap_skips += 1;
            warn!(
                "[DoH DL] Skipped missing downlink seq={} (reason={}, highest_rx={}, gaps_left={}, total_gap_skips={})",
                first_gap,
                if timed_out { "timeout" } else { "window_full" },
                self.highest_rx_seq,
                self.missing_gaps.len(),
                self.dropped_gap_skips
            );
            if first_gap > self.cum_ack_seq {
                self.cum_ack_seq = first_gap;
            }
            while self.received_ahead.remove(&(self.cum_ack_seq + 1)) {
                self.cum_ack_seq += 1;
            }
            self.missing_gaps.retain(|&s, _| s > self.cum_ack_seq);
        }

        self.update_feedback_atomic();
        framed_bytes
    }

    fn feed_fragment(&mut self, pkt_id: u16, frag_idx: u8, total_frags: u8, data: &[u8]) -> Option<Bytes> {
        if total_frags == 0 || frag_idx >= total_frags || total_frags > 16 {
            self.dropped_frag_invalid += 1;
            warn!(
                "[DoH DL] Invalid downlink fragment header pkt_id={} idx={} total={} (total_invalid={})",
                pkt_id, frag_idx, total_frags, self.dropped_frag_invalid
            );
            return None;
        }
        let now = Instant::now();
        let partial_ttl = self.dl_partial_ttl;
        let mut expired_frags = 0u64;
        self.partials.retain(|&pid, v| {
            let keep = now.duration_since(v.created_at) < partial_ttl;
            if !keep {
                expired_frags += 1;
                warn!(
                    "[DoH DL] Dropped incomplete downlink pkt_id={} ({}/{} frags) after {:?} TTL",
                    pid, v.received, v.total_frags, partial_ttl
                );
            }
            keep
        });
        self.dropped_frag_ttl += expired_frags;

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

struct DohPollPacer {
    last_activity_ms: AtomicU64,
    consecutive_empty: AtomicU32,
    download_burst_epoch: AtomicU64,
    low_burst_notify: Notify,
    all_burst_notify: Notify,
    active_window_ms: u64,
    idle_min_ms: u64,
    idle_max_ms: u64,
    burst_empty_ms: u64,
    uplink_wake_workers: usize,
}

impl DohPollPacer {
    fn new(cfg: &DohConfig) -> Self {
        let (idle_min_ms, idle_max_ms) = cfg.effective_poll_idle_bounds_ms();
        Self {
            last_activity_ms: AtomicU64::new(now_epoch_ms()),
            consecutive_empty: AtomicU32::new(0),
            download_burst_epoch: AtomicU64::new(0),
            low_burst_notify: Notify::new(),
            all_burst_notify: Notify::new(),
            active_window_ms: cfg.poll_active_window_ms.max(100),
            idle_min_ms,
            idle_max_ms,
            burst_empty_ms: cfg.poll_burst_empty_interval_ms.max(idle_min_ms),
            uplink_wake_workers: cfg.effective_poll_uplink_wake_workers(),
        }
    }

    fn mark_uplink_activity(&self) {
        self.last_activity_ms.store(now_epoch_ms(), Ordering::Release);
        self.consecutive_empty.store(0, Ordering::Release);
        // Only wake the lower-index poll workers during upload activity to avoid 250-QPS empty poll floods.
        self.low_burst_notify.notify_waiters();
    }

    fn mark_downlink_activity(&self, more_data_pending: bool) {
        self.last_activity_ms.store(now_epoch_ms(), Ordering::Release);
        self.consecutive_empty.store(0, Ordering::Release);
        if more_data_pending {
            self.download_burst_epoch.fetch_add(1, Ordering::AcqRel);
            self.low_burst_notify.notify_waiters();
            self.all_burst_notify.notify_waiters();
        }
    }

    fn download_burst_epoch(&self) -> u64 {
        self.download_burst_epoch.load(Ordering::Acquire)
    }

    fn is_within_active_window(&self) -> bool {
        let last = self.last_activity_ms.load(Ordering::Acquire);
        now_epoch_ms().saturating_sub(last) <= self.active_window_ms
    }

    fn on_empty_poll(&self, is_burst_worker: bool) -> Duration {
        if is_burst_worker {
            return Duration::from_millis(self.burst_empty_ms);
        }
        if self.is_within_active_window() {
            Duration::from_millis(self.idle_min_ms)
        } else {
            let empty_cnt = self
                .consecutive_empty
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            let shift = empty_cnt.saturating_sub(1).min(8);
            let delay = self
                .idle_min_ms
                .saturating_mul(1u64 << shift)
                .min(self.idle_max_ms);
            Duration::from_millis(delay)
        }
    }
}

/// Per-worker burst gate for high-concurrency poll workers.
///
/// High-burst workers stay parked on `all_burst_notify` unless the server has
/// signalled `MORE_DATA_PENDING`. `seen_epoch` lets a worker detect a burst
/// epoch bump that raced with its own completed poll, closing the lost-wakeup
/// window between finishing a response and parking.
struct HighBurstGate {
    active: bool,
    seen_epoch: u64,
}

impl HighBurstGate {
    fn new(pacer: &DohPollPacer) -> Self {
        Self {
            active: false,
            seen_epoch: pacer.download_burst_epoch(),
        }
    }

    fn observe_epoch(&mut self, epoch: u64) -> bool {
        if epoch != self.seen_epoch {
            self.seen_epoch = epoch;
            self.active = true;
        }
        self.active
    }

    /// Record the result of this worker's last poll. A final/empty response
    /// deactivates the worker; if another worker concurrently saw
    /// `MORE_DATA_PENDING`, the next `wait_for_burst` observes the newer epoch
    /// and keeps this worker hot.
    fn on_poll_result(&mut self, more_data_pending: bool) {
        self.active = more_data_pending;
    }

    /// Wait until a downlink burst is pending. Returns `false` when shutdown
    /// was requested before any burst arrived.
    async fn wait_for_burst(
        &mut self,
        pacer: &DohPollPacer,
        shutdown_flag: &AtomicBool,
        shutdown_notify: &Notify,
    ) -> bool {
        if self.observe_epoch(pacer.download_burst_epoch()) {
            return true;
        }

        let wake = pacer.all_burst_notify.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();

        let shutdown = shutdown_notify.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();

        // Re-check after registering to close the lost-wakeup race.
        if self.observe_epoch(pacer.download_burst_epoch()) {
            return true;
        }
        if shutdown_flag.load(Ordering::Acquire) {
            return false;
        }

        tokio::select! {
            _ = &mut wake => {
                self.seen_epoch = pacer.download_burst_epoch();
                self.active = true;
            }
            _ = &mut shutdown => return false,
        }
        !shutdown_flag.load(Ordering::Acquire)
    }
}

struct InflightUplinkPacket {
    chunks: Vec<Vec<u8>>,
    acked_mask: u16,
    last_sent: Vec<Instant>,
    retries: Vec<u8>,
}

struct UplinkArqState {
    enabled: bool,
    cum_ack: u32,
    latest_seq: u32,
    inflight: std::collections::BTreeMap<u32, InflightUplinkPacket>,
    retransmit_chunks: VecDeque<Vec<u8>>,
    srtt_ms: f64,
    rttvar_ms: f64,
    has_rtt_sample: bool,
    min_rto_ms: u64,
    max_rto_ms: u64,
    min_fast_delay_ms: u64,
    current_rto: Duration,
    current_fast_delay: Duration,
    max_inflight_pkts: usize,
    max_chunk_retries: u8,
    max_retransmit_queue: usize,
    retransmit_batch_limit: usize,
    ack_notify: Arc<Notify>,
    dropped_expired_pkts: u64,
    dropped_window_evict: u64,
    dropped_retrans_q_full: u64,
    total_retrans_chunks: u64,
}

impl UplinkArqState {
    fn new(enabled: bool, cfg: &DohConfig) -> Self {
        let (init_rto_ms, min_rto_ms, max_rto_ms, min_fast_delay_ms) =
            cfg.effective_uplink_rto_bounds_ms();
        let init_fast_ms = ((init_rto_ms as f64) * 0.35)
            .round()
            .clamp(min_fast_delay_ms as f64, (init_rto_ms / 2).max(min_fast_delay_ms) as f64)
            as u64;
        Self {
            enabled,
            cum_ack: 0,
            latest_seq: 0,
            inflight: std::collections::BTreeMap::new(),
            retransmit_chunks: VecDeque::new(),
            srtt_ms: init_rto_ms as f64,
            rttvar_ms: (init_rto_ms as f64) * 0.5,
            has_rtt_sample: false,
            min_rto_ms,
            max_rto_ms,
            min_fast_delay_ms,
            current_rto: Duration::from_millis(init_rto_ms),
            current_fast_delay: Duration::from_millis(init_fast_ms),
            max_inflight_pkts: cfg.uplink_max_inflight_pkts.max(16),
            max_chunk_retries: cfg.uplink_max_chunk_retries.max(1),
            max_retransmit_queue: cfg.uplink_max_retransmit_queue.max(16),
            retransmit_batch_limit: cfg.uplink_retransmit_batch_limit.max(1),
            ack_notify: Arc::new(Notify::new()),
            dropped_expired_pkts: 0,
            dropped_window_evict: 0,
            dropped_retrans_q_full: 0,
            total_retrans_chunks: 0,
        }
    }

    fn ack_notify(&self) -> Arc<Notify> {
        self.ack_notify.clone()
    }

    fn is_inflight_full(&self) -> bool {
        self.enabled && self.inflight.len() >= self.max_inflight_pkts
    }

    fn observe_rtt_sample(&mut self, sample_ms: f64) {
        let sample = sample_ms.clamp(10.0, self.max_rto_ms as f64);
        if !self.has_rtt_sample {
            self.srtt_ms = sample;
            self.rttvar_ms = sample * 0.5;
            self.has_rtt_sample = true;
        } else {
            let err = (sample - self.srtt_ms).abs();
            self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err;
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * sample;
        }
        let rto_ms = (self.srtt_ms + 4.0 * self.rttvar_ms.max(25.0))
            .round()
            .clamp(self.min_rto_ms as f64, self.max_rto_ms as f64) as u64;
        self.current_rto = Duration::from_millis(rto_ms);
        let fast_ms = (self.srtt_ms * 0.5 + 30.0)
            .round()
            .clamp(
                self.min_fast_delay_ms as f64,
                (rto_ms / 2).max(self.min_fast_delay_ms) as f64,
            ) as u64;
        self.current_fast_delay = Duration::from_millis(fast_ms);
    }

    fn record_sent_packet(&mut self, seq: u32, chunks: &[Vec<u8>]) {
        if !self.enabled || chunks.is_empty() || chunks.len() > 16 || seq == 0 {
            return;
        }
        if self.latest_seq == 0 || uplink_seq_is_ahead(seq, self.latest_seq) {
            self.latest_seq = seq;
        }
        while self.inflight.len() >= self.max_inflight_pkts {
            let oldest_opt = self
                .inflight
                .keys()
                .copied()
                .max_by_key(|&k| uplink_seq_backward_dist(k, self.latest_seq));
            if let Some(oldest) = oldest_opt {
                self.inflight.remove(&oldest);
                self.dropped_window_evict += 1;
                if self.dropped_window_evict == 1 || self.dropped_window_evict % 20 == 0 {
                    warn!(
                        "[DoH UL ARQ] Inflight window full ({}), evicted unacked seq={} (total_evicts={})",
                        self.max_inflight_pkts, oldest, self.dropped_window_evict
                    );
                }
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
        let cum_ack = match u32::from_str_radix(parts[0], 16) {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "[DoH UL ARQ] Failed parsing cum_ack from '{}': {:#}",
                    txt_str,
                    anyhow::Error::from(e)
                );
                return;
            }
        };
        if cum_ack > 0 && (self.cum_ack == 0 || uplink_seq_is_ahead(cum_ack, self.cum_ack)) {
            self.cum_ack = cum_ack;
        }
        let c_ack = self.cum_ack;
        let now = Instant::now();
        let mut rtt_samples = Vec::new();
        if c_ack > 0 {
            for (&seq, entry) in self.inflight.iter() {
                if (seq == c_ack || uplink_seq_is_ahead(c_ack, seq))
                    && entry.retries.iter().all(|&r| r == 0)
                {
                    if let Some(sent_at) = entry.last_sent.iter().copied().max() {
                        rtt_samples.push(now.duration_since(sent_at).as_millis() as f64);
                    }
                }
            }
            let before = self.inflight.len();
            self.inflight
                .retain(|&seq, _| uplink_seq_is_ahead(seq, c_ack));
            if self.inflight.len() < before {
                self.ack_notify.notify_waiters();
            }
        }
        for sample in rtt_samples {
            self.observe_rtt_sample(sample);
        }

        let mut idx = 1;
        while idx + 1 < parts.len() {
            if let (Ok(pkt_seq), Ok(recv_mask)) = (
                u32::from_str_radix(parts[idx], 16),
                u16::from_str_radix(parts[idx + 1], 16),
            ) {
                let mut completed_rtt: Option<f64> = None;
                let mut remove_pkt = false;
                let fast_delay = self.current_fast_delay;
                let max_retries = self.max_chunk_retries;
                let max_retrans_q = self.max_retransmit_queue;

                if let Some(entry) = self.inflight.get_mut(&pkt_seq) {
                    entry.acked_mask |= recv_mask;
                    let total = entry.chunks.len();
                    let full_mask = if total >= 16 {
                        0xFFFF
                    } else {
                        (1u16 << total) - 1
                    };
                    if (entry.acked_mask & full_mask) == full_mask {
                        if entry.retries.iter().all(|&r| r == 0) {
                            if let Some(sent_at) = entry.last_sent.iter().copied().max() {
                                completed_rtt = Some(now.duration_since(sent_at).as_millis() as f64);
                            }
                        }
                        remove_pkt = true;
                    } else {
                        for c_idx in 0..total {
                            if (entry.acked_mask & (1u16 << c_idx)) == 0
                                && now.duration_since(entry.last_sent[c_idx]) >= fast_delay
                                && entry.retries[c_idx] < max_retries
                            {
                                entry.last_sent[c_idx] = now;
                                entry.retries[c_idx] += 1;
                                if self.retransmit_chunks.len() < max_retrans_q {
                                    self.retransmit_chunks
                                        .push_back(entry.chunks[c_idx].clone());
                                    self.total_retrans_chunks += 1;
                                } else {
                                    self.dropped_retrans_q_full += 1;
                                    warn!(
                                        "[DoH UL ARQ] Retransmit queue full (cap={}), dropped fast-NACK chunk seq={} c_idx={} (total_q_drops={})",
                                        max_retrans_q, pkt_seq, c_idx, self.dropped_retrans_q_full
                                    );
                                }
                            }
                        }
                    }
                }
                if remove_pkt && self.inflight.remove(&pkt_seq).is_some() {
                    self.ack_notify.notify_waiters();
                }
                if let Some(sample) = completed_rtt {
                    self.observe_rtt_sample(sample);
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
        let base_rto = self.current_rto;
        let max_rto = Duration::from_millis(self.max_rto_ms);
        let max_retries = self.max_chunk_retries;
        let max_retrans_q = self.max_retransmit_queue;

        for (&seq, entry) in self.inflight.iter_mut() {
            let total = entry.chunks.len();
            let mut all_dead = true;
            for c_idx in 0..total {
                if (entry.acked_mask & (1u16 << c_idx)) != 0 {
                    continue;
                }
                if entry.retries[c_idx] >= max_retries {
                    continue;
                }
                all_dead = false;
                let shift = entry.retries[c_idx].min(2) as u32;
                let eff_rto = base_rto.saturating_mul(1u32 << shift).min(max_rto);
                if now.duration_since(entry.last_sent[c_idx]) >= eff_rto {
                    entry.last_sent[c_idx] = now;
                    entry.retries[c_idx] += 1;
                    if self.retransmit_chunks.len() < max_retrans_q {
                        self.retransmit_chunks
                            .push_back(entry.chunks[c_idx].clone());
                        self.total_retrans_chunks += 1;
                    } else {
                        self.dropped_retrans_q_full += 1;
                        warn!(
                            "[DoH UL ARQ] Retransmit queue full (cap={}), dropped RTO chunk seq={} c_idx={} (total_q_drops={})",
                            max_retrans_q, seq, c_idx, self.dropped_retrans_q_full
                        );
                    }
                }
            }
            if all_dead {
                expired_pkts.push(seq);
            }
        }

        let had_expired = !expired_pkts.is_empty();
        if had_expired {
            self.dropped_expired_pkts += expired_pkts.len() as u64;
            warn!(
                "[DoH UL ARQ] DROPPED {} uplink packet(s) {:?} after max {} retries (rto={}ms, inflight_left={}, total_ul_arq_drops={})",
                expired_pkts.len(),
                expired_pkts,
                max_retries,
                base_rto.as_millis(),
                self.inflight.len().saturating_sub(expired_pkts.len()),
                self.dropped_expired_pkts
            );
            for seq in expired_pkts {
                self.inflight.remove(&seq);
            }
        }
        if had_expired {
            self.ack_notify.notify_waiters();
        }

        let batch_limit = self.retransmit_batch_limit;
        let mut out = Vec::with_capacity(self.retransmit_chunks.len().min(batch_limit));
        while out.len() < batch_limit {
            let Some(chunk) = self.retransmit_chunks.pop_front() else {
                break;
            };
            out.push(chunk);
        }
        out
    }
}

/// Processes a DNS response body (from either a `poll.` query or a piggybacked Uplink chunk query).
/// Returns `Ok(true)` when the server signaled `MORE_DATA_PENDING` (bit 31 on `wire_seq`).
#[allow(clippy::too_many_arguments)]
async fn process_downlink_dns_body(
    body: &[u8],
    cipher: &AstpLiteCipher,
    session_id: u32,
    tcp_max_mss: u16,
    dl_state: &Mutex<DohDownlinkState>,
    ul_arq: &std::sync::Mutex<UplinkArqState>,
    tun_dl_tx: &mpsc::Sender<BytesMut>,
    pacer: &DohPollPacer,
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
        match BASE64_STANDARD.decode(&txt_data) {
            Ok(decoded) => decoded,
            Err(e) => {
                warn!(
                    "[DoH DL] Failed decoding Base64 TXT payload ({}B): {:#}",
                    txt_data.len(),
                    anyhow::Error::from(e)
                );
                return Ok(false);
            }
        }
    };
    if raw_payload.len() < 4 {
        warn!(
            "[DoH DL] Ignoring truncated downlink payload ({}B < 4)",
            raw_payload.len()
        );
        return Ok(false);
    }

    let wire_seq = u32::from_be_bytes(raw_payload[0..4].try_into().unwrap());
    let more_data_pending = (wire_seq & 0x8000_0000) != 0;
    let seq = wire_seq & 0x7FFF_FFFF;
    let ciphertext = &mut raw_payload[4..];

    pacer.mark_downlink_activity(more_data_pending);

    let ready_to_write = {
        let mut state = dl_state.lock().await;
        if !state.check_and_record_seq(seq) {
            return Ok(more_data_pending);
        }

        cipher.apply_keystream(seq, session_id, ciphertext);

        let mut frame_buf = BytesMut::new();
        let clamped_mss = tcp_max_mss.max(64);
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
                        clamp_tcp_mss(&mut pkt_vec, clamped_mss);
                        frame_packet_into(&mut frame_buf, &pkt_vec);
                        pos += pkt_len;
                    } else {
                        warn!(
                            "[DoH DL] Malformed batched downlink frame (seq={}, pos={}, pkt_len={}, len={})",
                            seq, pos, pkt_len, ciphertext.len()
                        );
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
                        clamp_tcp_mss(&mut pkt_vec, clamped_mss);
                        frame_packet_into(&mut frame_buf, &pkt_vec);
                    }
                } else {
                    warn!(
                        "[DoH DL] Truncated downlink fragment frame (seq={}, len={} <= 5)",
                        seq,
                        ciphertext.len()
                    );
                }
            }
            Some(_) => {
                clamp_tcp_mss(ciphertext, clamped_mss);
                frame_packet_into(&mut frame_buf, ciphertext);
            }
            None => {}
        }

        state.insert_and_drain_ordered(seq, frame_buf)
    };

    if !ready_to_write.is_empty() {
        tun_dl_tx
            .send(ready_to_write)
            .await
            .map_err(|_| anyhow::anyhow!("Tunnel writer stream closed"))?;
    }

    Ok(more_data_pending)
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

struct AimdBulkSlotGuard {
    pool: Arc<ResolverPool>,
}

impl Drop for AimdBulkSlotGuard {
    fn drop(&mut self) {
        self.pool.release_bulk_aimd_slot();
    }
}

struct ResolverPool {
    urls: Vec<String>,
    dns_targets: Vec<Option<std::net::SocketAddr>>,
    caps: Vec<ResolverCaps>,
    udp_pools: Vec<std::sync::Mutex<VecDeque<PooledUdpSocket>>>,
    profile: BrowserProfile,
    cfg: DohConfig,
    cooldown_until_ms: Vec<AtomicU64>,
    consec_failures: Vec<AtomicU32>,
    ema_rtt_ms: Vec<AtomicU64>,
    loss_ewma_permille: Vec<AtomicU64>,
    total_sent: Vec<AtomicU64>,
    total_failed: Vec<AtomicU64>,
    cursor: AtomicUsize,
    global_query_sem: Arc<Semaphore>,
    aimd_min: usize,
    aimd_max: usize,
    aimd_limit: AtomicUsize,
    bulk_inflight: AtomicUsize,
    aimd_notify: Notify,
    last_aimd_inc_ms: AtomicU64,
    last_aimd_dec_ms: AtomicU64,
}

impl ResolverPool {
    fn new(
        urls: Vec<String>,
        dns_targets: Vec<Option<std::net::SocketAddr>>,
        caps: Vec<ResolverCaps>,
        initial_rtts: Option<&[u64]>,
        profile: BrowserProfile,
        cfg: DohConfig,
    ) -> Self {
        let n = urls.len();
        let cooldown_until_ms = (0..n).map(|_| AtomicU64::new(0)).collect();
        let consec_failures = (0..n).map(|_| AtomicU32::new(0)).collect();
        let min_rtt = cfg.resolver_rtt_min_ms.max(1);
        let max_rtt = cfg.resolver_rtt_max_ms.max(min_rtt);
        let seed_default = cfg.resolver_seed_rtt_ms;
        let ema_rtt_ms = (0..n)
            .map(|i| {
                let seed = initial_rtts
                    .and_then(|v| v.get(i).copied())
                    .unwrap_or(seed_default)
                    .clamp(min_rtt, max_rtt);
                AtomicU64::new(seed)
            })
            .collect();
        let loss_ewma_permille = (0..n).map(|_| AtomicU64::new(0)).collect();
        let total_sent = (0..n).map(|_| AtomicU64::new(0)).collect();
        let total_failed = (0..n).map(|_| AtomicU64::new(0)).collect();
        let pool_cap = cfg.max_pooled_udp_sockets_per_resolver.max(1);
        let udp_pools = (0..n)
            .map(|_| std::sync::Mutex::new(VecDeque::with_capacity(pool_cap)))
            .collect();
        let (max_total, aimd_min, aimd_init) = cfg.effective_aimd_bounds();
        let aimd_max = cfg.tx_concurrency.clamp(aimd_min, max_total);
        let aimd_limit_val = aimd_init.clamp(aimd_min, aimd_max);
        let now_ms = now_epoch_ms();
        Self {
            urls,
            dns_targets,
            caps,
            udp_pools,
            profile,
            cfg,
            cooldown_until_ms,
            consec_failures,
            ema_rtt_ms,
            loss_ewma_permille,
            total_sent,
            total_failed,
            cursor: AtomicUsize::new(0),
            global_query_sem: Arc::new(Semaphore::new(max_total)),
            aimd_min,
            aimd_max,
            aimd_limit: AtomicUsize::new(aimd_limit_val),
            bulk_inflight: AtomicUsize::new(0),
            aimd_notify: Notify::new(),
            last_aimd_inc_ms: AtomicU64::new(now_ms),
            last_aimd_dec_ms: AtomicU64::new(now_ms),
        }
    }

    async fn acquire_bulk_aimd_slot(
        self: &Arc<Self>,
        shutdown_flag: &AtomicBool,
        shutdown_notify: &Notify,
    ) -> Option<AimdBulkSlotGuard> {
        loop {
            if shutdown_flag.load(Ordering::Acquire) {
                return None;
            }
            let limit = self.aimd_limit.load(Ordering::Acquire);
            let cur = self.bulk_inflight.load(Ordering::Acquire);
            if cur < limit {
                if self
                    .bulk_inflight
                    .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Some(AimdBulkSlotGuard { pool: self.clone() });
                }
                continue;
            }
            let notified = self.aimd_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.bulk_inflight.load(Ordering::Acquire) < self.aimd_limit.load(Ordering::Acquire) {
                continue;
            }
            if shutdown_flag.load(Ordering::Acquire) {
                return None;
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = shutdown_notify.notified() => return None,
            }
        }
    }

    fn release_bulk_aimd_slot(&self) {
        self.bulk_inflight.fetch_sub(1, Ordering::AcqRel);
        self.aimd_notify.notify_waiters();
    }

    fn healthy_median_rtt_ms(&self) -> u64 {
        let now = now_epoch_ms();
        let min_rtt = self.cfg.resolver_rtt_min_ms.max(1);
        let max_rtt = self.cfg.resolver_rtt_max_ms.max(min_rtt);
        let mut rtts: Vec<u64> = (0..self.ema_rtt_ms.len())
            .filter(|&i| now >= self.cooldown_until_ms[i].load(Ordering::Relaxed))
            .map(|i| self.ema_rtt_ms[i].load(Ordering::Relaxed).clamp(min_rtt, max_rtt))
            .collect();
        if rtts.is_empty() {
            rtts = self
                .ema_rtt_ms
                .iter()
                .map(|a| a.load(Ordering::Relaxed).clamp(min_rtt, max_rtt))
                .collect();
        }
        if rtts.is_empty() {
            return self.cfg.resolver_seed_rtt_ms;
        }
        rtts.sort_unstable();
        rtts[rtts.len() / 2]
    }

    fn adaptive_timeout(&self, base: Duration) -> Duration {
        let mult = self.cfg.adaptive_timeout_rtt_mult_x100;
        if mult == 0 {
            return base;
        }
        let base_ms = (base.as_millis() as u64).max(50);
        let rtt_ms = self.healthy_median_rtt_ms();
        let scaled_ms = rtt_ms.saturating_mul(mult) / 100;
        let max_ms = self.cfg.uplink_arq_rto_max_ms.max(base_ms);
        Duration::from_millis(scaled_ms.clamp(base_ms, max_ms))
    }

    fn checkout_udp_socket(
        &self,
        idx: usize,
        remote_addr: std::net::SocketAddr,
    ) -> Option<PooledUdpSocket> {
        let mut guard = self.udp_pools[idx].lock().unwrap();
        let max_age = self.cfg.effective_udp_socket_max_age();
        let mut drain_buf = [0u8; 4096];
        while let Some(candidate) = guard.pop_front() {
            if candidate.remote_addr != remote_addr
                || candidate.created_at.elapsed() >= max_age
            {
                continue;
            }
            let mut clean = true;
            for _ in 0..32 {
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
        if pooled.created_at.elapsed() >= self.cfg.effective_udp_socket_max_age() {
            return;
        }
        let mut guard = self.udp_pools[idx].lock().unwrap();
        if guard.len() < self.cfg.max_pooled_udp_sockets_per_resolver.max(1) {
            guard.push_back(pooled);
        }
    }

    /// Computes a composite Least-Loss / Least-Latency score (`ema_rtt_ms * (1 + 8 * recent_loss_ewma)`).
    fn resolver_score(&self, idx: usize) -> u64 {
        let min_rtt = self.cfg.resolver_rtt_min_ms.max(1);
        let max_rtt = self.cfg.resolver_rtt_max_ms.max(min_rtt);
        let rtt = self.ema_rtt_ms[idx].load(Ordering::Relaxed).clamp(min_rtt, max_rtt);
        let recent_loss = self.loss_ewma_permille[idx].load(Ordering::Relaxed).min(1000);
        (rtt * (1000 + recent_loss * 8)) / 1000
    }

    /// Selects the next healthy resolver using BalancingLeastLoss with round-robin tie-breaking.
    fn next_healthy(&self) -> (usize, &str) {
        let n = self.urls.len();
        let now = now_epoch_ms();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        let band = self.cfg.resolver_score_band_ms.max(1);

        let mut best_idx = None;
        let mut best_score = u64::MAX;

        for offset in 0..n {
            let idx = (start + offset) % n;
            let until = self.cooldown_until_ms[idx].load(Ordering::Relaxed);
            if now >= until {
                let score = self.resolver_score(idx);
                if best_idx.is_none() || score + band < best_score {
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
        let band = self.cfg.resolver_score_band_ms.max(1);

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
                .then_with(|| (a.2 / band).cmp(&(b.2 / band)))
        });

        candidates
            .into_iter()
            .take(target)
            .map(|(idx, _, _)| (idx, self.urls[idx].clone()))
            .collect()
    }

    fn mark_failed(&self, idx: usize) {
        self.total_failed[idx].fetch_add(1, Ordering::Relaxed);
        let prev_loss = self.loss_ewma_permille[idx].load(Ordering::Relaxed);
        let next_loss = ((prev_loss * 15) + 1000) / 16;
        self.loss_ewma_permille[idx].store(next_loss, Ordering::Relaxed);

        let now = now_epoch_ms();
        let threshold = self.cfg.resolver_cooldown_fail_threshold.max(1);
        let streak = self.consec_failures[idx].fetch_add(1, Ordering::Relaxed) + 1;
        if streak >= threshold {
            let shift = (streak - threshold).min(3);
            let backoff_ms = self
                .cfg
                .resolver_cooldown_ms
                .saturating_mul(1u64 << shift)
                .min(15_000);
            let until = now + backoff_ms;
            self.cooldown_until_ms[idx].store(until, Ordering::Relaxed);
            if streak == threshold || streak % 10 == 0 {
                warn!(
                    "[DoH] Resolver {} entered {}ms cooldown ({} consecutive failures)",
                    self.urls[idx], backoff_ms, streak
                );
            }
        }

        // AIMD multiplicative decrease (at most once per recovery interval)
        let interval = self.cfg.aimd_recovery_interval_ms.max(50);
        let last_dec = self.last_aimd_dec_ms.load(Ordering::Acquire);
        if now.saturating_sub(last_dec) >= interval
            && self
                .last_aimd_dec_ms
                .compare_exchange(last_dec, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let backoff = self.cfg.aimd_backoff_permille.clamp(250, 950);
            let cur = self.aimd_limit.load(Ordering::Acquire);
            let next = ((cur as u64 * backoff) / 1000).max(self.aimd_min as u64) as usize;
            if next < cur {
                self.aimd_limit.store(next, Ordering::Release);
                self.aimd_notify.notify_waiters();
            }
        }
    }

    fn mark_success(&self, idx: usize, rtt_ms: u64) {
        self.consec_failures[idx].store(0, Ordering::Relaxed);
        self.cooldown_until_ms[idx].store(0, Ordering::Relaxed);
        let prev_loss = self.loss_ewma_permille[idx].load(Ordering::Relaxed);
        self.loss_ewma_permille[idx].store((prev_loss * 15) / 16, Ordering::Relaxed);

        let min_rtt = self.cfg.resolver_rtt_min_ms.max(1);
        let max_rtt = self.cfg.resolver_rtt_max_ms.max(min_rtt);
        let prev = self.ema_rtt_ms[idx].load(Ordering::Relaxed);
        let updated = ((prev * 7) + rtt_ms.clamp(min_rtt, max_rtt)) / 8;
        self.ema_rtt_ms[idx].store(updated, Ordering::Relaxed);

        // AIMD additive increase (+1 per recovery interval when window is active)
        let cur_limit = self.aimd_limit.load(Ordering::Acquire);
        if cur_limit < self.aimd_max {
            let bulk_in = self.bulk_inflight.load(Ordering::Relaxed);
            if bulk_in * 4 >= cur_limit * 3 {
                let now = now_epoch_ms();
                let interval = self.cfg.aimd_recovery_interval_ms.max(50);
                let last_inc = self.last_aimd_inc_ms.load(Ordering::Acquire);
                if now.saturating_sub(last_inc) >= interval
                    && self
                        .last_aimd_inc_ms
                        .compare_exchange(last_inc, now, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    let next = (cur_limit + 1).min(self.aimd_max);
                    self.aimd_limit.store(next, Ordering::Release);
                    self.aimd_notify.notify_waiters();
                }
            }
        }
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
        let _global_permit = self
            .global_query_sem
            .acquire()
            .await
            .context("ResolverPool query semaphore closed")?;

        // If all resolvers were in cooldown and fallback selected one still cooling down, pause briefly to avoid storming
        let cd_until = self.cooldown_until_ms[idx].load(Ordering::Relaxed);
        if cd_until > 0 && self.cfg.cooldown_fallback_delay_ms > 0 {
            let now = now_epoch_ms();
            if cd_until > now {
                let wait_ms = (cd_until - now).min(self.cfg.cooldown_fallback_delay_ms);
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            }
        }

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
                    let sock = tokio::net::UdpSocket::bind(bind_addr)
                        .await
                        .with_context(|| format!("UDP bind({}) for {}", bind_addr, resolver_url))?;
                    sock.connect(remote_addr)
                        .await
                        .with_context(|| format!("UDP connect({}) for {}", remote_addr, resolver_url))?;
                    PooledUdpSocket {
                        sock: Arc::new(sock),
                        remote_addr,
                        created_at: Instant::now(),
                    }
                }
            };

            let sock = pooled.sock.clone();
            let rx_buf_size = self.cfg.udp_rx_buf_size.max(512);
            let io_fut = async {
                sock.send(query_bytes)
                    .await
                    .with_context(|| format!("UDP send({})", resolver_url))?;
                let mut rx_buf = vec![0u8; rx_buf_size];
                for _ in 0..8 {
                    let n = sock
                        .recv(&mut rx_buf)
                        .await
                        .with_context(|| format!("UDP recv({})", resolver_url))?;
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
                    // Return timed-out socket to pool (checkout_udp_socket drains late datagrams)
                    // so transient resolver latency never leaks ephemeral UDP ports.
                    if self.cfg.return_udp_socket_on_timeout {
                        self.return_udp_socket(idx, pooled);
                    }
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
                    Err(anyhow::Error::from(e).context(format!("Reading HTTP body from {}", resolver_url)))
                }
            },
            Ok(res) => {
                self.mark_failed(idx);
                bail!("Resolver {} HTTP {}", resolver_url, res.status())
            }
            Err(e) => {
                self.mark_failed(idx);
                Err(anyhow::Error::from(e).context(format!("HTTP POST to {}", resolver_url)))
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
                Err(e) => {
                    warn!("[DoH] Hedged query copy failed: {:#}", e);
                    last_err = Some(e);
                }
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
                Err(e) => {
                    warn!("[DoH Auth] Hedged handshake chunk error: {:#}", e);
                    last_err = Some(e);
                }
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
                Err(e) => {
                    warn!(
                        "[DoH Auth] Fallback handshake resolver {} failed: {:#}",
                        resolver_url, e
                    );
                    last_err = Some(e);
                }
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
        allow_staggered_backup: bool,
        allow_inline_retry: bool,
        cipher: &Arc<AstpLiteCipher>,
        session_id: u32,
        dl_state: &Arc<Mutex<DohDownlinkState>>,
        ul_arq: &Arc<std::sync::Mutex<UplinkArqState>>,
        tun_dl_tx: &mpsc::Sender<BytesMut>,
        pacer: &Arc<DohPollPacer>,
    ) -> Result<()> {
        let eff_timeout = self.adaptive_timeout(attempt_timeout);
        let candidate_count = if allow_staggered_backup {
            dup_count.max(2)
        } else {
            dup_count.max(1)
        };
        let targets = self.select_distinct_healthy(candidate_count);
        let immediate_count = dup_count.clamp(1, targets.len().max(1));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<()>>(targets.len().max(1));
        let tcp_max_mss = self.cfg.tcp_max_mss;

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
            let dl_tx = tun_dl_tx.clone();
            let pc = pacer.clone();
            let tx_c = tx.clone();

            tokio::spawn(async move {
                match pool
                    .send_once_to_resolver(&c, res_idx, &url_c, &q, eff_timeout)
                    .await
                {
                    Ok(body) => {
                        if let Err(e) = process_downlink_dns_body(
                            &body,
                            &cip,
                            session_id,
                            tcp_max_mss,
                            &dl,
                            &ul,
                            &dl_tx,
                            &pc,
                        )
                        .await
                        {
                            warn!(
                                "[DoH DL] Piggybacked downlink processing error ({}): {:#}",
                                url_c, e
                            );
                        }
                        let _ = tx_c.send(Ok(())).await;
                    }
                    Err(e) => {
                        warn!("[DoH TX] Resolver {} data chunk failed: {:#}", url_c, e);
                        let _ = tx_c.send(Err(e)).await;
                    }
                }
            });
        }

        // Only use staggered speculative backup for priority traffic / retransmits so bulk RTT jitter doesn't 2x QPS
        let staggered_ms = self.cfg.staggered_backup_delay_ms.max(10);
        if allow_staggered_backup && immediate_count == 1 && targets.len() >= 2 {
            tokio::select! {
                first_res = rx.recv() => {
                    if let Some(Ok(())) = first_res {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(staggered_ms)) => {}
            }

            let (backup_idx, ref backup_url) = targets[1];
            let salt = rand::random::<u16>() | 1;
            let q = build_salted_data_query(chunk, domain_zone, salt);
            let pool = self.clone();
            let c = client.clone();
            let url_c = backup_url.clone();
            let cip = cipher.clone();
            let dl = dl_state.clone();
            let ul = ul_arq.clone();
            let dl_tx = tun_dl_tx.clone();
            let pc = pacer.clone();
            let tx_c = tx.clone();

            tokio::spawn(async move {
                match pool
                    .send_once_to_resolver(&c, backup_idx, &url_c, &q, eff_timeout)
                    .await
                {
                    Ok(body) => {
                        if let Err(e) = process_downlink_dns_body(
                            &body,
                            &cip,
                            session_id,
                            tcp_max_mss,
                            &dl,
                            &ul,
                            &dl_tx,
                            &pc,
                        )
                        .await
                        {
                            warn!(
                                "[DoH DL] Piggybacked staggered downlink processing error ({}): {:#}",
                                url_c, e
                            );
                        }
                        let _ = tx_c.send(Ok(())).await;
                    }
                    Err(e) => {
                        warn!(
                            "[DoH TX] Staggered backup resolver {} data chunk failed: {:#}",
                            url_c, e
                        );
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

        // Inline sequential fallback is used only when ARQ isn't already covering retries (or for priority/retransmits)
        if allow_inline_retry {
            let max_attempts = self.urls.len().clamp(1, 2);
            for _ in 0..max_attempts {
                let (res_idx, resolver_url) = self.next_healthy();
                let salt = rand::random::<u16>() | 1;
                let q = build_salted_data_query(chunk, domain_zone, salt);
                match self
                    .send_once_to_resolver(client, res_idx, resolver_url, &q, eff_timeout)
                    .await
                {
                    Ok(body) => {
                        if let Err(e) = process_downlink_dns_body(
                            &body,
                            cipher,
                            session_id,
                            tcp_max_mss,
                            dl_state,
                            ul_arq,
                            tun_dl_tx,
                            pacer,
                        )
                        .await
                        {
                            warn!(
                                "[DoH DL] Inline-retry downlink processing error ({}): {:#}",
                                resolver_url, e
                            );
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        warn!(
                            "[DoH TX] Resolver {} failed on inline retry: {:#}",
                            resolver_url, e
                        );
                        last_err = Some(e);
                    }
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
                    warn!("[DoH] Resolver {} failed: {:#}", resolver_url, e);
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
                    warn!("[DoH] Resolver {} poll failed: {:#}", resolver_url, e);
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
    let attempt_timeout = Duration::from_millis(pool.cfg.probe_attempt_timeout_ms.max(100));
    let retries = pool.cfg.probe_retries_per_step.max(1);
    for _ in 0..retries {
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
    let attempt_timeout = Duration::from_millis(pool.cfg.probe_attempt_timeout_ms.max(100));
    let retries = pool.cfg.probe_retries_per_step.max(1);
    for _ in 0..retries {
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
        .clamp(200, 1100);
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
    cfg: &DohConfig,
) -> (Vec<String>, Vec<Option<std::net::SocketAddr>>, Vec<ResolverCaps>, Vec<u64>, usize) {
    let default_caps = vec![ResolverCaps::default(); resolvers.len()];
    let probe_pool = Arc::new(ResolverPool::new(
        resolvers.to_vec(),
        dns_targets.to_vec(),
        default_caps.clone(),
        None,
        profile.clone(),
        cfg.clone(),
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
            warn!(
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
            vec![cfg.resolver_seed_rtt_ms; resolvers.len()],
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

/// Normalizes a `resolver=` entry while preserving explicit `doh://`/`https://` and `dns://` schemes
/// so hybrid DoH + DNS-53 pools work under either outer DSN scheme (`doh://` or `dns://`).
fn normalize_resolver_for_dsn(raw_url: &str, is_dns_dsn: bool) -> String {
    let trimmed = raw_url.trim();
    if trimmed.starts_with("dns://")
        || trimmed.starts_with("doh://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
    {
        return trimmed.to_string();
    }
    if is_dns_dsn {
        if let Ok(parsed) = Url::parse(&format!("http://{}", trimmed)) {
            if let Some(host) = parsed.host_str() {
                let port = match parsed.port() {
                    Some(p) if p != 443 && p != 80 => p,
                    _ => 53,
                };
                return format!("dns://{}:{}", host, port);
            }
        }
        format!("dns://{}", trimmed)
    } else {
        format!("doh://{}", trimmed)
    }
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
    cfg: DohConfig,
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
        let hs_attempt_timeout = Duration::from_millis(self.cfg.hs_attempt_timeout_ms.max(100));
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
                    hs_attempt_timeout,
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
                        "[DoH Auth] All resolvers failed for handshake chunk {}/{}: {:#}",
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
        let recv_attempt_timeout =
            Duration::from_millis(self.cfg.hs_recv_attempt_timeout_ms.max(100));
        let recv_poll_interval = Duration::from_millis(self.cfg.hs_recv_poll_interval_ms.max(10));
        while tokio::time::Instant::now() < deadline {
            let nonce = rand::random::<u32>();
            let qname = format!(
                "poll.{:08x}.{:08x}.{}",
                self.temp_session_id, nonce, self.domain_zone
            );
            let query_bytes = build_doh_query(&qname, rand::random::<u16>());

            if let Ok(body) = self
                .pool
                .send_query_hedged(&self.client, &query_bytes, recv_attempt_timeout, hs_dup)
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

            tokio::time::sleep(recv_poll_interval).await;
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
        let doh_cfg = self.config.doh.clone();
        let dsn_url = Url::parse(&self.server.dsn).context("Failed to parse DoH DSN")?;
        let is_dns_dsn = dsn_url.scheme() == "dns";
        let domain_zone = dsn_url
            .host_str()
            .context("No domain zone in DoH DSN")?
            .trim_matches('.')
            .to_ascii_lowercase();

        let mut resolvers = Vec::new();
        let mut arq_enabled = doh_cfg.arq_enabled;
        let mut dup_count = doh_cfg.dup_count.clamp(1, 3);
        let mut dup_hs = doh_cfg.dup_hs;
        let mut hold_ms = doh_cfg.hold_ms;

        for (k, v) in dsn_url.query_pairs() {
            match k.as_ref() {
                "resolver" => resolvers.push(v.into_owned()),
                "arq" => arq_enabled = v.parse().unwrap_or(doh_cfg.arq_enabled),
                "dup" => dup_count = v.parse::<usize>().unwrap_or(doh_cfg.dup_count).clamp(1, 3),
                "dup_hs" => dup_hs = v.parse().unwrap_or(doh_cfg.dup_hs),
                "hold_ms" => hold_ms = v.parse().unwrap_or(doh_cfg.hold_ms),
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
                resolvers.push("doh://common.dot.dns.yandex.net/dns-query".to_string());
            }
        } else {
            resolvers = resolvers
                .into_iter()
                .map(|r| normalize_resolver_for_dsn(&r, is_dns_dsn))
                .collect();
        }

        let has_dns = resolvers.iter().any(|r| r.starts_with("dns://"));
        let has_doh = resolvers.iter().any(|r| !r.starts_with("dns://"));
        let mode_label = match (has_doh, has_dns) {
            (true, true) => "Hybrid DoH+DNS",
            (false, true) => "DNS-53",
            _ => "DoH-HTTPS",
        };
        info!(
            "[DoH] Initializing transport ({}) for domain '{}' via {} resolvers (ARQ: {}, Hold: {}ms)",
            mode_label,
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
        let http_idle_timeout = Duration::from_secs(doh_cfg.http_pool_idle_timeout_secs.max(5));
        let http_connect_timeout = Duration::from_millis(doh_cfg.http_connect_timeout_ms.max(100));
        let http_req_timeout = Duration::from_millis(doh_cfg.http_request_timeout_ms.max(200));

        let mut tx_builder = profile
            .build_reqwest_builder(tx_cookie_jar)
            .context("Failed to initialize BoringSSL TX client builder for DoH")?
            .pool_max_idle_per_host(doh_cfg.http_tx_pool_max_idle.max(1))
            .pool_idle_timeout(Some(http_idle_timeout))
            .tcp_nodelay(true)
            .connect_timeout(http_connect_timeout)
            .timeout(http_req_timeout)
            .http2_adaptive_window(true)
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        let rx_cookie_jar = Arc::new(reqwest::cookie::Jar::default());
        let mut rx_builder = profile
            .build_reqwest_builder(rx_cookie_jar)
            .context("Failed to initialize BoringSSL RX client builder for DoH")?
            .pool_max_idle_per_host(doh_cfg.http_rx_pool_max_idle.max(1))
            .pool_idle_timeout(Some(http_idle_timeout))
            .tcp_nodelay(true)
            .connect_timeout(http_connect_timeout)
            .timeout(http_req_timeout)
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
                &doh_cfg,
            )
            .await;
        let hs_max_payload = max_payload
            .saturating_sub(doh_cfg.hs_max_payload_margin)
            .max(32);
        let temp_session_id = rand::random::<u32>() | 0x80000000;

        let resolver_pool = Arc::new(ResolverPool::new(
            active_resolvers,
            active_targets,
            active_caps,
            Some(&active_rtts),
            profile,
            doh_cfg.clone(),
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
            cfg: doh_cfg.clone(),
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
        let sequence = Arc::new(AtomicU32::new(0));
        let health_pause = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let (client_stream, internal_router) =
            tokio::io::duplex(doh_cfg.duplex_buffer_bytes.max(16 * 1024));
        let (mut tunnel_read, mut tunnel_write) = tokio::io::split(internal_router);
        let (tun_dl_tx, mut tun_dl_rx) =
            mpsc::channel::<BytesMut>(doh_cfg.tunnel_writer_queue_capacity.max(32));
        let uplink_queue = Arc::new(DohUplinkQueue::new(doh_cfg.clone()));

        {
            let writer_shutdown_flag = shutdown_flag.clone();
            let writer_shutdown_notify = shutdown_notify.clone();
            tokio::spawn(async move {
                while let Some(buf) = tun_dl_rx.recv().await {
                    if let Err(e) = tunnel_write.write_all(&buf).await {
                        warn!(
                            "[DoH] tunnel_write error ({}B): {:#}",
                            buf.len(),
                            anyhow::Error::from(e)
                        );
                        break;
                    }
                }
                writer_shutdown_flag.store(true, Ordering::Release);
                writer_shutdown_notify.notify_waiters();
            });
        }

        let queue_writer = uplink_queue.clone();
        let reader_tun_dl_tx = tun_dl_tx.clone();
        let reader_shutdown_flag = shutdown_flag.clone();
        let reader_shutdown_notify = shutdown_notify.clone();
        let tunnel_reader_task = tokio::spawn(async move {
            loop {
                match read_next_packet(&mut tunnel_read).await {
                    Ok(Some(packet)) => match inspect_outbound_tunnel_packet(&packet) {
                        TunnelPacketAction::Forward => {
                            queue_writer.push(packet);
                        }
                        TunnelPacketAction::Drop => {}
                        TunnelPacketAction::SyntheticReply(reply_pkt) => {
                            let mut frame_buf = BytesMut::with_capacity(4 + reply_pkt.len());
                            frame_packet_into(&mut frame_buf, &reply_pkt);
                            // Non-blocking try_send so synthetic QUIC/AAAA bursts never stall TUN reads
                            if let Err(e) = reader_tun_dl_tx.try_send(frame_buf) {
                                warn!(
                                    "[DoH] Dropped SyntheticReply (tun_dl_tx): {:#}",
                                    anyhow::Error::from(e)
                                );
                            }
                        }
                    },
                    Ok(None) => {
                        info!("[DoH] tunnel_read reached EOF; shutting down DoH transport.");
                        break;
                    }
                    Err(e) => {
                        warn!("[DoH] tunnel_read failed: {:#}", e);
                        break;
                    }
                }
            }
            reader_shutdown_flag.store(true, Ordering::Release);
            reader_shutdown_notify.notify_waiters();
            queue_writer.close();
        });

        let dl_feedback = Arc::new(AtomicU64::new(0));
        let downlink_state = Arc::new(Mutex::new(DohDownlinkState::new(
            dl_feedback.clone(),
            &doh_cfg,
        )));
        let uplink_arq = Arc::new(std::sync::Mutex::new(UplinkArqState::new(
            arq_enabled,
            &doh_cfg,
        )));
        let poll_pacer = Arc::new(DohPollPacer::new(&doh_cfg));

        let tcp_max_mss = doh_cfg.tcp_max_mss;
        let uplink_attempt_timeout =
            Duration::from_millis(doh_cfg.uplink_attempt_timeout_ms.max(50));
        let uplink_rto_tick = Duration::from_millis(doh_cfg.uplink_rto_tick_ms.max(10));
        let dup_single_chunk_data = doh_cfg.dup_single_chunk_data;
        let retrans_dup_count = doh_cfg.retransmit_dup_count.clamp(1, 3);

        // 1. Uplink ARQ Retransmission Worker (strictly bounded by `retransmit_concurrency`)
        if arq_enabled {
            let rto_client = tx_http_client.clone();
            let rto_cipher = cipher.clone();
            let rto_zone = domain_zone.clone();
            let rto_pool = resolver_pool.clone();
            let rto_dl = downlink_state.clone();
            let rto_ul = uplink_arq.clone();
            let rto_dl_tx = tun_dl_tx.clone();
            let rto_pacer = poll_pacer.clone();
            let rto_sem = Arc::new(Semaphore::new(doh_cfg.retransmit_concurrency.max(1)));
            let rto_shutdown_flag = shutdown_flag.clone();
            let rto_shutdown_notify = shutdown_notify.clone();

            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(uplink_rto_tick) => {}
                        _ = rto_shutdown_notify.notified() => break,
                    }
                    if rto_shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let retransmits = rto_ul.lock().unwrap().collect_rto_retransmits();
                    for chunk in retransmits {
                        let permit = tokio::select! {
                            res = rto_sem.clone().acquire_owned() => match res {
                                Ok(p) => p,
                                Err(_) => break,
                            },
                            _ = rto_shutdown_notify.notified() => break,
                        };
                        if rto_shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }
                        rto_pacer.mark_uplink_activity();
                        let c = rto_client.clone();
                        let p = rto_pool.clone();
                        let z = rto_zone.clone();
                        let cip = rto_cipher.clone();
                        let dl = rto_dl.clone();
                        let ul = rto_ul.clone();
                        let dl_tx = rto_dl_tx.clone();
                        let pc = rto_pacer.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = p
                                .send_data_chunk_hedged(
                                    &c,
                                    &chunk,
                                    &z,
                                    uplink_attempt_timeout,
                                    retrans_dup_count,
                                    true, // always salt retransmissions to bypass cached SERVFAIL
                                    true, // allow staggered backup on retransmissions
                                    true, // inline fallback retry on retransmit
                                    &cip,
                                    session_id,
                                    &dl,
                                    &ul,
                                    &dl_tx,
                                    &pc,
                                )
                                .await
                            {
                                warn!("[DoH TX-Retrans] Chunk retransmit failed: {:#}", e);
                            }
                        });
                    }
                }
            });
        }

        // 2a. Priority Fast-Lane Dispatcher (ICMP, DNS, SYN/FIN/RST, pure TCP ACKs — never HOL-blocked by bulk)
        {
            let http_client = tx_http_client.clone();
            let cipher = cipher.clone();
            let sequence = sequence.clone();
            let domain_zone = domain_zone.clone();
            let pool = resolver_pool.clone();
            let uplink_q = uplink_queue.clone();
            let dl_state = downlink_state.clone();
            let ul_arq = uplink_arq.clone();
            let dl_tx = tun_dl_tx.clone();
            let pacer = poll_pacer.clone();
            let prio_sem = Arc::new(Semaphore::new(doh_cfg.prio_concurrency.max(1)));
            let tx_shutdown_flag = shutdown_flag.clone();
            let tx_shutdown_notify = shutdown_notify.clone();

            tokio::spawn(async move {
                while let Some((mut packet_buf, needs_dup)) =
                    uplink_q.pop_prio_batch(max_payload).await
                {
                    if tx_shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let raw_seq = sequence.fetch_add(1, Ordering::Relaxed);
                    let seq = (raw_seq % DOH_UPLINK_SEQ_MOD) + 1;
                    cipher.apply_keystream(seq, session_id, &mut packet_buf);

                    let chunks = split_into_chunks(session_id, seq, &packet_buf, max_payload);
                    ul_arq.lock().unwrap().record_sent_packet(seq, &chunks);
                    pacer.mark_uplink_activity();

                    let pkt_dup = if needs_dup { dup_count } else { 1 };
                    let allow_staggered = needs_dup;

                    for chunk in chunks {
                        let permit = tokio::select! {
                            res = prio_sem.clone().acquire_owned() => match res {
                                Ok(p) => p,
                                Err(_) => break,
                            },
                            _ = tx_shutdown_notify.notified() => break,
                        };
                        if tx_shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let client = http_client.clone();
                        let pool_clone = pool.clone();
                        let zone_c = domain_zone.clone();
                        let cipher_c = cipher.clone();
                        let dl_state_c = dl_state.clone();
                        let ul_arq_c = ul_arq.clone();
                        let dl_tx_c = dl_tx.clone();
                        let pacer_c = pacer.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = pool_clone
                                .send_data_chunk_hedged(
                                    &client,
                                    &chunk,
                                    &zone_c,
                                    uplink_attempt_timeout,
                                    pkt_dup,
                                    false,
                                    allow_staggered,
                                    true,
                                    &cipher_c,
                                    session_id,
                                    &dl_state_c,
                                    &ul_arq_c,
                                    &dl_tx_c,
                                    &pacer_c,
                                )
                                .await
                            {
                                warn!("[DoH TX-Prio] Uplink chunk failed: {:#}", e);
                            }
                        });
                    }
                }
            });
        }

        // 2b. Bulk Dispatcher (AIMD-paced + ARQ backpressured + bounded by tx_concurrency)
        {
            let http_client = tx_http_client.clone();
            let cipher = cipher.clone();
            let sequence = sequence.clone();
            let domain_zone = domain_zone.clone();
            let pool = resolver_pool.clone();
            let uplink_q = uplink_queue.clone();
            let dl_state = downlink_state.clone();
            let ul_arq = uplink_arq.clone();
            let ul_ack_notify = ul_arq.lock().unwrap().ack_notify();
            let dl_tx = tun_dl_tx.clone();
            let pacer = poll_pacer.clone();
            let tx_sem = Arc::new(Semaphore::new(doh_cfg.tx_concurrency.max(1)));
            let tx_shutdown_flag = shutdown_flag.clone();
            let tx_shutdown_notify = shutdown_notify.clone();

            tokio::spawn(async move {
                info!(
                    "[DoH TX] Uplink dispatchers active (dup={}, aimd={}/{}, total_cap={})",
                    dup_count,
                    pool.aimd_limit.load(Ordering::Relaxed),
                    pool.aimd_max,
                    doh_cfg.max_total_inflight_queries
                );
                loop {
                    if arq_enabled {
                        let mut wait_steps = 0u8;
                        while ul_arq.lock().unwrap().is_inflight_full() && wait_steps < 25 {
                            wait_steps += 1;
                            let notified = ul_ack_notify.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            if !ul_arq.lock().unwrap().is_inflight_full()
                                || tx_shutdown_flag.load(Ordering::Acquire)
                            {
                                break;
                            }
                            tokio::select! {
                                _ = &mut notified => {}
                                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                                _ = tx_shutdown_notify.notified() => break,
                            }
                        }
                    }
                    if tx_shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(mut packet_buf) = uplink_q.pop_bulk_batch(max_payload).await else {
                        break;
                    };
                    if tx_shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let raw_seq = sequence.fetch_add(1, Ordering::Relaxed);
                    let seq = (raw_seq % DOH_UPLINK_SEQ_MOD) + 1;
                    cipher.apply_keystream(seq, session_id, &mut packet_buf);

                    let chunks = split_into_chunks(session_id, seq, &packet_buf, max_payload);
                    let total_chunks = chunks.len();
                    ul_arq.lock().unwrap().record_sent_packet(seq, &chunks);
                    pacer.mark_uplink_activity();

                    let pkt_dup = if total_chunks == 1 && dup_single_chunk_data {
                        dup_count
                    } else {
                        1
                    };

                    for chunk in chunks {
                        let Some(aimd_slot) = pool
                            .acquire_bulk_aimd_slot(&tx_shutdown_flag, &tx_shutdown_notify)
                            .await
                        else {
                            break;
                        };
                        let permit = tokio::select! {
                            res = tx_sem.clone().acquire_owned() => match res {
                                Ok(p) => p,
                                Err(_) => break,
                            },
                            _ = tx_shutdown_notify.notified() => break,
                        };
                        if tx_shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let client = http_client.clone();
                        let pool_clone = pool.clone();
                        let zone_c = domain_zone.clone();
                        let cipher_c = cipher.clone();
                        let dl_state_c = dl_state.clone();
                        let ul_arq_c = ul_arq.clone();
                        let dl_tx_c = dl_tx.clone();
                        let pacer_c = pacer.clone();

                        tokio::spawn(async move {
                            let _aimd_slot = aimd_slot;
                            let _permit = permit;
                            if let Err(e) = pool_clone
                                .send_data_chunk_hedged(
                                    &client,
                                    &chunk,
                                    &zone_c,
                                    uplink_attempt_timeout,
                                    pkt_dup,
                                    false,
                                    false,
                                    !arq_enabled,
                                    &cipher_c,
                                    session_id,
                                    &dl_state_c,
                                    &ul_arq_c,
                                    &dl_tx_c,
                                    &pacer_c,
                                )
                                .await
                            {
                                warn!(
                                    "[DoH TX-Bulk] Bulk uplink chunk failed across resolvers: {:#}",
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

        // 3. Downlink Poller: Adaptive PingManager with separate uplink vs downlink wake tiers & burst backoff
        {
            let (poll_idle_concurrency, poll_max_concurrency) =
                doh_cfg.effective_poll_concurrency();
            let poll_attempt_timeout =
                Duration::from_millis(doh_cfg.poll_attempt_timeout_ms.max(100));
            let (err_min_ms, err_max_ms) = doh_cfg.effective_poll_error_bounds_ms();

            for worker_id in 0..poll_max_concurrency {
                let http_client = rx_http_client.clone();
                let cipher = cipher.clone();
                let domain_zone = domain_zone.clone();
                let pool = resolver_pool.clone();
                let dl_tx = tun_dl_tx.clone();
                let dl_state = downlink_state.clone();
                let ul_arq = uplink_arq.clone();
                let dl_fb = dl_feedback.clone();
                let pacer = poll_pacer.clone();
                let rx_shutdown_flag = shutdown_flag.clone();
                let rx_shutdown_notify = shutdown_notify.clone();

                tokio::spawn(async move {
                    debug!(
                        "[DoH RX-{}] Adaptive poll worker initialized (idle_workers={}, max_workers={}, uplink_wake={})",
                        worker_id, poll_idle_concurrency, poll_max_concurrency, pacer.uplink_wake_workers
                    );
                    let mut err_backoff_ms = err_min_ms;
                    let is_burst_worker = worker_id >= poll_idle_concurrency;
                    let is_high_burst_worker = worker_id >= pacer.uplink_wake_workers;
                    let mut high_burst_gate = HighBurstGate::new(&pacer);

                    loop {
                        if rx_shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }

                        if is_high_burst_worker {
                            let was_active = high_burst_gate.active;
                            if !high_burst_gate
                                .wait_for_burst(&pacer, &rx_shutdown_flag, &rx_shutdown_notify)
                                .await
                            {
                                break;
                            }
                            if !was_active {
                                // Smooth cold burst wakeups over 0..14ms so 24+ pollers don't slam resolvers in 1us.
                                let stagger_ms =
                                    (((worker_id - pacer.uplink_wake_workers) / 4) as u64 * 2).min(14);
                                if stagger_ms > 0 {
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_millis(stagger_ms)) => {}
                                        _ = rx_shutdown_notify.notified() => break,
                                    }
                                }
                            }
                        } else if is_burst_worker && !pacer.is_within_active_window() {
                            let wake = pacer.low_burst_notify.notified();
                            tokio::pin!(wake);
                            wake.as_mut().enable();
                            if !pacer.is_within_active_window() {
                                tokio::select! {
                                    _ = &mut wake => {}
                                    _ = rx_shutdown_notify.notified() => break,
                                }
                                if rx_shutdown_flag.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                        }

                        let fb = dl_fb.load(Ordering::Acquire);
                        let dl_ack_seq = (fb >> 16) as u32;
                        let dl_sack_mask = (fb & 0xFFFF) as u16;
                        let nonce_hex = format!("{:08x}", rand::random::<u32>());
                        let eff_poll_timeout = pool.adaptive_timeout(poll_attempt_timeout);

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
                                eff_poll_timeout,
                            ) => res,
                            _ = rx_shutdown_notify.notified() => break,
                        };

                        match query_res {
                            Ok(body) => {
                                err_backoff_ms = err_min_ms;
                                match process_downlink_dns_body(
                                    &body,
                                    &cipher,
                                    session_id,
                                    tcp_max_mss,
                                    &dl_state,
                                    &ul_arq,
                                    &dl_tx,
                                    &pacer,
                                )
                                .await
                                {
                                    Ok(more_data_pending) => {
                                        if is_high_burst_worker {
                                            high_burst_gate.on_poll_result(more_data_pending);
                                        }
                                        if more_data_pending {
                                            // Server still has queued downlink frames: immediately poll again
                                        } else if is_high_burst_worker {
                                            // Park on HighBurstGate (top of loop) until MORE_DATA_PENDING
                                        } else if is_burst_worker && !pacer.is_within_active_window() {
                                            // Park on low_burst_notify (top of loop)
                                        } else {
                                            let delay = pacer.on_empty_poll(is_burst_worker);
                                            tokio::select! {
                                                _ = tokio::time::sleep(delay) => {}
                                                _ = pacer.low_burst_notify.notified() => {}
                                                _ = pacer.all_burst_notify.notified() => {}
                                                _ = rx_shutdown_notify.notified() => break,
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        rx_shutdown_flag.store(true, Ordering::Release);
                                        rx_shutdown_notify.notify_waiters();
                                        warn!(
                                            "[DoH RX-{}] Downlink processing error (exiting poller): {:#}",
                                            worker_id, e
                                        );
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("[DoH RX-{}] Poll request failed: {:#}", worker_id, e);
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(err_backoff_ms)) => {}
                                    _ = rx_shutdown_notify.notified() => break,
                                }
                                err_backoff_ms = (err_backoff_ms * 2).min(err_max_ms);
                            }
                        }
                    }
                    debug!("[DoH RX-{}] Poll worker exited", worker_id);
                });
            }
        }

        // 4. Periodic 5s diagnostic heartbeat for DoH/DNS-53 rollout visibility
        {
            let st_flag = shutdown_flag.clone();
            let st_notify = shutdown_notify.clone();
            let st_pool = resolver_pool.clone();
            let st_queue = uplink_queue.clone();
            let st_ul_arq = uplink_arq.clone();
            let st_dl = downlink_state.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        _ = st_notify.notified() => break,
                    }
                    if st_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let (prio_q, bulk_q, prio_ovf, bulk_ovf, codel_drops) = st_queue.snapshot_stats();
                    let (ul_inflight, ul_retrans_q, ul_cum_ack, ul_rto_ms, ul_exp, ul_evict, ul_q_drop, ul_retrans_tot) = {
                        let ul = st_ul_arq.lock().unwrap();
                        (
                            ul.inflight.len(),
                            ul.retransmit_chunks.len(),
                            ul.cum_ack,
                            ul.current_rto.as_millis(),
                            ul.dropped_expired_pkts,
                            ul.dropped_window_evict,
                            ul.dropped_retrans_q_full,
                            ul.total_retrans_chunks,
                        )
                    };
                    let (dl_cum_ack, dl_high, dl_gaps, dl_partials, dl_gap_skips, dl_win_skips, dl_frag_ttl, dl_frag_inv) = {
                        let dl = st_dl.lock().await;
                        (
                            dl.cum_ack_seq,
                            dl.highest_rx_seq,
                            dl.missing_gaps.len(),
                            dl.partials.len(),
                            dl.dropped_gap_skips,
                            dl.dropped_window_skips,
                            dl.dropped_frag_ttl,
                            dl.dropped_frag_invalid,
                        )
                    };
                    let now_ms = now_epoch_ms();
                    let total_res = st_pool.urls.len();
                    let mut healthy_res = 0usize;
                    let mut total_sent = 0u64;
                    let mut total_fail = 0u64;
                    for i in 0..total_res {
                        if now_ms >= st_pool.cooldown_until_ms[i].load(Ordering::Relaxed) {
                            healthy_res += 1;
                        }
                        total_sent += st_pool.total_sent[i].load(Ordering::Relaxed);
                        total_fail += st_pool.total_failed[i].load(Ordering::Relaxed);
                    }
                    let aimd_cur = st_pool.aimd_limit.load(Ordering::Relaxed);
                    let bulk_in = st_pool.bulk_inflight.load(Ordering::Relaxed);
                    info!(
                        "[DoH Stats] resolvers={}/{} sent={} fail={} aimd={}/{} bulk_in={} | ul(q={}/{} inflight={} retx_q={} retx_tot={} ack={} rto={}ms drops[exp={} evict={} rq_full={} codel={} bulk_ovf={} prio_ovf={}]) | dl(ack={} high={} gaps={} partials={} drops[gap={} win={} frag_ttl={} frag_inv={}])",
                        healthy_res,
                        total_res,
                        total_sent,
                        total_fail,
                        aimd_cur,
                        st_pool.aimd_max,
                        bulk_in,
                        prio_q,
                        bulk_q,
                        ul_inflight,
                        ul_retrans_q,
                        ul_retrans_tot,
                        ul_cum_ack,
                        ul_rto_ms,
                        ul_exp,
                        ul_evict,
                        ul_q_drop,
                        codel_drops,
                        bulk_ovf,
                        prio_ovf,
                        dl_cum_ack,
                        dl_high,
                        dl_gaps,
                        dl_partials,
                        dl_gap_skips,
                        dl_win_skips,
                        dl_frag_ttl,
                        dl_frag_inv,
                    );
                }
            });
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

        let cfg = DohConfig::default();
        let (out_urls, _out_targets, out_caps, _out_rtts, max_payload) =
            probe_resolvers_startup(&urls, &targets, &profile, &client, "t1.anet-project.org", &cfg)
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

    #[test]
    fn test_uplink_arq_adaptive_rto_and_pacer() {
        let cfg = DohConfig::default();
        let mut arq = UplinkArqState::new(true, &cfg);
        assert_eq!(arq.current_rto, Duration::from_millis(cfg.uplink_arq_rto_initial_ms));

        arq.observe_rtt_sample(200.0);
        arq.observe_rtt_sample(210.0);
        assert!(arq.current_rto >= Duration::from_millis(cfg.uplink_arq_rto_min_ms));
        assert!(arq.current_rto <= Duration::from_millis(cfg.uplink_arq_rto_max_ms));

        arq.observe_rtt_sample(900.0);
        arq.observe_rtt_sample(950.0);
        assert!(arq.current_rto > Duration::from_millis(cfg.uplink_arq_rto_min_ms));

        let pacer = DohPollPacer::new(&cfg);
        assert!(pacer.is_within_active_window());
        assert_eq!(pacer.download_burst_epoch(), 0);
        pacer.mark_uplink_activity();
        assert_eq!(pacer.download_burst_epoch(), 0);
        pacer.mark_downlink_activity(true);
        assert_eq!(pacer.download_burst_epoch(), 1);
        pacer.mark_downlink_activity(false);
        assert_eq!(pacer.download_burst_epoch(), 1);
        assert_eq!(
            pacer.on_empty_poll(false),
            Duration::from_millis(cfg.poll_idle_min_interval_ms)
        );
        assert_eq!(
            pacer.on_empty_poll(true),
            Duration::from_millis(cfg.poll_burst_empty_interval_ms)
        );
    }

    #[tokio::test]
    async fn test_high_burst_gate_wakeup_race_and_parking() {
        let pacer = DohPollPacer::new(&DohConfig::default());
        let shutdown_flag = AtomicBool::new(false);
        let shutdown_notify = Notify::new();
        let mut gate = HighBurstGate::new(&pacer);
        assert!(!gate.active);

        assert!(tokio::time::timeout(
            Duration::from_millis(30),
            gate.wait_for_burst(&pacer, &shutdown_flag, &shutdown_notify),
        )
        .await
        .is_err());
        pacer.mark_downlink_activity(false);
        assert!(tokio::time::timeout(
            Duration::from_millis(30),
            gate.wait_for_burst(&pacer, &shutdown_flag, &shutdown_notify),
        )
        .await
        .is_err());

        gate.on_poll_result(false);
        assert!(!gate.active);
        pacer.mark_downlink_activity(true);
        assert!(
            gate.wait_for_burst(&pacer, &shutdown_flag, &shutdown_notify)
                .await
        );
        assert!(gate.active);

        gate.on_poll_result(true);
        assert!(
            gate.wait_for_burst(&pacer, &shutdown_flag, &shutdown_notify)
                .await
        );
        assert!(gate.active);

        gate.on_poll_result(false);
        assert!(!gate.active);
        assert!(tokio::time::timeout(
            Duration::from_millis(30),
            gate.wait_for_burst(&pacer, &shutdown_flag, &shutdown_notify),
        )
        .await
        .is_err());

        let mut parked = HighBurstGate::new(&pacer);
        shutdown_flag.store(true, Ordering::Release);
        assert!(
            !parked
                .wait_for_burst(&pacer, &shutdown_flag, &shutdown_notify)
                .await
        );
    }

    #[tokio::test]
    async fn test_high_burst_gate_wakes_all_waiting_workers_on_burst() {
        let pacer = Arc::new(DohPollPacer::new(&DohConfig::default()));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let worker_count = 16usize;
        let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();

        for _ in 0..worker_count {
            let p = pacer.clone();
            let f = shutdown_flag.clone();
            let n = shutdown_notify.clone();
            let w = woken.clone();
            handles.push(tokio::spawn(async move {
                let mut gate = HighBurstGate::new(&p);
                assert!(gate.wait_for_burst(&p, &f, &n).await);
                w.fetch_add(1, Ordering::AcqRel);
            }));
        }

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(woken.load(Ordering::Acquire), 0);

        pacer.mark_downlink_activity(false);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(woken.load(Ordering::Acquire), 0);

        pacer.mark_downlink_activity(true);
        tokio::time::timeout(Duration::from_secs(1), async {
            while woken.load(Ordering::Acquire) < worker_count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("all high-burst workers must wake on MORE_DATA_PENDING");
        assert_eq!(woken.load(Ordering::Acquire), worker_count);

        for handle in handles {
            handle.await.unwrap();
        }
    }

    #[test]
    fn test_downlink_nonblocking_out_of_order_delivery_and_hybrid_dsn() {
        let fb = Arc::new(AtomicU64::new(0));
        let cfg = DohConfig::default();
        let mut dl = DohDownlinkState::new(fb.clone(), &cfg);

        // seq=1 delivered immediately
        assert!(dl.check_and_record_seq(1));
        assert_eq!(dl.insert_and_drain_ordered(1, BytesMut::from(&b"p1"[..])).as_ref(), b"p1");
        assert_eq!(dl.cum_ack_seq, 1);

        // seq=3 arrives while seq=2 is missing: must deliver immediately (zero HoL) and set SACK bit 1 (seq 3)
        assert!(dl.check_and_record_seq(3));
        assert_eq!(dl.insert_and_drain_ordered(3, BytesMut::from(&b"p3"[..])).as_ref(), b"p3");
        assert_eq!(dl.cum_ack_seq, 1);
        assert_eq!(fb.load(Ordering::Acquire) & 0xFFFF, 0b10);

        // Duplicate seq=3 is ignored
        assert!(!dl.check_and_record_seq(3));

        // seq=2 arrives: fills hole and advances cum_ack_seq to 3
        assert!(dl.check_and_record_seq(2));
        assert_eq!(dl.insert_and_drain_ordered(2, BytesMut::from(&b"p2"[..])).as_ref(), b"p2");
        assert_eq!(dl.cum_ack_seq, 3);

        // Hybrid DSN normalization preserves explicit doh:// and https:// even under outer dns://
        assert_eq!(
            normalize_resolver_for_dsn("doh://1.1.1.1/dns-query", true),
            "doh://1.1.1.1/dns-query"
        );
        assert_eq!(
            normalize_resolver_for_dsn("https://dns.google/dns-query", true),
            "https://dns.google/dns-query"
        );
        assert_eq!(
            normalize_resolver_for_dsn("77.88.8.8", true),
            "dns://77.88.8.8:53"
        );
    }

    #[test]
    fn test_uplink_arq_15bit_rollover_and_pure_ack_coalescing() {
        let cfg = DohConfig::default();
        let mut arq = UplinkArqState::new(true, &cfg);

        arq.record_sent_packet(32765, &[vec![1]]);
        arq.record_sent_packet(32766, &[vec![2]]);
        arq.record_sent_packet(1, &[vec![3]]);
        arq.record_sent_packet(2, &[vec![4]]);
        arq.record_sent_packet(3, &[vec![5]]);

        // ACK past 32766 wrap boundary to cum_ack=2
        arq.process_ack_txt("OK:2");
        assert_eq!(arq.cum_ack, 2);
        assert!(!arq.inflight.contains_key(&32765));
        assert!(!arq.inflight.contains_key(&32766));
        assert!(!arq.inflight.contains_key(&1));
        assert!(!arq.inflight.contains_key(&2));
        assert!(arq.inflight.contains_key(&3));

        // Build a synthetic IPv4 pure TCP ACK (40B) + TSopt pure ACK (52B)
        let mut ack40 = vec![0u8; 40];
        ack40[0] = 0x45;
        ack40[2..4].copy_from_slice(&40u16.to_be_bytes());
        ack40[9] = 6;
        ack40[12..16].copy_from_slice(&[172, 112, 224, 5]);
        ack40[16..20].copy_from_slice(&[1, 1, 1, 1]);
        ack40[20..22].copy_from_slice(&50000u16.to_be_bytes());
        ack40[22..24].copy_from_slice(&443u16.to_be_bytes());
        ack40[32] = 0x50; // doff=5 (20B)
        ack40[33] = 0x10; // ACK only

        let mut ack52 = vec![0u8; 52];
        ack52[0..40].copy_from_slice(&ack40);
        ack52[2..4].copy_from_slice(&52u16.to_be_bytes());
        ack52[32] = 0x80; // doff=8 (32B with TSopt)
        ack52[28..32].copy_from_slice(&999u32.to_be_bytes());

        assert!(matches!(
            classify_outbound_packet(&ack40),
            PacketPriorityClass::PureTcpAck(_)
        ));
        assert!(matches!(
            classify_outbound_packet(&ack52),
            PacketPriorityClass::PureTcpAck(_)
        ));

        let q = DohUplinkQueue::new(cfg.clone());
        q.push(Bytes::from(ack40));
        q.push(Bytes::from(ack52.clone()));
        // Superseded into a single latest pure ACK for the same TCP flow
        assert_eq!(q.inner.lock().unwrap().prio.len(), 1);
        assert_eq!(q.inner.lock().unwrap().prio[0].pkt.len(), 52);

        // AIMD and EWMA loss score behavior
        let profile = BrowserProfile::with_tls_config(Default::default());
        let pool = ResolverPool::new(
            vec!["dns://77.88.8.7:53".to_string(), "dns://77.88.8.8:53".to_string()],
            vec![None, None],
            vec![ResolverCaps::default(), ResolverCaps::default()],
            Some(&[40, 40]),
            profile,
            cfg.clone(),
        );
        pool.mark_failed(0);
        pool.mark_failed(0);
        assert!(pool.resolver_score(0) > pool.resolver_score(1));
    }
}
