use std::ops::Range;

pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_NS: u16 = 2;
pub const DNS_QTYPE_SOA: u16 = 6;
pub const DNS_QTYPE_TXT: u16 = 16;
pub const DNS_QTYPE_AAAA: u16 = 28;
pub const DNS_QTYPE_SVCB: u16 = 64;
pub const DNS_QTYPE_HTTPS: u16 = 65;
pub const DNS_QCLASS_IN: u16 = 1;
pub const EDNS0_UDP_SIZE: u16 = 1232;

pub const DNS_PROBE_MIN_DL_RAW: usize = 320;
pub const DNS_PROBE_MAX_DL_RAW: usize = 1050;
pub const DNS_PROBE_MIN_DL_B64: usize = 260;
pub const DNS_PROBE_MAX_DL_B64: usize = 780;
pub const DNS_PROBE_DL_QNAME_MARGIN: usize = 64;

const TRICKY_8BIT_BYTES: [u8; 9] = [0x00, 0x0A, 0x0D, 0x22, 0x5C, 0x7F, 0x80, 0xFD, 0xFF];

/// Deterministic 8-bit pattern byte used to verify recursive resolvers pass raw binary TXT octets intact.
pub fn probe_pattern_byte(idx: usize) -> u8 {
    if idx < TRICKY_8BIT_BYTES.len() {
        TRICKY_8BIT_BYTES[idx]
    } else {
        (idx.wrapping_mul(37).wrapping_add(idx >> 3)) as u8
    }
}

/// Builds a Download MTU / Raw-TXT probe payload of exact length `size` (>= 6).
pub fn build_dl_probe_payload(nonce: u32, size: usize) -> Vec<u8> {
    let total = size.max(6);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&(total as u16).to_be_bytes());
    for i in 0..(total - 6) {
        out.push(probe_pattern_byte(i));
    }
    out
}

/// Verifies a received Download MTU / Raw-TXT probe payload bit-for-bit.
pub fn verify_dl_probe_payload(payload: &[u8], expected_nonce: u32, expected_size: usize) -> bool {
    if expected_size < 6 || payload.len() != expected_size {
        return false;
    }
    if payload[0..4] != expected_nonce.to_be_bytes() {
        return false;
    }
    let declared_size = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if declared_size != expected_size {
        return false;
    }
    for (i, &b) in payload[6..].iter().enumerate() {
        if b != probe_pattern_byte(i) {
            return false;
        }
    }
    true
}

/// Constructs an Upload MTU probe QNAME (`pr.u.<nonce_hex8>.<pad_labels>.<zone>`) of exact target length.
pub fn build_ul_probe_qname(nonce: u32, target_fqdn_len: usize, domain_zone: &str) -> String {
    let clean_zone = domain_zone.trim_matches('.');
    let prefix = format!("pr.u.{:08x}", nonce);
    let min_len = prefix.len() + 1 + clean_zone.len();
    let clamped_target = target_fqdn_len.min(253);
    if clamped_target <= min_len {
        return format!("{}.{}", prefix, clean_zone);
    }

    let mut rem = clamped_target - min_len - 1;
    let mut out = String::with_capacity(clamped_target);
    out.push_str(&prefix);
    out.push('.');

    let mut ch_idx = 0usize;
    const PAD_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    while rem > 0 {
        let label_len = if rem <= 63 {
            rem
        } else if rem == 64 {
            62
        } else {
            63
        };
        for _ in 0..label_len {
            out.push(PAD_CHARS[ch_idx % PAD_CHARS.len()] as char);
            ch_idx += 1;
        }
        rem -= label_len;
        if rem > 0 {
            out.push('.');
            rem -= 1;
        }
    }
    out.push('.');
    out.push_str(clean_zone);
    out
}

#[derive(Debug, Clone)]
pub struct ParsedDnsQuery {
    pub tx_id: u16,
    pub flags: u16,
    pub qname: String,
    pub raw_qname_range: Range<usize>,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parses a binary DNS query packet according to RFC 1035.
pub fn parse_dns_query(data: &[u8]) -> Option<ParsedDnsQuery> {
    if data.len() < 12 {
        return None;
    }

    let tx_id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qdcount = u16::from_be_bytes([data[4], data[5]]);

    if qdcount == 0 {
        return None;
    }

    let qname_start = 12;
    let mut pos = qname_start;
    let mut labels = Vec::new();

    while pos < data.len() {
        let len = data[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 {
            // Compressed pointer in question is non-standard
            return None;
        }
        if pos + len > data.len() {
            return None;
        }
        let label = std::str::from_utf8(&data[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }

    let qname_end = pos;
    if pos + 4 > data.len() {
        return None;
    }

    let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
    let qclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
    let question_end = pos + 4;

    Some(ParsedDnsQuery {
        tx_id,
        flags,
        qname: labels.join("."),
        raw_qname_range: qname_start..qname_end,
        qtype,
        qclass,
        question_end,
    })
}

/// Constructs a binary DoH query for a TXT record with EDNS0 (1232B UDP payload size).
pub fn build_doh_query(qname: &str, tx_id: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(qname.len() + 32);

    // Header (12 bytes)
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 (EDNS0)

    // Question Section
    for label in qname.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        buf.push(bytes.len().min(63) as u8);
        buf.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    buf.push(0x00); // Root label

    buf.extend_from_slice(&DNS_QTYPE_TXT.to_be_bytes());
    buf.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());

    // Additional Section: EDNS0 OPT RR (RFC 6891)
    buf.push(0x00); // Root name
    buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT (41)
    buf.extend_from_slice(&EDNS0_UDP_SIZE.to_be_bytes()); // UDP payload size = 1232
    buf.extend_from_slice(&0u32.to_be_bytes()); // Extended RCODE and flags
    buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0

    buf
}

fn encode_dns_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.trim_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        buf.push(len as u8);
        buf.extend_from_slice(&bytes[..len]);
    }
    buf.push(0x00);
}

/// Constructs a DNS response with a TXT record, echoing Question section exactly (0x20 bit compliant)
/// and respecting RFC 6891 §6.1.1 (only includes EDNS0 OPT RR if the request included Additional records).
pub fn build_dns_txt_response(
    orig_query: &[u8],
    parsed_q: &ParsedDnsQuery,
    txt_payload: Option<&[u8]>,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(512);

    let ancount: u16 = if txt_payload.is_some() { 1 } else { 0 };
    let query_has_edns =
        orig_query.len() >= 12 && u16::from_be_bytes([orig_query[10], orig_query[11]]) > 0;
    let arcount: u16 = if query_has_edns { 1 } else { 0 };

    // 1. Header (12 bytes)
    resp.extend_from_slice(&parsed_q.tx_id.to_be_bytes());
    // Flags: QR=1 (response), AA=1 (authoritative), RD=preserved, RA=0, RCODE=0 (NoError)
    let rd_bit = parsed_q.flags & 0x0100;
    let resp_flags = 0x8400 | rd_bit;
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT=1 (single TXT RR preserves character-string order across all resolvers)
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&arcount.to_be_bytes()); // ARCOUNT=1 only when query had EDNS0

    // 2. Question section (copied verbatim from orig_query to preserve 0x20 casing)
    if parsed_q.question_end <= orig_query.len() {
        resp.extend_from_slice(&orig_query[12..parsed_q.question_end]);
    } else {
        encode_dns_name(&mut resp, &parsed_q.qname);
        resp.extend_from_slice(&parsed_q.qtype.to_be_bytes());
        resp.extend_from_slice(&parsed_q.qclass.to_be_bytes());
    }

    // 3. Answer section (single TXT Resource Record with multiple <=255B character-strings and 0xC00C name compression)
    if let Some(payload) = txt_payload {
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&DNS_QTYPE_TXT.to_be_bytes());
        resp.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());

        let mut rdlength = 0usize;
        if payload.is_empty() {
            rdlength = 1;
        } else {
            for chunk in payload.chunks(255) {
                rdlength += 1 + chunk.len();
            }
        }

        resp.extend_from_slice(&(rdlength as u16).to_be_bytes());

        if payload.is_empty() {
            resp.push(0x00);
        } else {
            for chunk in payload.chunks(255) {
                resp.push(chunk.len() as u8);
                resp.extend_from_slice(chunk);
            }
        }
    }

    // 4. Additional section: EDNS0 OPT RR (RFC 6891) only if requested
    if query_has_edns {
        resp.push(0x00); // Root name
        resp.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT (41)
        resp.extend_from_slice(&EDNS0_UDP_SIZE.to_be_bytes()); // UDP payload size = 1232
        resp.extend_from_slice(&0u32.to_be_bytes()); // Extended RCODE and flags
        resp.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
    }

    resp
}

/// Constructs an authoritative NS / SOA / NODATA response for zone-apex and QNAME-minimization probes
/// so recursive resolvers (Yandex 77.88.8.*, Google, Cloudflare) never mark the tunnel zone as lame.
pub fn build_dns_zone_response(
    orig_query: &[u8],
    parsed_q: &ParsedDnsQuery,
    domain_zone: &str,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(256);
    let query_has_edns =
        orig_query.len() >= 12 && u16::from_be_bytes([orig_query[10], orig_query[11]]) > 0;
    let arcount: u16 = if query_has_edns { 1 } else { 0 };

    let is_ns = parsed_q.qtype == DNS_QTYPE_NS;
    let is_soa = parsed_q.qtype == DNS_QTYPE_SOA;
    let ancount: u16 = if is_ns || is_soa { 1 } else { 0 };
    let nscount: u16 = if !is_ns && !is_soa { 1 } else { 0 };

    let rd_bit = parsed_q.flags & 0x0100;
    let resp_flags = 0x8400 | rd_bit;

    resp.extend_from_slice(&parsed_q.tx_id.to_be_bytes());
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&nscount.to_be_bytes());
    resp.extend_from_slice(&arcount.to_be_bytes());

    if parsed_q.question_end <= orig_query.len() {
        resp.extend_from_slice(&orig_query[12..parsed_q.question_end]);
    } else {
        encode_dns_name(&mut resp, &parsed_q.qname);
        resp.extend_from_slice(&parsed_q.qtype.to_be_bytes());
        resp.extend_from_slice(&parsed_q.qclass.to_be_bytes());
    }

    let ns_name = format!("ns1.{}", domain_zone.trim_matches('.'));
    let hostmaster = format!("hostmaster.{}", domain_zone.trim_matches('.'));

    if is_ns {
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&DNS_QTYPE_NS.to_be_bytes());
        resp.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::new();
        encode_dns_name(&mut rdata, &ns_name);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
    } else {
        // Either direct SOA answer (ANCOUNT=1) or Authority SOA for NODATA (NSCOUNT=1)
        encode_dns_name(&mut resp, domain_zone);
        resp.extend_from_slice(&DNS_QTYPE_SOA.to_be_bytes());
        resp.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::new();
        encode_dns_name(&mut rdata, &ns_name);
        encode_dns_name(&mut rdata, &hostmaster);
        rdata.extend_from_slice(&2026102801u32.to_be_bytes()); // Serial
        rdata.extend_from_slice(&3600u32.to_be_bytes()); // Refresh
        rdata.extend_from_slice(&900u32.to_be_bytes()); // Retry
        rdata.extend_from_slice(&604800u32.to_be_bytes()); // Expire
        rdata.extend_from_slice(&60u32.to_be_bytes()); // Minimum TTL
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
    }

    if query_has_edns {
        resp.push(0x00);
        resp.extend_from_slice(&41u16.to_be_bytes());
        resp.extend_from_slice(&EDNS0_UDP_SIZE.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
    }

    resp
}

/// Parses a binary DNS response and extracts concatenated TXT character-strings across all TXT Resource Records.
pub fn parse_dns_txt_response(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }

    let flags = u16::from_be_bytes([data[2], data[3]]);
    let rcode = flags & 0x000F;
    let truncated = (flags & 0x0200) != 0;
    if rcode != 0 || truncated {
        return None; // Non-zero RCODE or truncated UDP DNS packet
    }

    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;

    if ancount == 0 {
        return None; // No answers (NODATA)
    }

    let mut pos = 12;

    // Skip question section(s)
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos)?;
        if pos + 4 > data.len() {
            return None;
        }
        pos += 4; // QTYPE (2) + QCLASS (2)
    }

    let mut combined_txt = Vec::new();
    let mut found_txt = false;

    // Parse Answer section concatenating all TXT (type 16) Resource Records
    for _ in 0..ancount {
        pos = skip_dns_name(data, pos)?;
        if pos + 10 > data.len() {
            return None;
        }

        let atype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlength = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;

        if pos + rdlength > data.len() {
            return None;
        }

        if atype == DNS_QTYPE_TXT {
            found_txt = true;
            let rdata = &data[pos..pos + rdlength];
            let mut sub_pos = 0;
            while sub_pos < rdata.len() {
                let slen = rdata[sub_pos] as usize;
                sub_pos += 1;
                if sub_pos + slen > rdata.len() {
                    break;
                }
                combined_txt.extend_from_slice(&rdata[sub_pos..sub_pos + slen]);
                sub_pos += slen;
            }
        }

        pos += rdlength;
    }

    if found_txt {
        Some(combined_txt)
    } else {
        None
    }
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    while pos < buf.len() {
        let b = buf[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        let len = b as usize;
        pos += 1 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_doh_query_and_response_roundtrip() {
        let qname = "poll.1234abcd.beef01.t1.anet-vpn.com";
        let query_bytes = build_doh_query(qname, 0x1337);

        let parsed = parse_dns_query(&query_bytes).expect("Query parsing failed");
        assert_eq!(parsed.tx_id, 0x1337);
        assert_eq!(parsed.qname, qname);
        assert_eq!(parsed.qtype, DNS_QTYPE_TXT);

        let mock_txt_data = b"SGVsbG8gV29ybGQgZnJvbSBBTmV0IERvSCBUdW5uZWwh";
        let resp_bytes = build_dns_txt_response(&query_bytes, &parsed, Some(mock_txt_data), 0);

        let extracted = parse_dns_txt_response(&resp_bytes).expect("Response parsing failed");
        assert_eq!(extracted, mock_txt_data);
    }

    #[test]
    fn test_dl_probe_raw_8bit_and_ul_probe_qname() {
        let nonce = 0xDEADBEEF;
        let payload = build_dl_probe_payload(nonce, 1050);
        assert!(verify_dl_probe_payload(&payload, nonce, 1050));
        assert!(!verify_dl_probe_payload(&payload, nonce ^ 1, 1050));

        // Simulate raw 8-bit TXT roundtrip including 0x00..0xFF bytes > 255B across character-strings
        let mut wire_txt = Vec::with_capacity(1 + payload.len());
        wire_txt.push(0xFE);
        wire_txt.extend_from_slice(&payload);

        let qname = build_ul_probe_qname(nonce, 253, "t1.anet-project.org");
        assert_eq!(qname.len(), 253);
        for lbl in qname.split('.') {
            assert!(!lbl.is_empty() && lbl.len() <= 63);
        }
        // Test edge boundary where rem == 64 (14 + 1 + 19 + 1 + 64 = 99)
        let q64 = build_ul_probe_qname(nonce, 99, "t1.anet-project.org");
        assert_eq!(q64.len(), 99);
        for lbl in q64.split('.') {
            assert!(!lbl.is_empty() && lbl.len() <= 63);
        }

        let query_bytes = build_doh_query(&qname, 0x4242);
        let parsed = parse_dns_query(&query_bytes).unwrap();
        let resp_bytes = build_dns_txt_response(&query_bytes, &parsed, Some(&wire_txt), 0);
        let extracted = parse_dns_txt_response(&resp_bytes).unwrap();
        assert_eq!(extracted[0], 0xFE);
        assert!(verify_dl_probe_payload(&extracted[1..], nonce, 1050));
    }
}
