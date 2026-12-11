use serde::{Deserialize, Serialize};

/// Строго типизированное действие Jingle-станции (`action="..."`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JingleAction {
    SessionInitiate,
    SessionAccept,
    SessionTerminate,
    SourceAdd,
    SourceRemove,
    DescriptionInfo,
    TransportInfo,
    Other,
}

impl JingleAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SessionInitiate => "session-initiate",
            Self::SessionAccept => "session-accept",
            Self::SessionTerminate => "session-terminate",
            Self::SourceAdd => "source-add",
            Self::SourceRemove => "source-remove",
            Self::DescriptionInfo => "description-info",
            Self::TransportInfo => "transport-info",
            Self::Other => "other",
        }
    }
}

impl<'a> From<&'a str> for JingleAction {
    fn from(s: &'a str) -> Self {
        match s.trim() {
            "session-initiate" => Self::SessionInitiate,
            "session-accept" => Self::SessionAccept,
            "session-terminate" => Self::SessionTerminate,
            "source-add" => Self::SourceAdd,
            "source-remove" => Self::SourceRemove,
            "description-info" => Self::DescriptionInfo,
            "transport-info" => Self::TransportInfo,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JingleCandidate {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub candidate_type: String,
    pub priority: u32,
    pub foundation: String,
    pub component: u16,
    #[serde(default)]
    pub rel_addr: Option<String>,
    #[serde(default)]
    pub rel_port: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JingleTransportInfo {
    pub ufrag: String,
    pub pwd: String,
    pub fingerprint: Option<String>,
    pub fingerprint_hash: Option<String>,
    pub fingerprint_setup: Option<String>,
    pub candidates: Vec<JingleCandidate>,
    pub colibri_ws_url: Option<String>,
}

/// URI RTP-расширения Transport-Wide Congestion Control (TWCC).
pub const RTP_HDREXT_TWCC_URI: &str =
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";

/// Политика согласования RTCP-фидбека и RTP header extensions в SDP и Jingle `session-accept`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JingleFeedbackPolicy {
    /// Без RTCP-фидбека и `<rtp-hdrext>` (`wrtc_bwe = "off"` / пустой `Registry`).
    NoFeedback,
    /// Консервативный профиль для Контур.Толк (`goog-remb`/`fir`/`nack`/`pli`, без `<rtp-hdrext>`).
    #[default]
    LegacyRembOnly,
    /// Профиль современного Jitsi Videobridge (JVB 2.3+): зеркалирует предложенные Jicofo
    /// `transport-cc` и RTP-расширение TWCC в SDP и `session-accept`.
    NegotiateOfferedTwcc,
}

/// Параметры согласования RTCP-фидбека и TWCC, передаваемые в Jingle `session-accept`.
#[derive(Debug, Clone, Copy, Default)]
pub struct JingleAcceptNegotiation {
    pub policy: JingleFeedbackPolicy,
    pub audio_twcc_ext_id: Option<u8>,
    pub video_twcc_ext_id: Option<u8>,
    pub audio_has_transport_cc: bool,
    pub video_has_transport_cc: bool,
}

impl JingleAcceptNegotiation {
    pub fn from_session(session: &JingleSession, policy: JingleFeedbackPolicy) -> Self {
        Self {
            policy,
            audio_twcc_ext_id: session.audio_twcc_ext_id,
            video_twcc_ext_id: session.video_twcc_ext_id,
            audio_has_transport_cc: session.audio_has_transport_cc,
            video_has_transport_cc: session.video_has_transport_cc,
        }
    }
}

fn default_vp8_pt() -> u8 {
    100
}

pub fn is_valid_jvb_candidate_ip(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !(v4.octets()[0] == 172 && v4.octets()[1] == 112)
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JinglePayloadType {
    pub id: u8,
    pub name: String,
    pub clock_rate: u32,
    pub channels: u16,
    #[serde(default)]
    pub apt: Option<u8>,
    #[serde(default)]
    pub fmtp: String,
}

impl JinglePayloadType {
    pub fn effective_sdp_fmtp(&self) -> String {
        let trimmed = self.fmtp.trim().trim_matches(';').trim();
        if self.name.eq_ignore_ascii_case("h264") {
            // rtc-0.21.1's H264Fmtp::match_fmtp requires BOTH `profile-level-id`
            // and `packetization-mode` to be present in both local MediaEngine
            // and remote SDP; otherwise H264 (and its apt= RTX PT) falls back to
            // CodecMatch::Partial and gets dropped from negotiated_video_codecs.
            let lower = trimmed.to_ascii_lowercase();
            let has_plid = lower.contains("profile-level-id=");
            let has_pmode = lower.contains("packetization-mode=");
            let mut out = trimmed.to_string();
            if !has_plid {
                if !out.is_empty() {
                    out.push(';');
                }
                out.push_str("profile-level-id=42e01f");
            }
            if !has_pmode {
                if !out.is_empty() {
                    out.push(';');
                }
                out.push_str("packetization-mode=1");
            }
            out
        } else {
            trimmed.to_string()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JingleSession {
    pub iq_id: Option<String>,
    pub sid: String,
    pub from: String,
    pub action: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub transport: JingleTransportInfo,
    pub sources: Vec<u32>,
    #[serde(default)]
    pub video_sources: Vec<u32>,
    /// Сопоставление `(video_ssrc, endpoint_id)` из Jingle `<source>` / `<json-message>`
    #[serde(default)]
    pub video_source_owners: Vec<(u32, String)>,
    #[serde(default = "default_vp8_pt")]
    pub video_payload_type: u8,
    #[serde(default)]
    pub audio_payload_types: Vec<JinglePayloadType>,
    #[serde(default)]
    pub video_payload_types: Vec<JinglePayloadType>,
    #[serde(default)]
    pub rtx_pairs: Vec<(u32, u32)>,
    #[serde(default)]
    pub has_data_channel: bool,
    #[serde(default)]
    pub has_video: bool,
    #[serde(default)]
    pub audio_twcc_ext_id: Option<u8>,
    #[serde(default)]
    pub video_twcc_ext_id: Option<u8>,
    #[serde(default)]
    pub audio_has_transport_cc: bool,
    #[serde(default)]
    pub video_has_transport_cc: bool,
}

impl JingleSession {
    /// Возвращает строго типизированный вид Jingle-действия.
    pub fn action_kind(&self) -> JingleAction {
        JingleAction::from(self.action.as_str())
    }

    pub fn to_sdp(
        &self,
        fallback_ip: &str,
        fallback_port: u16,
        remote_ssrc: u32,
        video_ssrc: u32,
    ) -> String {
        self.to_sdp_with_policy(
            fallback_ip,
            fallback_port,
            remote_ssrc,
            video_ssrc,
            JingleFeedbackPolicy::LegacyRembOnly,
        )
    }

    pub fn to_sdp_with_policy(
        &self,
        fallback_ip: &str,
        fallback_port: u16,
        _remote_ssrc: u32,
        _video_ssrc: u32,
        feedback_policy: JingleFeedbackPolicy,
    ) -> String {
        let (primary_ip, primary_port) = if let Some(first) = self
            .transport
            .candidates
            .iter()
            .find(|c| is_valid_jvb_candidate_ip(&c.ip))
        {
            (first.ip.as_str(), first.port)
        } else {
            (fallback_ip, fallback_port)
        };

        let ufrag = if !self.transport.ufrag.is_empty() {
            &self.transport.ufrag
        } else {
            "jvb_ufrag"
        };
        let pwd = if !self.transport.pwd.is_empty() {
            &self.transport.pwd
        } else {
            "jvb_pwd_secret"
        };
        let fp_hash = self.transport.fingerprint_hash.as_deref().unwrap_or("sha-256");
        let fp = self.transport.fingerprint.as_deref().unwrap_or("00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00");
        let setup = self.transport.fingerprint_setup.as_deref().unwrap_or("actpass");

        let mut candidate_lines = String::new();
        for c in &self.transport.candidates {
            if !is_valid_jvb_candidate_ip(&c.ip) {
                continue;
            }
            let proto_lower = c.protocol.to_lowercase();
            let ctype_lower = c.candidate_type.to_lowercase();
            if ctype_lower == "srflx" || ctype_lower == "prflx" || ctype_lower == "relay" {
                let raddr = c.rel_addr.as_deref().unwrap_or(c.ip.as_str());
                let rport = c.rel_port.unwrap_or(c.port);
                candidate_lines.push_str(&format!(
                    "a=candidate:{} {} {} {} {} {} typ {} raddr {} rport {}\r\n",
                    c.foundation,
                    c.component,
                    proto_lower,
                    c.priority,
                    c.ip,
                    c.port,
                    ctype_lower,
                    raddr,
                    rport
                ));
                // Для Docker-инстансов Jitsi (где JVB за внутренним NAT отдаёт только srflx с raddr 172.x.0.x)
                // дублируем внешний IP:port как host-кандидат, чтобы ICE-движок гарантированно сформировал пару.
                if ctype_lower == "srflx" {
                    candidate_lines.push_str(&format!(
                        "a=candidate:{}h {} {} {} {} {} typ host\r\n",
                        c.foundation,
                        c.component,
                        proto_lower,
                        c.priority.saturating_add(1),
                        c.ip,
                        c.port
                    ));
                }
            } else {
                candidate_lines.push_str(&format!(
                    "a=candidate:{} {} {} {} {} {} typ {}\r\n",
                    c.foundation, c.component, proto_lower, c.priority, c.ip, c.port, ctype_lower
                ));
            }
        }
        if candidate_lines.is_empty() {
            candidate_lines.push_str(&format!(
                "a=candidate:1 1 udp 2130706431 {} {} typ host\r\n",
                fallback_ip, fallback_port
            ));
        }

        let include_video = self.has_video || _video_ssrc != 0;
        let mut bundle_groups = vec!["audio"];
        if include_video {
            bundle_groups.push("video");
        }
        if self.has_data_channel {
            bundle_groups.push("data");
        }
        let bundle_str = bundle_groups.join(" ");

        let remote_audio_ssrc = self.sources.first().copied().unwrap_or(10001);
        let primary_video_ssrc = self.video_sources.first().copied().unwrap_or(10002);
        let vstream_id = crate::wrtc::stealth::generate_random_uuid_v4();
        let vtrack_id = crate::wrtc::stealth::generate_random_uuid_v4();
        let astream_id = crate::wrtc::stealth::generate_random_uuid_v4();
        let atrack_id = crate::wrtc::stealth::generate_random_uuid_v4();

        let mut audio_pts: Vec<u8> = vec![111];
        let mut audio_fmt_lines = String::from("a=rtpmap:111 opus/48000/2\r\n");
        match feedback_policy {
            JingleFeedbackPolicy::NoFeedback | JingleFeedbackPolicy::LegacyRembOnly => {}
            JingleFeedbackPolicy::NegotiateOfferedTwcc => {
                if self.audio_has_transport_cc {
                    audio_fmt_lines.push_str("a=rtcp-fb:111 transport-cc\r\n");
                }
            }
        }
        for apt_item in &self.audio_payload_types {
            if apt_item.id == 0
                || audio_pts.contains(&apt_item.id)
                || apt_item.name.is_empty()
                || apt_item.name.eq_ignore_ascii_case("rtx")
            {
                continue;
            }
            audio_pts.push(apt_item.id);
            let clock = if apt_item.clock_rate > 0 {
                apt_item.clock_rate
            } else {
                48000
            };
            if apt_item.channels > 1 {
                audio_fmt_lines.push_str(&format!(
                    "a=rtpmap:{} {}/{}/{}\r\n",
                    apt_item.id, apt_item.name, clock, apt_item.channels
                ));
            } else {
                audio_fmt_lines.push_str(&format!(
                    "a=rtpmap:{} {}/{}\r\n",
                    apt_item.id, apt_item.name, clock
                ));
            }
            let afmtp = apt_item.effective_sdp_fmtp();
            if !afmtp.is_empty() {
                audio_fmt_lines.push_str(&format!("a=fmtp:{} {}\r\n", apt_item.id, afmtp));
            }
        }
        let mut audio_has_rtx = false;
        for apt_item in &self.audio_payload_types {
            if apt_item.id == 0
                || audio_pts.contains(&apt_item.id)
                || !apt_item.name.eq_ignore_ascii_case("rtx")
            {
                continue;
            }
            if let Some(apt) = apt_item.apt {
                if audio_pts.contains(&apt) {
                    audio_pts.push(apt_item.id);
                    audio_has_rtx = true;
                    let clock = if apt_item.clock_rate > 0 {
                        apt_item.clock_rate
                    } else {
                        48000
                    };
                    audio_fmt_lines.push_str(&format!(
                        "a=rtpmap:{} rtx/{}\r\na=fmtp:{} apt={}\r\n",
                        apt_item.id, clock, apt_item.id, apt
                    ));
                }
            }
        }
        match feedback_policy {
            JingleFeedbackPolicy::NoFeedback | JingleFeedbackPolicy::LegacyRembOnly => {}
            JingleFeedbackPolicy::NegotiateOfferedTwcc => {
                if let Some(twcc_id) = self.audio_twcc_ext_id {
                    audio_fmt_lines.push_str(&format!(
                        "a=extmap:{twcc_id} {RTP_HDREXT_TWCC_URI}\r\n"
                    ));
                }
            }
        }
        let audio_pts_str = audio_pts
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let audio_ssrc_lines = if audio_has_rtx {
            if let Some((_, rtx_ssrc)) = self.rtx_pairs.iter().find(|(p, _)| *p == remote_audio_ssrc)
            {
                format!(
                    "a=ssrc-group:FID {remote_audio_ssrc} {rtx_ssrc}\r\n\
                     a=ssrc:{remote_audio_ssrc} cname:{astream_id}\r\n\
                     a=ssrc:{remote_audio_ssrc} msid:{astream_id} {atrack_id}\r\n\
                     a=ssrc:{rtx_ssrc} cname:{astream_id}\r\n"
                )
            } else {
                format!(
                    "a=ssrc:{remote_audio_ssrc} cname:{astream_id}\r\n\
                     a=ssrc:{remote_audio_ssrc} msid:{astream_id} {atrack_id}\r\n"
                )
            }
        } else {
            format!(
                "a=ssrc:{remote_audio_ssrc} cname:{astream_id}\r\n\
                 a=ssrc:{remote_audio_ssrc} msid:{astream_id} {atrack_id}\r\n"
            )
        };

        let video_section = if include_video {
            let pt = if self.video_payload_type != 0 {
                self.video_payload_type
            } else {
                100
            };
            let mut video_pts: Vec<u8> = vec![pt];
            let mut video_fmt_lines = match feedback_policy {
                JingleFeedbackPolicy::NoFeedback => format!("a=rtpmap:{pt} VP8/90000\r\n"),
                JingleFeedbackPolicy::LegacyRembOnly => format!(
                    "a=rtpmap:{pt} VP8/90000\r\n\
                     a=rtcp-fb:{pt} goog-remb\r\n\
                     a=rtcp-fb:{pt} ccm fir\r\n\
                     a=rtcp-fb:{pt} nack\r\n\
                     a=rtcp-fb:{pt} nack pli\r\n"
                ),
                JingleFeedbackPolicy::NegotiateOfferedTwcc => {
                    let mut s = format!(
                        "a=rtpmap:{pt} VP8/90000\r\n\
                         a=rtcp-fb:{pt} ccm fir\r\n\
                         a=rtcp-fb:{pt} nack\r\n\
                         a=rtcp-fb:{pt} nack pli\r\n"
                    );
                    if self.video_has_transport_cc {
                        s.push_str(&format!("a=rtcp-fb:{pt} transport-cc\r\n"));
                    } else {
                        s.push_str(&format!("a=rtcp-fb:{pt} goog-remb\r\n"));
                    }
                    s
                }
            };
            for vpt in &self.video_payload_types {
                if vpt.id == 0
                    || video_pts.contains(&vpt.id)
                    || vpt.name.is_empty()
                    || vpt.name.eq_ignore_ascii_case("rtx")
                {
                    continue;
                }
                video_pts.push(vpt.id);
                let clock = if vpt.clock_rate > 0 {
                    vpt.clock_rate
                } else {
                    90000
                };
                video_fmt_lines.push_str(&format!(
                    "a=rtpmap:{} {}/{}\r\n",
                    vpt.id, vpt.name, clock
                ));
                let vfmtp = vpt.effective_sdp_fmtp();
                if !vfmtp.is_empty() {
                    video_fmt_lines.push_str(&format!("a=fmtp:{} {}\r\n", vpt.id, vfmtp));
                }
                match feedback_policy {
                    JingleFeedbackPolicy::NoFeedback => {}
                    JingleFeedbackPolicy::LegacyRembOnly => {
                        video_fmt_lines.push_str(&format!(
                            "a=rtcp-fb:{} goog-remb\r\n\
                             a=rtcp-fb:{} ccm fir\r\n\
                             a=rtcp-fb:{} nack\r\n\
                             a=rtcp-fb:{} nack pli\r\n",
                            vpt.id, vpt.id, vpt.id, vpt.id
                        ));
                    }
                    JingleFeedbackPolicy::NegotiateOfferedTwcc => {
                        video_fmt_lines.push_str(&format!(
                            "a=rtcp-fb:{} ccm fir\r\n\
                             a=rtcp-fb:{} nack\r\n\
                             a=rtcp-fb:{} nack pli\r\n",
                            vpt.id, vpt.id, vpt.id
                        ));
                        if self.video_has_transport_cc {
                            video_fmt_lines
                                .push_str(&format!("a=rtcp-fb:{} transport-cc\r\n", vpt.id));
                        } else {
                            video_fmt_lines
                                .push_str(&format!("a=rtcp-fb:{} goog-remb\r\n", vpt.id));
                        }
                    }
                }
            }
            let mut video_has_rtx = false;
            for vpt in &self.video_payload_types {
                if vpt.id == 0
                    || video_pts.contains(&vpt.id)
                    || !vpt.name.eq_ignore_ascii_case("rtx")
                {
                    continue;
                }
                if let Some(apt) = vpt.apt {
                    if video_pts.contains(&apt) {
                        video_pts.push(vpt.id);
                        video_has_rtx = true;
                        let clock = if vpt.clock_rate > 0 {
                            vpt.clock_rate
                        } else {
                            90000
                        };
                        video_fmt_lines.push_str(&format!(
                            "a=rtpmap:{} rtx/{}\r\na=fmtp:{} apt={}\r\n",
                            vpt.id, clock, vpt.id, apt
                        ));
                    }
                }
            }
            match feedback_policy {
                JingleFeedbackPolicy::NoFeedback | JingleFeedbackPolicy::LegacyRembOnly => {}
                JingleFeedbackPolicy::NegotiateOfferedTwcc => {
                    if let Some(twcc_id) = self.video_twcc_ext_id {
                        video_fmt_lines.push_str(&format!(
                            "a=extmap:{twcc_id} {RTP_HDREXT_TWCC_URI}\r\n"
                        ));
                    }
                }
            }
            let video_pts_str = video_pts
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let video_ssrc_lines = if video_has_rtx {
                if let Some((_, rtx_ssrc)) =
                    self.rtx_pairs.iter().find(|(p, _)| *p == primary_video_ssrc)
                {
                    format!(
                        "a=ssrc-group:FID {primary_video_ssrc} {rtx_ssrc}\r\n\
                         a=ssrc:{primary_video_ssrc} cname:{vstream_id}\r\n\
                         a=ssrc:{primary_video_ssrc} msid:{vstream_id} {vtrack_id}\r\n\
                         a=ssrc:{rtx_ssrc} cname:{vstream_id}\r\n"
                    )
                } else {
                    format!(
                        "a=ssrc:{primary_video_ssrc} cname:{vstream_id}\r\n\
                         a=ssrc:{primary_video_ssrc} msid:{vstream_id} {vtrack_id}\r\n"
                    )
                }
            } else {
                format!(
                    "a=ssrc:{primary_video_ssrc} cname:{vstream_id}\r\n\
                     a=ssrc:{primary_video_ssrc} msid:{vstream_id} {vtrack_id}\r\n"
                )
            };

            format!(
                "m=video {primary_port} UDP/TLS/RTP/SAVPF {video_pts_str}\r\n\
                 c=IN IP4 {primary_ip}\r\n\
                 a=rtcp-mux\r\n\
                 {video_fmt_lines}\
                 a=ice-ufrag:{ufrag}\r\n\
                 a=ice-pwd:{pwd}\r\n\
                 a=fingerprint:{fp_hash} {fp}\r\n\
                 a=setup:{setup}\r\n\
                 a=mid:video\r\n\
                 a=sendrecv\r\n\
                 {video_ssrc_lines}\
                 {candidate_lines}"
            )
        } else {
            String::new()
        };

        let data_section = if self.has_data_channel {
            format!(
                "m=application {primary_port} UDP/DTLS/SCTP webrtc-datachannel\r\n\
                 c=IN IP4 {primary_ip}\r\n\
                 a=ice-ufrag:{ufrag}\r\n\
                 a=ice-pwd:{pwd}\r\n\
                 a=fingerprint:{fp_hash} {fp}\r\n\
                 a=setup:{setup}\r\n\
                 a=mid:data\r\n\
                 a=sctp-port:5000\r\n\
                 {candidate_lines}"
            )
        } else {
            String::new()
        };

        let mut sdp = format!(
            "v=0\r\n\
             o=- 123456789 2 IN IP4 0.0.0.0\r\n\
             s=-\r\n\
             t=0 0\r\n\
             a=ice-ufrag:{ufrag}\r\n\
             a=ice-pwd:{pwd}\r\n\
             a=fingerprint:{fp_hash} {fp}\r\n\
             a=group:BUNDLE {bundle_str}\r\n\
             m=audio {primary_port} UDP/TLS/RTP/SAVPF {audio_pts_str}\r\n\
             c=IN IP4 {primary_ip}\r\n\
             a=rtcp-mux\r\n\
             {audio_fmt_lines}\
             a=ice-ufrag:{ufrag}\r\n\
             a=ice-pwd:{pwd}\r\n\
             a=fingerprint:{fp_hash} {fp}\r\n\
             a=setup:{setup}\r\n\
             a=mid:audio\r\n\
             a=sendrecv\r\n\
             {audio_ssrc_lines}\
             {candidate_lines}\
             {video_section}\
             {data_section}"
        );

        if self.sources.len() > 1 {
            for &extra_a_ssrc in self.sources.iter().skip(1) {
                if extra_a_ssrc != 0 && extra_a_ssrc != remote_audio_ssrc {
                    sdp = append_remote_audio_ssrc_to_sdp(&sdp, extra_a_ssrc);
                }
            }
        }

        if include_video && self.video_sources.len() > 1 {
            for &extra_ssrc in self.video_sources.iter().skip(1) {
                if extra_ssrc != 0
                    && extra_ssrc != primary_video_ssrc
                    && extra_ssrc != _video_ssrc
                {
                    let rtx_opt = self
                        .rtx_pairs
                        .iter()
                        .find(|(p, _)| *p == extra_ssrc)
                        .map(|(_, r)| *r);
                    sdp = append_remote_video_ssrc_with_rtx_to_sdp(
                        &sdp,
                        extra_ssrc,
                        rtx_opt,
                        self.video_payload_type,
                    );
                }
            }
        }

        sdp
    }
}

fn extract_first_media_formats(current_sdp: &str, media_prefix: &str) -> (Option<String>, String) {
    let mut in_target_media = false;
    let mut pt_list: Option<String> = None;
    let mut fmt_lines = String::new();
    for raw_line in current_sdp.lines() {
        let line = raw_line.trim();
        if line.starts_with("m=") {
            if in_target_media {
                break;
            }
            if line.starts_with(media_prefix) {
                in_target_media = true;
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    pt_list = Some(parts[3..].join(" "));
                }
            }
        } else if in_target_media
            && (line.starts_with("a=rtpmap:")
                || line.starts_with("a=fmtp:")
                || line.starts_with("a=rtcp-fb:")
                || line.starts_with("a=extmap:"))
        {
            fmt_lines.push_str(line);
            fmt_lines.push_str("\r\n");
        }
    }
    (pt_list, fmt_lines)
}

/// Appends a dedicated `m=audio` (`a=mid:a_<ssrc>`, `a=sendonly`) section to the remote SDP
/// so `rtc-0.21.1` creates a dedicated `Recvonly` transceiver and `TrackRemote` for `new_ssrc`
/// without triggering `Failed to get track_remote` on incoming Opus keepalive frames.
pub fn append_remote_audio_ssrc_to_sdp(current_sdp: &str, new_ssrc: u32) -> String {
    let mid_tag = format!("a_{new_ssrc}");
    if current_sdp.contains(&format!("a=mid:{mid_tag}\r\n"))
        || current_sdp.contains(&format!("a=ssrc:{new_ssrc} "))
    {
        return current_sdp.to_string();
    }

    let mut primary_port = "9";
    let mut c_line = "c=IN IP4 0.0.0.0";
    let mut ufrag = "jvb_ufrag";
    let mut pwd = "jvb_pwd_secret";
    let mut fingerprint = "sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00";
    let mut setup = "actpass";
    let mut candidate_lines = String::new();
    let mut in_first_media = false;
    let mut past_first_media = false;

    for raw_line in current_sdp.lines() {
        let line = raw_line.trim();
        if line.starts_with("m=") {
            if !in_first_media && !past_first_media {
                in_first_media = true;
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    primary_port = parts[1];
                }
            } else if in_first_media {
                in_first_media = false;
                past_first_media = true;
            }
        } else if line.starts_with("c=IN IP4 ") {
            c_line = line;
        } else if let Some(u) = line.strip_prefix("a=ice-ufrag:") {
            ufrag = u;
        } else if let Some(p) = line.strip_prefix("a=ice-pwd:") {
            pwd = p;
        } else if let Some(fp) = line.strip_prefix("a=fingerprint:") {
            fingerprint = fp;
        } else if let Some(s) = line.strip_prefix("a=setup:") {
            setup = s;
        } else if in_first_media && line.starts_with("a=candidate:") {
            candidate_lines.push_str(line);
            candidate_lines.push_str("\r\n");
        }
    }

    let (inherited_pts, inherited_fmts) = extract_first_media_formats(current_sdp, "m=audio ");
    let pts_str = inherited_pts.unwrap_or_else(|| "111".to_string());
    let fmt_lines = if !inherited_fmts.is_empty() {
        inherited_fmts
    } else {
        "a=rtpmap:111 opus/48000/2\r\n".to_string()
    };

    let stream_uuid = crate::wrtc::stealth::generate_random_uuid_v4();
    let track_uuid = crate::wrtc::stealth::generate_random_uuid_v4();

    let mut updated = String::with_capacity(current_sdp.len() + 512);
    for raw_line in current_sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(bundle_rest) = line.strip_prefix("a=group:BUNDLE ") {
            updated.push_str(&format!("a=group:BUNDLE {bundle_rest} {mid_tag}\r\n"));
        } else {
            updated.push_str(line);
            updated.push_str("\r\n");
        }
    }

    updated.push_str(&format!(
        "m=audio {primary_port} UDP/TLS/RTP/SAVPF {pts_str}\r\n\
         {c_line}\r\n\
         a=rtcp-mux\r\n\
         {fmt_lines}\
         a=ice-ufrag:{ufrag}\r\n\
         a=ice-pwd:{pwd}\r\n\
         a=fingerprint:{fingerprint}\r\n\
         a=setup:{setup}\r\n\
         a=mid:{mid_tag}\r\n\
         a=sendonly\r\n\
         a=ssrc:{new_ssrc} cname:{stream_uuid}\r\n\
         a=ssrc:{new_ssrc} msid:{stream_uuid} {track_uuid}\r\n\
         {candidate_lines}"
    ));

    updated
}

/// Appends a dedicated `m=video` (`a=mid:v_<ssrc>`, `a=sendonly`) section to the remote SDP
/// so `rtc-0.21.0` creates a dedicated `Recvonly` transceiver and `TrackRemote` for `new_ssrc`
/// without overwriting any existing active video transceiver.
pub fn append_remote_video_ssrc_to_sdp(current_sdp: &str, new_ssrc: u32, video_pt: u8) -> String {
    append_remote_video_ssrc_with_rtx_to_sdp(current_sdp, new_ssrc, None, video_pt)
}

pub fn append_remote_video_ssrc_with_rtx_to_sdp(
    current_sdp: &str,
    new_ssrc: u32,
    rtx_ssrc: Option<u32>,
    video_pt: u8,
) -> String {
    let mid_tag = format!("v_{new_ssrc}");
    if current_sdp.contains(&format!("a=mid:{mid_tag}\r\n"))
        || current_sdp.contains(&format!("a=ssrc:{new_ssrc} "))
    {
        return current_sdp.to_string();
    }

    let mut primary_port = "9";
    let mut c_line = "c=IN IP4 0.0.0.0";
    let mut ufrag = "jvb_ufrag";
    let mut pwd = "jvb_pwd_secret";
    let mut fingerprint = "sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00";
    let mut setup = "actpass";
    let mut candidate_lines = String::new();
    let mut in_first_media = false;
    let mut past_first_media = false;

    for raw_line in current_sdp.lines() {
        let line = raw_line.trim();
        if line.starts_with("m=") {
            if !in_first_media && !past_first_media {
                in_first_media = true;
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    primary_port = parts[1];
                }
            } else if in_first_media {
                in_first_media = false;
                past_first_media = true;
            }
        } else if line.starts_with("c=IN IP4 ") {
            c_line = line;
        } else if let Some(u) = line.strip_prefix("a=ice-ufrag:") {
            ufrag = u;
        } else if let Some(p) = line.strip_prefix("a=ice-pwd:") {
            pwd = p;
        } else if let Some(fp) = line.strip_prefix("a=fingerprint:") {
            fingerprint = fp;
        } else if let Some(s) = line.strip_prefix("a=setup:") {
            setup = s;
        } else if in_first_media && line.starts_with("a=candidate:") {
            candidate_lines.push_str(line);
            candidate_lines.push_str("\r\n");
        }
    }

    let pt = if video_pt != 0 { video_pt } else { 100 };
    let (inherited_pts, inherited_fmts) = extract_first_media_formats(current_sdp, "m=video ");
    let pts_str = inherited_pts.unwrap_or_else(|| pt.to_string());
    let fmt_lines = if !inherited_fmts.is_empty() {
        inherited_fmts
    } else {
        format!(
            "a=rtpmap:{pt} VP8/90000\r\n\
             a=rtcp-fb:{pt} goog-remb\r\n\
             a=rtcp-fb:{pt} ccm fir\r\n\
             a=rtcp-fb:{pt} nack\r\n\
             a=rtcp-fb:{pt} nack pli\r\n"
        )
    };
    let has_rtx = fmt_lines.contains("rtx/");

    let stream_uuid = crate::wrtc::stealth::generate_random_uuid_v4();
    let track_uuid = crate::wrtc::stealth::generate_random_uuid_v4();
    let ssrc_lines = match (has_rtx, rtx_ssrc) {
        (true, Some(rtx)) if rtx != 0 => format!(
            "a=ssrc-group:FID {new_ssrc} {rtx}\r\n\
             a=ssrc:{new_ssrc} cname:{stream_uuid}\r\n\
             a=ssrc:{new_ssrc} msid:{stream_uuid} {track_uuid}\r\n\
             a=ssrc:{rtx} cname:{stream_uuid}\r\n"
        ),
        _ => format!(
            "a=ssrc:{new_ssrc} cname:{stream_uuid}\r\n\
             a=ssrc:{new_ssrc} msid:{stream_uuid} {track_uuid}\r\n"
        ),
    };

    let mut updated = String::with_capacity(current_sdp.len() + 640);
    for raw_line in current_sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(bundle_rest) = line.strip_prefix("a=group:BUNDLE ") {
            updated.push_str(&format!("a=group:BUNDLE {bundle_rest} {mid_tag}\r\n"));
        } else {
            updated.push_str(line);
            updated.push_str("\r\n");
        }
    }

    updated.push_str(&format!(
        "m=video {primary_port} UDP/TLS/RTP/SAVPF {pts_str}\r\n\
         {c_line}\r\n\
         a=rtcp-mux\r\n\
         {fmt_lines}\
         a=ice-ufrag:{ufrag}\r\n\
         a=ice-pwd:{pwd}\r\n\
         a=fingerprint:{fingerprint}\r\n\
         a=setup:{setup}\r\n\
         a=mid:{mid_tag}\r\n\
         a=sendonly\r\n\
         {ssrc_lines}\
         {candidate_lines}"
    ));

    updated
}

/// Appends any missing `audio_ssrcs` and `video_ssrcs` to `current_sdp` in a single pass
/// so the PeerConnection only runs one SDP offer/answer renegotiation per Jingle stanza.
pub fn append_remote_ssrcs_to_sdp(
    current_sdp: &str,
    audio_ssrcs: &[u32],
    video_ssrcs: &[u32],
    video_pt: u8,
) -> String {
    append_remote_ssrcs_with_rtx_to_sdp(current_sdp, audio_ssrcs, video_ssrcs, &[], video_pt)
}

pub fn append_remote_ssrcs_with_rtx_to_sdp(
    current_sdp: &str,
    audio_ssrcs: &[u32],
    video_ssrcs: &[u32],
    rtx_pairs: &[(u32, u32)],
    video_pt: u8,
) -> String {
    let mut updated = current_sdp.to_string();
    for &a_ssrc in audio_ssrcs {
        if a_ssrc != 0 && a_ssrc != 10001 {
            updated = append_remote_audio_ssrc_to_sdp(&updated, a_ssrc);
        }
    }
    for &v_ssrc in video_ssrcs {
        if v_ssrc != 0 && v_ssrc != 10002 {
            let rtx_opt = rtx_pairs
                .iter()
                .find(|(p, _)| *p == v_ssrc)
                .map(|(_, r)| *r);
            updated = append_remote_video_ssrc_with_rtx_to_sdp(&updated, v_ssrc, rtx_opt, video_pt);
        }
    }
    updated
}

/// Фильтрует SDP для режима `p2p_direct` (Relay-Only):
/// удаляет все локальные (`typ host`) и STUN (`typ srflx`) ICE-кандидаты,
/// оставляя исключительно релейные кандидаты (`typ relay`) через TURN/TURNS-серверы Ktalk,
/// а также маскирует IP-адрес в строках `c=IN IP4`.
pub fn filter_p2p_sdp_relay_only(sdp: &str) -> String {
    let mut out = String::with_capacity(sdp.len());
    for raw_line in sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("a=candidate:") {
            if !line.contains(" typ relay") {
                continue;
            }
        } else if line.starts_with("c=IN IP4 ") {
            out.push_str("c=IN IP4 0.0.0.0\r\n");
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

pub fn parse_jingle_session(
    xml: &str,
    fallback_ip: &str,
    fallback_port: u16,
) -> Option<JingleSession> {
    for stanza in crate::wrtc::xmpp_xml::parse_xmpp_stanzas(xml, fallback_ip, fallback_port) {
        if let crate::wrtc::xmpp_xml::InboundXmpp::Jingle(session) = stanza {
            return Some(session);
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct LocalJingleParams {
    pub ufrag: String,
    pub pwd: String,
    pub fingerprint: String,
    pub fingerprint_hash: String,
    pub candidates: Vec<String>,
}

pub fn parse_sdp_answer(sdp: &str) -> LocalJingleParams {
    let mut ufrag = String::new();
    let mut pwd = String::new();
    let mut fingerprint = String::new();
    let mut fingerprint_hash = "sha-256".to_string();
    let mut candidates = Vec::new();

    for line in sdp.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("a=ice-ufrag:") {
            ufrag = rest.to_string();
        } else if let Some(rest) = line.strip_prefix("a=ice-pwd:") {
            pwd = rest.to_string();
        } else if let Some(rest) = line.strip_prefix("a=fingerprint:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                fingerprint_hash = parts[0].to_string();
                fingerprint = parts[1].to_string();
            }
        } else if let Some(rest) = line.strip_prefix("a=candidate:") {
            let cand_str = rest.to_string();
            if !candidates.contains(&cand_str) {
                candidates.push(cand_str);
            }
        }
    }

    LocalJingleParams {
        ufrag,
        pwd,
        fingerprint,
        fingerprint_hash,
        candidates,
    }
}

