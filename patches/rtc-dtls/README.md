<h1 align="center">
 <a href="https://webrtc.rs"><img src="https://raw.githubusercontent.com/webrtc-rs/webrtc-rs.github.io/master/res/rtc.png" alt="WebRTC.rs"></a>
 <br>
</h1>
<p align="center">
 <a href="https://github.com/webrtc-rs/rtc/actions">
  <img src="https://github.com/webrtc-rs/rtc/workflows/cargo/badge.svg">
 </a>
 <a href="https://codecov.io/gh/webrtc-rs/rtc">
  <img src="https://codecov.io/gh/webrtc-rs/rtc/branch/main/graph/badge.svg">
 </a>
 <a href="https://deps.rs/repo/github/webrtc-rs/rtc">
  <img src="https://deps.rs/repo/github/webrtc-rs/rtc/status.svg">
 </a>
 <a href="https://crates.io/crates/rtc-dtls">
  <img src="https://img.shields.io/crates/v/rtc-dtls.svg">
 </a>
 <a href="https://docs.rs/rtc-dtls">
  <img src="https://docs.rs/rtc-dtls/badge.svg">
 </a>
 <a href="https://doc.rust-lang.org/1.6.0/complement-project-faq.html#why-dual-mitasl2-license">
  <img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue" alt="License: MIT/Apache 2.0">
 </a>
 <a href="https://discord.gg/4Ju8UHdXMs">
  <img src="https://img.shields.io/discord/800204819540869120?logo=discord" alt="Discord">
 </a>
</p>
<p align="center">
 RTC DTLS Protocol in Rust With Sans-IO
</p>

`rtc-dtls` is DTLS 1.2 ([RFC 6347](https://datatracker.ietf.org/doc/html/rfc6347)) and DTLS 1.3
([RFC 9147](https://datatracker.ietf.org/doc/html/rfc9147)) for WebRTC, with SRTP keys
([RFC 5764](https://datatracker.ietf.org/doc/html/rfc5764)). It owns no sockets and no timers: an `Endpoint` takes the
datagrams and the time from its caller, and gives back the datagrams to send and the events. All cryptography comes from
an [`rtc-crypto`](https://docs.rs/rtc-crypto) provider.

## Versions

The default is DTLS 1.2 only. This allows both, and a connection then uses DTLS 1.3 if the peer has it:

```rust
use rtc_dtls::config::{ConfigBuilder, DtlsVersion};

let builder = ConfigBuilder::default().with_version_range(DtlsVersion::V1_2, DtlsVersion::V1_3);
```

| | DTLS 1.2 | DTLS 1.3 |
|---|---|---|
| Cipher suites | ECDHE with AES-128-GCM, AES-256-CBC, ChaCha20-Poly1305 or AES-128-CCM; PSK | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| Key exchange | X25519, P-256, P-384 | The same, and the hybrid X25519MLKEM768 ([RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024)) |
| Round trips of a handshake | 3, one of them for the cookie | 1, and one more for the cookie, unless `CookieExchange::Never` leaves it out |
| Lost datagrams | The whole flight is sent again | Only what is missing is sent again |
| New keys for a connection | – | By itself before the limits, and with `Endpoint::update_keys` |
| Pre-shared keys | Yes | No |
| Saving a connection with `State::marshal_binary` | Yes | No |

DTLS 1.3 has no resumption, 0-RTT, connection IDs or Return Routability Check. In WebRTC, ICE does the job of the last
two.

In the [`rtc`](https://docs.rs/rtc) crate, both versions are allowed by default, and
`SettingEngineBuilder::with_dtls_version_range` sets them.

## Tests with OpenSSL

These need OpenSSL 4.1 or later, and run only when asked for. `OPENSSL` names another executable than `openssl`.

```bash
cargo test -p rtc-dtls --test openssl_dtls13 -- --ignored
```
