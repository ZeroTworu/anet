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
 <a href="https://crates.io/crates/rtc-turn">
  <img src="https://img.shields.io/crates/v/rtc-turn.svg">
 </a>
 <a href="https://docs.rs/rtc-turn">
  <img src="https://docs.rs/rtc-turn/badge.svg">
 </a>
 <a href="https://doc.rust-lang.org/1.6.0/complement-project-faq.html#why-dual-mitasl2-license">
  <img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue" alt="License: MIT/Apache 2.0">
 </a>
 <a href="https://discord.gg/4Ju8UHdXMs">
  <img src="https://img.shields.io/discord/800204819540869120?logo=discord" alt="Discord">
 </a>
</p>
<p align="center">
 RTC TURN Protocol in Rust With Sans-IO
</p>

## Test the UDP server with the UDP client

Open two terminals in the repository root. The client example starts its own
local peer, so you can test a complete UDP round trip on one machine.

### Terminal 1 — Start the server

```bash
cargo run -p rtc-turn --example turn_server_udp -- \
  --listen 127.0.0.1:43478 --public-ip 127.0.0.1 \
  --user alice=password --allow-private-peers
```

Wait for `UDP TURN listening on 127.0.0.1:43478` and leave the server running.
Use `--allow-private-peers` only for local testing. The default peer policy
blocks the loopback address used by the client's peer.

### Terminal 2 — Run the ping test

```bash
cargo run -p rtc-turn --example turn_client_udp -- \
  --host 127.0.0.1 --port 43478 --user alice=password --ping
```

The client authenticates, allocates a relay address, and grants permission
for its local peer. The peer sends ten messages to the relay. The client
echoes each message back through the server.

Look for ten `pinger read-loop` lines followed by `ping completed`. The last
two lines should look like this, though the relay port may vary.

```text
pinger read-loop: 12345678910 from 127.0.0.1:49152
ping completed
```

Press Ctrl-C in the client terminal, then in the server terminal.
For a protocol trace, add `--debug --log-level trace` to the client command.
See the [server guide](SERVER.md) for deployment and peer policy details.
