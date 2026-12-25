use super::{
    ahttp::AHttpTransport, imap::ImapTransport, maild::MaildCloudTransport, quic::QuicTransport, ssh::SshTransport,
    vnc::VncTransport, websocket::WebSocketTransport, wrtc::WrtcTransport, ClientTransport,
};
use crate::config::{CoreConfig, ServerConfig, TransportMode};

pub fn create_transport(config: &CoreConfig, server: &ServerConfig) -> anyhow::Result<Box<dyn ClientTransport>> {
    Ok(match server.mode()? {
        TransportMode::Ssh => Box::new(SshTransport::new(config.clone(), server.clone())),
        TransportMode::Quic => Box::new(QuicTransport::new(config.clone(), server.clone())),
        TransportMode::Vnc => Box::new(VncTransport::new(config.clone(), server.clone())),
        TransportMode::Websocket => Box::new(WebSocketTransport::new(config.clone(), server.clone())),
        TransportMode::Ahttp => Box::new(AHttpTransport::new(config.clone(), server.clone())),
        TransportMode::Wrtc => Box::new(WrtcTransport::new(config.clone(), server.clone())),
        TransportMode::Imap => Box::new(ImapTransport::new(config.clone(), server.clone())),
        TransportMode::Maild => Box::new(MaildCloudTransport::new(config.clone(), server.clone())),
    })
}
