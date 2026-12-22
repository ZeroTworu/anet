use rustls::pki_types::ServerName;
use std::fmt;
use std::net::IpAddr;

/// The name a TURN client checks the server's certificate against: a DNS name or an IP address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TurnTlsServerName(pub(super) ServerName<'static>);

impl TurnTlsServerName {
    /// Parses a DNS name or an IP address literal, with or without the brackets of a URI host;
    /// brackets are accepted only around an IP address.
    pub fn parse(host: &str) -> Result<Self, InvalidTurnTlsServerName> {
        let invalid = || InvalidTurnTlsServerName(host.to_owned());
        if let Some(inner) = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let ip = inner.parse::<IpAddr>().map_err(|_| invalid())?;
            return Ok(Self(ServerName::IpAddress(ip.into())));
        }
        ServerName::try_from(host)
            .map(|name| Self(name.to_owned()))
            .map_err(|_| invalid())
    }

    /// Reports whether this name is an IP address rather than a DNS name.
    pub fn is_ip_address(&self) -> bool {
        matches!(self.0, ServerName::IpAddress(_))
    }
}

/// A host that is neither a valid DNS name nor an IP address literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidTurnTlsServerName(String);

impl fmt::Display for InvalidTurnTlsServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid TLS server name: {:?}", self.0)
    }
}

impl std::error::Error for InvalidTurnTlsServerName {}
