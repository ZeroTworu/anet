//! The extensions of DTLS 1.3 messages.
//!
//! What an extension holds, and whether it may be there at all, depends on the message it is in
//! (RFC 9846 section 4.3).

#[cfg(test)]
mod extension_test;

use super::codec::{Prefix, Reader, put_code_points, put_vector};
use crate::alert::{AlertDescription, ProtocolError, ProtocolResult};
use crate::extension::RawExtension;
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use crate::signature_hash_algorithm::SignatureSchemeId;
use shared::error::Result;

pub(crate) const SERVER_NAME: u16 = 0;
pub(crate) const SUPPORTED_GROUPS: u16 = 10;
pub(crate) const EC_POINT_FORMATS: u16 = 11;
pub(crate) const SIGNATURE_ALGORITHMS: u16 = 13;
pub(crate) const USE_SRTP: u16 = 14;
pub(crate) const PADDING: u16 = 21;
pub(crate) const EXTENDED_MASTER_SECRET: u16 = 23;
pub(crate) const PRE_SHARED_KEY: u16 = 41;
pub(crate) const EARLY_DATA: u16 = 42;
pub(crate) const SUPPORTED_VERSIONS: u16 = 43;
pub(crate) const COOKIE: u16 = 44;
pub(crate) const KEY_SHARE: u16 = 51;
pub(crate) const RENEGOTIATION_INFO: u16 = 65281;

/// What DTLS 1.2 needs in a ClientHello, besides the extensions of DTLS 1.3.
pub(crate) fn only_for_dtls12(extended_master_secret: bool) -> Vec<RawExtension> {
    let mut extensions = vec![
        // Only the uncompressed format (RFC 8422 section 5.1.2).
        RawExtension {
            extension_type: EC_POINT_FORMATS,
            data: vec![1, 0],
        },
        // It is not a renegotiation (RFC 5746 section 3.4).
        RawExtension {
            extension_type: RENEGOTIATION_INFO,
            data: vec![0],
        },
    ];
    if extended_master_secret {
        extensions.push(RawExtension {
            extension_type: EXTENDED_MASTER_SECRET,
            data: vec![],
        });
    }
    extensions
}

/// The message that extensions are in. An answer comes with the types of the extensions in the
/// message it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Context<'a> {
    ClientHello,
    ServerHello { offered: &'a [u16] },
    HelloRetryRequest { offered: &'a [u16] },
    EncryptedExtensions { offered: &'a [u16] },
    CertificateRequest,
    Certificate { offered: &'a [u16] },
    NewSessionTicket,
}

impl Context<'_> {
    /// Whether the message may have an extension that this crate knows. `None` if it does not
    /// know it.
    fn allows(self, extension_type: u16) -> Option<bool> {
        let client_hello = matches!(self, Self::ClientHello);
        let encrypted_extensions = matches!(self, Self::EncryptedExtensions { .. });
        let certificate_request = matches!(self, Self::CertificateRequest);
        let hello_retry_request = matches!(self, Self::HelloRetryRequest { .. });
        let server_hello = matches!(self, Self::ServerHello { .. });
        // The table of RFC 9846 section 4.3.
        match extension_type {
            SERVER_NAME => Some(client_hello || encrypted_extensions || certificate_request),
            SUPPORTED_GROUPS | USE_SRTP => Some(client_hello || encrypted_extensions),
            SIGNATURE_ALGORITHMS => Some(client_hello || certificate_request),
            SUPPORTED_VERSIONS | KEY_SHARE => {
                Some(client_hello || server_hello || hello_retry_request)
            }
            COOKIE => Some(client_hello || hello_retry_request),
            // Those of DTLS 1.2, which a client offers in case the server chooses that version.
            EC_POINT_FORMATS | EXTENDED_MASTER_SECRET | RENEGOTIATION_INFO => Some(client_hello),
            _ => None,
        }
    }

    /// The extensions that this message answers, or `None` if it is not an answer.
    fn offered(&self) -> Option<&[u16]> {
        match self {
            Self::ClientHello | Self::CertificateRequest | Self::NewSessionTicket => None,
            Self::ServerHello { offered }
            | Self::HelloRetryRequest { offered }
            | Self::EncryptedExtensions { offered }
            | Self::Certificate { offered } => Some(offered),
        }
    }
}

/// A public key for a group (RFC 9846 section 4.3.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyShareEntry {
    pub(crate) group: u16,
    pub(crate) key_exchange: Vec<u8>,
}

/// `use_srtp` (RFC 5764 section 4.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UseSrtp {
    /// What a client offers, or the one that the server selected.
    pub(crate) profiles: Vec<SrtpProtectionProfile>,
    pub(crate) mki: Vec<u8>,
}

/// The extensions of a message that this crate knows. Those of DTLS 1.2 only are left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Extensions {
    /// In a ClientHello, the versions it offers. In an answer, the selected one.
    pub(crate) supported_versions: Option<Vec<u16>>,
    pub(crate) cookie: Option<Vec<u8>>,
    /// In a ClientHello, any number of them. In a ServerHello, one.
    pub(crate) key_shares: Option<Vec<KeyShareEntry>>,
    /// The group that a HelloRetryRequest asks a key share for.
    pub(crate) selected_group: Option<u16>,
    pub(crate) supported_groups: Option<Vec<u16>>,
    pub(crate) signature_schemes: Option<Vec<SignatureSchemeId>>,
    pub(crate) use_srtp: Option<UseSrtp>,
    /// The host name in a ClientHello.
    pub(crate) server_name: Option<String>,
}

impl Extensions {
    /// Checks and reads the extensions of a message.
    ///
    /// Extensions this crate does not know are ignored in a message that is not an answer.
    ///
    /// # Errors
    ///
    /// Fails with the alert for what is wrong (RFC 9846 section 4.3): `illegal_parameter` for an
    /// extension that is there twice or belongs to another message, `unsupported_extension` for
    /// an answer to what was not offered, and `decode_error` for malformed content.
    pub(crate) fn parse(raw: &[RawExtension], context: Context<'_>) -> ProtocolResult<Self> {
        let mut extensions = Self::default();
        for (index, extension) in raw.iter().enumerate() {
            let extension_type = extension.extension_type;
            if raw[..index]
                .iter()
                .any(|earlier| earlier.extension_type == extension_type)
            {
                return Err(illegal("extension sent twice"));
            }
            let allowed = context.allows(extension_type);
            if allowed == Some(false) {
                return Err(illegal("extension in the wrong message"));
            }
            // A server may send a cookie without being asked.
            let unasked = context
                .offered()
                .is_some_and(|offered| !offered.contains(&extension_type));
            if unasked && extension_type != COOKIE {
                return Err(ProtocolError::new(
                    AlertDescription::UnsupportedExtension,
                    "extension that was not offered",
                ));
            }
            if allowed.is_some() {
                let mut reader = Reader::new(&extension.data);
                if extensions.read(extension_type, &mut reader, context)? {
                    reader.finish()?;
                }
            }
        }
        extensions.check_key_shares()?;
        Ok(extensions)
    }

    /// Reads one extension. Gives false if its content is not looked at.
    fn read(
        &mut self,
        extension_type: u16,
        reader: &mut Reader<'_>,
        context: Context<'_>,
    ) -> ProtocolResult<bool> {
        let client_hello = context == Context::ClientHello;
        match extension_type {
            SUPPORTED_VERSIONS if client_hello => {
                self.supported_versions = Some(reader.code_points(Prefix::U8)?);
            }
            SUPPORTED_VERSIONS => self.supported_versions = Some(vec![reader.u16()?]),
            COOKIE => self.cookie = Some(reader.nonempty_vector(Prefix::U16)?.to_vec()),
            KEY_SHARE if client_hello => {
                let mut list = Reader::new(reader.vector(Prefix::U16)?);
                let mut key_shares = vec![];
                while !list.is_empty() {
                    key_shares.push(key_share_entry(&mut list)?);
                }
                self.key_shares = Some(key_shares);
            }
            KEY_SHARE if matches!(context, Context::HelloRetryRequest { .. }) => {
                self.selected_group = Some(reader.u16()?);
            }
            KEY_SHARE => self.key_shares = Some(vec![key_share_entry(reader)?]),
            SUPPORTED_GROUPS => self.supported_groups = Some(reader.code_points(Prefix::U16)?),
            SIGNATURE_ALGORITHMS => {
                let schemes = reader.code_points(Prefix::U16)?;
                self.signature_schemes = Some(schemes.into_iter().map(Into::into).collect());
            }
            USE_SRTP => {
                let profiles = reader.code_points(Prefix::U16)?;
                self.use_srtp = Some(UseSrtp {
                    profiles: profiles.into_iter().map(Into::into).collect(),
                    mki: reader.vector(Prefix::U8)?.to_vec(),
                });
            }
            SERVER_NAME if client_hello => self.server_name = host_name(reader)?,
            // A server that used the name says so with an empty extension (RFC 6066 section 3).
            SERVER_NAME if matches!(context, Context::EncryptedExtensions { .. }) => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// A client may send one key share per group, and only for groups it supports (RFC 9846
    /// section 4.3.8).
    fn check_key_shares(&self) -> ProtocolResult<()> {
        let (Some(key_shares), Some(groups)) = (&self.key_shares, &self.supported_groups) else {
            return Ok(());
        };
        for (index, key_share) in key_shares.iter().enumerate() {
            if key_shares[..index]
                .iter()
                .any(|earlier| earlier.group == key_share.group)
            {
                return Err(illegal("two key shares for a group"));
            }
            if !groups.contains(&key_share.group) {
                return Err(illegal("key share for a group that is not supported"));
            }
        }
        Ok(())
    }
}

fn illegal(reason: &'static str) -> ProtocolError {
    ProtocolError::new(AlertDescription::IllegalParameter, reason)
}

fn key_share_entry(reader: &mut Reader<'_>) -> ProtocolResult<KeyShareEntry> {
    Ok(KeyShareEntry {
        group: reader.u16()?,
        key_exchange: reader.nonempty_vector(Prefix::U16)?.to_vec(),
    })
}

/// The host name in the list of a client. Names of another type are ignored; each type starts with
/// a length (RFC 6066 section 3).
fn host_name(reader: &mut Reader<'_>) -> ProtocolResult<Option<String>> {
    const HOST_NAME: u8 = 0;

    let mut list = Reader::new(reader.nonempty_vector(Prefix::U16)?);
    let mut host_name = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.nonempty_vector(Prefix::U16)?;
        if name_type == HOST_NAME {
            if host_name.is_some() {
                return Err(illegal("two host names"));
            }
            let name = str::from_utf8(name).map_err(|_| illegal("host name is not text"))?;
            host_name = Some(name.to_owned());
        }
    }
    Ok(host_name)
}

fn extension(
    extension_type: u16,
    write: impl FnOnce(&mut Vec<u8>) -> Result<()>,
) -> Result<RawExtension> {
    let mut data = vec![];
    write(&mut data)?;
    Ok(RawExtension {
        extension_type,
        data,
    })
}

/// `supported_versions` of a ClientHello, in order of preference.
pub(crate) fn supported_versions(versions: &[u16]) -> Result<RawExtension> {
    extension(SUPPORTED_VERSIONS, |out| {
        put_code_points(out, Prefix::U8, versions.iter().copied())
    })
}

/// `supported_versions` of a ServerHello or HelloRetryRequest.
pub(crate) fn selected_version(version: u16) -> Result<RawExtension> {
    extension(SUPPORTED_VERSIONS, |out| {
        out.extend(version.to_be_bytes());
        Ok(())
    })
}

pub(crate) fn cookie(cookie: &[u8]) -> Result<RawExtension> {
    extension(COOKIE, |out| put_vector(out, Prefix::U16, cookie))
}

fn put_key_share(out: &mut Vec<u8>, key_share: &KeyShareEntry) -> Result<()> {
    out.extend(key_share.group.to_be_bytes());
    put_vector(out, Prefix::U16, &key_share.key_exchange)
}

/// `key_share` of a ClientHello.
pub(crate) fn client_key_shares(key_shares: &[KeyShareEntry]) -> Result<RawExtension> {
    let mut list = vec![];
    for key_share in key_shares {
        put_key_share(&mut list, key_share)?;
    }
    extension(KEY_SHARE, |out| put_vector(out, Prefix::U16, &list))
}

/// `key_share` of a ServerHello.
pub(crate) fn server_key_share(key_share: &KeyShareEntry) -> Result<RawExtension> {
    extension(KEY_SHARE, |out| put_key_share(out, key_share))
}

/// `key_share` of a HelloRetryRequest.
pub(crate) fn selected_group(group: u16) -> Result<RawExtension> {
    extension(KEY_SHARE, |out| {
        out.extend(group.to_be_bytes());
        Ok(())
    })
}

pub(crate) fn supported_groups(groups: &[u16]) -> Result<RawExtension> {
    extension(SUPPORTED_GROUPS, |out| {
        put_code_points(out, Prefix::U16, groups.iter().copied())
    })
}

pub(crate) fn signature_algorithms(schemes: &[SignatureSchemeId]) -> Result<RawExtension> {
    extension(SIGNATURE_ALGORITHMS, |out| {
        put_code_points(out, Prefix::U16, schemes.iter().copied().map(Into::into))
    })
}

/// `use_srtp`, without an MKI. A server selects one profile.
pub(crate) fn use_srtp(profiles: &[SrtpProtectionProfile]) -> Result<RawExtension> {
    extension(USE_SRTP, |out| {
        put_code_points(
            out,
            Prefix::U16,
            profiles.iter().map(|profile| *profile as u16),
        )?;
        put_vector(out, Prefix::U8, &[])
    })
}
