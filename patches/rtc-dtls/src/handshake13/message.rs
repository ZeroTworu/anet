//! The handshake messages of DTLS 1.3, without the header of a fragment.

#[cfg(test)]
mod message_test;

use super::codec::{Prefix, Reader, put_code_points, put_vector};
use super::extension::{Context, Extensions};
use crate::alert::{AlertDescription, ProtocolError, ProtocolResult};
use crate::extension::RawExtension;
use crate::handshake::HandshakeType;
use crate::signature_hash_algorithm::SignatureSchemeId;
use shared::error::Result;

pub(crate) const RANDOM_LENGTH: usize = 32;
const MAX_SESSION_ID_LENGTH: usize = 32;

/// The random value of a ServerHello that is a HelloRetryRequest: the SHA-256 of that name
/// (RFC 9846 section 4.2.3).
pub(crate) const HELLO_RETRY_REQUEST_RANDOM: [u8; RANDOM_LENGTH] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// A ClientHello with every field as it is on the wire, so that a server can choose the version
/// and compare two of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; RANDOM_LENGTH],
    pub(crate) legacy_session_id: Vec<u8>,
    pub(crate) legacy_cookie: Vec<u8>,
    pub(crate) cipher_suites: Vec<u16>,
    pub(crate) legacy_compression_methods: Vec<u8>,
    pub(crate) extensions: Vec<RawExtension>,
}

impl ClientHello {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.legacy_version.to_be_bytes().to_vec();
        out.extend(self.random);
        put_vector(&mut out, Prefix::U8, &self.legacy_session_id)?;
        put_vector(&mut out, Prefix::U8, &self.legacy_cookie)?;
        put_code_points(&mut out, Prefix::U16, self.cipher_suites.iter().copied())?;
        put_vector(&mut out, Prefix::U8, &self.legacy_compression_methods)?;
        put_extensions(&mut out, &self.extensions)?;
        Ok(out)
    }

    /// # Errors
    ///
    /// Fails with `decode_error` if the message is malformed. The values are not checked.
    pub(crate) fn decode(body: &[u8]) -> ProtocolResult<Self> {
        let mut reader = Reader::new(body);
        let hello = Self {
            legacy_version: reader.u16()?,
            random: random(&mut reader)?,
            legacy_session_id: session_id(&mut reader)?,
            legacy_cookie: reader.vector(Prefix::U8)?.to_vec(),
            cipher_suites: reader.code_points(Prefix::U16)?,
            legacy_compression_methods: reader.nonempty_vector(Prefix::U8)?.to_vec(),
            extensions: hello_extensions(&mut reader)?,
        };
        reader.finish()?;
        Ok(hello)
    }
}

/// A ServerHello or HelloRetryRequest with every field as it is on the wire, so that a client can
/// find the version from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerHello {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; RANDOM_LENGTH],
    pub(crate) legacy_session_id_echo: Vec<u8>,
    pub(crate) cipher_suite: u16,
    pub(crate) legacy_compression_method: u8,
    pub(crate) extensions: Vec<RawExtension>,
}

impl ServerHello {
    /// A client has to look at this first (RFC 9846 section 4.2.3).
    pub(crate) fn is_hello_retry_request(&self) -> bool {
        self.random == HELLO_RETRY_REQUEST_RANDOM
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.legacy_version.to_be_bytes().to_vec();
        out.extend(self.random);
        put_vector(&mut out, Prefix::U8, &self.legacy_session_id_echo)?;
        out.extend(self.cipher_suite.to_be_bytes());
        out.push(self.legacy_compression_method);
        put_extensions(&mut out, &self.extensions)?;
        Ok(out)
    }

    /// # Errors
    ///
    /// Fails with `decode_error` if the message is malformed. The values are not checked.
    pub(crate) fn decode(body: &[u8]) -> ProtocolResult<Self> {
        let mut reader = Reader::new(body);
        let hello = Self {
            legacy_version: reader.u16()?,
            random: random(&mut reader)?,
            legacy_session_id_echo: session_id(&mut reader)?,
            cipher_suite: reader.u16()?,
            legacy_compression_method: reader.u8()?,
            extensions: hello_extensions(&mut reader)?,
        };
        reader.finish()?;
        Ok(hello)
    }
}

/// A CertificateRequest (RFC 9846 section 4.4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateRequest {
    pub(crate) context: Vec<u8>,
    pub(crate) extensions: Vec<RawExtension>,
}

/// A certificate chain, that of the sender first (RFC 9846 section 4.5.1). We send no extensions
/// with a certificate, and offer none that could be answered there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Certificate {
    pub(crate) context: Vec<u8>,
    /// DER. Empty if a client has none to send.
    pub(crate) chain: Vec<Vec<u8>>,
}

/// A CertificateVerify (RFC 9846 section 4.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateVerify {
    pub(crate) scheme: SignatureSchemeId,
    pub(crate) signature: Vec<u8>,
}

/// A NewSessionTicket (RFC 9846 section 4.7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NewSessionTicket {
    /// In seconds.
    pub(crate) lifetime: u32,
    pub(crate) age_add: u32,
    pub(crate) nonce: Vec<u8>,
    pub(crate) ticket: Vec<u8>,
    pub(crate) extensions: Vec<RawExtension>,
}

/// A message that comes after the ServerHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Message {
    EncryptedExtensions(Vec<RawExtension>),
    CertificateRequest(CertificateRequest),
    Certificate(Certificate),
    CertificateVerify(CertificateVerify),
    /// The verify data, whose length is that of the hash.
    Finished(Vec<u8>),
    NewSessionTicket(NewSessionTicket),
    KeyUpdate {
        update_requested: bool,
    },
}

impl Message {
    pub(crate) fn handshake_type(&self) -> HandshakeType {
        match self {
            Self::EncryptedExtensions(_) => HandshakeType::EncryptedExtensions,
            Self::CertificateRequest(_) => HandshakeType::CertificateRequest,
            Self::Certificate(_) => HandshakeType::Certificate,
            Self::CertificateVerify(_) => HandshakeType::CertificateVerify,
            Self::Finished(_) => HandshakeType::Finished,
            Self::NewSessionTicket(_) => HandshakeType::NewSessionTicket,
            Self::KeyUpdate { .. } => HandshakeType::KeyUpdate,
        }
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![];
        match self {
            Self::EncryptedExtensions(extensions) => put_extensions(&mut out, extensions)?,
            Self::CertificateRequest(request) => {
                put_vector(&mut out, Prefix::U8, &request.context)?;
                put_extensions(&mut out, &request.extensions)?;
            }
            Self::Certificate(certificate) => {
                put_vector(&mut out, Prefix::U8, &certificate.context)?;
                let mut list = vec![];
                for der in &certificate.chain {
                    put_vector(&mut list, Prefix::U24, der)?;
                    put_extensions(&mut list, &[])?;
                }
                put_vector(&mut out, Prefix::U24, &list)?;
            }
            Self::CertificateVerify(verify) => {
                out.extend(u16::from(verify.scheme).to_be_bytes());
                put_vector(&mut out, Prefix::U16, &verify.signature)?;
            }
            Self::Finished(verify_data) => out.extend(verify_data),
            Self::NewSessionTicket(ticket) => {
                out.extend(ticket.lifetime.to_be_bytes());
                out.extend(ticket.age_add.to_be_bytes());
                put_vector(&mut out, Prefix::U8, &ticket.nonce)?;
                put_vector(&mut out, Prefix::U16, &ticket.ticket)?;
                put_extensions(&mut out, &ticket.extensions)?;
            }
            Self::KeyUpdate { update_requested } => out.push(u8::from(*update_requested)),
        }
        Ok(out)
    }

    /// # Errors
    ///
    /// Fails with `decode_error` if the message is malformed, `illegal_parameter` for an unknown
    /// value in a KeyUpdate (RFC 9846 section 4.7.3), `unsupported_extension` or
    /// `illegal_parameter` for an extension of a certificate, and `unexpected_message` for any
    /// other type of message.
    pub(crate) fn decode(handshake_type: HandshakeType, body: &[u8]) -> ProtocolResult<Self> {
        let mut reader = Reader::new(body);
        let message = match handshake_type {
            HandshakeType::EncryptedExtensions => {
                Self::EncryptedExtensions(extensions(&mut reader)?)
            }
            HandshakeType::CertificateRequest => Self::CertificateRequest(CertificateRequest {
                context: reader.vector(Prefix::U8)?.to_vec(),
                extensions: extensions(&mut reader)?,
            }),
            HandshakeType::Certificate => {
                let context = reader.vector(Prefix::U8)?.to_vec();
                let mut list = Reader::new(reader.vector(Prefix::U24)?);
                let mut chain = vec![];
                while !list.is_empty() {
                    chain.push(list.nonempty_vector(Prefix::U24)?.to_vec());
                    let extensions = extensions(&mut list)?;
                    Extensions::parse(&extensions, Context::Certificate { offered: &[] })?;
                }
                Self::Certificate(Certificate { context, chain })
            }
            HandshakeType::CertificateVerify => Self::CertificateVerify(CertificateVerify {
                scheme: reader.u16()?.into(),
                signature: reader.vector(Prefix::U16)?.to_vec(),
            }),
            HandshakeType::Finished => return Ok(Self::Finished(body.to_vec())),
            HandshakeType::NewSessionTicket => Self::NewSessionTicket(NewSessionTicket {
                lifetime: reader.u32()?,
                age_add: reader.u32()?,
                nonce: reader.vector(Prefix::U8)?.to_vec(),
                ticket: reader.nonempty_vector(Prefix::U16)?.to_vec(),
                extensions: extensions(&mut reader)?,
            }),
            HandshakeType::KeyUpdate => Self::KeyUpdate {
                update_requested: match reader.u8()? {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(ProtocolError::new(
                            AlertDescription::IllegalParameter,
                            "unknown value in a KeyUpdate",
                        ));
                    }
                },
            },
            _ => {
                return Err(ProtocolError::new(
                    AlertDescription::UnexpectedMessage,
                    "unexpected type of handshake message",
                ));
            }
        };
        reader.finish()?;
        Ok(message)
    }
}

/// What a CertificateVerify signs (RFC 9846 section 4.5.2). The context strings are those of TLS.
pub(crate) fn certificate_verify_content(by_server: bool, transcript_hash: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20; 64];
    content.extend(if by_server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    });
    content.push(0);
    content.extend(transcript_hash);
    content
}

fn random(reader: &mut Reader<'_>) -> ProtocolResult<[u8; RANDOM_LENGTH]> {
    let mut random = [0; RANDOM_LENGTH];
    random.copy_from_slice(reader.bytes(RANDOM_LENGTH)?);
    Ok(random)
}

fn session_id(reader: &mut Reader<'_>) -> ProtocolResult<Vec<u8>> {
    let session_id = reader.vector(Prefix::U8)?;
    if session_id.len() > MAX_SESSION_ID_LENGTH {
        return Err(ProtocolError::new(
            AlertDescription::DecodeError,
            "session ID too long",
        ));
    }
    Ok(session_id.to_vec())
}

/// The extensions at the end of a hello. One of DTLS 1.2 may have none at all.
fn hello_extensions(reader: &mut Reader<'_>) -> ProtocolResult<Vec<RawExtension>> {
    if reader.is_empty() {
        return Ok(vec![]);
    }
    extensions(reader)
}

fn extensions(reader: &mut Reader<'_>) -> ProtocolResult<Vec<RawExtension>> {
    let mut block = Reader::new(reader.vector(Prefix::U16)?);
    let mut extensions = vec![];
    while !block.is_empty() {
        extensions.push(RawExtension {
            extension_type: block.u16()?,
            data: block.vector(Prefix::U16)?.to_vec(),
        });
    }
    Ok(extensions)
}

fn put_extensions(out: &mut Vec<u8>, extensions: &[RawExtension]) -> Result<()> {
    let mut block = vec![];
    for extension in extensions {
        block.extend(extension.extension_type.to_be_bytes());
        put_vector(&mut block, Prefix::U16, &extension.data)?;
    }
    put_vector(out, Prefix::U16, &block)
}
