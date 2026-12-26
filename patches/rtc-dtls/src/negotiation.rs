//! What a client of DTLS 1.2 offers in its ClientHello, also if it has offered DTLS 1.3 as well.

use crate::compression_methods::default_compression_methods;
use crate::config::{ExtendedMasterSecretType, HandshakeConfig};
use crate::extension::Extension;
use crate::extension::extension_server_name::ExtensionServerName;
use crate::extension::extension_supported_elliptic_curves::ExtensionSupportedEllipticCurves;
use crate::extension::extension_supported_point_formats::{
    ELLIPTIC_CURVE_POINT_FORMAT_UNCOMPRESSED, ExtensionSupportedPointFormats,
};
use crate::extension::extension_supported_signature_algorithms::ExtensionSupportedSignatureAlgorithms;
use crate::extension::extension_use_extended_master_secret::ExtensionUseExtendedMasterSecret;
use crate::extension::extension_use_srtp::ExtensionUseSrtp;
use crate::extension::renegotiation_info::ExtensionRenegotiationInfo;
use crate::handshake::handshake_message_client_hello::HandshakeMessageClientHello;
use crate::handshake::handshake_random::HandshakeRandom;
use crate::handshake13::message::ClientHello;
use crate::record_layer::record_layer_header::PROTOCOL_VERSION1_2;
use shared::error::Result;

/// The first ClientHello of a client, kept for the second.
///
/// The answer to a HelloVerifyRequest has to repeat the parameters of the first ClientHello and
/// only adds the cookie (RFC 6347 section 4.2.1).
pub(crate) struct ClientOffer {
    hello: HandshakeMessageClientHello,
}

impl ClientOffer {
    pub(crate) fn new(cfg: &HandshakeConfig, random: HandshakeRandom) -> Self {
        Self {
            hello: HandshakeMessageClientHello {
                version: PROTOCOL_VERSION1_2,
                random,
                cookie: vec![],
                cipher_suites: cfg.local_cipher_suites.clone(),
                compression_methods: default_compression_methods(),
                extensions: extensions(cfg),
                raw_extensions: vec![],
            },
        }
    }

    /// The offer of a ClientHello for both versions, which has been sent.
    ///
    /// # Errors
    ///
    /// Fails if DTLS 1.2 cannot send the same again.
    pub(crate) fn from_sent(hello: &ClientHello) -> Result<Self> {
        let body = hello.encode()?;
        let mut hello = HandshakeMessageClientHello::unmarshal(&mut body.as_slice())?;
        // It writes only what it knows otherwise.
        hello.extensions.clear();
        Ok(Self { hello })
    }

    pub(crate) fn random(&self) -> &HandshakeRandom {
        &self.hello.random
    }

    /// The ClientHello to send, with `cookie` empty in the first one.
    pub(crate) fn hello(&self, cookie: &[u8]) -> HandshakeMessageClientHello {
        let mut hello = self.hello.clone();
        hello.cookie = cookie.to_vec();
        hello
    }
}

fn extensions(cfg: &HandshakeConfig) -> Vec<Extension> {
    let mut extensions = vec![
        Extension::SupportedSignatureAlgorithms(ExtensionSupportedSignatureAlgorithms {
            signature_schemes: cfg.local_signature_schemes.clone(),
        }),
        Extension::RenegotiationInfo(ExtensionRenegotiationInfo {
            renegotiated_connection: 0,
        }),
    ];

    if cfg.local_psk_callback.is_none() {
        extensions.extend_from_slice(&[
            Extension::SupportedEllipticCurves(ExtensionSupportedEllipticCurves {
                elliptic_curves: cfg.local_named_curves.clone(),
            }),
            Extension::SupportedPointFormats(ExtensionSupportedPointFormats {
                point_formats: vec![ELLIPTIC_CURVE_POINT_FORMAT_UNCOMPRESSED],
            }),
        ]);
    }

    if !cfg.local_srtp_protection_profiles.is_empty() {
        extensions.push(Extension::UseSrtp(ExtensionUseSrtp {
            protection_profiles: cfg.local_srtp_protection_profiles.clone(),
        }));
    }

    if cfg.extended_master_secret == ExtendedMasterSecretType::Request
        || cfg.extended_master_secret == ExtendedMasterSecretType::Require
    {
        extensions.push(Extension::UseExtendedMasterSecret(
            ExtensionUseExtendedMasterSecret { supported: true },
        ));
    }

    if !cfg.server_name.is_empty() {
        extensions.push(Extension::ServerName(ExtensionServerName {
            server_name: cfg.server_name.clone(),
        }));
    }

    extensions
}
