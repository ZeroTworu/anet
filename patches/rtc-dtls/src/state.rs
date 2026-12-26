use super::cipher_suite::*;
use super::config::DtlsVersion;
use super::conn::*;
use super::curve::named_curve::*;
use super::extension::extension_use_srtp::SrtpProtectionProfile;
use super::handshake::handshake_random::*;
use super::negotiation::ClientOffer;
use super::prf::*;
use super::record13::cipher_suite::CipherSuite13;
use crypto::RTCCryptoProvider;
use crypto::SecretVec;
use rkyv::{Archive, Deserialize, Serialize};
use shared::error::*;
use std::fmt;
use std::io::{BufWriter, Cursor};
use std::sync::Arc;

// State holds the dtls connection state and implements both encoding.BinaryMarshaler and encoding.BinaryUnmarshaler
/// The negotiated connection state: keys, sequence numbers, peer identity and the active
/// cipher suite.
pub struct State {
    pub(crate) crypto_provider: Arc<dyn RTCCryptoProvider>,
    pub(crate) local_epoch: u16,
    pub(crate) remote_epoch: u16,
    pub(crate) local_sequence_number: Vec<u64>, // uint48
    pub(crate) local_random: HandshakeRandom,
    pub(crate) remote_random: HandshakeRandom,
    pub(crate) master_secret: Vec<u8>,
    pub(crate) cipher_suite: Option<Box<dyn CipherSuite>>, // nil if a cipher_suite hasn't been chosen

    pub(crate) srtp_protection_profile: SrtpProtectionProfile, // Negotiated srtp_protection_profile
    /// The peer's certificate chain, DER-encoded.
    ///
    /// WebRTC checks its fingerprint against the one signalled in SDP.
    pub peer_certificates: Vec<Vec<u8>>,
    /// The PSK identity hint, for pre-shared-key handshakes.
    pub identity_hint: Vec<u8>,

    pub(crate) is_client: bool,

    pub(crate) pre_master_secret: Vec<u8>,
    pub(crate) extended_master_secret: bool,

    pub(crate) named_curve: NamedCurve,
    pub(crate) local_keypair: Option<NamedCurveKeypair>,
    pub(crate) cookie: Vec<u8>,
    /// What this client offered, from its first ClientHello on.
    pub(crate) client_offer: Option<ClientOffer>,
    pub(crate) handshake_send_sequence: isize,
    pub(crate) handshake_recv_sequence: isize,
    pub(crate) server_name: String,
    pub(crate) remote_requested_certificate: bool, // Did we get a CertificateRequest
    pub(crate) local_certificates_verify: Vec<u8>, // cache CertificateVerify
    pub(crate) local_verify_data: Vec<u8>,         // cached VerifyData
    pub(crate) local_key_signature: Vec<u8>,       // cached keySignature
    pub(crate) peer_certificates_verified: bool,
    /// Set by the server once it has verified the client's Certificate, ClientKeyExchange and
    /// CertificateVerify: the handshake sequence that follows them.
    pub(crate) client_flight_seq: Option<isize>,
    /// Set once a DTLS 1.3 handshake is complete.
    pub(crate) established13: Option<Established13>,
    //pub(crate) replay_detector: Vec<Box<dyn ReplayDetector>>,
}

/// What DTLS 1.3 keeps of a handshake. The fields of [`State`] for keys, sequence numbers and random
/// values are those of DTLS 1.2.
pub(crate) struct Established13 {
    pub(crate) suite: CipherSuite13,
    pub(crate) exporter_secret: SecretVec,
}

#[derive(Archive, Serialize, Deserialize, PartialEq)]
struct SerializedState {
    local_epoch: u16,
    remote_epoch: u16,
    local_random: [u8; HANDSHAKE_RANDOM_LENGTH],
    remote_random: [u8; HANDSHAKE_RANDOM_LENGTH],
    cipher_suite_id: u16,
    master_secret: Vec<u8>,
    sequence_number: u64,
    srtp_protection_profile: u16,
    peer_certificates: Vec<Vec<u8>>,
    identity_hint: Vec<u8>,
    is_client: bool,
}

/// Prints only the length of the master secret, so that it does not end up in a log.
impl fmt::Debug for SerializedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            local_epoch,
            remote_epoch,
            local_random,
            remote_random,
            cipher_suite_id,
            master_secret,
            sequence_number,
            srtp_protection_profile,
            peer_certificates,
            identity_hint,
            is_client,
        } = self;
        f.debug_struct("SerializedState")
            .field("local_epoch", local_epoch)
            .field("remote_epoch", remote_epoch)
            .field("local_random", local_random)
            .field("remote_random", remote_random)
            .field("cipher_suite_id", cipher_suite_id)
            .field(
                "master_secret",
                &format_args!("[REDACTED; {} bytes]", master_secret.len()),
            )
            .field("sequence_number", sequence_number)
            .field("srtp_protection_profile", srtp_protection_profile)
            .field("peer_certificates", peer_certificates)
            .field("identity_hint", identity_hint)
            .field("is_client", is_client)
            .finish()
    }
}

impl State {
    /// Creates the initial handshake state for a connection.
    ///
    /// The crypto provider comes from the caller — `rtc-dtls` never resolves a default. This
    /// replaces the former `Default` impl, which resolved one implicitly only for `DTLSConn::new`
    /// to overwrite it a few lines later.
    pub fn new(crypto_provider: Arc<dyn RTCCryptoProvider>, is_client: bool) -> Self {
        State {
            crypto_provider,
            local_epoch: 0,
            remote_epoch: 0,
            local_sequence_number: vec![],
            local_random: HandshakeRandom::default(),
            remote_random: HandshakeRandom::default(),
            master_secret: vec![],
            cipher_suite: None,

            srtp_protection_profile: SrtpProtectionProfile::Unsupported,
            peer_certificates: vec![],
            identity_hint: vec![],

            is_client,

            pre_master_secret: vec![],
            extended_master_secret: false,

            named_curve: NamedCurve::Unsupported,
            local_keypair: None,
            cookie: vec![],
            client_offer: None,
            handshake_send_sequence: 0,
            handshake_recv_sequence: 0,
            server_name: "".to_string(),
            remote_requested_certificate: false,
            local_certificates_verify: vec![],
            local_verify_data: vec![],
            local_key_signature: vec![],
            peer_certificates_verified: false,
            client_flight_seq: None,
            established13: None,
        }
    }
}

impl State {
    fn serialize(&self) -> Result<SerializedState> {
        if self.established13.is_some() {
            return Err(Error::ErrUnsupportedProtocolVersion);
        }
        let mut local_rand = vec![];
        {
            let mut writer = BufWriter::<&mut Vec<u8>>::new(local_rand.as_mut());
            self.local_random.marshal(&mut writer)?;
        }
        let mut remote_rand = vec![];
        {
            let mut writer = BufWriter::<&mut Vec<u8>>::new(remote_rand.as_mut());
            self.remote_random.marshal(&mut writer)?;
        }

        let mut local_random = [0u8; HANDSHAKE_RANDOM_LENGTH];
        let mut remote_random = [0u8; HANDSHAKE_RANDOM_LENGTH];

        local_random.copy_from_slice(&local_rand);
        remote_random.copy_from_slice(&remote_rand);

        let local_epoch = self.local_epoch;
        let remote_epoch = self.remote_epoch;
        let sequence_number = self.local_sequence_number[local_epoch as usize];
        let cipher_suite_id = {
            match &self.cipher_suite {
                Some(cipher_suite) => cipher_suite.id() as u16,
                None => return Err(Error::ErrCipherSuiteUnset),
            }
        };

        Ok(SerializedState {
            local_epoch,
            remote_epoch,
            local_random,
            remote_random,
            cipher_suite_id,
            master_secret: self.master_secret.clone(),
            sequence_number,
            srtp_protection_profile: self.srtp_protection_profile as u16,
            peer_certificates: self.peer_certificates.clone(),
            identity_hint: self.identity_hint.clone(),
            is_client: self.is_client,
        })
    }

    fn deserialize(&mut self, serialized: &SerializedState) -> Result<()> {
        // Set epoch values
        self.local_epoch = serialized.local_epoch;
        self.remote_epoch = serialized.remote_epoch;
        {
            while self.local_sequence_number.len() <= serialized.local_epoch as usize {
                self.local_sequence_number.push(0);
            }
            self.local_sequence_number[serialized.local_epoch as usize] =
                serialized.sequence_number;
        }

        // Set random values
        let mut reader = Cursor::new(&serialized.local_random);
        self.local_random = HandshakeRandom::unmarshal(&mut reader)?;

        let mut reader = Cursor::new(&serialized.remote_random);
        self.remote_random = HandshakeRandom::unmarshal(&mut reader)?;

        self.is_client = serialized.is_client;

        // Set master secret
        self.master_secret.clone_from(&serialized.master_secret);

        // Set cipher suite
        self.cipher_suite = Some(cipher_suite_for_id(serialized.cipher_suite_id.into())?);

        self.srtp_protection_profile = serialized.srtp_protection_profile.into();

        // Set remote certificate
        self.peer_certificates
            .clone_from(&serialized.peer_certificates);
        self.identity_hint.clone_from(&serialized.identity_hint);

        Ok(())
    }

    /// Installs the negotiated keys into the cipher suite.
    ///
    /// # Errors
    ///
    /// Fails if the master secret or randoms are not yet available.
    pub fn init_cipher_suite(&mut self) -> Result<()> {
        if let Some(cipher_suite) = &mut self.cipher_suite {
            if cipher_suite.is_initialized() {
                return Ok(());
            }

            let mut local_random = vec![];
            {
                let mut writer = BufWriter::<&mut Vec<u8>>::new(local_random.as_mut());
                self.local_random.marshal(&mut writer)?;
            }
            let mut remote_random = vec![];
            {
                let mut writer = BufWriter::<&mut Vec<u8>>::new(remote_random.as_mut());
                self.remote_random.marshal(&mut writer)?;
            }

            if self.is_client {
                cipher_suite.init(
                    self.crypto_provider.clone(),
                    &self.master_secret,
                    &local_random,
                    &remote_random,
                    true,
                )
            } else {
                cipher_suite.init(
                    self.crypto_provider.clone(),
                    &self.master_secret,
                    &remote_random,
                    &local_random,
                    false,
                )
            }
        } else {
            Err(Error::ErrCipherSuiteUnset)
        }
    }

    // marshal_binary is a binary.BinaryMarshaler.marshal_binary implementation
    /// Serializes the state, so a connection can be resumed or migrated.
    ///
    /// # Errors
    ///
    /// Fails if the state is incomplete, or is that of a DTLS 1.3 connection.
    pub fn marshal_binary(&self) -> Result<Vec<u8>> {
        let serialized = self.serialize()?;

        match rkyv::to_bytes::<rkyv::rancor::Error>(&serialized).map(Vec::from) {
            Ok(enc) => Ok(enc),
            Err(err) => Err(Error::Other(err.to_string())),
        }
    }

    // unmarshal_binary is a binary.BinaryUnmarshaler.unmarshal_binary implementation
    /// Restores state previously produced by [`Self::marshal_binary`].
    ///
    /// Restore a given state once, and only after its connection stopped sending: AES-GCM and
    /// AES-CCM records take their nonce from the epoch and sequence number, so two connections
    /// sending from the same state would reuse nonces under one key.
    ///
    /// # Errors
    ///
    /// Fails if `data` is truncated or malformed.
    pub fn unmarshal_binary(&mut self, data: &[u8]) -> Result<()> {
        let serialized: SerializedState =
            match rkyv::access::<ArchivedSerializedState, rkyv::rancor::Error>(data)
                .and_then(rkyv::deserialize)
            {
                Ok(dec) => dec,
                Err(err) => return Err(Error::Other(err.to_string())),
            };
        self.deserialize(&serialized)?;
        self.init_cipher_suite()?;

        Ok(())
    }

    /// The SRTP protection profile negotiated through `use_srtp`.
    pub fn srtp_protection_profile(&self) -> SrtpProtectionProfile {
        self.srtp_protection_profile
    }

    /// Whether this endpoint took the client role.
    pub fn is_client(&self) -> bool {
        self.is_client
    }

    /// The protocol version, once the cipher suite has been negotiated.
    pub fn version(&self) -> Option<DtlsVersion> {
        if self.established13.is_some() {
            Some(DtlsVersion::V1_3)
        } else {
            self.cipher_suite.as_ref().map(|_| DtlsVersion::V1_2)
        }
    }

    /// The active cipher suite, once one has been negotiated.
    pub fn cipher_suite_id(&self) -> Option<CipherSuiteId> {
        if let Some(established) = &self.established13 {
            return Some(established.suite.id);
        }
        self.cipher_suite
            .as_ref()
            .map(|cipher_suite| cipher_suite.id())
    }

    /// Whether the negotiated cipher suite authenticates with a pre-shared key.
    pub fn is_cipher_suite_psk(&self) -> bool {
        self.cipher_suite
            .as_ref()
            .is_some_and(|cipher_suite| cipher_suite.is_psk())
    }

    /// Exports `length` bytes of keying material from an established session, as defined in
    /// RFC 5705, and for DTLS 1.3 in RFC 9846 section 7.5.
    ///
    /// # Errors
    ///
    /// Returns an error before the handshake completes, when `context` is non-empty with DTLS 1.2,
    /// when the label is reserved by TLS, or when the negotiated cipher suite is unavailable.
    pub fn export_keying_material(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<SecretVec> {
        if let Some(established) = &self.established13 {
            if INVALID_KEYING_LABELS.contains(&label) {
                return Err(Error::ReservedExportKeyingMaterial);
            }
            return established.suite.kdf.export(
                self.crypto_provider.crypto(),
                &established.exporter_secret,
                label.as_bytes(),
                context,
                length,
            );
        }

        if self.local_epoch == 0 {
            return Err(Error::HandshakeInProgress);
        } else if !context.is_empty() {
            return Err(Error::ContextUnsupported);
        } else if INVALID_KEYING_LABELS.contains(&label) {
            return Err(Error::ReservedExportKeyingMaterial);
        }

        let mut local_random = vec![];
        {
            let mut writer = BufWriter::<&mut Vec<u8>>::new(local_random.as_mut());
            self.local_random.marshal(&mut writer)?;
        }
        let mut remote_random = vec![];
        {
            let mut writer = BufWriter::<&mut Vec<u8>>::new(remote_random.as_mut());
            self.remote_random.marshal(&mut writer)?;
        }

        // The client's random always comes first (RFC 5705 section 4).
        let seed: [&[u8]; 2] = if self.is_client {
            [&local_random, &remote_random]
        } else {
            [&remote_random, &local_random]
        };

        if let Some(cipher_suite) = &self.cipher_suite {
            prf(
                self.crypto_provider.crypto(),
                cipher_suite.hash_func(),
                &self.master_secret,
                label,
                &seed,
                length,
            )
            .map_err(|err| Error::Hash(err.to_string()))
        } else {
            Err(Error::CipherSuiteUnset)
        }
    }
}

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_print_the_master_secret() {
        let state = SerializedState {
            local_epoch: 1,
            remote_epoch: 1,
            local_random: [0; HANDSHAKE_RANDOM_LENGTH],
            remote_random: [0; HANDSHAKE_RANDOM_LENGTH],
            cipher_suite_id: 0xc02b,
            master_secret: vec![201; 48],
            sequence_number: 7,
            srtp_protection_profile: 1,
            peer_certificates: vec![],
            identity_hint: vec![],
            is_client: true,
        };
        let text = format!("{state:?}");
        assert!(!text.contains("201"), "{text}");
        assert!(text.contains("master_secret: [REDACTED; 48 bytes]"));
        assert!(text.contains("sequence_number: 7"));
    }

    #[test]
    fn exports_keying_material_with_the_randoms_in_the_same_order_on_both_sides() -> Result<()> {
        let client_random: Vec<u8> = (0..32).collect();
        let server_random: Vec<u8> = (0x70..0x90).collect();
        let master_secret = vec![
            0x91, 0x6a, 0xbf, 0x9d, 0xa5, 0x59, 0x73, 0xe1, 0x36, 0x14, 0xae, 0x0a, 0x3f, 0x5d,
            0x3f, 0x37, 0xb0, 0x23, 0xba, 0x12, 0x9a, 0xee, 0x02, 0xcc, 0x91, 0x34, 0x33, 0x81,
            0x27, 0xcd, 0x70, 0x49, 0x78, 0x1c, 0x8e, 0x19, 0xfc, 0x1e, 0xb2, 0xa7, 0x38, 0x7a,
            0xc0, 0x6a, 0xe2, 0x37, 0x34, 0x4c,
        ];
        // Made by OpenSSL's TLS1-PRF, with SHA-256.
        let expected = [
            0x05, 0xac, 0x5a, 0x73, 0x1a, 0xd3, 0x59, 0xd5, 0x18, 0x6d, 0xee, 0x7f, 0x9b, 0x46,
            0xfb, 0xd5, 0x34, 0xf0, 0xaf, 0x01, 0x3b, 0x34, 0x1b, 0x9f, 0x5c, 0x2d, 0xca, 0xd3,
            0x91, 0x86, 0x65, 0x6e, 0x28, 0x8e, 0x38, 0xb7, 0x55, 0x1f, 0x9f, 0x18, 0x1f, 0x7c,
            0x7b, 0xca, 0xfc, 0xab, 0x03, 0x56, 0x88, 0xfd, 0xdc, 0xb8, 0xfb, 0xd3, 0xfb, 0x32,
            0xa0, 0x99, 0xc0, 0x6b,
        ];

        for is_client in [true, false] {
            let mut state = State::new(crypto::default_provider().unwrap(), is_client);
            let (local_random, remote_random) = if is_client {
                (&client_random, &server_random)
            } else {
                (&server_random, &client_random)
            };
            state.local_epoch = 1;
            state.local_random = HandshakeRandom::unmarshal(&mut Cursor::new(local_random))?;
            state.remote_random = HandshakeRandom::unmarshal(&mut Cursor::new(remote_random))?;
            state.master_secret.clone_from(&master_secret);
            state.cipher_suite = Some(cipher_suite_for_id(
                CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
            )?);

            let exported = state.export_keying_material("EXTRACTOR-dtls_srtp", &[], 60)?;
            assert_eq!(exported.as_ref(), expected);
        }
        Ok(())
    }
}
