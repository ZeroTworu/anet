use super::*;

#[test]
fn the_suites_are_those_of_dtls_13() {
    for code_point in 0..=u16::MAX {
        let suite = CipherSuite13::from_id(code_point.into());
        assert_eq!(suite.is_some(), (0x1301..=0x1303).contains(&code_point));
        assert!(suite.is_none_or(|suite| suite.id as u16 == code_point));
    }
}

#[test]
fn the_default_provider_has_all_suites() {
    let provider = crypto::default_provider().unwrap();
    for suite in [
        CipherSuite13::AES_128_GCM_SHA256,
        CipherSuite13::AES_256_GCM_SHA384,
        CipherSuite13::CHACHA20_POLY1305_SHA256,
    ] {
        assert!(suite.supported_by(provider.crypto()), "{:?}", suite.id);
    }
}
