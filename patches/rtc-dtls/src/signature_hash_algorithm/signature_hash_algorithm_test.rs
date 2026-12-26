use super::*;

#[test]
fn test_code_points_round_trip() {
    let mut known = 0;
    for code_point in 0..=u16::MAX {
        let scheme = SignatureSchemeId::from(code_point);
        assert_eq!(u16::from(scheme), code_point);
        known += usize::from(!matches!(scheme, SignatureSchemeId::Unknown(_)));
    }
    assert_eq!(known, 12);
}

/// A key signs with the scheme of its kind that comes first, and an RSA key also with PSS.
#[test]
fn test_select_signature_scheme() {
    use crypto::SignatureScheme::{RsaPkcs1Sha256, RsaPssRsaeSha256};

    let pem = include_str!("../../../rtc-crypto/tests/data/rsa-2048.pkcs8.pem");
    let der = pem::parse(pem).unwrap().into_contents();
    let provider = crypto::default_provider().unwrap();
    for scheme in [RsaPkcs1Sha256, RsaPssRsaeSha256] {
        let key = provider.crypto().import_signing_key(scheme, &der).unwrap();
        let key = CryptoPrivateKey::from_signing_key(key);
        for expected in [
            SignatureSchemeId::PssWithSha256,
            SignatureSchemeId::Pkcs1WithSha256,
        ] {
            let offered = [SignatureSchemeId::EcdsaWithP256AndSha256, expected];
            assert_eq!(select_signature_scheme(&offered, &key).unwrap(), expected);
        }
        let defaults = default_signature_schemes();
        assert_eq!(
            select_signature_scheme(&defaults, &key).unwrap(),
            SignatureSchemeId::Pkcs1WithSha256
        );
    }
}

#[test]
fn test_parse_signature_schemes() {
    use SignatureSchemeId::{EcdsaWithP256AndSha256, EcdsaWithSha1, Pkcs1WithSha1, PssWithSha256};

    let parse = |schemes: &[SignatureSchemeId], insecure_hashes| {
        parse_signature_schemes(schemes, insecure_hashes).map_err(|error| error.to_string())
    };
    assert_eq!(parse(&[], false), Ok(default_signature_schemes()));
    let secure = [EcdsaWithP256AndSha256, PssWithSha256];
    assert_eq!(parse(&secure, false), Ok(secure.to_vec()));

    let mixed = [EcdsaWithP256AndSha256, EcdsaWithSha1, Pkcs1WithSha1];
    assert_eq!(parse(&mixed, false), Ok(vec![EcdsaWithP256AndSha256]));
    assert_eq!(parse(&mixed, true), Ok(mixed.to_vec()));

    assert_eq!(
        parse(&[EcdsaWithSha1], false),
        Err(Error::ErrNoAvailableSignatureSchemes.to_string())
    );
    // An unknown signature algorithm with SHA-256, and ECDSA with MD2.
    for unknown in [0x04ff, 0x0003] {
        assert_eq!(
            parse(&[EcdsaWithP256AndSha256, unknown.into()], false),
            Err(Error::ErrInvalidSignatureAlgorithm.to_string())
        );
    }
}
