use std::time::{Duration, SystemTime};

use shared::error::*;

/// 1975-01-01, in seconds after the Unix epoch.
const DEFAULT_NOT_BEFORE: Duration = Duration::from_secs(157_766_400);
/// 4096-01-01, in seconds after the Unix epoch.
const DEFAULT_NOT_AFTER: Duration = Duration::from_secs(67_090_118_400);
/// The first second of the year 10000. The dates of a certificate have a year of four digits
/// (RFC 5280 section 4.1.2.5.2).
const YEAR_10000: Duration = Duration::from_secs(253_402_300_800);

/// What a self-signed certificate says: the names it is for, and when it is valid.
///
/// The default is valid from 1975 to 4096 and has no names. WebRTC peers look at neither: they compare
/// the fingerprint of a certificate with the one that was signalled (RFC 8122).
///
/// An application that needs anything else in its certificate makes the certificate itself, and passes
/// it on together with the key, see [`Certificate::from_signing_key`](super::Certificate::from_signing_key).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateParams {
    /// The names and IP addresses the certificate is for. One that can be parsed as an IP address is
    /// written as such, and any other as a DNS name.
    pub subject_alt_names: Vec<String>,
    /// The time from which on the certificate is valid, in whole seconds.
    pub not_before: SystemTime,
    /// The time until which the certificate is valid, in whole seconds.
    pub not_after: SystemTime,
}

impl Default for CertificateParams {
    fn default() -> Self {
        Self {
            subject_alt_names: vec![],
            not_before: SystemTime::UNIX_EPOCH + DEFAULT_NOT_BEFORE,
            not_after: SystemTime::UNIX_EPOCH + DEFAULT_NOT_AFTER,
        }
    }
}

impl CertificateParams {
    /// Creates parameters with these names, and the default validity.
    ///
    /// # Errors
    ///
    /// Fails if a name cannot be written to a certificate because it is not ASCII. A DNS name with
    /// other characters has to be in its `xn--` form.
    pub fn new(subject_alt_names: impl Into<Vec<String>>) -> Result<Self> {
        let params = Self::default().with_subject_alt_names(subject_alt_names.into());
        params.to_rcgen()?;
        Ok(params)
    }

    /// Sets [`subject_alt_names`](Self::subject_alt_names). A name that cannot be written is an error
    /// when the certificate is made.
    pub fn with_subject_alt_names(mut self, subject_alt_names: Vec<String>) -> Self {
        self.subject_alt_names = subject_alt_names;
        self
    }

    /// Sets [`not_before`](Self::not_before). A date before 1970 or after 9999 is an error when the
    /// certificate is made.
    pub fn with_not_before(mut self, not_before: SystemTime) -> Self {
        self.not_before = not_before;
        self
    }

    /// Sets [`not_after`](Self::not_after). A date before 1970 or after 9999 is an error when the
    /// certificate is made.
    pub fn with_not_after(mut self, not_after: SystemTime) -> Self {
        self.not_after = not_after;
        self
    }

    pub(super) fn to_rcgen(&self) -> Result<rcgen::CertificateParams> {
        for time in [self.not_before, self.not_after] {
            let is_valid = time
                .duration_since(SystemTime::UNIX_EPOCH)
                .is_ok_and(|since_epoch| since_epoch < YEAR_10000);
            if !is_valid {
                return Err(Error::Other(
                    "the validity of a certificate has to be between 1970 and 9999".to_owned(),
                ));
            }
        }
        let mut params = rcgen::CertificateParams::new(self.subject_alt_names.clone())
            .map_err(|error| Error::Other(error.to_string()))?;
        params.not_before = self.not_before.into();
        params.not_after = self.not_after.into();
        Ok(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The defaults are those of rcgen, so that certificates stay as they are.
    #[test]
    fn defaults_are_those_of_rcgen() {
        assert_eq!(
            CertificateParams::default().to_rcgen().unwrap(),
            rcgen::CertificateParams::default()
        );
        let names = vec!["webrtc.rs".to_owned(), "192.0.2.1".to_owned()];
        assert_eq!(
            CertificateParams::new(names.clone())
                .unwrap()
                .to_rcgen()
                .unwrap(),
            rcgen::CertificateParams::new(names).unwrap()
        );
    }

    #[test]
    fn what_a_certificate_cannot_say_is_an_error() {
        assert!(CertificateParams::new(vec!["bücher.example".to_owned()]).is_err());

        let params = CertificateParams::default;
        let last = SystemTime::UNIX_EPOCH + YEAR_10000 - Duration::from_secs(1);
        assert!(params().with_not_after(last).to_rcgen().is_ok());
        for time in [
            SystemTime::UNIX_EPOCH + YEAR_10000,
            SystemTime::UNIX_EPOCH - Duration::from_secs(1),
        ] {
            assert!(params().with_not_before(time).to_rcgen().is_err());
            assert!(params().with_not_after(time).to_rcgen().is_err());
        }
        let names = vec!["bücher.example".to_owned()];
        assert!(params().with_subject_alt_names(names).to_rcgen().is_err());
    }
}
