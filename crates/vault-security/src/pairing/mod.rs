//! In-memory pairing lifecycle. The desktop/host must obtain peer credentials
//! from the OS and persist tokens through the platform secret store, not logs.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const TOKEN_BYTES: usize = 32;

/// No Debug, Display, Clone or serialization implementation.
pub struct PairingToken(Zeroizing<[u8; TOKEN_BYTES]>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RandomUnavailable;

impl std::fmt::Display for RandomUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("pairing randomness unavailable")
    }
}

impl std::error::Error for RandomUnavailable {}

impl PairingToken {
    /// Generate 256 bits using the OS CSPRNG. Fail closed on RNG failure.
    pub fn generate() -> Result<Self, RandomUnavailable> {
        let mut bytes = Zeroizing::new([0; TOKEN_BYTES]);
        getrandom::fill(&mut bytes[..]).map_err(|_| RandomUnavailable)?;
        Ok(Self(bytes))
    }

    /// Import a token from a trusted secret store without an unprotected owner.
    pub fn from_secret(bytes: Zeroizing<[u8; TOKEN_BYTES]>) -> Self {
        Self(bytes)
    }

    /// Explicit exposure for the authenticated transport or secret store only.
    pub fn expose_secret(&self) -> &[u8; TOKEN_BYTES] {
        &self.0
    }

    pub fn matches(&self, candidate: &Self) -> bool {
        bool::from(self.0[..].ct_eq(&candidate.0[..]))
    }
}

/// Revocation and replacement drop the old zeroizing buffer immediately.
/// The caller must also revoke persisted copies and invalidate live sessions.
#[derive(Default)]
pub struct Pairing {
    token: Option<PairingToken>,
}

impl Pairing {
    pub fn replace(&mut self, token: PairingToken) {
        self.token = Some(token);
    }

    pub fn revoke(&mut self) {
        self.token = None;
    }

    pub fn authenticate(&self, peer_verified: bool, candidate: &PairingToken) -> bool {
        let matches = self
            .token
            .as_ref()
            .is_some_and(|token| token.matches(candidate));
        peer_verified & matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic(byte: u8) -> PairingToken {
        PairingToken::from_secret(Zeroizing::new([byte; TOKEN_BYTES]))
    }

    #[test]
    fn generation_and_length() {
        let first = PairingToken::generate().unwrap();
        let second = PairingToken::generate().unwrap();
        assert_eq!(first.expose_secret().len(), 32);
        assert!(!first.matches(&second));
        assert!(first.matches(&first));
    }

    #[test]
    fn every_byte_participates() {
        let token = synthetic(0);
        for position in 0..TOKEN_BYTES {
            let mut changed = Zeroizing::new([0; TOKEN_BYTES]);
            changed[position] = 1;
            assert!(!token.matches(&PairingToken::from_secret(changed)));
        }
    }

    #[test]
    fn requires_both_factors_and_revocation() {
        let mut pairing = Pairing::default();
        let candidate = synthetic(42);
        assert!(!pairing.authenticate(true, &candidate));
        pairing.replace(synthetic(42));
        assert!(pairing.authenticate(true, &candidate));
        assert!(!pairing.authenticate(false, &candidate));
        assert!(!pairing.authenticate(true, &synthetic(43)));
        pairing.revoke();
        assert!(!pairing.authenticate(true, &candidate));
        pairing.replace(synthetic(43));
        assert!(!pairing.authenticate(true, &candidate));
        assert!(pairing.authenticate(true, &synthetic(43)));
    }
}
