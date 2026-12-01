//! Password sampling and RFC 6238 truncation. Random bytes and HMAC must come
//! from an audited provider; this module does not implement crypto primitives.

use zeroize::Zeroizing;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*";
const MIN_LENGTH: usize = 12;
const MAX_LENGTH: usize = 128;

/// The provider must supply independent cryptographically secure random bytes.
/// Rejection sampling avoids modulo bias, with a bound on provider calls.
pub fn generate(
    length: usize,
    mut random_byte: impl FnMut() -> Result<u8, &'static str>,
) -> Result<Zeroizing<String>, &'static str> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err("invalid_input");
    }
    let cutoff = 256 - 256 % ALPHABET.len();
    let mut value = Zeroizing::new(String::with_capacity(length));
    for _ in 0..length * 32 {
        let byte = usize::from(random_byte()?);
        if byte < cutoff {
            value.push(char::from(ALPHABET[byte % ALPHABET.len()]));
            if value.len() == length {
                return Ok(value);
            }
        }
    }
    Err("entropy_unavailable")
}

/// RFC 6238, SHA-1 profile, 30-second period. The injected provider must
/// implement HMAC-SHA1 with the supplied secret and big-endian counter.
pub fn totp(
    secret: &[u8],
    unix_seconds: u64,
    digits: u32,
    hmac: impl FnOnce(&[u8], [u8; 8]) -> Result<[u8; 20], &'static str>,
) -> Result<Zeroizing<String>, &'static str> {
    if secret.is_empty() || secret.len() > 1024 || !matches!(digits, 6 | 8) {
        return Err("invalid_input");
    }
    let mac = Zeroizing::new(hmac(secret, (unix_seconds / 30).to_be_bytes())?);
    let offset = usize::from(mac[19] & 15);
    let number = u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff;
    let code = number % 10_u32.pow(digits);
    Ok(Zeroizing::new(format!(
        "{code:0width$}",
        width = digits as usize
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_bounds_and_rejection() {
        let mut bytes = [255, 0].into_iter();
        let password = generate(12, || Ok(bytes.next().unwrap_or(1))).unwrap();
        assert_eq!(password.as_str(), "ABBBBBBBBBBB");
        assert!(generate(11, || Ok(0)).is_err());
        assert!(generate(129, || Ok(0)).is_err());
        assert!(generate(12, || Ok(255)).is_err());
        assert!(generate(12, || Err("entropy_unavailable")).is_err());
    }

    #[test]
    fn rfc6238_sha1_counter_and_truncation() {
        // Published RFC test key and independently computed HMAC, not a vault.
        let key = b"12345678901234567890";
        let result = totp(key, 59, 8, |secret, counter| {
            assert_eq!(secret, key);
            assert_eq!(counter, 1_u64.to_be_bytes());
            Ok([
                0x75, 0xa4, 0x8a, 0x19, 0xd4, 0xcb, 0xe1, 0x00, 0x64, 0x4e, 0x8a, 0xc1, 0x39, 0x7e,
                0xea, 0x74, 0x7a, 0x2d, 0x33, 0xab,
            ])
        })
        .unwrap();
        assert_eq!(result.as_str(), "94287082");
        let result = totp(key, 1111111109, 8, |_, counter| {
            assert_eq!(counter, (1111111109_u64 / 30).to_be_bytes());
            Ok([
                0x27, 0x8c, 0x02, 0xe5, 0x36, 0x10, 0xf8, 0x4c, 0x40, 0xbd, 0x91, 0x35, 0xac, 0xd4,
                0x10, 0x10, 0x12, 0x41, 0x0a, 0x14,
            ])
        })
        .unwrap();
        assert_eq!(result.as_str(), "07081804");
        assert!(totp(key, 59, 7, |_, _| unreachable!()).is_err());
    }
}
