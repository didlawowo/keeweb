//! OS CSPRNG and RFC 6238 SHA-1 profile, using RustCrypto HMAC/SHA-1.

use hmac::{KeyInit, Mac, SimpleHmac};
use sha1::Sha1;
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

pub fn os_password(length: usize) -> Result<Zeroizing<String>, &'static str> {
    generate(length, || {
        let mut byte = [0];
        getrandom::fill(&mut byte).map_err(|_| "entropy_unavailable")?;
        Ok(byte[0])
    })
}

pub fn code(secret: &[u8], seconds: u64, digits: u32) -> Result<Zeroizing<String>, &'static str> {
    totp(secret, seconds, digits, |key, counter| {
        let mut mac = SimpleHmac::<Sha1>::new_from_slice(key).map_err(|_| "invalid_input")?;
        mac.update(&counter);
        mac.finalize()
            .into_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| "internal")
    })
}

/// RFC 4648 unpadded or correctly padded Base32 (ASCII case insensitive).
/// Accept only canonical trailing bits; no silent truncation.
pub fn decode_seed(input: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if input.is_empty() || input.len() > 2048 {
        return Err("invalid_input");
    }
    let raw = input.trim_end_matches('=');
    let padding = input.len() - raw.len();
    let expected = match raw.len() % 8 {
        0 => 0,
        2 => 6,
        4 => 4,
        5 => 3,
        7 => 1,
        _ => return Err("invalid_input"),
    };
    if padding != 0 && padding != expected {
        return Err("invalid_input");
    }
    let mut result = Zeroizing::new(Vec::new());
    let mut buffer = 0_u16;
    let mut bits = 0;
    for byte in raw.bytes() {
        let digit = match byte.to_ascii_uppercase() {
            b'A'..=b'Z' => byte.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err("invalid_input"),
        };
        buffer = (buffer << 5) | u16::from(digit);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            result.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if buffer != 0 || result.is_empty() || result.len() > 1024 {
        return Err("invalid_input");
    }
    Ok(result)
}

pub fn entry_code(seed: &str, seconds: u64) -> Result<Zeroizing<String>, &'static str> {
    let (seed, digits) = if let Some(uri) = seed.strip_prefix("otpauth://totp/") {
        let (_, query) = uri.split_once('?').ok_or("invalid_input")?;
        let mut secret = None;
        let mut digits = 6;
        let mut seen = std::collections::HashSet::new();
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or("invalid_input")?;
            if !seen.insert(key) {
                return Err("invalid_input");
            }
            match key {
                "secret" => secret = Some(value),
                "algorithm" if value.eq_ignore_ascii_case("SHA1") => {}
                "period" if value == "30" => {}
                "digits" if matches!(value, "6" | "8") => {
                    digits = value.parse().map_err(|_| "invalid_input")?;
                }
                "issuer" => {}
                _ => return Err("invalid_input"),
            }
        }
        (secret.ok_or("invalid_input")?, digits)
    } else {
        (seed, 6)
    };
    code(&decode_seed(seed)?, seconds, digits)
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
    fn rfc6238_sha1_vectors_with_real_hmac() {
        let key = b"12345678901234567890";
        for (seconds, expected) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(code(key, seconds, 8).unwrap().as_str(), expected);
        }
        assert_eq!(
            entry_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59)
                .unwrap()
                .as_str(),
            "287082"
        );
        assert_eq!(
            entry_code(
                "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
                59
            )
            .unwrap()
            .as_str(),
            "94287082"
        );
        assert!(decode_seed("MZ======").is_err());
        assert_eq!(decode_seed("my======").unwrap().as_slice(), b"f");
        assert!(entry_code("otpauth://totp/Test?secret=MY&algorithm=SHA256", 59).is_err());
        assert!(code(key, 59, 7).is_err());
    }

    #[test]
    fn os_provider_generates_valid_password() {
        let password = os_password(24).unwrap();
        assert_eq!(password.len(), 24);
        assert!(password.bytes().all(|byte| ALPHABET.contains(&byte)));
    }
}
