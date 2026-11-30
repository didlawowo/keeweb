//! Bounded inspection of the untrusted outer header before calling keepass.
//! This is deliberately not a replacement for the authenticated KDBX parser.

use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    Kdbx31,
    Kdbx40,
    Kdbx41,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    MalformedHeader,
    UnsupportedVersion,
    ResourceLimit,
    InvalidVault,
    Io,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MalformedHeader => "malformed KDBX header",
            Self::UnsupportedVersion => "unsupported KDBX version",
            Self::ResourceLimit => "KDBX resource limit exceeded",
            Self::InvalidVault => "invalid KDBX or credentials",
            Self::Io => "KDBX input error",
        })
    }
}

impl std::error::Error for ReadError {}

#[derive(Clone, Copy, Debug)]
pub struct ReadLimits {
    pub max_file_bytes: usize,
    pub max_header_bytes: usize,
    pub max_aes_rounds: u64,
    pub max_argon_memory_bytes: u64,
    pub max_argon_iterations: u64,
    pub max_argon_parallelism: u32,
    pub max_model_bytes: usize,
    pub max_model_items: usize,
    pub max_depth: usize,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_header_bytes: 1024 * 1024,
            max_aes_rounds: 10_000_000,
            max_argon_memory_bytes: 256 * 1024 * 1024,
            max_argon_iterations: 10,
            max_argon_parallelism: 8,
            max_model_bytes: 64 * 1024 * 1024,
            max_model_items: 100_000,
            max_depth: 64,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub version: Version,
    pub header_bytes: usize,
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], ReadError> {
    let (value, rest) = input
        .split_at_checked(len)
        .ok_or(ReadError::MalformedHeader)?;
    *input = rest;
    Ok(value)
}

fn number<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], ReadError> {
    take(input, N)?
        .try_into()
        .map_err(|_| ReadError::MalformedHeader)
}

fn u16_value(input: &mut &[u8]) -> Result<u16, ReadError> {
    Ok(u16::from_le_bytes(number(input)?))
}

fn u32_value(input: &mut &[u8]) -> Result<u32, ReadError> {
    Ok(u32::from_le_bytes(number(input)?))
}

fn u64_value(input: &mut &[u8]) -> Result<u64, ReadError> {
    Ok(u64::from_le_bytes(number(input)?))
}

fn length(input: &mut &[u8]) -> Result<usize, ReadError> {
    usize::try_from(u32_value(input)?).map_err(|_| ReadError::ResourceLimit)
}

fn check_nonzero(value: u64, max: u64) -> Result<(), ReadError> {
    if value == 0 {
        return Err(ReadError::MalformedHeader);
    }
    if value > max {
        return Err(ReadError::ResourceLimit);
    }
    Ok(())
}

const AES: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const AES4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), ReadError> {
    if slot.is_some() {
        return Err(ReadError::MalformedHeader);
    }
    *slot = Some(value);
    Ok(())
}

fn required<T>(value: Option<T>) -> Result<T, ReadError> {
    value.ok_or(ReadError::MalformedHeader)
}

fn exact_u64(mut bytes: &[u8]) -> Result<u64, ReadError> {
    let value = u64_value(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(ReadError::MalformedHeader);
    }
    Ok(value)
}

fn exact_u32(mut bytes: &[u8]) -> Result<u32, ReadError> {
    let value = u32_value(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(ReadError::MalformedHeader);
    }
    Ok(value)
}

fn validate_variant(kind: u8, value: &[u8]) -> Result<(), ReadError> {
    let valid = match kind {
        0x04 | 0x0c => value.len() == 4,
        0x05 | 0x0d => value.len() == 8,
        0x08 => value.len() == 1,
        0x18 | 0x42 => true,
        _ => false,
    };
    if !valid {
        return Err(ReadError::MalformedHeader);
    }
    Ok(())
}

fn inspect_custom_data(mut input: &[u8]) -> Result<(), ReadError> {
    if u16_value(&mut input)? & 0xff00 != 0x0100 {
        return Err(ReadError::MalformedHeader);
    }
    loop {
        let [kind] = number(&mut input)?;
        if kind == 0 {
            return if input.is_empty() {
                Ok(())
            } else {
                Err(ReadError::MalformedHeader)
            };
        }
        let key_len = length(&mut input)?;
        take(&mut input, key_len)?;
        let value_len = length(&mut input)?;
        validate_variant(kind, take(&mut input, value_len)?)?;
    }
}

fn inspect_kdf(mut input: &[u8], limits: &ReadLimits) -> Result<(), ReadError> {
    if u16_value(&mut input)? & 0xff00 != 0x0100 {
        return Err(ReadError::MalformedHeader);
    }
    let (mut uuid, mut rounds, mut memory, mut iterations, mut parallelism) =
        (None, None, None, None, None);
    loop {
        let [kind] = number(&mut input)?;
        if kind == 0 {
            break;
        }
        let key_len = length(&mut input)?;
        let key = take(&mut input, key_len)?;
        let value_len = length(&mut input)?;
        let value = take(&mut input, value_len)?;
        validate_variant(kind, value)?;
        match (key, kind) {
            (b"$UUID", 0x42) => set_once(&mut uuid, value)?,
            (b"R", 0x05) => set_once(&mut rounds, exact_u64(value)?)?,
            (b"M", 0x05) => set_once(&mut memory, exact_u64(value)?)?,
            (b"I", 0x05) => set_once(&mut iterations, exact_u64(value)?)?,
            (b"P", 0x04) => set_once(&mut parallelism, exact_u32(value)?)?,
            (b"$UUID" | b"R" | b"M" | b"I" | b"P", _) => return Err(ReadError::MalformedHeader),
            _ => {}
        }
    }
    if !input.is_empty() {
        return Err(ReadError::MalformedHeader);
    }
    let uuid = required(uuid)?;
    if uuid == AES || uuid == AES4 {
        check_nonzero(required(rounds)?, limits.max_aes_rounds)?;
    } else if uuid == ARGON2D || uuid == ARGON2ID {
        check_nonzero(required(memory)?, limits.max_argon_memory_bytes)?;
        check_nonzero(required(iterations)?, limits.max_argon_iterations)?;
        check_nonzero(
            u64::from(required(parallelism)?),
            u64::from(limits.max_argon_parallelism),
        )?;
    } else {
        return Err(ReadError::MalformedHeader);
    }
    Ok(())
}

/// Inspect outer header lengths and KDF cost without allocation or key derivation.
///
/// Success does not imply integrity, validity of the payload, or a valid password.
/// The caller must enforce the file limit while reading, and authenticate and
/// decrypt the same bytes with the format library. Decompressed payload limits
/// are not provided by this function.
pub fn inspect_header(bytes: &[u8], limits: &ReadLimits) -> Result<Header, ReadError> {
    if bytes.len() > limits.max_file_bytes {
        return Err(ReadError::ResourceLimit);
    }
    let mut input = bytes;
    if u32_value(&mut input)? != 0x9aa2d903 || u32_value(&mut input)? != 0xb54bfb67 {
        return Err(ReadError::MalformedHeader);
    }
    let minor = u16_value(&mut input)?;
    let major = u16_value(&mut input)?;
    let version = match (major, minor) {
        (3, 1) => Version::Kdbx31,
        (4, 0) => Version::Kdbx40,
        (4, 1) => Version::Kdbx41,
        _ => return Err(ReadError::UnsupportedVersion),
    };
    let mut kdf_seen = false;
    loop {
        let [id] = number(&mut input)?;
        let len = if major == 3 {
            usize::from(u16_value(&mut input)?)
        } else {
            length(&mut input)?
        };
        let consumed = bytes.len() - input.len();
        if consumed > limits.max_header_bytes || len > limits.max_header_bytes - consumed {
            return Err(ReadError::ResourceLimit);
        }
        let value = take(&mut input, len)?;
        match (major, id) {
            (_, 3) | (3, 10) => {
                exact_u32(value)?;
            }
            (4, 12) => inspect_custom_data(value)?,
            (_, 0) => {
                // keepass emits an empty marker; kdbxweb 2.0.4 emits 0x000d0ad0a
                // (big endian: 00 d0 ad 0a). The marker length is bounded above.
                if (!value.is_empty() && value.len() != 4) || !kdf_seen {
                    return Err(ReadError::MalformedHeader);
                }
                break;
            }
            (3, 6) | (4, 11) => {
                if kdf_seen {
                    return Err(ReadError::MalformedHeader);
                }
                if major == 3 {
                    check_nonzero(exact_u64(value)?, limits.max_aes_rounds)?;
                } else {
                    inspect_kdf(value, limits)?;
                }
                kdf_seen = true;
            }
            _ => {}
        }
    }
    let header_bytes = bytes.len() - input.len();
    // KDBX4 stores a header hash and HMAC before the encrypted block stream.
    if input.len() <= if major == 4 { 64 } else { 0 } {
        return Err(ReadError::MalformedHeader);
    }
    Ok(Header {
        version,
        header_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(major: u16, minor: u16) -> Vec<u8> {
        let mut bytes = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
        bytes.extend(minor.to_le_bytes());
        bytes.extend(major.to_le_bytes());
        bytes
    }

    fn header3(rounds: u64) -> Vec<u8> {
        let mut bytes = prefix(3, 1);
        bytes.extend([6, 8, 0]);
        bytes.extend(rounds.to_le_bytes());
        bytes.extend([0, 4, 0, 13, 10, 13, 10, 0]);
        bytes
    }

    fn variant(bytes: &mut Vec<u8>, kind: u8, name: &[u8], value: &[u8]) {
        bytes.push(kind);
        bytes.extend((name.len() as u32).to_le_bytes());
        bytes.extend(name);
        bytes.extend((value.len() as u32).to_le_bytes());
        bytes.extend(value);
    }

    fn header4(minor: u16, dict: &[u8]) -> Vec<u8> {
        let mut bytes = prefix(4, minor);
        bytes.push(11);
        bytes.extend((dict.len() as u32).to_le_bytes());
        bytes.extend(dict);
        bytes.extend([0, 4, 0, 0, 0, 13, 10, 13, 10]);
        bytes.extend([0; 65]);
        bytes
    }

    fn aes_dict(rounds: u64) -> Vec<u8> {
        let mut dict = vec![0, 1];
        variant(&mut dict, 0x42, b"$UUID", &AES);
        variant(&mut dict, 0x05, b"R", &rounds.to_le_bytes());
        dict.push(0);
        dict
    }

    fn argon_dict(memory: u64, iterations: u64, parallelism: u32) -> Vec<u8> {
        let mut dict = vec![0, 1];
        variant(&mut dict, 0x42, b"$UUID", &ARGON2ID);
        variant(&mut dict, 0x05, b"M", &memory.to_le_bytes());
        variant(&mut dict, 0x05, b"I", &iterations.to_le_bytes());
        variant(&mut dict, 0x04, b"P", &parallelism.to_le_bytes());
        dict.push(0);
        dict
    }

    #[test]
    fn supported_outer_versions() -> Result<(), ReadError> {
        let limits = ReadLimits::default();
        assert_eq!(
            inspect_header(&header3(100), &limits)?.version,
            Version::Kdbx31
        );
        assert_eq!(
            inspect_header(&header4(0, &aes_dict(100)), &limits)?.version,
            Version::Kdbx40
        );
        assert_eq!(
            inspect_header(&header4(1, &argon_dict(1024, 2, 1)), &limits)?.version,
            Version::Kdbx41
        );
        Ok(())
    }

    #[test]
    fn corrupt_and_truncated_headers() {
        let limits = ReadLimits::default();
        let mut bytes = header3(100);
        bytes[0] = 0;
        assert_eq!(
            inspect_header(&bytes, &limits),
            Err(ReadError::MalformedHeader)
        );
        let valid = header4(1, &aes_dict(100));
        for size in 0..valid.len() {
            assert!(inspect_header(&valid[..size], &limits).is_err());
        }
        let mut bytes = prefix(4, 1);
        bytes.extend([11, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            inspect_header(&bytes, &limits),
            Err(ReadError::ResourceLimit)
        );
    }

    #[test]
    fn kdf_cost_limits() {
        let limits = ReadLimits::default();
        for bytes in [
            header3(u64::MAX),
            header4(0, &aes_dict(u64::MAX)),
            header4(1, &argon_dict(u64::MAX, 2, 1)),
            header4(1, &argon_dict(1024, u64::MAX, 1)),
            header4(1, &argon_dict(1024, 2, u32::MAX)),
        ] {
            assert_eq!(
                inspect_header(&bytes, &limits),
                Err(ReadError::ResourceLimit)
            );
        }
    }

    #[test]
    fn file_and_header_limits() {
        let bytes = header3(100);
        let file_limit = ReadLimits {
            max_file_bytes: bytes.len() - 1,
            ..ReadLimits::default()
        };
        let header_limit = ReadLimits {
            max_header_bytes: 12,
            ..ReadLimits::default()
        };
        assert_eq!(
            inspect_header(&bytes, &file_limit),
            Err(ReadError::ResourceLimit)
        );
        assert_eq!(
            inspect_header(&bytes, &header_limit),
            Err(ReadError::ResourceLimit)
        );
    }
}
