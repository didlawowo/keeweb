//! Typed v1 protocol boundary, shared by local IPC and Native Messaging.
//!
//! Transport I/O, authentication, consent and origin policy belong to callers.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

mod wire;
pub use wire::{decode_request, decode_response, encode_request, encode_response};

pub const VERSION: u32 = 1;
pub const IPC_MAX_BYTES: usize = 1024 * 1024;
pub const NATIVE_REQUEST_MAX_BYTES: usize = 64 * 1024;
pub const NATIVE_RESPONSE_MAX_BYTES: usize = 512 * 1024;
pub const ORIGIN_MAX_BYTES: usize = 2048;
pub const ENTRY_ID_MAX_BYTES: usize = 128;
pub const RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ErrorCode {
    #[serde(rename = "E_BAD_VERSION")]
    BadVersion,
    #[serde(rename = "E_UNAUTHENTICATED")]
    Unauthenticated,
    #[serde(rename = "E_APP_DOWN")]
    AppDown,
    #[serde(rename = "E_LOCKED")]
    Locked,
    #[serde(rename = "E_CONSENT_REQUIRED")]
    ConsentRequired,
    #[serde(rename = "E_DENIED")]
    Denied,
    #[serde(rename = "E_NOT_FOUND")]
    NotFound,
    #[serde(rename = "E_INVALID")]
    Invalid,
    #[serde(rename = "E_TOO_LARGE")]
    TooLarge,
    #[serde(rename = "E_RATE_LIMITED")]
    RateLimited,
    #[serde(rename = "E_TIMEOUT")]
    Timeout,
    #[serde(rename = "E_INTERNAL")]
    Internal,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadVersion => "E_BAD_VERSION",
            Self::Unauthenticated => "E_UNAUTHENTICATED",
            Self::AppDown => "E_APP_DOWN",
            Self::Locked => "E_LOCKED",
            Self::ConsentRequired => "E_CONSENT_REQUIRED",
            Self::Denied => "E_DENIED",
            Self::NotFound => "E_NOT_FOUND",
            Self::Invalid => "E_INVALID",
            Self::TooLarge => "E_TOO_LARGE",
            Self::RateLimited => "E_RATE_LIMITED",
            Self::Timeout => "E_TIMEOUT",
            Self::Internal => "E_INTERNAL",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for ErrorCode {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    Ipc,
    NativeRequest,
    NativeResponse,
}

impl FrameKind {
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Ipc => IPC_MAX_BYTES,
            Self::NativeRequest => NATIVE_REQUEST_MAX_BYTES,
            Self::NativeResponse => NATIVE_RESPONSE_MAX_BYTES,
        }
    }

    /// Check the prefix before allocating or reading the payload.
    ///
    /// The transport must close on an oversized frame.
    pub fn decode_length(self, prefix: [u8; 4]) -> Result<usize, ErrorCode> {
        let length = match self {
            Self::Ipc => u32::from_le_bytes(prefix),
            Self::NativeRequest | Self::NativeResponse => u32::from_ne_bytes(prefix),
        } as usize;
        self.validate_length(length)?;
        Ok(length)
    }

    pub fn encode_length(self, length: usize) -> Result<[u8; 4], ErrorCode> {
        self.validate_length(length)?;
        let length = u32::try_from(length).map_err(|_| ErrorCode::TooLarge)?;
        Ok(match self {
            Self::Ipc => length.to_le_bytes(),
            Self::NativeRequest | Self::NativeResponse => length.to_ne_bytes(),
        })
    }

    fn validate_length(self, length: usize) -> Result<(), ErrorCode> {
        if length > self.max_bytes() {
            Err(ErrorCode::TooLarge)
        } else if length == 0 {
            Err(ErrorCode::Invalid)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    Locked,
    Unlocked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Client {
    Extension,
}

// No Debug on envelopes or payloads: identifiers, origins and credentials
// must not accidentally reach logs.

pub struct Request {
    pub v: u32,
    pub id: String,
    pub operation: Operation,
}

pub enum Operation {
    Hello { client: Client, contract: u32 },
    Status,
    MatchOrigin { origin: String },
    Reveal { origin: String, entry_id: String },
    Lock,
}

impl Operation {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Status => "status",
            Self::MatchOrigin { .. } => "match_origin",
            Self::Reveal { .. } => "reveal",
            Self::Lock => "lock",
        }
    }

    fn validate(&self) -> Result<(), ErrorCode> {
        match self {
            Self::Hello { contract, .. } if *contract != VERSION => Err(ErrorCode::Invalid),
            Self::MatchOrigin { origin } if origin.len() > ORIGIN_MAX_BYTES => {
                Err(ErrorCode::Invalid)
            }
            Self::Reveal { origin, entry_id }
                if origin.len() > ORIGIN_MAX_BYTES || entry_id.len() > ENTRY_ID_MAX_BYTES =>
            {
                Err(ErrorCode::Invalid)
            }
            _ => Ok(()),
        }
    }
}

impl Request {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.v != VERSION {
            return Err(ErrorCode::BadVersion);
        }
        self.operation.validate()
    }
}

/// One instance per connection. A validated identifier cannot be reused.
#[derive(Default)]
pub struct RequestIds {
    seen: HashSet<String>,
}

impl RequestIds {
    /// Validate a frame and reserve its ID before dispatching it.
    pub fn decode(&mut self, kind: FrameKind, bytes: &[u8]) -> Result<Request, ErrorCode> {
        let request = decode_request(kind, bytes)?;
        self.accept(&request)?;
        Ok(request)
    }

    pub fn accept(&mut self, request: &Request) -> Result<(), ErrorCode> {
        request.validate()?;
        if self.seen.insert(request.id.clone()) {
            Ok(())
        } else {
            Err(ErrorCode::Invalid)
        }
    }
}

pub struct Response {
    pub v: u32,
    pub id: String,
    pub outcome: Result<ResponsePayload, ErrorCode>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub username: String,
}

pub enum ResponsePayload {
    Hello {
        app: String,
        contract: u32,
        state: VaultState,
    },
    Status {
        state: VaultState,
        vault: String,
    },
    MatchOrigin {
        entries: Vec<EntrySummary>,
    },
    Reveal {
        username: String,
        password: String,
    },
    Lock,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_limits_and_byte_order() {
        for kind in [
            FrameKind::Ipc,
            FrameKind::NativeRequest,
            FrameKind::NativeResponse,
        ] {
            let maximum = kind.max_bytes();
            let prefix = kind.encode_length(maximum).unwrap();
            assert_eq!(kind.decode_length(prefix), Ok(maximum));
            assert_eq!(kind.encode_length(maximum + 1), Err(ErrorCode::TooLarge));
            let oversized = u32::try_from(maximum + 1).unwrap();
            let prefix = match kind {
                FrameKind::Ipc => oversized.to_le_bytes(),
                _ => oversized.to_ne_bytes(),
            };
            assert_eq!(kind.decode_length(prefix), Err(ErrorCode::TooLarge));
            assert_eq!(kind.decode_length([0; 4]), Err(ErrorCode::Invalid));
        }
        assert_eq!(FrameKind::Ipc.encode_length(256), Ok([0, 1, 0, 0]));
        assert_eq!(
            FrameKind::NativeRequest.encode_length(256),
            Ok(256_u32.to_ne_bytes())
        );
    }

    #[test]
    fn request_version_and_duplicate_ids() {
        let mut ids = RequestIds::default();
        let mut request = Request {
            v: VERSION + 1,
            id: "synthetic-id".into(),
            operation: Operation::Status,
        };
        assert_eq!(ids.accept(&request), Err(ErrorCode::BadVersion));
        request.v = VERSION;
        assert_eq!(ids.accept(&request), Ok(()));
        assert_eq!(ids.accept(&request), Err(ErrorCode::Invalid));
        assert_eq!(RequestIds::default().accept(&request), Ok(()));
    }

    #[test]
    fn field_limits_count_utf8_bytes() {
        let mut request = Request {
            v: VERSION,
            id: "synthetic-id".into(),
            operation: Operation::Reveal {
                origin: "é".repeat(ORIGIN_MAX_BYTES / 2),
                entry_id: "a".repeat(ENTRY_ID_MAX_BYTES),
            },
        };
        assert_eq!(request.validate(), Ok(()));
        request.operation = Operation::Reveal {
            origin: "a".repeat(ORIGIN_MAX_BYTES),
            entry_id: "a".repeat(ENTRY_ID_MAX_BYTES + 1),
        };
        assert_eq!(request.validate(), Err(ErrorCode::Invalid));
        request.operation = Operation::MatchOrigin {
            origin: "é".repeat(ORIGIN_MAX_BYTES / 2 + 1),
        };
        assert_eq!(request.validate(), Err(ErrorCode::Invalid));
    }

    #[test]
    fn hello_contract_is_checked() {
        let request = Request {
            v: VERSION,
            id: "synthetic-id".into(),
            operation: Operation::Hello {
                client: Client::Extension,
                contract: VERSION + 1,
            },
        };
        assert_eq!(request.validate(), Err(ErrorCode::Invalid));
    }

    #[test]
    fn errors_are_fixed_codes_only() {
        assert_eq!(ErrorCode::Invalid.to_string(), "E_INVALID");
        assert_eq!(ErrorCode::Unauthenticated.to_string(), "E_UNAUTHENTICATED");
    }
}
