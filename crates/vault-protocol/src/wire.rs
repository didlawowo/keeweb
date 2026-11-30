//! Strict JSON codec. RawValue preserves duplicate keys for typed validation
//! rather than normalizing untrusted input into a JSON map.

use super::*;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    Hello,
    Status,
    MatchOrigin,
    Reveal,
    Lock,
}

impl From<&Operation> for Op {
    fn from(operation: &Operation) -> Self {
        match operation {
            Operation::Hello { .. } => Self::Hello,
            Operation::Status => Self::Status,
            Operation::MatchOrigin { .. } => Self::MatchOrigin,
            Operation::Reveal { .. } => Self::Reveal,
            Operation::Lock => Self::Lock,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestWire<P> {
    v: u32,
    id: String,
    op: Op,
    payload: P,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    client: Client,
    contract: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MatchOrigin {
    origin: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reveal {
    origin: String,
    entry_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HelloReply {
    app: String,
    contract: u32,
    state: VaultState,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StatusReply {
    state: VaultState,
    vault: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entries<P> {
    entries: P,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RevealReply {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct Header {
    v: u32,
    ok: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Success<P> {
    v: u32,
    id: String,
    ok: bool,
    payload: P,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Failure<P> {
    v: u32,
    id: String,
    ok: bool,
    error: P,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireError {
    code: ErrorCode,
    message: String,
}

fn object<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ErrorCode> {
    // Serde's struct deserializer also accepts positional arrays; v1 does not.
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ErrorCode::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| ErrorCode::Invalid)
}

fn payload<T: DeserializeOwned>(raw: &RawValue) -> Result<T, ErrorCode> {
    object(raw.get().as_bytes())
}

fn check_version(v: u32) -> Result<(), ErrorCode> {
    if v == VERSION {
        Ok(())
    } else {
        Err(ErrorCode::BadVersion)
    }
}

fn request_kind(kind: FrameKind) -> Result<(), ErrorCode> {
    if kind == FrameKind::NativeResponse {
        Err(ErrorCode::Invalid)
    } else {
        Ok(())
    }
}

fn response_kind(kind: FrameKind) -> Result<(), ErrorCode> {
    if kind == FrameKind::NativeRequest {
        Err(ErrorCode::Invalid)
    } else {
        Ok(())
    }
}

fn encode<T: Serialize>(kind: FrameKind, value: &T) -> Result<Vec<u8>, ErrorCode> {
    let bytes = serde_json::to_vec(value).map_err(|_| ErrorCode::Internal)?;
    kind.validate_length(bytes.len())?;
    Ok(bytes)
}

/// Decode a JSON body (not the length prefix). For replay protection use
/// RequestIds::decode on a connection-local tracker.
pub fn decode_request(kind: FrameKind, bytes: &[u8]) -> Result<Request, ErrorCode> {
    request_kind(kind)?;
    kind.validate_length(bytes.len())?;
    let wire: RequestWire<Box<RawValue>> = object(bytes)?;
    check_version(wire.v)?;
    let raw = &wire.payload;
    let operation = match wire.op {
        Op::Hello => {
            let Hello { client, contract } = payload(raw)?;
            Operation::Hello { client, contract }
        }
        Op::Status => {
            let Empty {} = payload(raw)?;
            Operation::Status
        }
        Op::MatchOrigin => {
            let MatchOrigin { origin } = payload(raw)?;
            Operation::MatchOrigin { origin }
        }
        Op::Reveal => {
            let Reveal { origin, entry_id } = payload(raw)?;
            Operation::Reveal { origin, entry_id }
        }
        Op::Lock => {
            let Empty {} = payload(raw)?;
            Operation::Lock
        }
    };
    let request = Request {
        v: wire.v,
        id: wire.id,
        operation,
    };
    request.validate()?;
    Ok(request)
}

pub fn encode_request(kind: FrameKind, request: &Request) -> Result<Vec<u8>, ErrorCode> {
    request_kind(kind)?;
    request.validate()?;
    fn body<P: Serialize>(
        kind: FrameKind,
        request: &Request,
        payload: P,
    ) -> Result<Vec<u8>, ErrorCode> {
        encode(
            kind,
            &RequestWire {
                v: request.v,
                id: request.id.clone(),
                op: Op::from(&request.operation),
                payload,
            },
        )
    }
    match &request.operation {
        Operation::Hello { client, contract } => body(
            kind,
            request,
            Hello {
                client: *client,
                contract: *contract,
            },
        ),
        Operation::Status | Operation::Lock => body(kind, request, Empty {}),
        Operation::MatchOrigin { origin } => body(
            kind,
            request,
            MatchOrigin {
                origin: origin.clone(),
            },
        ),
        Operation::Reveal { origin, entry_id } => body(
            kind,
            request,
            Reveal {
                origin: origin.clone(),
                entry_id: entry_id.clone(),
            },
        ),
    }
}

/// Decode a response only in the context of its pending request. Never retain
/// or propagate the peer's arbitrary error text.
pub fn decode_response(
    kind: FrameKind,
    request: &Request,
    bytes: &[u8],
) -> Result<Response, ErrorCode> {
    response_kind(kind)?;
    kind.validate_length(bytes.len())?;
    request.validate()?;
    let header: Header = object(bytes)?;
    check_version(header.v)?;
    let (id, outcome) = if header.ok {
        let wire: Success<Box<RawValue>> = object(bytes)?;
        check_version(wire.v)?;
        let raw = &wire.payload;
        let reply = match &request.operation {
            Operation::Hello { .. } => {
                let HelloReply {
                    app,
                    contract,
                    state,
                } = payload(raw)?;
                check_version(contract)?;
                ResponsePayload::Hello {
                    app,
                    contract,
                    state,
                }
            }
            Operation::Status => {
                let StatusReply { state, vault } = payload(raw)?;
                ResponsePayload::Status { state, vault }
            }
            Operation::MatchOrigin { .. } => {
                let Entries { entries }: Entries<Vec<Box<RawValue>>> = payload(raw)?;
                let entries = entries
                    .iter()
                    .map(|entry| payload(entry))
                    .collect::<Result<Vec<EntrySummary>, _>>()?;
                ResponsePayload::MatchOrigin { entries }
            }
            Operation::Reveal { .. } => {
                let RevealReply { username, password } = payload(raw)?;
                ResponsePayload::Reveal { username, password }
            }
            Operation::Lock => {
                let Empty {} = payload(raw)?;
                ResponsePayload::Lock
            }
        };
        (wire.id, Ok(reply))
    } else {
        let wire: Failure<Box<RawValue>> = object(bytes)?;
        check_version(wire.v)?;
        let error: WireError = payload(&wire.error)?;
        (wire.id, Err(error.code))
    };
    if id != request.id {
        return Err(ErrorCode::Invalid);
    }
    Ok(Response {
        v: VERSION,
        id,
        outcome,
    })
}

pub fn encode_response(
    kind: FrameKind,
    request: &Request,
    response: &Response,
) -> Result<Vec<u8>, ErrorCode> {
    response_kind(kind)?;
    request.validate()?;
    check_version(response.v)?;
    if response.id != request.id {
        return Err(ErrorCode::Invalid);
    }
    fn body<P: Serialize>(
        kind: FrameKind,
        response: &Response,
        payload: P,
    ) -> Result<Vec<u8>, ErrorCode> {
        encode(
            kind,
            &Success {
                v: response.v,
                id: response.id.clone(),
                ok: true,
                payload,
            },
        )
    }
    match (&request.operation, &response.outcome) {
        (_, Err(code)) => encode(
            kind,
            &Failure {
                v: response.v,
                id: response.id.clone(),
                ok: false,
                error: WireError {
                    code: *code,
                    message: code.as_str().into(),
                },
            },
        ),
        (
            Operation::Hello { .. },
            Ok(ResponsePayload::Hello {
                app,
                contract,
                state,
            }),
        ) => {
            check_version(*contract)?;
            body(
                kind,
                response,
                HelloReply {
                    app: app.clone(),
                    contract: *contract,
                    state: *state,
                },
            )
        }
        (Operation::Status, Ok(ResponsePayload::Status { state, vault })) => body(
            kind,
            response,
            StatusReply {
                state: *state,
                vault: vault.clone(),
            },
        ),
        (Operation::MatchOrigin { .. }, Ok(ResponsePayload::MatchOrigin { entries })) => {
            body(kind, response, Entries { entries })
        }
        (Operation::Reveal { .. }, Ok(ResponsePayload::Reveal { username, password })) => body(
            kind,
            response,
            RevealReply {
                username: username.clone(),
                password: password.clone(),
            },
        ),
        (Operation::Lock, Ok(ResponsePayload::Lock)) => body(kind, response, Empty {}),
        _ => Err(ErrorCode::Invalid),
    }
}
