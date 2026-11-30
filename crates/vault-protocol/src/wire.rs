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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn request(op: &str, payload: Value) -> Value {
        json!({"v": 1, "id": "test", "op": op, "payload": payload})
    }

    fn success(payload: Value) -> Value {
        json!({"v": 1, "id": "test", "ok": true, "payload": payload})
    }

    #[test]
    fn all_operations_round_trip() {
        let cases = [
            (
                request("hello", json!({"client":"extension","contract":1})),
                success(json!({"app":"test-app","contract":1,"state":"locked"})),
            ),
            (
                request("status", json!({})),
                success(json!({"state":"unlocked","vault":"synthetic"})),
            ),
            (
                request("match_origin", json!({"origin":"https://example.test"})),
                success(json!({"entries":[{"id":"entry","title":"test","username":"fake"}]})),
            ),
            (
                request(
                    "reveal",
                    json!({"origin":"https://example.test","entry_id":"entry"}),
                ),
                success(json!({"username":"fake","password":"synthetic-only"})),
            ),
            (request("lock", json!({})), success(json!({}))),
        ];
        for (request_json, response_json) in cases {
            for (incoming, outgoing) in [
                (FrameKind::Ipc, FrameKind::Ipc),
                (FrameKind::NativeRequest, FrameKind::NativeResponse),
            ] {
                let req = decode_request(incoming, &serde_json::to_vec(&request_json).unwrap())
                    .ok()
                    .unwrap();
                let encoded = encode_request(incoming, &req).unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&encoded).unwrap(),
                    request_json
                );
                let reply =
                    decode_response(outgoing, &req, &serde_json::to_vec(&response_json).unwrap())
                        .ok()
                        .unwrap();
                let encoded = encode_response(outgoing, &req, &reply).unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&encoded).unwrap(),
                    response_json
                );
            }
        }
    }

    #[test]
    fn invalid_requests_are_rejected() {
        for input in [
            r#"{"v":1,"id":"x","op":"status","payload":{},"extra":0}"#,
            r#"{"v":1,"id":"x","op":"status","payload":{"extra":0}}"#,
            r#"{"v":1,"id":"x","op":"status","payload":[]}"#,
            r#"{"v":1,"id":"x","op":"status","payload":null}"#,
            r#"{"v":1,"id":"x","op":"status"}"#,
            r#"{"v":1,"id":2,"op":"status","payload":{}}"#,
            r#"{"v":"1","id":"x","op":"status","payload":{}}"#,
            r#"{"v":1,"id":"x","op":"other","payload":{}}"#,
            r#"{"v":1,"id":"x","op":"status","payload":{},"id":"y"}"#,
            r#"{"v":1,"id":"x","op":"reveal","payload":{"origin":"a","origin":"b","entry_id":"x"}}"#,
            r#"{"v":1,"id":"x","op":"reveal","payload":{"origin":2,"entry_id":"x"}}"#,
            r#"{"v":1,"id":"x","op":"hello","payload":{"client":"other","contract":1}}"#,
            r#"{"v":1,"id":"x","op":"hello","payload":{"client":"extension","contract":2}}"#,
            r#"[1,"x","status",{}]"#,
            r#"{"v":1,"id":"x","op":"status","payload":{}}{}"#,
        ] {
            assert_eq!(
                decode_request(FrameKind::Ipc, input.as_bytes()).err(),
                Some(ErrorCode::Invalid)
            );
        }
        assert_eq!(
            decode_request(
                FrameKind::Ipc,
                br#"{"v":2,"id":"x","op":"status","payload":{}}"#
            )
            .err(),
            Some(ErrorCode::BadVersion)
        );
        assert_eq!(
            decode_request(FrameKind::Ipc, &[0xff]).err(),
            Some(ErrorCode::Invalid)
        );
    }

    #[test]
    fn duplicate_ids_and_json_byte_limits() {
        let bytes = br#"{"v":1,"id":"x","op":"status","payload":{}}"#;
        let mut ids = RequestIds::default();
        assert!(ids.decode(FrameKind::Ipc, bytes).is_ok());
        assert_eq!(
            ids.decode(FrameKind::Ipc, bytes).err(),
            Some(ErrorCode::Invalid)
        );
        assert!(RequestIds::default().decode(FrameKind::Ipc, bytes).is_ok());
        for kind in [FrameKind::Ipc, FrameKind::NativeRequest] {
            let mut padded = bytes.to_vec();
            padded.resize(kind.max_bytes(), b' ');
            assert!(decode_request(kind, &padded).is_ok());
            padded.push(b' ');
            assert_eq!(
                decode_request(kind, &padded).err(),
                Some(ErrorCode::TooLarge)
            );
        }
        for (origin, entry_id, expected) in [
            (ORIGIN_MAX_BYTES, ENTRY_ID_MAX_BYTES, None),
            (
                ORIGIN_MAX_BYTES + 1,
                ENTRY_ID_MAX_BYTES,
                Some(ErrorCode::Invalid),
            ),
            (
                ORIGIN_MAX_BYTES,
                ENTRY_ID_MAX_BYTES + 1,
                Some(ErrorCode::Invalid),
            ),
        ] {
            let value = request(
                "reveal",
                json!({"origin":"a".repeat(origin),"entry_id":"b".repeat(entry_id)}),
            );
            assert_eq!(
                decode_request(
                    FrameKind::NativeRequest,
                    &serde_json::to_vec(&value).unwrap()
                )
                .err(),
                expected
            );
        }
    }

    #[test]
    fn responses_reject_wrong_shapes_and_ids() {
        let req = decode_request(
            FrameKind::Ipc,
            br#"{"v":1,"id":"test","op":"match_origin","payload":{"origin":"https://example.test"}}"#,
        )
        .ok()
        .unwrap();
        for input in [
            r#"{"v":1,"id":"other","ok":true,"payload":{"entries":[]}}"#,
            r#"{"v":1,"id":"test","ok":"true","payload":{"entries":[]}}"#,
            r#"{"v":1,"id":"test","ok":true,"payload":{"entries":[]},"error":null}"#,
            r#"{"v":1,"id":"test","ok":false,"error":{"code":"E_INVALID","message":"x"},"payload":null}"#,
            r#"{"v":1,"id":"test","ok":true,"payload":{"entries":[],"entries":[]}}"#,
            r#"{"v":1,"id":"test","ok":true,"payload":{"entries":[["id","title","user"]]}}"#,
            r#"{"v":1,"id":"test","ok":true,"payload":{"entries":[{"id":"x","title":"y","username":"z","password":"fake"}]}}"#,
            r#"{"v":1,"id":"test","ok":true,"payload":{"username":"x","password":"y"}}"#,
            r#"{"v":1,"id":"test","ok":false,"error":{"code":"E_UNKNOWN","message":"x"}}"#,
            r#"{"v":1,"id":"test","ok":false,"error":{"code":"E_INVALID","message":7}}"#,
            r#"{"v":1,"id":"test","ok":false,"error":{"code":"E_INVALID","message":"x","extra":0}}"#,
        ] {
            assert_eq!(
                decode_response(FrameKind::Ipc, &req, input.as_bytes()).err(),
                Some(ErrorCode::Invalid)
            );
        }
        assert_eq!(
            decode_response(
                FrameKind::Ipc,
                &req,
                br#"{"v":2,"id":"test","ok":true,"payload":{"entries":[]}}"#
            )
            .err(),
            Some(ErrorCode::BadVersion)
        );
        let mut bytes = br#"{"v":1,"id":"test","ok":true,"payload":{"entries":[]}}"#.to_vec();
        bytes.resize(NATIVE_RESPONSE_MAX_BYTES, b' ');
        assert!(decode_response(FrameKind::NativeResponse, &req, &bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(
            decode_response(FrameKind::NativeResponse, &req, &bytes).err(),
            Some(ErrorCode::TooLarge)
        );
        let wrong = Response {
            v: VERSION,
            id: req.id.clone(),
            outcome: Ok(ResponsePayload::Lock),
        };
        assert_eq!(
            encode_response(FrameKind::Ipc, &req, &wrong).err(),
            Some(ErrorCode::Invalid)
        );
    }

    #[test]
    fn error_codes_round_trip_without_untrusted_message() {
        let req = decode_request(
            FrameKind::Ipc,
            br#"{"v":1,"id":"test","op":"status","payload":{}}"#,
        )
        .ok()
        .unwrap();
        for code in [
            ErrorCode::BadVersion,
            ErrorCode::Unauthenticated,
            ErrorCode::AppDown,
            ErrorCode::Locked,
            ErrorCode::ConsentRequired,
            ErrorCode::Denied,
            ErrorCode::NotFound,
            ErrorCode::Invalid,
            ErrorCode::TooLarge,
            ErrorCode::RateLimited,
            ErrorCode::Timeout,
            ErrorCode::Internal,
        ] {
            let input = json!({
                "v":1,"id":"test","ok":false,
                "error":{"code":code.as_str(),"message":"synthetic-sensitive-input"}
            });
            let reply = decode_response(FrameKind::Ipc, &req, &serde_json::to_vec(&input).unwrap())
                .ok()
                .unwrap();
            let encoded = encode_response(FrameKind::Ipc, &req, &reply).unwrap();
            let actual: Value = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(
                actual,
                json!({"v":1,"id":"test","ok":false,
                       "error":{"code":code.as_str(),"message":code.as_str()}})
            );
            let decoded = decode_response(FrameKind::Ipc, &req, &encoded)
                .ok()
                .unwrap();
            assert_eq!(decoded.outcome.err(), Some(code));
        }
    }
}
