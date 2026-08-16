//! ZIP-301 request encoding and server message parsing.

use serde_json::{json, Value};

/// Maximum accepted JSON line length.
pub const MAX_LINE_LENGTH: usize = 64 * 1024;

/// A parsed response to a client request.
#[derive(Clone, Debug, PartialEq)]
pub struct Response {
    /// Request identifier copied by the server.
    pub id: u64,
    /// Successful result, including `false` from nonconforming pools.
    pub result: Value,
    /// Optional Stratum error.
    pub error: Option<StratumError>,
}

impl Response {
    /// Parses the result of `mining.subscribe`.
    pub fn subscription(&self) -> Result<Subscription, ProtocolError> {
        if let Some(error) = &self.error {
            return Err(ProtocolError::Server(error.clone()));
        }

        let fields = self
            .result
            .as_array()
            .ok_or(ProtocolError::InvalidResponse("subscription result"))?;
        if fields.len() < 2 {
            return Err(ProtocolError::InvalidResponse("subscription result"));
        }

        let session_id = match &fields[0] {
            Value::Null => None,
            Value::String(value) => Some(value.clone()),
            _ => return Err(ProtocolError::InvalidResponse("session id")),
        };
        let nonce_1 = decode_hex(fields[1].as_str(), "nonce_1")?;
        if nonce_1.len() >= 32 {
            return Err(ProtocolError::InvalidLength {
                field: "nonce_1",
                expected: "fewer than 32 bytes",
            });
        }

        Ok(Subscription {
            session_id,
            nonce_1,
        })
    }

    /// Parses a boolean authorization or submission response.
    pub fn accepted(&self) -> Result<bool, ProtocolError> {
        if let Some(error) = &self.error {
            return Err(ProtocolError::Server(error.clone()));
        }
        self.result
            .as_bool()
            .ok_or(ProtocolError::InvalidResponse("boolean result"))
    }
}

/// Session data returned by `mining.subscribe`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Subscription {
    /// Session identifier, when the pool supports resumption.
    pub session_id: Option<String>,
    /// Pool-owned prefix of the 32-byte Zcash header nonce.
    pub nonce_1: Vec<u8>,
}

/// A Stratum server notification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Notification {
    /// Sets the share target for subsequent jobs.
    SetTarget([u8; 32]),
    /// Announces a new mining job.
    Job(JobNotification),
    /// Requests a reconnect.
    Reconnect(Reconnect),
    /// A well-formed but unsupported notification.
    Unknown(String),
}

/// Header fields supplied by `mining.notify`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobNotification {
    /// Pool-defined job identifier.
    pub job_id: String,
    /// Header version in wire order.
    pub version: [u8; 4],
    /// Parent block hash in wire order.
    pub previous_hash: [u8; 32],
    /// Transaction Merkle root in wire order.
    pub merkle_root: [u8; 32],
    /// Block commitment bytes in wire order.
    pub commitments: [u8; 32],
    /// Header time in wire order.
    pub time: [u8; 4],
    /// Compact network target in wire order.
    pub bits: [u8; 4],
    /// Whether all previous jobs should be discarded.
    pub clean_jobs: bool,
}

/// Parameters from `client.reconnect`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reconnect {
    /// Replacement host, or `None` to reuse the current host.
    pub host: Option<String>,
    /// Replacement port, or `None` to reuse the current port.
    pub port: Option<u16>,
    /// Pool-requested delay before reconnecting.
    pub wait_seconds: u64,
}

/// A Stratum error array.
#[derive(Clone, Debug, PartialEq)]
pub struct StratumError {
    /// Numeric Stratum error code.
    pub code: i64,
    /// Human-readable server message.
    pub message: String,
    /// Optional server-specific diagnostic data.
    pub data: Option<Value>,
}

impl std::fmt::Display for StratumError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

/// A decoded server message.
#[derive(Clone, Debug, PartialEq)]
pub enum ServerMessage {
    /// Response to a client request.
    Response(Response),
    /// Unsolicited server notification.
    Notification(Notification),
}

/// Encodes `mining.subscribe`.
pub fn subscribe_request(
    id: u64,
    user_agent: &str,
    host: &str,
    port: u16,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&json!({
        "id": id,
        "method": "mining.subscribe",
        "params": [user_agent, Value::Null, host, port],
    }))
}

/// Encodes `mining.authorize`.
pub fn authorize_request(
    id: u64,
    worker: &str,
    password: &str,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&json!({
        "id": id,
        "method": "mining.authorize",
        "params": [worker, password],
    }))
}

/// Encodes `mining.submit`.
pub fn submit_request(
    id: u64,
    worker: &str,
    submission: &ShareSubmission,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&json!({
        "id": id,
        "method": "mining.submit",
        "params": [
            worker,
            submission.job_id,
            hex::encode(submission.time),
            hex::encode(&submission.nonce_2),
            hex::encode(&submission.solution),
        ],
    }))
}

/// Share fields sent in `mining.submit`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShareSubmission {
    /// Pool job identifier.
    pub job_id: String,
    /// Header time copied from the job.
    pub time: [u8; 4],
    /// Miner-owned suffix of the header nonce.
    pub nonce_2: Vec<u8>,
    /// CompactSize-prefixed Equihash solution.
    pub solution: Vec<u8>,
}

/// Parses one newline-delimited server message.
pub fn parse_server_message(line: &str) -> Result<ServerMessage, ProtocolError> {
    let message: Value = serde_json::from_str(line)?;
    let object = message
        .as_object()
        .ok_or(ProtocolError::InvalidResponse("message object"))?;

    if let Some(method) = object.get("method").and_then(Value::as_str) {
        let params = object
            .get("params")
            .and_then(Value::as_array)
            .ok_or(ProtocolError::InvalidResponse("notification params"))?;
        return Ok(ServerMessage::Notification(parse_notification(
            method, params,
        )?));
    }

    let id = object
        .get("id")
        .and_then(Value::as_u64)
        .ok_or(ProtocolError::InvalidResponse("response id"))?;
    let result = object.get("result").cloned().unwrap_or(Value::Null);
    let error = parse_error(object.get("error"))?;
    Ok(ServerMessage::Response(Response { id, result, error }))
}

fn parse_notification(method: &str, params: &[Value]) -> Result<Notification, ProtocolError> {
    match method {
        "mining.set_target" => {
            let target =
                decode_fixed(params.first().and_then(Value::as_str), "target", "32 bytes")?;
            Ok(Notification::SetTarget(target))
        }
        "mining.notify" => {
            if params.len() < 8 {
                return Err(ProtocolError::InvalidResponse("mining.notify params"));
            }
            Ok(Notification::Job(JobNotification {
                job_id: string_field(params, 0, "job id")?.to_owned(),
                version: decode_fixed(params[1].as_str(), "version", "4 bytes")?,
                previous_hash: decode_fixed(params[2].as_str(), "previous hash", "32 bytes")?,
                merkle_root: decode_fixed(params[3].as_str(), "merkle root", "32 bytes")?,
                commitments: decode_fixed(params[4].as_str(), "commitments", "32 bytes")?,
                time: decode_fixed(params[5].as_str(), "time", "4 bytes")?,
                bits: decode_fixed(params[6].as_str(), "bits", "4 bytes")?,
                clean_jobs: params[7]
                    .as_bool()
                    .ok_or(ProtocolError::InvalidResponse("clean_jobs"))?,
            }))
        }
        "client.reconnect" => {
            if params.is_empty() {
                return Ok(Notification::Reconnect(Reconnect {
                    host: None,
                    port: None,
                    wait_seconds: 0,
                }));
            }
            if params.len() < 3 {
                return Err(ProtocolError::InvalidResponse("client.reconnect params"));
            }
            let host = string_field(params, 0, "reconnect host")?.to_owned();
            let raw_port = params[1]
                .as_u64()
                .ok_or(ProtocolError::InvalidResponse("reconnect port"))?;
            let port = u16::try_from(raw_port)
                .ok()
                .filter(|port| *port != 0)
                .ok_or(ProtocolError::InvalidResponse("reconnect port"))?;
            let wait_seconds = params[2]
                .as_u64()
                .ok_or(ProtocolError::InvalidResponse("reconnect wait"))?;
            Ok(Notification::Reconnect(Reconnect {
                host: Some(host),
                port: Some(port),
                wait_seconds,
            }))
        }
        other => Ok(Notification::Unknown(other.to_owned())),
    }
}

fn parse_error(value: Option<&Value>) -> Result<Option<StratumError>, ProtocolError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let fields = value
        .as_array()
        .ok_or(ProtocolError::InvalidResponse("error array"))?;
    if fields.len() < 2 {
        return Err(ProtocolError::InvalidResponse("error array"));
    }
    let code = fields[0]
        .as_i64()
        .ok_or(ProtocolError::InvalidResponse("error code"))?;
    let message = fields[1]
        .as_str()
        .ok_or(ProtocolError::InvalidResponse("error message"))?
        .to_owned();
    let data = fields.get(2).filter(|value| !value.is_null()).cloned();
    Ok(Some(StratumError {
        code,
        message,
        data,
    }))
}

fn string_field<'a>(
    params: &'a [Value],
    index: usize,
    field: &'static str,
) -> Result<&'a str, ProtocolError> {
    params
        .get(index)
        .and_then(Value::as_str)
        .ok_or(ProtocolError::InvalidResponse(field))
}

fn decode_hex(value: Option<&str>, field: &'static str) -> Result<Vec<u8>, ProtocolError> {
    let value = value.ok_or(ProtocolError::InvalidResponse(field))?;
    hex::decode(value).map_err(|source| ProtocolError::InvalidHex { field, source })
}

fn decode_fixed<const N: usize>(
    value: Option<&str>,
    field: &'static str,
    expected: &'static str,
) -> Result<[u8; N], ProtocolError> {
    let bytes = decode_hex(value, field)?;
    bytes
        .try_into()
        .map_err(|_| ProtocolError::InvalidLength { field, expected })
}

/// Errors returned for malformed or rejected Stratum messages.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// The message is not valid JSON.
    #[error("invalid Stratum JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A required response field is absent or has the wrong type.
    #[error("invalid Stratum {0}")]
    InvalidResponse(&'static str),
    /// A hexadecimal field is malformed.
    #[error("invalid hexadecimal {field}: {source}")]
    InvalidHex {
        /// Field being decoded.
        field: &'static str,
        /// Hex decoder error.
        source: hex::FromHexError,
    },
    /// A decoded field has the wrong byte length.
    #[error("invalid {field} length; expected {expected}")]
    InvalidLength {
        /// Field with the wrong length.
        field: &'static str,
        /// Human-readable expected length.
        expected: &'static str,
    },
    /// The pool rejected the request.
    #[error("pool error: {0}")]
    Server(StratumError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_s_nomp_job_extensions_and_short_error() {
        let message = r#"{"id":null,"method":"mining.notify","params":["cccd","04000000","2eeb19f662abe6841ccafba0b55015d44c78abe61261112cc5f6910000000000","0534d0d97a57c3101439518e93f8c69be821ee0f0b7570995b95a3931232a6c9","2c462cb563f9a4fca8069dc12d4e67cbaa04015e2175ddbfe55c1139bc2583c7","df0b2e68","67da011c",true,false,null]}"#;
        let ServerMessage::Notification(Notification::Job(job)) =
            parse_server_message(message).expect("valid job")
        else {
            panic!("expected job notification");
        };
        assert_eq!(job.job_id, "cccd");
        assert!(job.clean_jobs);

        let response =
            parse_server_message(r#"{"id":4,"result":false,"error":[21,"job not found"]}"#)
                .expect("valid nonconforming response");
        let ServerMessage::Response(response) = response else {
            panic!("expected response");
        };
        assert_eq!(response.error.expect("error").code, 21);
    }

    #[test]
    fn parses_target_and_subscription() {
        let target = "fa00000000000000000000000000000000000000000000000000000000000000";
        let line = format!(r#"{{"id":null,"method":"mining.set_target","params":["{target}"]}}"#);
        let ServerMessage::Notification(Notification::SetTarget(bytes)) =
            parse_server_message(&line).expect("valid target")
        else {
            panic!("expected target");
        };
        assert_eq!(hex::encode(bytes), target);

        let response = parse_server_message(r#"{"id":1,"result":[null,"01020304"],"error":null}"#)
            .expect("valid response");
        let ServerMessage::Response(response) = response else {
            panic!("expected response");
        };
        assert_eq!(
            response.subscription().expect("valid subscription").nonce_1,
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn parses_reconnect_and_rejects_wrong_field_lengths() {
        let reconnect = parse_server_message(
            r#"{"id":null,"method":"client.reconnect","params":["::1",3334,5]}"#,
        )
        .expect("valid reconnect");
        assert_eq!(
            reconnect,
            ServerMessage::Notification(Notification::Reconnect(Reconnect {
                host: Some("::1".to_owned()),
                port: Some(3334),
                wait_seconds: 5,
            }))
        );

        let invalid =
            parse_server_message(r#"{"id":null,"method":"mining.set_target","params":["ff"]}"#)
                .expect_err("short target must be rejected");
        assert!(matches!(
            invalid,
            ProtocolError::InvalidLength {
                field: "target",
                ..
            }
        ));
    }
}
