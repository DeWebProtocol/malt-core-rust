//! Shared host encodings. Integer positions are canonical decimal strings.
use crate::{require, MAX_BYTES};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
// Bound serialized output at the byte interface as it is written. In
// particular, stop before allocating a complete oversized JSON document.
#[derive(Default)]
struct Output(Vec<u8>);
impl std::io::Write for Output {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_BYTES - self.0.len() {
            return Err(std::io::Error::other("JSON size"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub fn encode<T: Serialize>(value: &T) -> crate::Result<Vec<u8>> {
    let mut output = Output::default();
    serde_json::to_writer(&mut output, value).map_err(|e| {
        if e.is_io() {
            "JSON size"
        } else {
            "JSON encoding"
        }
    })?;
    Ok(output.0)
}
pub fn decode<T: serde::de::DeserializeOwned>(data: &[u8]) -> crate::Result<T> {
    require(data.len() <= MAX_BYTES, "JSON size")?;
    preflight::check(data)?;
    serde_json::from_slice(data).map_err(|_| "invalid authentication JSON")
}
pub(crate) mod binary {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map_err(D::Error::custom)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bytes(#[serde(with = "binary")] pub Vec<u8>);
pub(crate) mod decimal {
    use super::*;
    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        let n: u64 = s.parse().map_err(D::Error::custom)?;
        if n.to_string() != s {
            return Err(D::Error::custom("noncanonical decimal"));
        }
        Ok(n)
    }
}
pub(crate) mod optional_decimal {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        v.map(|n| n.to_string()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        decimal::deserialize(d).map(Some)
    }
}
pub(crate) fn some<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
pub(crate) fn nullable_vec<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// Schemas copied verbatim from the pinned Go Core checkout.
pub const SCHEMAS: &[(&str, &str)] = &[
    (
        "authentication-batch.schema.json",
        include_str!("../schemas/authentication-batch.schema.json"),
    ),
    (
        "authentication-candidate.schema.json",
        include_str!("../schemas/authentication-candidate.schema.json"),
    ),
    (
        "authentication-delta.schema.json",
        include_str!("../schemas/authentication-delta.schema.json"),
    ),
    (
        "authentication-receipt.schema.json",
        include_str!("../schemas/authentication-receipt.schema.json"),
    ),
    (
        "authentication-request.schema.json",
        include_str!("../schemas/authentication-request.schema.json"),
    ),
    (
        "authentication-result.schema.json",
        include_str!("../schemas/authentication-result.schema.json"),
    ),
    (
        "authentication-state.schema.json",
        include_str!("../schemas/authentication-state.schema.json"),
    ),
    (
        "authentication-verification.schema.json",
        include_str!("../schemas/authentication-verification.schema.json"),
    ),
    (
        "authentication.schema.json",
        include_str!("../schemas/authentication.schema.json"),
    ),
    (
        "verification-result.schema.json",
        include_str!("../schemas/verification-result.schema.json"),
    ),
];
mod preflight;
