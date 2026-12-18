//! Redacted secret holders. Identity-proof material (authorization
//! codes, PKCE verifiers, client secrets, tokens) lives only in these
//! types: `Debug` and `Display` never render the content, so a stray
//! `{:?}` in a log line cannot leak it (CTR-19).

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{AuthnError, invalid_config};

/// Minimum byte length for an HS256 shared secret (256 bits, RFC 7518
/// section 3.2). Mirrors the resource-server rule in `hodei-artifacts`.
pub const MIN_HS256_SECRET_BYTES: usize = 32;

/// A textual secret (code, verifier, client secret, token).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthnError> {
        let value = value.into();
        if value.is_empty() || value.chars().any(|c| c.is_control()) {
            return Err(invalid_config("secret material must be non-empty"));
        }
        Ok(Self(value))
    }

    /// The content. Crate-private on purpose: callers outside the crate
    /// receive verified principals and outcomes, never raw proofs.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Serialized form is always the redaction marker, so a config dump or
/// a stray serialization of a tokens container cannot emit proof
/// material. Deserializing the marker is an error: secrets are
/// supplied programmatically from Secret references, never via data.
impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Shape;
        impl Visitor<'_> for Shape {
            type Value = SecretText;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a secret supplied by the composition root")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value == "<redacted>" {
                    return Err(de::Error::custom(
                        "redacted secret material must be supplied by the composition root",
                    ));
                }
                SecretText::new(value.to_string()).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_str(Shape)
    }
}

/// Raw HS256 key bytes, validated at construction so an undersized
/// secret can never reach a provider configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn hs256(bytes: impl Into<Vec<u8>>) -> Result<Self, AuthnError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(invalid_config("HS256 secret cannot be empty"));
        }
        if bytes.len() < MIN_HS256_SECRET_BYTES {
            return Err(invalid_config("HS256 secret must be at least 32 bytes"));
        }
        Ok(Self(bytes))
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Serializing key bytes would put the signing secret into every config
/// dump, log and values file downstream. The serialized form is the
/// redaction marker, and deserializing that marker is an error: HS256
/// material is supplied programmatically by the composition root (from
/// a Secret reference), never round-tripped through data.
impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Shape;
        impl<'de> Visitor<'de> for Shape {
            type Value = SecretBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("HS256 secret bytes supplied by the composition root")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element::<u8>()? {
                    bytes.push(byte);
                }
                SecretBytes::hs256(bytes).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_any(Shape)
    }
}
