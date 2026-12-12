use std::fmt;
use std::str::FromStr;

use data_encoding::BASE32_NOPAD;
use minicbor::{decode, encode, Decode, Decoder, Encode, Encoder};

use crate::WireError;

macro_rules! define_id16 {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(pub [u8; 16]);

        impl $name {
            pub const LEN: usize = 16;

            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// Short prefix for display / mDNS instance labels (first 8 lowercase Base32 chars).
            pub fn short_id(&self) -> String {
                let full = self.to_string();
                full[..8].to_string()
            }
        }

        impl From<[u8; 16]> for $name {
            fn from(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }
        }

        impl From<$name> for [u8; 16] {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let encoded = BASE32_NOPAD.encode(&self.0).to_ascii_lowercase();
                f.write_str(&encoded)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }

        impl FromStr for $name {
            type Err = WireError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let upper = s.trim().to_ascii_uppercase();
                let decoded = BASE32_NOPAD
                    .decode(upper.as_bytes())
                    .map_err(|e| WireError::InvalidId(e.to_string()))?;
                let bytes: [u8; 16] = decoded.try_into().map_err(|v: Vec<u8>| {
                    WireError::InvalidId(format!("expected 16 bytes, got {}", v.len()))
                })?;
                Ok(Self(bytes))
            }
        }

        impl<C> Encode<C> for $name {
            fn encode<W: encode::Write>(
                &self,
                e: &mut Encoder<W>,
                _ctx: &mut C,
            ) -> Result<(), encode::Error<W::Error>> {
                e.bytes(&self.0)?;
                Ok(())
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, decode::Error> {
                let bytes = d.bytes()?;
                let arr: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| decode::Error::message("expected 16-byte id"))?;
                Ok(Self(arr))
            }
        }
    };
}

define_id16!(
    UserId,
    "128-bit user identifier derived from Ed25519 user root public key."
);
define_id16!(
    DeviceId,
    "128-bit device identifier derived from Ed25519 device signing public key."
);
define_id16!(
    MsgId,
    "128-bit globally unique message identifier (UUIDv7)."
);
define_id16!(SessionId, "128-bit persistent terminal session identifier.");
