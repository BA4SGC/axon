pub use minicbor::{Decode, Decoder, Encode};

use crate::WireError;

/// Extract integer key `0` (`req_seq: u64`) from a CBOR response map.
pub fn extract_req_seq(cbor_bytes: &[u8]) -> Option<u64> {
    let mut dec = Decoder::new(cbor_bytes);
    let len = dec.map().ok()??;
    for _ in 0..len {
        let key = dec.u64().ok()?;
        if key == 0 {
            return dec.u64().ok();
        }
        dec.skip().ok()?;
    }
    None
}

/// Encode any `minicbor::Encode` value to canonical CBOR bytes.
pub fn encode_cbor<T: Encode<()>>(val: &T) -> Result<Vec<u8>, WireError> {
    minicbor::to_vec(val).map_err(|e| WireError::CborEncode(e.to_string()))
}

/// Decode a `minicbor::Decode` value and reject any trailing bytes.
pub fn decode_cbor<T>(bytes: &[u8]) -> Result<T, WireError>
where
    for<'b> T: Decode<'b, ()>,
{
    let mut decoder = Decoder::new(bytes);
    let value = decoder
        .decode::<T>()
        .map_err(|e| WireError::CborDecode(e.to_string()))?;
    let consumed = decoder.position();
    if consumed != bytes.len() {
        return Err(WireError::TrailingBytes(bytes.len() - consumed));
    }
    Ok(value)
}

/// Helper module for encoding/decoding fixed-size `[u8; N]` arrays as CBOR byte strings.
pub mod fixed_bytes {
    use minicbor::{Decoder, Encoder};

    pub fn encode<const N: usize, C, W: minicbor::encode::Write>(
        v: &[u8; N],
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(v)?;
        Ok(())
    }

    pub fn decode<'b, const N: usize, C>(
        d: &mut Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<[u8; N], minicbor::decode::Error> {
        let slice = d.bytes()?;
        slice
            .try_into()
            .map_err(|_| minicbor::decode::Error::message("fixed byte array length mismatch"))
    }
}

/// Helper module for `Vec<[u8; 16]>` encoded as CBOR array of 16-byte strings.
pub mod vec_bytes16 {
    use minicbor::{Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &[[u8; 16]],
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(v.len() as u64)?;
        for item in v {
            e.bytes(item)?;
        }
        Ok(())
    }

    pub fn decode<'b, C>(
        d: &mut Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Vec<[u8; 16]>, minicbor::decode::Error> {
        let len = d
            .array()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite array not allowed"))?;
        if len > 4096 {
            return Err(minicbor::decode::Error::message(
                "array length exceeds hard bound",
            ));
        }
        let mut out = Vec::with_capacity(len as usize);
        for _ in 0..len {
            let b = d.bytes()?;
            let arr: [u8; 16] = b
                .try_into()
                .map_err(|_| minicbor::decode::Error::message("expected 16-byte entry"))?;
            out.push(arr);
        }
        Ok(out)
    }
}
