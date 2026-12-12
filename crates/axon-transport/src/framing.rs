use axon_wire::{OuterFrame, OuterHeader, OUTER_HEADER_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::TransportError;

/// Read a single `OuterFrame`, strictly validating magic, version, flags, and `max_payload_len`
/// BEFORE allocating the payload buffer.
pub async fn read_outer_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload_len: usize,
) -> Result<OuterFrame, TransportError> {
    let mut hdr_buf = [0u8; OUTER_HEADER_LEN];
    reader.read_exact(&mut hdr_buf).await?;
    let header = OuterHeader::decode(&hdr_buf, max_payload_len)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
    }
    Ok(OuterFrame { header, payload })
}

/// Write a single `OuterFrame` and flush immediately (preserving low-latency P0/P1 interactivity).
pub async fn write_outer_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &OuterFrame,
    max_payload_len: usize,
) -> Result<(), TransportError> {
    let bytes = frame.encode(max_payload_len)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}
