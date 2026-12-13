use std::io;

use axon_wire::{OuterFrame, OuterHeader, OUTER_HEADER_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::TransportError;

pub struct OuterFrameReader {
    max_payload_len: usize,
    hdr_buf: [u8; OUTER_HEADER_LEN],
    hdr_read: usize,
    header: Option<OuterHeader>,
    payload: Vec<u8>,
    payload_read: usize,
}

impl OuterFrameReader {
    pub fn new(max_payload_len: usize) -> Self {
        Self {
            max_payload_len,
            hdr_buf: [0u8; OUTER_HEADER_LEN],
            hdr_read: 0,
            header: None,
            payload: Vec::new(),
            payload_read: 0,
        }
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<OuterFrame, TransportError> {
        while self.header.is_none() {
            let n = reader.read(&mut self.hdr_buf[self.hdr_read..]).await?;
            if n == 0 {
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof while reading outer frame header",
                )));
            }
            self.hdr_read += n;
            if self.hdr_read == OUTER_HEADER_LEN {
                let header = OuterHeader::decode(&self.hdr_buf, self.max_payload_len)?;
                if header.payload_len == 0 {
                    self.hdr_read = 0;
                    return Ok(OuterFrame {
                        header,
                        payload: Vec::new(),
                    });
                }
                self.payload = vec![0u8; header.payload_len as usize];
                self.payload_read = 0;
                self.header = Some(header);
            }
        }

        while self.payload_read < self.payload.len() {
            let n = reader.read(&mut self.payload[self.payload_read..]).await?;
            if n == 0 {
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof while reading outer frame payload",
                )));
            }
            self.payload_read += n;
        }

        let header = self.header.take().ok_or(TransportError::Closed)?;
        let payload = std::mem::take(&mut self.payload);
        self.hdr_read = 0;
        self.payload_read = 0;
        Ok(OuterFrame { header, payload })
    }
}

pub async fn read_outer_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload_len: usize,
) -> Result<OuterFrame, TransportError> {
    let mut frame_reader = OuterFrameReader::new(max_payload_len);
    frame_reader.read_frame(reader).await
}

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

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use axon_wire::{FrameFlags, FrameType, Priority, RELAY_MAX_FRAME_PAYLOAD};
    use tokio::io::ReadBuf;

    use super::*;

    struct OneByteSlowReader {
        data: Vec<u8>,
        pos: usize,
        yield_next: bool,
    }

    impl AsyncRead for OneByteSlowReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            if self.yield_next {
                self.yield_next = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.yield_next = true;
            buf.put_slice(&self.data[self.pos..self.pos + 1]);
            self.pos += 1;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn outer_frame_reader_is_cancel_safe_across_select_interruptions() {
        let f1 = OuterFrame::new(
            FrameType::Ping,
            Priority::P0,
            FrameFlags::EMPTY,
            1,
            b"ping-one".to_vec(),
        )
        .unwrap();
        let f2 = OuterFrame::new(
            FrameType::RouteUnicast,
            Priority::P1,
            FrameFlags::EMPTY,
            2,
            vec![0xAB; 128],
        )
        .unwrap();

        let mut wire = f1.encode(RELAY_MAX_FRAME_PAYLOAD).unwrap();
        wire.extend_from_slice(&f2.encode(RELAY_MAX_FRAME_PAYLOAD).unwrap());

        let mut slow = OneByteSlowReader {
            data: wire,
            pos: 0,
            yield_next: true,
        };
        let mut frame_reader = OuterFrameReader::new(RELAY_MAX_FRAME_PAYLOAD);
        let mut received = Vec::new();
        let mut interruptions = 0usize;

        while received.len() < 2 {
            tokio::select! {
                biased;
                res = frame_reader.read_frame(&mut slow) => {
                    received.push(res.unwrap());
                }
                _ = tokio::task::yield_now() => {
                    interruptions += 1;
                }
            }
        }

        assert!(interruptions > 10);
        assert_eq!(received[0].header.frame_type, FrameType::Ping);
        assert_eq!(received[0].payload, b"ping-one");
        assert_eq!(received[1].header.frame_type, FrameType::RouteUnicast);
        assert_eq!(received[1].payload, vec![0xAB; 128]);
    }
}
