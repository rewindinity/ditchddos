//! h3 decodes a HEADERS frame only once all of it has arrived, and checks its size only after
//! that, so a client could make it buffer any amount for a request that never starts. These
//! wrappers watch the frame boundaries on each request stream and fail the stream as soon as a
//! frame other than DATA declares more than the head limit, before h3 reads its payload. The
//! peer's control stream gets the same check, since h3 buffers its frames the same way.

use bytes::{Buf, Bytes};
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use std::task::{Context, Poll, ready};

const DATA_FRAME: u64 = 0x0;
const CONTROL_STREAM: u64 = 0x0;
const H3_EXCESSIVE_LOAD: u64 = 0x107;

pub(crate) struct LimitedConnection {
    inner: h3_quinn::Connection,
    head_limit: u64,
}

impl LimitedConnection {
    pub(crate) fn new(conn: quinn::Connection, head_limit: u64) -> Self {
        Self {
            inner: h3_quinn::Connection::new(conn),
            head_limit,
        }
    }
}

impl<B: Buf> quic::Connection<B> for LimitedConnection {
    type RecvStream = LimitedUni;
    type OpenStreams = LimitedOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let stream = ready!(quic::Connection::<B>::poll_accept_recv(&mut self.inner, cx))?;
        Poll::Ready(Ok(LimitedUni {
            inner: stream,
            guard: UniGuard::Type(Varint::default(), self.head_limit),
        }))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let stream = ready!(quic::Connection::<B>::poll_accept_bidi(&mut self.inner, cx))?;
        Poll::Ready(Ok(LimitedBidi {
            inner: stream,
            guard: FrameGuard::new(self.head_limit),
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        LimitedOpener {
            inner: quic::Connection::<B>::opener(&self.inner),
            head_limit: self.head_limit,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for LimitedConnection {
    type BidiStream = LimitedBidi<B>;
    type SendStream = h3_quinn::SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let stream = ready!(quic::OpenStreams::<B>::poll_open_bidi(&mut self.inner, cx))?;
        Poll::Ready(Ok(LimitedBidi {
            inner: stream,
            guard: FrameGuard::new(self.head_limit),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.inner, code, reason);
    }
}

#[derive(Clone)]
pub(crate) struct LimitedOpener {
    inner: h3_quinn::OpenStreams,
    head_limit: u64,
}

impl<B: Buf> quic::OpenStreams<B> for LimitedOpener {
    type BidiStream = LimitedBidi<B>;
    type SendStream = h3_quinn::SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let stream = ready!(quic::OpenStreams::<B>::poll_open_bidi(&mut self.inner, cx))?;
        Poll::Ready(Ok(LimitedBidi {
            inner: stream,
            guard: FrameGuard::new(self.head_limit),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.inner, code, reason);
    }
}

pub(crate) struct LimitedBidi<B: Buf> {
    inner: h3_quinn::BidiStream<B>,
    guard: FrameGuard,
}

impl<B: Buf> quic::BidiStream<B> for LimitedBidi<B> {
    type SendStream = h3_quinn::SendStream<B>;
    type RecvStream = LimitedRecv;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        let (send, recv) = self.inner.split();
        (
            send,
            LimitedRecv {
                inner: recv,
                guard: self.guard,
            },
        )
    }
}

impl<B: Buf> quic::RecvStream for LimitedBidi<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let polled = ready!(quic::RecvStream::poll_data(&mut self.inner, cx));
        Poll::Ready(checked(
            polled,
            |chunk| self.guard.feed(chunk),
            |code| {
                quic::RecvStream::stop_sending(&mut self.inner, code);
            },
        ))
    }

    fn stop_sending(&mut self, error_code: u64) {
        quic::RecvStream::stop_sending(&mut self.inner, error_code);
    }

    fn recv_id(&self) -> StreamId {
        quic::RecvStream::recv_id(&self.inner)
    }
}

impl<B: Buf> quic::SendStream<B> for LimitedBidi<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        quic::SendStream::poll_ready(&mut self.inner, cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        quic::SendStream::send_data(&mut self.inner, data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        quic::SendStream::poll_finish(&mut self.inner, cx)
    }

    fn reset(&mut self, reset_code: u64) {
        quic::SendStream::reset(&mut self.inner, reset_code);
    }

    fn send_id(&self) -> StreamId {
        quic::SendStream::send_id(&self.inner)
    }
}

pub(crate) struct LimitedRecv {
    inner: h3_quinn::RecvStream,
    guard: FrameGuard,
}

impl quic::RecvStream for LimitedRecv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let polled = ready!(quic::RecvStream::poll_data(&mut self.inner, cx));
        Poll::Ready(checked(
            polled,
            |chunk| self.guard.feed(chunk),
            |code| {
                quic::RecvStream::stop_sending(&mut self.inner, code);
            },
        ))
    }

    fn stop_sending(&mut self, error_code: u64) {
        quic::RecvStream::stop_sending(&mut self.inner, error_code);
    }

    fn recv_id(&self) -> StreamId {
        quic::RecvStream::recv_id(&self.inner)
    }
}

pub(crate) struct LimitedUni {
    inner: h3_quinn::RecvStream,
    guard: UniGuard,
}

impl quic::RecvStream for LimitedUni {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let polled = ready!(quic::RecvStream::poll_data(&mut self.inner, cx));
        Poll::Ready(checked(
            polled,
            |chunk| self.guard.feed(chunk),
            |code| {
                quic::RecvStream::stop_sending(&mut self.inner, code);
            },
        ))
    }

    fn stop_sending(&mut self, error_code: u64) {
        quic::RecvStream::stop_sending(&mut self.inner, error_code);
    }

    fn recv_id(&self) -> StreamId {
        quic::RecvStream::recv_id(&self.inner)
    }
}

/// h3 never reads QPACK or unknown streams, so quinn's stream window bounds those.
#[derive(Debug)]
enum UniGuard {
    Type(Varint, u64),
    Control(FrameGuard),
    Other,
}

impl UniGuard {
    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), ()> {
        while let Self::Type(kind, limit) = self {
            let Some((&byte, rest)) = bytes.split_first() else {
                return Ok(());
            };
            bytes = rest;
            if let Some(kind) = kind.push(byte) {
                *self = if kind == CONTROL_STREAM {
                    Self::Control(FrameGuard::new(*limit))
                } else {
                    Self::Other
                };
            }
        }
        match self {
            Self::Control(guard) => guard.feed(bytes),
            Self::Type(..) | Self::Other => Ok(()),
        }
    }
}

fn checked(
    polled: Result<Option<Bytes>, StreamErrorIncoming>,
    feed: impl FnOnce(&[u8]) -> Result<(), ()>,
    stop: impl FnOnce(u64),
) -> Result<Option<Bytes>, StreamErrorIncoming> {
    if let Ok(Some(chunk)) = &polled
        && feed(chunk).is_err()
    {
        stop(H3_EXCESSIVE_LOAD);
        return Err(StreamErrorIncoming::Unknown(
            "an HTTP/3 frame other than DATA is over the head limit".into(),
        ));
    }
    polled
}

/// One QUIC variable-length integer, read a byte at a time.
#[derive(Debug, Clone, Copy, Default)]
struct Varint {
    len: u8,
    got: u8,
    value: u64,
}

impl Varint {
    fn push(&mut self, byte: u8) -> Option<u64> {
        if self.got == 0 {
            self.len = 1 << (byte >> 6);
            self.value = u64::from(byte & 0x3f);
        } else {
            self.value = (self.value << 8) | u64::from(byte);
        }
        self.got += 1;
        (self.got == self.len).then_some(self.value)
    }
}

#[derive(Debug, Clone, Copy)]
enum Frame {
    Type(Varint),
    Length { kind: u64, length: Varint },
    Payload(u64),
}

#[derive(Debug)]
struct FrameGuard {
    limit: u64,
    at: Frame,
}

impl FrameGuard {
    const fn new(limit: u64) -> Self {
        Self {
            limit,
            at: Frame::Type(Varint {
                len: 0,
                got: 0,
                value: 0,
            }),
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), ()> {
        while let Some(&byte) = bytes.first() {
            match &mut self.at {
                Frame::Payload(left) => {
                    let take = bytes
                        .len()
                        .min(usize::try_from(*left).unwrap_or(usize::MAX));
                    bytes = &bytes[take..];
                    *left -= take as u64;
                    if *left == 0 {
                        self.at = Frame::Type(Varint::default());
                    }
                    continue;
                }
                Frame::Type(kind) => {
                    if let Some(kind) = kind.push(byte) {
                        self.at = Frame::Length {
                            kind,
                            length: Varint::default(),
                        };
                    }
                }
                Frame::Length { kind, length } => {
                    if let Some(length) = length.push(byte) {
                        if *kind != DATA_FRAME && length > self.limit {
                            return Err(());
                        }
                        self.at = if length == 0 {
                            Frame::Type(Varint::default())
                        } else {
                            Frame::Payload(length)
                        };
                    }
                }
            }
            bytes = &bytes[1..];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, length: &[u8]) -> Vec<u8> {
        let mut bytes = vec![kind];
        bytes.extend_from_slice(length);
        bytes
    }

    #[test]
    fn large_data_frames_pass_and_a_large_head_is_refused_from_its_length_alone() {
        let mut guard = FrameGuard::new(16 * 1024);
        let mut stream = frame(0x01, &[0x40, 0x20]);
        stream.extend(vec![0u8; 32]);
        // DATA declaring 1 GiB in a 4-byte varint.
        stream.extend(frame(0x00, &[0x80, 0x40, 0x00, 0x00]));
        stream.extend(vec![0u8; 4096]);
        for chunk in stream.chunks(7) {
            guard.feed(chunk).expect("within the limits");
        }

        let mut guard = FrameGuard::new(16 * 1024);
        // HEADERS declaring 1 GiB, split across chunks inside its length.
        assert!(guard.feed(&[0x01, 0x80]).is_ok());
        assert!(guard.feed(&[0x40, 0x00, 0x00]).is_err());
    }

    #[test]
    fn frames_are_followed_across_payload_boundaries() {
        let mut guard = FrameGuard::new(100);
        let mut stream = frame(0x01, &[10]);
        stream.extend([9u8; 10]);
        stream.extend(frame(0x00, &[3]));
        stream.extend([0x01u8; 3]);
        stream.extend(frame(0x01, &[0x40, 101]));
        assert!(guard.feed(&stream[..13]).is_ok());
        assert!(guard.feed(&stream[13..]).is_err());
    }

    #[test]
    fn a_large_frame_on_the_control_stream_is_refused_and_other_streams_are_left_alone() {
        let mut control = UniGuard::Type(Varint::default(), 100);
        assert!(control.feed(&[0x00, 0x04, 0x00]).is_ok());
        assert!(control.feed(&[0x21, 0x80, 0x40, 0x00, 0x00]).is_err());

        let mut encoder = UniGuard::Type(Varint::default(), 100);
        assert!(encoder.feed(&[0x02, 0x21, 0x80, 0x40, 0x00, 0x00]).is_ok());

        let mut split = UniGuard::Type(Varint::default(), 100);
        assert!(split.feed(&[0x40]).is_ok());
        assert!(split.feed(&[0x00, 0x21, 0x40, 101]).is_err());
    }
}
