use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::{Buf, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::TlsConn;

const CMD_PADDING_CONTINUE: u8 = 0;
const CMD_PADDING_END: u8 = 1;
const CMD_PADDING_DIRECT: u8 = 2;

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];

/// `xtls-rprx-vision` stream wrapper over an outer `TlsConn<S>` carrying a VLESS TCP stream.
///
/// Handles:
/// 1. VLESS 2+N byte response header stripping (`[0x00, addons_len, addons...]`),
/// 2. Vision inner-TLS handshake detection (`ClientHello` / `ServerHello` TLS 1.3 cipher filter),
/// 3. Vision `[optional 16B UUID][cmd][content_len: u16][pad_len: u16][content][zero_pad]` framing,
/// 4. Seamless transition to `commandPaddingDirect` (`cmd = 2`) zero-copy raw splice!
pub struct VisionStream<S> {
    tls: TlsConn<S>,
    user_uuid: [u8; 16],

    // VLESS response header state
    vless_resp_parsed: bool,
    vless_resp_buf: Vec<u8>,

    // Read / unpadding state
    read_queue: BytesMut,
    direct_read: bool,
    within_padding: bool,
    first_vision_read: bool,
    rem_content: usize,
    rem_padding: usize,
    current_cmd: u8,
    hdr_buf: [u8; 5],
    hdr_len: usize,

    // Inner TLS filter state
    packets_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    rem_server_hello: i32,
    inner_cipher: u16,
    enable_xtls: bool,

    // Write / padding state
    is_padding: bool,
    write_uuid: bool,
    direct_write: bool,
    pending_encrypted_write: BytesMut,
    pending_direct_write: BytesMut,
    switch_write_after_encrypted_flush: bool,
}

impl<S> VisionStream<S> {
    pub fn new(tls: TlsConn<S>, user_uuid: [u8; 16]) -> Self {
        Self {
            tls,
            user_uuid,
            vless_resp_parsed: false,
            vless_resp_buf: Vec::with_capacity(8),
            read_queue: BytesMut::with_capacity(16384),
            direct_read: false,
            within_padding: true,
            first_vision_read: true,
            rem_content: 0,
            rem_padding: 0,
            current_cmd: CMD_PADDING_CONTINUE,
            hdr_buf: [0u8; 5],
            hdr_len: 0,
            packets_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            rem_server_hello: -1,
            inner_cipher: 0,
            enable_xtls: false,
            is_padding: true,
            write_uuid: true,
            direct_write: false,
            pending_encrypted_write: BytesMut::new(),
            pending_direct_write: BytesMut::new(),
            switch_write_after_encrypted_flush: false,
        }
    }

    fn filter_tls_chunk(&mut self, chunk: &[u8]) {
        if self.packets_to_filter <= 0 || chunk.is_empty() {
            return;
        }
        self.packets_to_filter -= 1;
        if chunk.len() > 6 {
            if chunk[0] == 22 && chunk[1] == 3 && chunk[2] == 3 {
                self.is_tls = true;
                if chunk[5] == 2 {
                    self.is_tls12_or_above = true;
                    self.rem_server_hello = (((chunk[3] as i32) << 8) | (chunk[4] as i32)) + 5;
                    if chunk.len() >= 79 && self.rem_server_hello >= 79 {
                        let sid_len = chunk[43] as usize;
                        if chunk.len() >= 43 + sid_len + 3 {
                            self.inner_cipher = u16::from_be_bytes([
                                chunk[43 + sid_len + 1],
                                chunk[43 + sid_len + 2],
                            ]);
                        }
                    }
                }
            } else if chunk[..2] == TLS_CLIENT_HANDSHAKE_START && chunk[5] == 1 {
                self.is_tls = true;
            }
        }

        if self.rem_server_hello > 0 {
            let end = (self.rem_server_hello as usize).min(chunk.len());
            self.rem_server_hello -= end as i32;
            if chunk[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
            {
                if matches!(self.inner_cipher, 0x1301..=0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.rem_server_hello == 0 {
                self.packets_to_filter = 0;
            }
        }
    }

    fn build_padded_block(&mut self, content: &[u8], cmd: u8) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let content_len = content.len();
        let pad_len: usize = if content_len < 900 && self.is_tls {
            rng.gen_range(0..500) + 900 - content_len
        } else {
            rng.gen_range(0..256)
        };

        let mut out = Vec::with_capacity(16 + 5 + content_len + pad_len);
        if self.write_uuid {
            out.extend_from_slice(&self.user_uuid);
            self.write_uuid = false;
        }
        out.push(cmd);
        out.extend_from_slice(&(content_len as u16).to_be_bytes());
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + pad_len, 0);
        out
    }

    fn process_incoming(&mut self, mut data: &[u8]) -> io::Result<()> {
        if !self.vless_resp_parsed {
            while !data.is_empty() && !self.vless_resp_parsed {
                self.vless_resp_buf.push(data[0]);
                data = &data[1..];
                if self.vless_resp_buf.len() >= 2 {
                    let addons_len = self.vless_resp_buf[1] as usize;
                    if self.vless_resp_buf.len() >= 2 + addons_len {
                        self.vless_resp_parsed = true;
                    }
                }
            }
            if !self.vless_resp_parsed || data.is_empty() {
                return Ok(());
            }
        }

        if !self.within_padding {
            self.filter_tls_chunk(data);
            self.read_queue.extend_from_slice(data);
            return Ok(());
        }

        if self.first_vision_read {
            self.first_vision_read = false;
            if data.len() >= 21 && data[..16] == self.user_uuid {
                data = &data[16..];
                self.rem_content = 0;
                self.rem_padding = 0;
                self.current_cmd = CMD_PADDING_CONTINUE;
            } else {
                // Server did not wrap with Vision UUID (e.g. non-padded payload)
                self.within_padding = false;
                self.filter_tls_chunk(data);
                self.read_queue.extend_from_slice(data);
                return Ok(());
            }
        }

        let mut idx = 0usize;
        while idx < data.len() {
            if self.rem_content == 0 && self.rem_padding == 0 {
                if self.current_cmd == CMD_PADDING_END {
                    self.within_padding = false;
                    let rest = &data[idx..];
                    self.filter_tls_chunk(rest);
                    self.read_queue.extend_from_slice(rest);
                    return Ok(());
                } else if self.current_cmd == CMD_PADDING_DIRECT {
                    self.within_padding = false;
                    self.direct_read = true;
                    let rest = &data[idx..];
                    self.filter_tls_chunk(rest);
                    self.read_queue.extend_from_slice(rest);
                    let mut drained = Vec::new();
                    self.tls.switch_read_to_direct(&mut drained);
                    if !drained.is_empty() {
                        self.read_queue.extend_from_slice(&drained);
                    }
                    return Ok(());
                }

                let need = 5 - self.hdr_len;
                let take = need.min(data.len() - idx);
                self.hdr_buf[self.hdr_len..self.hdr_len + take]
                    .copy_from_slice(&data[idx..idx + take]);
                self.hdr_len += take;
                idx += take;
                if self.hdr_len < 5 {
                    break;
                }
                self.hdr_len = 0;
                self.current_cmd = self.hdr_buf[0];
                self.rem_content = u16::from_be_bytes([self.hdr_buf[1], self.hdr_buf[2]]) as usize;
                self.rem_padding = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                if self.current_cmd > CMD_PADDING_DIRECT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("vision unknown command {}", self.current_cmd),
                    ));
                }
            } else if self.rem_content > 0 {
                let take = self.rem_content.min(data.len() - idx);
                let slice = &data[idx..idx + take];
                self.filter_tls_chunk(slice);
                self.read_queue.extend_from_slice(slice);
                self.rem_content -= take;
                idx += take;
            } else if self.rem_padding > 0 {
                let take = self.rem_padding.min(data.len() - idx);
                self.rem_padding -= take;
                idx += take;
            }
        }

        if self.rem_content == 0 && self.rem_padding == 0 {
            if self.current_cmd == CMD_PADDING_END {
                self.within_padding = false;
            } else if self.current_cmd == CMD_PADDING_DIRECT {
                self.within_padding = false;
                self.direct_read = true;
                let mut drained = Vec::new();
                self.tls.switch_read_to_direct(&mut drained);
                if !drained.is_empty() {
                    self.read_queue.extend_from_slice(&drained);
                }
            }
        }

        Ok(())
    }
}

/// Splits a handshake-phase write buffer into `<= 8171`-byte chunks, ensuring that any coalesced
/// TLS 1.3 `ApplicationData` (`0x17 0x03 0x03`) record starts at the beginning of its own chunk!
fn split_vision_chunks(mut data: &[u8]) -> Vec<&[u8]> {
    const LIMIT: usize = 8192 - 21;
    let mut out = Vec::new();

    // If buffer starts with ChangeCipherSpec (`0x14 0x03 0x03 0x00 0x01 0x01`, 6 bytes) followed by
    // TLS 1.3 Encrypted Handshake/ApplicationData (`0x17 0x03 0x03`), split CCS into its own chunk!
    if data.len() > 9 && data[..6] == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01] && data[6..9] == TLS_APPLICATION_DATA_START {
        out.push(&data[..6]);
        data = &data[6..];
    }

    while data.len() > LIMIT {
        out.push(&data[..4096]);
        data = &data[4096..];
    }
    if !data.is_empty() {
        out.push(data);
    }
    out
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_queue.is_empty() {
                let n = buf.remaining().min(this.read_queue.len());
                buf.put_slice(&this.read_queue.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.direct_read && this.vless_resp_parsed {
                return Pin::new(&mut this.tls).poll_read(cx, buf);
            }

            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.tls).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.process_incoming(filled)?;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VisionStream<S> {
    fn flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while !self.pending_encrypted_write.is_empty() {
            match Pin::new(&mut self.tls).poll_write(cx, &self.pending_encrypted_write) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision outer TLS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pending_encrypted_write.advance(n),
            }
        }
        if self.switch_write_after_encrypted_flush {
            match Pin::new(&mut self.tls).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            self.tls.switch_write_to_direct();
            self.switch_write_after_encrypted_flush = false;
            self.direct_write = true;
        }
        while !self.pending_direct_write.is_empty() {
            match Pin::new(&mut self.tls).poll_write(cx, &self.pending_direct_write) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision direct write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pending_direct_write.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !this.is_padding {
            return Pin::new(&mut this.tls).poll_write(cx, buf);
        }

        this.filter_tls_chunk(buf);
        let chunks = split_vision_chunks(buf);
        let can_direct_splice = this.tls.supports_direct_splice();

        for (i, chunk) in chunks.iter().enumerate() {
            if this.is_tls && chunk.len() > 6 && chunk[..3] == TLS_APPLICATION_DATA_START {
                let cmd = if this.enable_xtls && can_direct_splice {
                    this.switch_write_after_encrypted_flush = true;
                    CMD_PADDING_DIRECT
                } else {
                    CMD_PADDING_END
                };
                this.is_padding = false;
                let framed = this.build_padded_block(chunk, cmd);
                this.pending_encrypted_write.extend_from_slice(&framed);

                for &rem in &chunks[i + 1..] {
                    if this.switch_write_after_encrypted_flush {
                        this.pending_direct_write.extend_from_slice(rem);
                    } else {
                        this.pending_encrypted_write.extend_from_slice(rem);
                    }
                }
                break;
            } else if !this.is_tls12_or_above && this.packets_to_filter <= 1 {
                this.is_padding = false;
                let framed = this.build_padded_block(chunk, CMD_PADDING_END);
                this.pending_encrypted_write.extend_from_slice(&framed);
                for &rem in &chunks[i + 1..] {
                    this.pending_encrypted_write.extend_from_slice(rem);
                }
                break;
            } else {
                let framed = this.build_padded_block(chunk, CMD_PADDING_CONTINUE);
                this.pending_encrypted_write.extend_from_slice(&framed);
            }
        }

        let _ = this.flush_pending(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.tls).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.tls).poll_shutdown(cx)
    }
}
