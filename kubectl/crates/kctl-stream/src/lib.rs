//! Tier-1 zero-alloc stream framing kernel for `kctl`.
//!
//! Pure safe, zero-external-dependency codecs powering `exec`, `attach`,
//! `port-forward`, `cp`, and `debug`:
//! * Kubernetes channel protocol ids, resize frames, and error `Status` decode,
//! * RFC 6455 WebSocket SHA-1/base64 handshake helpers and frame codec,
//! * SPDY/3.1 data/control frame codec and stored-block `SYN_STREAM` encoder,
//! * POSIX ustar header/padding framing and CVE-safe streaming tar reader.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod channel;
pub mod error;
pub mod spdy;
pub mod tar;
pub mod ws;

pub use channel::{
    CHANNEL_SUBPROTOCOLS, ChannelId, PORT_FORWARD_SUBPROTOCOLS, ResizeEvent, SUBPROTOCOL_SPDY_3_1,
    SUBPROTOCOL_V1, SUBPROTOCOL_V2, SUBPROTOCOL_V3, SUBPROTOCOL_V4, SUBPROTOCOL_V5,
    decode_error_channel_exit_code, decode_error_channel_status, decode_resize_frame,
    encode_resize_frame,
};
pub use error::{StreamError, StreamErrorKind};
pub use spdy::{
    DEFAULT_MAX_SPDY_FRAME_SIZE, MAX_SPDY_PAYLOAD_LEN, SpdyControlType, SpdyDecoder, SpdyFrameRef,
    SpdyHeaderEncoder, encode_spdy_data_frame, encode_spdy_ping, encode_spdy_rst_stream,
    encode_spdy_syn_stream_stored, encode_spdy_window_update, try_encode_spdy_data_frame,
    try_encode_spdy_window_update,
};
pub use tar::{
    DEFAULT_MAX_TAR_ENTRY_SIZE, TAR_BLOCK_SIZE, TarEntryKind, TarEntryRef, TarReader,
    encode_tar_end_of_archive, encode_tar_header, encode_tar_padding, sanitize_tar_path,
    tar_padding_len,
};
pub use ws::{
    DEFAULT_MAX_WS_FRAME_SIZE, WsDecoder, WsFrameRef, WsOpcode, compute_ws_accept,
    encode_ws_client_frame, encode_ws_key, generate_ws_key, verify_ws_accept,
};
