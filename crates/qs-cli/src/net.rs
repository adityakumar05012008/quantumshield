//! Demo transport: one TCP connection carrying both QSH streams.
//!
//! ```text
//! frame = u8 stream (0 = control, 1 = bulk) ‖ u32 length ‖ bytes
//! ```
//!
//! This stands in for the Stage 4 transport (QUIC streams or WebRTC data channels). It adds no
//! security: everything on it is already QSH-protected, apart from the plaintext hellos. There is
//! no outer secure channel to bind, so the channel binding is a fixed per-demo constant.

use qs_proto::{
    Event, Initiator, InitiatorConfig, Pairing, PairingStatus, Responder, ResponderConfig, Session, Status, Stream,
};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

/// Channel binding for the demo transport: `SHA-384("qs1 demo tcp transport")`.
pub fn channel_binding() -> [u8; 48] {
    qs_crypto::hash::sha384(b"qs1 demo tcp transport")
}

const MAX_FRAME: usize = 8 << 20;

/// A framed connection.
pub struct Conn(TcpStream);

fn tag(s: Stream) -> u8 {
    match s {
        Stream::Control => 0,
        Stream::Bulk => 1,
    }
}

impl Conn {
    pub fn new(stream: TcpStream) -> Result<Self, String> {
        stream.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        Ok(Self(stream))
    }

    pub fn send(&mut self, s: Stream, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(bytes.len()).map_err(|_| "frame too large".to_owned())?;
        let mut frame = Vec::with_capacity(5 + bytes.len());
        frame.push(tag(s));
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(bytes);
        self.0.write_all(&frame).map_err(|e| format!("connection: {e}"))
    }

    pub fn recv(&mut self) -> Result<(Stream, Vec<u8>), String> {
        let mut head = [0u8; 5];
        self.0.read_exact(&mut head).map_err(|e| format!("connection: {e}"))?;
        let s = match head[0] {
            0 => Stream::Control,
            1 => Stream::Bulk,
            _ => return Err("connection: bad frame".into()),
        };
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len == 0 || len > MAX_FRAME {
            return Err("connection: bad frame length".into());
        }
        let mut body = vec![0u8; len];
        self.0.read_exact(&mut body).map_err(|e| format!("connection: {e}"))?;
        Ok((s, body))
    }

    fn flush_session(&mut self, session: &mut Session) -> Result<(), String> {
        for s in [Stream::Control, Stream::Bulk] {
            let out = session.take_output(s);
            self.send(s, &out)?;
        }
        Ok(())
    }
}

/// Runs the initiator side of QSH.
pub fn initiate(conn: &mut Conn, cfg: InitiatorConfig) -> Result<(Session, Vec<Event>), String> {
    let mut hs = Initiator::start(cfg).map_err(|e| e.to_string())?;
    conn.send(Stream::Control, &hs.take_output())?;
    loop {
        let (s, data) = conn.recv()?;
        if s != Stream::Control {
            return Err("handshake: unexpected bulk data".into());
        }
        let status = hs.feed(&data).map_err(|e| e.to_string())?;
        conn.send(Stream::Control, &hs.take_output())?;
        if status == Status::Complete {
            return hs.finish().map_err(|e| e.to_string());
        }
    }
}

/// Runs the responder side of QSH.
pub fn respond(conn: &mut Conn, cfg: ResponderConfig) -> Result<(Session, Vec<Event>), String> {
    let mut hs = Responder::new(cfg);
    loop {
        let (s, data) = conn.recv()?;
        if s != Stream::Control {
            return Err("handshake: unexpected bulk data".into());
        }
        let status = hs.feed(&data).map_err(|e| e.to_string())?;
        conn.send(Stream::Control, &hs.take_output())?;
        if status == Status::Complete {
            return hs.finish().map_err(|e| e.to_string());
        }
    }
}

/// Moves pairing traffic until the decision exchange is final and the session closed.
pub fn run_pairing(conn: &mut Conn, p: &mut Pairing) -> Result<PairingStatus, String> {
    let mut status = p.status();
    loop {
        for s in [Stream::Control, Stream::Bulk] {
            let out = p.take_output(s);
            conn.send(s, &out)?;
        }
        if p.is_closed() {
            return Ok(status);
        }
        let (s, data) = conn.recv()?;
        status = p.feed(s, &data).map_err(|e| e.to_string())?;
    }
}

/// Sends `msgs` as application control messages, closes, and waits for the peer's close.
pub fn send_and_close(conn: &mut Conn, session: &mut Session, msg_type: u16, msgs: &[&[u8]]) -> Result<(), String> {
    for m in msgs {
        session.send_control(msg_type, m).map_err(|e| e.to_string())?;
    }
    session.close(0).map_err(|e| e.to_string())?;
    conn.flush_session(session)?;
    while !session.is_closed() {
        let (s, data) = conn.recv()?;
        session.feed(s, &data).map_err(|e| e.to_string())?;
        conn.flush_session(session)?;
    }
    Ok(())
}

/// Receives until the peer closes, answering its close. Returns every event.
pub fn receive_until_closed(
    conn: &mut Conn,
    session: &mut Session,
    mut events: Vec<Event>,
) -> Result<Vec<Event>, String> {
    loop {
        if events.iter().any(|e| matches!(e, Event::PeerClosing { .. })) {
            session.close(0).map_err(|e| e.to_string())?;
        }
        conn.flush_session(session)?;
        if session.is_closed() {
            return Ok(events);
        }
        let (s, data) = conn.recv()?;
        events.extend(session.feed(s, &data).map_err(|e| e.to_string())?);
    }
}
