//! A minimal D-Bus client, written by hand (no crate): what the firewall
//! plugin asks of firewalld over the system bus. It authenticates with
//! EXTERNAL, says Hello, and makes method calls whose arguments are
//! strings, reading back a string or boolean, or the error's name and
//! message. Signals and other messages arriving meanwhile are skipped.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SYSTEM_BUS: &str = "/var/run/dbus/system_bus_socket";
const TIMEOUT: Duration = Duration::from_secs(30);
/// Messages larger than this are refused (the specification's limit is
/// 128 MiB; nothing firewalld answers comes near this).
const MAX_MESSAGE: usize = 1 << 20;

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SIGNATURE: u8 = 8;

/// A value a reply's first argument holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Bool(bool),
    /// No argument, or one of a type this client does not read.
    Other,
}

/// A call that failed: the bus's error, or the connection's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// An error reply: its name and its message (the first argument when
    /// it is a string).
    Reply {
        name: String,
        message: String,
    },
    Io(String),
}

impl std::fmt::Display for CallError {
    /// As godbus prints an error: the message, else the name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Reply { name, message } if message.is_empty() => f.write_str(name),
            CallError::Reply { message, .. } => f.write_str(message),
            CallError::Io(e) => f.write_str(e),
        }
    }
}

pub struct Conn {
    stream: UnixStream,
    serial: u32,
}

/// The system bus's socket: DBUS_SYSTEM_BUS_ADDRESS when it names a
/// `unix:path=`, else the well-known path.
fn system_bus_path() -> String {
    if let Ok(addr) = std::env::var("DBUS_SYSTEM_BUS_ADDRESS") {
        for part in addr.split(';') {
            if let Some(rest) = part.strip_prefix("unix:") {
                for kv in rest.split(',') {
                    if let Some(p) = kv.strip_prefix("path=") {
                        return p.to_string();
                    }
                }
            }
        }
    }
    SYSTEM_BUS.to_string()
}

impl Conn {
    pub fn system() -> Result<Conn, String> {
        Conn::open(&system_bus_path())
    }

    pub fn open(path: &str) -> Result<Conn, String> {
        let stream = UnixStream::connect(path).map_err(|e| format!("dial unix {path}: {e}"))?;
        stream
            .set_read_timeout(Some(TIMEOUT))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(TIMEOUT))
            .map_err(|e| e.to_string())?;
        let mut c = Conn { stream, serial: 0 };
        c.auth()?;
        c.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            &[],
        )
        .map_err(|e| e.to_string())?;
        Ok(c)
    }

    fn auth(&mut self) -> Result<(), String> {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() }.to_string();
        let hex: String = uid.bytes().map(|b| format!("{b:02x}")).collect();
        self.stream
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())
            .map_err(|e| e.to_string())?;
        let line = self.read_line()?;
        if !line.starts_with("OK ") {
            return Err(format!("dbus: authentication failed: {line}"));
        }
        self.stream
            .write_all(b"BEGIN\r\n")
            .map_err(|e| e.to_string())
    }

    fn read_line(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match self.stream.read(&mut b) {
                Ok(0) => return Err("dbus: connection closed during authentication".into()),
                Ok(_) => {}
                Err(e) => return Err(e.to_string()),
            }
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
            if line.len() > 4096 {
                return Err("dbus: authentication line too long".into());
            }
        }
        Ok(String::from_utf8_lossy(&line).trim_end().to_string())
    }

    /// Calls member with string arguments and returns the reply's first
    /// argument.
    pub fn call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        args: &[&str],
    ) -> Result<Value, CallError> {
        self.serial = self.serial.wrapping_add(1).max(1);
        let serial = self.serial;
        let msg = method_call(serial, dest, path, iface, member, args);
        self.stream
            .write_all(&msg)
            .map_err(|e| CallError::Io(e.to_string()))?;
        loop {
            let m = self.read_message().map_err(CallError::Io)?;
            if m.reply_serial != Some(serial) {
                continue;
            }
            match m.ty {
                METHOD_RETURN => return Ok(first_value(&m)),
                ERROR => {
                    let message = match first_value(&m) {
                        Value::Str(s) => s,
                        _ => String::new(),
                    };
                    return Err(CallError::Reply {
                        name: m.error_name.unwrap_or_default(),
                        message,
                    });
                }
                _ => continue,
            }
        }
    }

    fn read_message(&mut self) -> Result<Message, String> {
        let mut head = [0u8; 16];
        self.stream
            .read_exact(&mut head)
            .map_err(|e| format!("dbus: {e}"))?;
        let le = match head[0] {
            b'l' => true,
            b'B' => false,
            _ => return Err("dbus: bad message".into()),
        };
        let body_len = u32_at(&head, 4, le) as usize;
        let fields_len = u32_at(&head, 12, le) as usize;
        let header_len = align(16 + fields_len, 8);
        if header_len + body_len > MAX_MESSAGE {
            return Err("dbus: message too large".into());
        }
        let mut rest = vec![0u8; header_len - 16 + body_len];
        self.stream
            .read_exact(&mut rest)
            .map_err(|e| format!("dbus: {e}"))?;
        let mut all = head.to_vec();
        all.extend(rest);
        parse(&all, le, header_len).ok_or_else(|| "dbus: bad message".into())
    }
}

#[derive(Debug, Default)]
struct Message {
    ty: u8,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    signature: String,
    body: Vec<u8>,
    le: bool,
}

fn align(n: usize, a: usize) -> usize {
    n.div_ceil(a) * a
}

fn u32_at(b: &[u8], at: usize, le: bool) -> u32 {
    let x = [b[at], b[at + 1], b[at + 2], b[at + 3]];
    if le {
        u32::from_le_bytes(x)
    } else {
        u32::from_be_bytes(x)
    }
}

fn pad(out: &mut Vec<u8>, a: usize) {
    while !out.len().is_multiple_of(a) {
        out.push(0);
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    pad(out, 4);
    out.extend((s.len() as u32).to_le_bytes());
    out.extend(s.as_bytes());
    out.push(0);
}

fn put_sig(out: &mut Vec<u8>, s: &str) {
    out.push(s.len() as u8);
    out.extend(s.as_bytes());
    out.push(0);
}

fn put_field(out: &mut Vec<u8>, code: u8, sig: &str, value: &str) {
    pad(out, 8);
    out.push(code);
    put_sig(out, sig);
    if sig == "g" {
        put_sig(out, value);
    } else {
        put_str(out, value);
    }
}

/// A method call, little-endian, with string arguments.
fn method_call(
    serial: u32,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    args: &[&str],
) -> Vec<u8> {
    let mut body = Vec::new();
    for a in args {
        put_str(&mut body, a);
    }
    let mut fields = Vec::new();
    put_field(&mut fields, FIELD_PATH, "o", path);
    put_field(&mut fields, FIELD_DESTINATION, "s", dest);
    put_field(&mut fields, FIELD_INTERFACE, "s", iface);
    put_field(&mut fields, FIELD_MEMBER, "s", member);
    if !args.is_empty() {
        put_field(&mut fields, FIELD_SIGNATURE, "g", &"s".repeat(args.len()));
    }
    let mut out = vec![b'l', METHOD_CALL, 0, 1];
    out.extend((body.len() as u32).to_le_bytes());
    out.extend(serial.to_le_bytes());
    out.extend((fields.len() as u32).to_le_bytes());
    out.extend(fields);
    pad(&mut out, 8);
    out.extend(body);
    out
}

/// Reads a message's type, the header fields this client needs, and its
/// body; None when it is malformed.
fn parse(b: &[u8], le: bool, header_len: usize) -> Option<Message> {
    let mut m = Message {
        ty: b[1],
        le,
        ..Default::default()
    };
    let fields_end = 16 + u32_at(b, 12, le) as usize;
    let mut at = 16;
    while at < fields_end {
        at = align(at, 8);
        if at >= fields_end {
            break;
        }
        let code = *b.get(at)?;
        let sig_len = *b.get(at + 1)? as usize;
        let sig = std::str::from_utf8(b.get(at + 2..at + 2 + sig_len)?).ok()?;
        at += 2 + sig_len + 1;
        match sig {
            "s" | "o" => {
                at = align(at, 4);
                let n = u32_at(b.get(at..at + 4)?, 0, le) as usize;
                let s = std::str::from_utf8(b.get(at + 4..at + 4 + n)?).ok()?;
                at += 4 + n + 1;
                if code == FIELD_ERROR_NAME {
                    m.error_name = Some(s.to_string());
                }
            }
            "g" => {
                let n = *b.get(at)? as usize;
                let s = std::str::from_utf8(b.get(at + 1..at + 1 + n)?).ok()?;
                at += 1 + n + 1;
                if code == FIELD_SIGNATURE {
                    m.signature = s.to_string();
                }
            }
            "u" => {
                at = align(at, 4);
                let v = u32_at(b.get(at..at + 4)?, 0, le);
                at += 4;
                if code == FIELD_REPLY_SERIAL {
                    m.reply_serial = Some(v);
                }
            }
            _ => return None,
        }
    }
    m.body = b.get(header_len..)?.to_vec();
    Some(m)
}

fn first_value(m: &Message) -> Value {
    let b = &m.body;
    match m.signature.chars().next() {
        Some('s') if b.len() >= 4 => {
            let n = u32_at(b, 0, m.le) as usize;
            match b.get(4..4 + n).and_then(|s| std::str::from_utf8(s).ok()) {
                Some(s) => Value::Str(s.to_string()),
                None => Value::Other,
            }
        }
        Some('b') if b.len() >= 4 => Value::Bool(u32_at(b, 0, m.le) != 0),
        _ => Value::Other,
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! A stand-in bus for tests: it authenticates, answers Hello, and
    //! hands every other call to a closure.

    use super::*;
    use std::os::unix::net::UnixListener;

    /// What the closure answers a call with.
    pub enum Answer {
        Str(String),
        Error(String, String),
    }

    /// A call the fake received: member and string arguments.
    pub type Call = (String, Vec<String>);

    /// Serves one connection on a socket in dir; calls go to answer and
    /// are returned once the client hangs up.
    pub fn serve(
        path: std::path::PathBuf,
        answer: impl Fn(&Call) -> Answer + Send + 'static,
    ) -> std::thread::JoinHandle<Vec<Call>> {
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut calls = Vec::new();
            // Authentication: the NUL, then lines until BEGIN.
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            loop {
                s.read_exact(&mut b).unwrap();
                if b[0] == 0 && line.is_empty() {
                    continue;
                }
                if b[0] == b'\n' {
                    let l = String::from_utf8_lossy(&line).to_string();
                    line.clear();
                    if l.starts_with("AUTH EXTERNAL ") {
                        s.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                            .unwrap();
                    } else if l.starts_with("BEGIN") {
                        break;
                    }
                    continue;
                }
                line.push(b[0]);
            }
            let mut serial = 1000;
            loop {
                let mut head = [0u8; 16];
                if s.read_exact(&mut head).is_err() {
                    return calls;
                }
                let body_len = u32_at(&head, 4, true) as usize;
                let header_len = align(16 + u32_at(&head, 12, true) as usize, 8);
                let mut rest = vec![0u8; header_len - 16 + body_len];
                s.read_exact(&mut rest).unwrap();
                let mut all = head.to_vec();
                all.extend(rest);
                let call_serial = u32_at(&all, 8, true);
                let (member, args) = read_call(&all, header_len);
                serial += 1;
                // A signal first, which the client must skip.
                s.write_all(&reply(serial, None, 3, Some("ignored")))
                    .unwrap();
                serial += 1;
                let out = if member == "Hello" {
                    reply(serial, Some(call_serial), METHOD_RETURN, Some(":1.42"))
                } else {
                    let c = (member, args);
                    let a = answer(&c);
                    calls.push(c);
                    match a {
                        Answer::Str(v) => reply(serial, Some(call_serial), METHOD_RETURN, Some(&v)),
                        Answer::Error(name, msg) => error(serial, call_serial, &name, &msg),
                    }
                };
                s.write_all(&out).unwrap();
            }
        })
    }

    fn read_call(b: &[u8], header_len: usize) -> (String, Vec<String>) {
        // Walk the fields again for the member and signature.
        let fields_end = 16 + u32_at(b, 12, true) as usize;
        let mut at = 16;
        let (mut member, mut sig) = (String::new(), String::new());
        while at < fields_end {
            at = align(at, 8);
            let code = b[at];
            let sl = b[at + 1] as usize;
            let t = std::str::from_utf8(&b[at + 2..at + 2 + sl])
                .unwrap()
                .to_string();
            at += 3 + sl;
            if t == "g" {
                let n = b[at] as usize;
                sig = std::str::from_utf8(&b[at + 1..at + 1 + n]).unwrap().into();
                at += n + 2;
            } else {
                at = align(at, 4);
                let n = u32_at(b, at, true) as usize;
                let s = std::str::from_utf8(&b[at + 4..at + 4 + n]).unwrap();
                if code == FIELD_MEMBER {
                    member = s.into();
                }
                at += 5 + n;
            }
        }
        let body = &b[header_len..];
        let mut args = Vec::new();
        let mut at = 0;
        for _ in sig.chars() {
            at = align(at, 4);
            let n = u32_at(body, at, true) as usize;
            args.push(
                std::str::from_utf8(&body[at + 4..at + 4 + n])
                    .unwrap()
                    .into(),
            );
            at += 5 + n;
        }
        (member, args)
    }

    fn message(serial: u32, ty: u8, fields: Vec<u8>, body: Vec<u8>) -> Vec<u8> {
        let mut out = vec![b'l', ty, 1, 1];
        out.extend((body.len() as u32).to_le_bytes());
        out.extend(serial.to_le_bytes());
        out.extend((fields.len() as u32).to_le_bytes());
        out.extend(fields);
        pad(&mut out, 8);
        out.extend(body);
        out
    }

    fn reply_serial_field(fields: &mut Vec<u8>, to: u32) {
        pad(fields, 8);
        fields.push(FIELD_REPLY_SERIAL);
        put_sig(fields, "u");
        pad(fields, 4);
        fields.extend(to.to_le_bytes());
    }

    fn reply(serial: u32, to: Option<u32>, ty: u8, value: Option<&str>) -> Vec<u8> {
        let mut fields = Vec::new();
        if let Some(to) = to {
            reply_serial_field(&mut fields, to);
        } else {
            put_field(&mut fields, FIELD_PATH, "o", "/org/freedesktop/DBus");
            put_field(&mut fields, FIELD_INTERFACE, "s", "org.freedesktop.DBus");
            put_field(&mut fields, FIELD_MEMBER, "s", "NameAcquired");
        }
        let mut body = Vec::new();
        if let Some(v) = value {
            put_field(&mut fields, FIELD_SIGNATURE, "g", "s");
            put_str(&mut body, v);
        }
        message(serial, ty, fields, body)
    }

    fn error(serial: u32, to: u32, name: &str, msg: &str) -> Vec<u8> {
        let mut fields = Vec::new();
        put_field(&mut fields, FIELD_ERROR_NAME, "s", name);
        reply_serial_field(&mut fields, to);
        put_field(&mut fields, FIELD_SIGNATURE, "g", "s");
        let mut body = Vec::new();
        put_str(&mut body, msg);
        message(serial, ERROR, fields, body)
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Answer, serve};
    use super::*;

    #[test]
    fn calls_and_errors_over_a_bus() {
        let dir = std::env::temp_dir().join(format!("armada-dbus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("bus");
        let server = serve(sock.clone(), |(member, args)| match member.as_str() {
            "GetNameOwner" => Answer::Str(format!("owner of {}", args[0])),
            _ => Answer::Error(
                "org.fedoraproject.FirewallD1.Exception".into(),
                format!("ZONE_ALREADY_SET: {}", args.join(" ")),
            ),
        });
        let mut c = Conn::open(sock.to_str().unwrap()).unwrap();
        assert_eq!(
            c.call("d", "/p", "i", "GetNameOwner", &["org.x"]),
            Ok(Value::Str("owner of org.x".into()))
        );
        let e = c
            .call("d", "/p", "i", "addSource", &["trusted", "10.0.0.2/32"])
            .unwrap_err();
        assert_eq!(e.to_string(), "ZONE_ALREADY_SET: trusted 10.0.0.2/32");
        drop(c);
        let calls = server.join().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].1, vec!["trusted", "10.0.0.2/32"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
