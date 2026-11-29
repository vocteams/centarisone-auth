//! A convenience blocking loopback redirect listener, for a caller that doesn't want to wire up
//! its own. Plain `std::net::TcpListener` — **no `tokio`**: the first consumer
//! (`vocteams/sce-launcher`) is an egui/eframe desktop app with no async runtime, and this
//! crate must not force one on it.
//!
//! Low-level callers (who already run their own loopback listener, or get the redirect result
//! some other way) should call [`crate::PkceClient::exchange_code`] directly instead.

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;

/// `code` and `state` parsed off the redirect's query string.
#[derive(Debug)]
pub struct Redirected {
    pub code: String,
    pub state: String,
}

#[derive(Debug, thiserror::Error)]
pub enum LoopbackError {
    #[error("failed to bind a loopback port: {0}")]
    Bind(std::io::Error),
    #[error("timed out waiting for the redirect")]
    Timeout,
    #[error("the redirect request could not be parsed")]
    Malformed,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Binds `127.0.0.1:0` (OS picks a free port) and returns the listener plus the redirect URI a
/// [`crate::PkceClient::begin_login`] call should use — the literal IP, per
/// `spec/pkce/redirect-uri.md`, never `localhost`.
pub fn bind_loopback(path: &str) -> Result<(TcpListener, String), LoopbackError> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .map_err(LoopbackError::Bind)?;
    let port = listener.local_addr().map_err(LoopbackError::Bind)?.port();
    Ok((listener, format!("http://127.0.0.1:{port}{path}")))
}

/// Blocks until exactly one redirect request arrives (or `timeout` elapses), answers it with a
/// minimal "you can close this tab" page, and returns the `code`/`state` it carried. Call this
/// after opening `attempt.authorize_url` in the user's browser.
pub fn wait_for_redirect(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<Redirected, LoopbackError> {
    accept_with_timeout(listener, timeout)
}

fn accept_with_timeout(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<Redirected, LoopbackError> {
    listener.set_nonblocking(true)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                stream.set_nonblocking(false)?;
                return handle_connection(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(LoopbackError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn handle_connection(stream: std::net::TcpStream) -> Result<Redirected, LoopbackError> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;

    // "GET /callback?code=...&state=... HTTP/1.1"
    let path_and_query = request_line
        .split_whitespace()
        .nth(1)
        .ok_or(LoopbackError::Malformed)?;
    let query = path_and_query.split_once('?').map(|(_, q)| q).unwrap_or("");

    let mut code = None;
    let mut state = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "code" => code = Some(percent_decode(v)),
                "state" => state = Some(percent_decode(v)),
                _ => {}
            }
        }
    }

    let mut writer = stream;
    let body = "<html><body>You can close this tab.</body></html>";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    writer.write_all(response.as_bytes())?;

    Ok(Redirected {
        code: code.ok_or(LoopbackError::Malformed)?,
        state: state.ok_or(LoopbackError::Malformed)?,
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpStream;

    #[test]
    fn round_trips_a_redirect() {
        let (listener, redirect_uri) = bind_loopback("/callback").expect("bind");
        assert!(redirect_uri.starts_with("http://127.0.0.1:"));
        assert!(redirect_uri.ends_with("/callback"));

        let addr = listener.local_addr().unwrap();
        let handle =
            std::thread::spawn(move || wait_for_redirect(&listener, Duration::from_secs(5)));

        // Simulate the browser hitting the redirect URI after the user logs in.
        std::thread::sleep(Duration::from_millis(50));
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .write_all(
                b"GET /callback?code=abc123&state=xyz789 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .unwrap();
        let mut buf = String::new();
        client.read_to_string(&mut buf).ok();

        let redirected = handle.join().unwrap().expect("should parse the redirect");
        assert_eq!(redirected.code, "abc123");
        assert_eq!(redirected.state, "xyz789");
    }

    #[test]
    fn times_out_when_nothing_arrives() {
        let (listener, _uri) = bind_loopback("/callback").expect("bind");
        let err = wait_for_redirect(&listener, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, LoopbackError::Timeout));
    }
}
