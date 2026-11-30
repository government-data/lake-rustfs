//! A stand-in of a lake's gate over plain HTTP on the loopback, shared by
//! the adapter's RustFS tests.
#![allow(dead_code, unreachable_pub)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use lake_rustfs_admin::{Certs, Rustfs};
use testkit::tls::TestCa;

/// A request as the stand-in saw it: its first line, its headers, its body.
#[derive(Debug, Clone)]
pub struct Seen {
    pub line: String,
    pub head: String,
    pub body: String,
}

/// A stand-in that answers each request with the next of `answers`.
pub fn gate(answers: Vec<(&'static str, &'static str)>) -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((mut conn, _)) = listener.accept() else {
                return;
            };
            let (mut raw, mut buf) = (Vec::new(), [0u8; 4096]);
            let end = loop {
                let n = conn.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |v| v.trim().parse().unwrap());
            while raw.len() < end + length {
                let n = conn.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
            }
            let line = head.lines().next().unwrap_or_default().to_string();
            let got = String::from_utf8_lossy(&raw[end..end + length]).into_owned();
            kept.lock().unwrap().push(Seen {
                line,
                head,
                body: got,
            });
            let reply = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(reply.as_bytes()).unwrap();
        }
    });
    (port, seen)
}

/// The adapter's lake at the stand-in on `port`, its node `lake-1`; the
/// replica is `127.0.0.1` on the same port.
pub fn lake(port: u16) -> Rustfs {
    let ca = TestCa::new();
    let certs = Certs::from_pem(&ca.pem, &ca.machine("lake", "lake-1").bundle());
    Rustfs::new(
        &format!("http://127.0.0.1:{port}"),
        "lake-1",
        Arc::new(certs),
    )
    .with_client(reqwest::Client::new(), "http", port)
}
