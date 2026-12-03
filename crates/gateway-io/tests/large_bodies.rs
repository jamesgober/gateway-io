//! Upload paths take a bigger body than `gateway.max_body`; everything else
//! keeps that limit, whether the body comes with a length or in chunks.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use gateway_io::{Door, LargeBody, Settings, WebServices};
use wasp_core::stub::Hello;
use wasp_core::suite::kernel::UrgentLine;
use wasp_core::{Core, HeadRules};

const MIB: u64 = 1 << 20;

fn open() -> (Door, SocketAddr) {
    let core = Arc::new(
        Core::builder()
            // The stub service reads bodies itself: its customs take any.
            .customs(HeadRules {
                max_body: 64 << 20,
                ..HeadRules::default()
            })
            .service("hello", Hello::new)
            .profile("site", "hello", |_| {})
            .load()
            .expect("core"),
    );
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 1,
        passports: 8,
        // `max_body` stays at its 1 MiB default.
        large_bodies: vec![LargeBody {
            path: "/upload".into(),
            max: 3 * MIB,
        }],
        ..Settings::default()
    };
    let door =
        Door::open(core, &settings, UrgentLine::detached(), WebServices::new()).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr)
}

/// The status of a POST of `size` bytes to `path`, sent with a length or
/// in chunks.
fn post(addr: SocketAddr, path: &str, size: u64, chunked: bool) -> u16 {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let framing = if chunked {
        "transfer-encoding: chunked".to_owned()
    } else {
        format!("content-length: {size}")
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n{framing}\r\n\r\n"
    );
    let mut out = head.into_bytes();
    let body = vec![b'x'; usize::try_from(size).expect("size")];
    if chunked {
        for part in body.chunks(64 * 1024) {
            out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            out.extend_from_slice(part);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
    } else {
        out.extend_from_slice(&body);
    }
    // A refusal may close the connection before the whole body is sent.
    let _ = s.write_all(&out);
    let mut reply = Vec::new();
    let _ = s.read_to_end(&mut reply);
    let line = String::from_utf8_lossy(&reply);
    line.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[test]
fn an_upload_path_takes_more_and_nothing_else_does() {
    let (_door, addr) = open();
    for chunked in [false, true] {
        assert_eq!(
            post(addr, "/upload", 2 * MIB, chunked),
            200,
            "upload, chunked {chunked}"
        );
        assert_eq!(
            post(addr, "/site/upload", 2 * MIB, chunked),
            200,
            "under a prefix, chunked {chunked}"
        );
        assert_eq!(
            post(addr, "/other", 2 * MIB, chunked),
            413,
            "elsewhere, chunked {chunked}"
        );
        assert_eq!(
            post(addr, "/other", MIB / 2, chunked),
            200,
            "a small body, chunked {chunked}"
        );
        assert_eq!(
            post(addr, "/upload", 4 * MIB, chunked),
            413,
            "over its own, chunked {chunked}"
        );
    }
}
