//! Outbound HTTPS: one request from the site to a server on the internet,
//! over tls-net's client (Mozilla's roots, verification always on) and
//! http-net. Pushes use it (G-156).
//!
//! The site looks the name up itself and connects only to a public address
//! ([`public`]): a name that resolves to a loopback, private, link-local or
//! other reserved address is refused. The connection goes to the address
//! that was checked, with the name used only for TLS (SNI and the
//! certificate), so a name that answers differently a moment later can't
//! move it. No redirect is followed, every step has a deadline, and the
//! answer's body is capped.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use http_net::{ClientConn, ClientEvent, Request};

/// What one request may take.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Connecting.
    pub connect: Duration,
    /// Everything: connecting, the handshake, the request and the answer.
    pub total: Duration,
    /// The biggest answer body read.
    pub max_body: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            connect: Duration::from_secs(10),
            total: Duration::from_secs(15),
            max_body: 64 * 1024,
        }
    }
}

/// A server's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Its status.
    pub status: u16,
    /// Its body, at most [`Limits::max_body`].
    pub body: Vec<u8>,
}

/// Why a request got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutError {
    /// The name didn't resolve.
    Name,
    /// The name has no public address.
    NotPublic,
    /// No connection, or it broke.
    Connect,
    /// TLS failed: a certificate that doesn't verify, or no common ground.
    Tls,
    /// The answer wasn't HTTP/1.1 as it should be, or the request couldn't
    /// be written as one.
    Http,
    /// The answer's body is over [`Limits::max_body`].
    TooBig,
    /// Out of time.
    Timeout,
}

/// Whether `ip` is an address on the public internet: not unspecified,
/// loopback, private, link-local, shared (CGNAT), multicast, broadcast,
/// documentation, benchmarking, reserved, or an IPv6 form that leads to
/// one of those (IPv4-mapped, 6to4, NAT64, Teredo, ULA).
#[must_use]
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return public(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0)
                || s[0] == 0x2002
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || s[0] == 0
                || s[0] == 0x0100)
        }
    }
}

/// The first public address of `host` on `port`.
///
/// # Errors
///
/// [`OutError::Name`] when it doesn't resolve, [`OutError::NotPublic`]
/// when none of its addresses is public.
pub fn resolve(host: &str, port: u16) -> Result<SocketAddr, OutError> {
    (host, port)
        .to_socket_addrs()
        .map_err(|_| OutError::Name)?
        .find(|a| public(a.ip()))
        .ok_or(OutError::NotPublic)
}

/// A connection whose reads and writes can be held to a deadline.
pub trait Deadline: Read + Write {
    /// Makes every read and write from now on give up at `deadline`.
    ///
    /// # Errors
    ///
    /// [`OutError::Timeout`] when it has passed.
    fn until(&mut self, deadline: Instant) -> Result<(), OutError>;
}

impl Deadline for TcpStream {
    fn until(&mut self, deadline: Instant) -> Result<(), OutError> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(OutError::Timeout)?;
        self.set_read_timeout(Some(left))
            .and_then(|()| self.set_write_timeout(Some(left)))
            .map_err(|_| OutError::Connect)
    }
}

impl Deadline for tls_net::TlsStream<TcpStream> {
    fn until(&mut self, deadline: Instant) -> Result<(), OutError> {
        self.get_mut().until(deadline)
    }
}

fn io_error(e: &io::Error) -> OutError {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => OutError::Timeout,
        _ => OutError::Connect,
    }
}

/// Writes `request` to `io` and reads the answer, by `deadline`, with a
/// body of at most `max_body` bytes.
///
/// # Errors
///
/// As [`OutError`] says.
pub fn exchange<S: Deadline>(
    io: &mut S,
    request: &Request,
    deadline: Instant,
    max_body: usize,
) -> Result<Answer, OutError> {
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    conn.send_request(request, &mut out)
        .map_err(|_| OutError::Http)?;
    io.until(deadline)?;
    io.write_all(&out)
        .and_then(|()| io.flush())
        .map_err(|e| io_error(&e))?;
    let mut status = None;
    let mut body = Vec::new();
    let mut ended = false;
    loop {
        match conn.poll().map_err(|_| OutError::Http)? {
            ClientEvent::Response(head) => status = Some(head.status()),
            ClientEvent::Body(chunk) => {
                if body.len() + chunk.len() > max_body {
                    return Err(OutError::TooBig);
                }
                body.extend_from_slice(chunk);
            }
            ClientEvent::ResponseEnd => {
                let status = status.ok_or(OutError::Http)?;
                return Ok(Answer { status, body });
            }
            ClientEvent::NeedInput if !ended => {
                io.until(deadline)?;
                let spare = conn.read_buf();
                if spare.is_empty() {
                    return Err(OutError::Http);
                }
                match io.read(spare) {
                    Ok(0) => {
                        ended = true;
                        conn.feed_eof();
                    }
                    Ok(n) => conn.commit(n),
                    Err(e) => return Err(io_error(&e)),
                }
            }
            ClientEvent::Informational(_) | ClientEvent::Trailers(_) => {}
            _ => return Err(OutError::Http),
        }
    }
}

/// Sends requests over HTTPS.
pub struct Https {
    tls: tls_net::TlsClient,
    limits: Limits,
}

impl std::fmt::Debug for Https {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Https")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Https {
    /// A client trusting Mozilla's roots, held to `limits`.
    ///
    /// # Errors
    ///
    /// When the TLS client can't be made.
    pub fn new(limits: Limits) -> Result<Https, String> {
        let tls = tls_net::client().map_err(|e| format!("TLS client: {e}"))?;
        Ok(Https { tls, limits })
    }

    /// Sends `request` (its target a path) to `host` on port 443, with
    /// `Host` and `Connection: close` added, and reads the answer.
    ///
    /// # Errors
    ///
    /// As [`OutError`] says.
    pub fn send(&self, host: &str, request: Request) -> Result<Answer, OutError> {
        let deadline = Instant::now() + self.limits.total;
        let addr = resolve(host, 443)?;
        self.send_to(addr, host, request, deadline)
    }

    /// [`send`](Self::send) to `addr`, already checked, by `deadline`.
    fn send_to(
        &self,
        addr: SocketAddr,
        host: &str,
        request: Request,
        deadline: Instant,
    ) -> Result<Answer, OutError> {
        let mut tcp = TcpStream::connect_timeout(&addr, self.limits.connect.min(self.limits.total))
            .map_err(|e| io_error(&e))?;
        let _ = tcp.set_nodelay(true);
        tcp.until(deadline)?;
        let mut tls = self.tls.connect_stream(host, tcp).map_err(|e| match e {
            tls_net::TlsError::Transport { kind }
                if kind == io::ErrorKind::TimedOut || kind == io::ErrorKind::WouldBlock =>
            {
                OutError::Timeout
            }
            tls_net::TlsError::Transport { .. } | tls_net::TlsError::UncleanClose => {
                OutError::Connect
            }
            _ => OutError::Tls,
        })?;
        let request = request.header("host", host).close();
        let answer = exchange(&mut tls, &request, deadline, self.limits.max_body);
        let _ = tls.close();
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

    #[test]
    fn only_public_addresses_are_used() {
        for (ip, ok) in [
            ("142.250.72.10", true),
            ("2a00:1450:4001:82b::200a", true),
            ("127.0.0.1", false),
            ("10.1.2.3", false),
            ("172.16.0.1", false),
            ("192.168.1.1", false),
            ("169.254.169.254", false),
            ("100.64.0.1", false),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("198.18.0.1", false),
            ("192.0.0.8", false),
            ("240.0.0.1", false),
            ("::1", false),
            ("::", false),
            ("::ffff:127.0.0.1", false),
            ("::ffff:8.8.8.8", true),
            ("fd00::1", false),
            ("fe80::1", false),
            ("2001:db8::1", false),
            ("2002:7f00:1::", false),
            ("64:ff9b::7f00:1", false),
            ("ff02::1", false),
        ] {
            let ip: IpAddr = ip.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            assert_eq!(public(ip), ok, "{ip}");
        }
        assert!(!public(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn a_name_with_only_private_addresses_is_refused() {
        assert_eq!(resolve("localhost", 443), Err(OutError::NotPublic));
        assert_eq!(resolve("127.0.0.1", 443), Err(OutError::NotPublic));
    }

    /// A server on this machine that reads one request, answers `answer`,
    /// and hands back what it read.
    fn serve(answer: &'static [u8]) -> (SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let done = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap_or_else(|e| panic!("accept: {e}"));
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let _ = s.write_all(answer);
            got
        });
        (addr, done)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn a_request_goes_out_whole_and_the_answer_comes_back() {
        let (addr, done) = serve(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok");
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let request = Request::post("/push/abc")
            .header("host", "push.test")
            .header("ttl", "60")
            .body(Vec::new())
            .close();
        let answer = exchange(&mut s, &request, soon(), 1024);
        assert_eq!(
            answer,
            Ok(Answer {
                status: 201,
                body: b"ok".to_vec()
            })
        );
        let sent = String::from_utf8(done.join().unwrap_or_default()).unwrap_or_default();
        assert!(sent.starts_with("POST /push/abc HTTP/1.1\r\n"), "{sent}");
        assert!(sent.to_ascii_lowercase().contains("ttl: 60\r\n"), "{sent}");
        assert!(
            sent.to_ascii_lowercase().contains("content-length: 0\r\n"),
            "{sent}"
        );
    }

    #[test]
    fn a_body_over_the_cap_is_refused() {
        let (addr, done) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789");
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let request = Request::get("/").header("host", "a.test").close();
        assert_eq!(exchange(&mut s, &request, soon(), 4), Err(OutError::TooBig));
        let _ = done.join();
    }

    #[test]
    fn a_server_that_says_nothing_runs_out_of_time() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let _held = listener.accept();
        let request = Request::get("/").header("host", "a.test").close();
        let start = Instant::now();
        let got = exchange(
            &mut s,
            &request,
            Instant::now() + Duration::from_millis(300),
            1024,
        );
        assert_eq!(got, Err(OutError::Timeout));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    const CA: &[u8] = include_bytes!("../../gateway-io/tests/data/ca.pem");
    const SITE: &[u8] = include_bytes!("../../gateway-io/tests/data/site.pem");
    const SITE_KEY: &[u8] = include_bytes!("../../gateway-io/tests/data/site.key");

    #[test]
    fn an_answer_comes_back_over_tls_and_a_name_the_certificate_lacks_is_refused() {
        let server = tls_net::TlsServer::builder()
            .certificate(SITE, tls_net::KeySource::Pem(SITE_KEY))
            .and_then(tls_net::ServerBuilder::build)
            .unwrap_or_else(|e| panic!("server: {e}"));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let done = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept() else {
                    break;
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let Ok(mut tls) = server.accept_stream(tcp) else {
                    continue;
                };
                let mut got = Vec::new();
                let mut buf = [0u8; 1024];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
                let _ = tls.close();
                asked.push(got);
            }
            asked
        });
        let https = Https {
            tls: tls_net::client_with_ca_pem(CA).unwrap_or_else(|e| panic!("client: {e}")),
            limits: Limits::default(),
        };
        let answer = https.send_to(
            addr,
            "example.test",
            Request::post("/push/x").body(Vec::new()),
            soon(),
        );
        assert_eq!(
            answer,
            Ok(Answer {
                status: 201,
                body: Vec::new()
            })
        );
        assert_eq!(
            https.send_to(addr, "other.test", Request::get("/"), soon()),
            Err(OutError::Tls),
            "the certificate doesn't name it"
        );
        let asked = done.join().unwrap_or_default();
        assert_eq!(asked.len(), 1, "only the first got through");
        let sent = String::from_utf8_lossy(&asked[0]).to_ascii_lowercase();
        assert!(sent.starts_with("post /push/x http/1.1\r\n"), "{sent}");
        assert!(sent.contains("host: example.test\r\n"), "{sent}");
        assert!(sent.contains("connection: close\r\n"), "{sent}");
    }

    #[test]
    fn garbage_is_not_an_answer() {
        let (addr, done) = serve(b"SSH-2.0-OpenSSH\r\n\r\n");
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let request = Request::get("/").header("host", "a.test").close();
        assert_eq!(
            exchange(&mut s, &request, soon(), 1024),
            Err(OutError::Http)
        );
        let _ = done.join();
    }
}
