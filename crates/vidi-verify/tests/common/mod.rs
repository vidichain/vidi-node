//! Shared pinned-TLS dial helpers for the cross-tool drills.
//!
//! The mainnet identity (`NETWORK=vidi/mainnet`) boots the node RPC TLS-only:
//! a plaintext line-JSON client gets a refused TLS handshake and never a
//! JSON answer (`rpc: tls handshake refused … never falling back to
//! plaintext`). Every drill here spawns its own node and owns its data dir,
//! so the pin is the node's own self-signed `tls-cert.der` — byte-identical
//! to the fingerprint a `--pin` consumer pins. TLS has no half-close: no
//! `shutdown(Write)` and no drain-to-EOF dance; the node closes the stream
//! when the client drops it.

use rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type Link = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

static DIRS: Mutex<Option<HashMap<u16, PathBuf>>> = Mutex::new(None);

/// Register the data dir of a spawned node under every dialled address
/// (`host:port`). A later `dial` of that port pins the dir's cert.
pub fn register(data_dir: &Path, addrs: &[&str]) {
    let mut g = DIRS.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    for a in addrs {
        if let Some(port) = a.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            m.insert(port, data_dir.to_path_buf());
        }
    }
}

fn fingerprint_hex16(der: &[u8]) -> String {
    format!("{:x}", Sha256::digest(der))[..16].to_string()
}

#[derive(Debug)]
struct PinVerifier {
    fp16: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint_hex16(end_entity.as_ref());
        if got.eq_ignore_ascii_case(&self.fp16) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "cross_tool_tls: peer cert fingerprint {got} != pinned {}",
                self.fp16
            )))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config(fp16: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("cross_tool_tls: protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            fp16: fp16.to_string(),
            provider,
        }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// The node writes its cert at boot; a short patience covers the gap
/// between the listening line and the file being visible.
fn cert_bytes(data_dir: &Path) -> Result<Vec<u8>, String> {
    let cert_path = data_dir.join("tls-cert.der");
    let mut cert = None;
    for _ in 0..40 {
        if let Ok(c) = std::fs::read(&cert_path) {
            cert = Some(c);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    cert.ok_or_else(|| format!("cross_tool_tls: cert missing at {}", cert_path.display()))
}

/// Connect + TLS 1.3 handshake pinned to the registered node cert.
pub fn dial(addr: &str) -> Result<Link, String> {
    let port: u16 = addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .ok_or_else(|| format!("cross_tool_tls: bad addr {addr:?}"))?;
    let dir = {
        let g = DIRS.lock().unwrap_or_else(|p| p.into_inner());
        g.as_ref().and_then(|m| m.get(&port).cloned())
    };
    let dir = dir.ok_or_else(|| {
        format!(
            "cross_tool_tls: no data dir registered for {addr} (call register after spawning)"
        )
    })?;
    let cert = cert_bytes(&dir)?;
    let cfg = client_config(&fingerprint_hex16(&cert))?;
    let sock = TcpStream::connect(addr).map_err(|e| format!("cross_tool_tls: connect {addr}: {e}"))?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
    let name = ServerName::try_from("vidi-peer".to_string())
        .map_err(|e| format!("cross_tool_tls: server name: {e}"))?;
    let conn = rustls::ClientConnection::new(cfg, name)
        .map_err(|e| format!("cross_tool_tls: client conn: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let started = Instant::now();
    while stream.conn.is_handshaking() {
        if started.elapsed() > Duration::from_secs(30) {
            return Err("cross_tool_tls: handshake exceeded 30s budget".to_string());
        }
        let (rd, wr) = stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("cross_tool_tls: handshake: {e}"))?;
        if rd == 0 && wr == 0 {
            return Err("cross_tool_tls: handshake stalled".to_string());
        }
    }
    Ok(stream)
}

/// Deadline-bounded readiness: only the handshake outcome says "serving" —
/// a plaintext `TcpStream::connect` succeeds at the TCP level against the
/// TLS-only listener, so a bare connect probe would false-positive. A node
/// that never comes up turns into a RED test with its stderr tail.
pub fn wait_rpc_ready(addr: &str, stderr_log: &Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if dial(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            let tail = std::fs::read_to_string(stderr_log)
                .map(|s| {
                    let lines: Vec<&str> = s.lines().collect();
                    let start = lines.len().saturating_sub(15);
                    lines[start..].join("\n")
                })
                .unwrap_or_else(|_| "<no stderr log yet>".into());
            panic!("rpc {addr} not ready within 60s; node stderr tail:\n{tail}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One pinned-TLS line-JSON RPC round trip against the node.
pub fn rpc_raw(addr: &str, request: &str) -> serde_json::Value {
    let mut stream = dial(addr).unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|e| panic!("write rpc request {request}: {e}"));
    stream
        .write_all(b"\n")
        .unwrap_or_else(|e| panic!("write rpc newline {request}: {e}"));
    // TLS half-close (the lane-A form): the node's per-connection thread
    // reads to EOF around each answer, so without the close_notify it
    // idles until its conn read timeout (+5s per call).
    stream.conn.send_close_notify();
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response for {request}: {e}"));
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json for {request}: {e} ({line})"))
}
