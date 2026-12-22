// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Transport TLS (design frozen at pack §3.1/§3.4, user-signed 2026-12-08). Gossip-plane TLS 1.3 only, per-node self-signed certificate,
//! hand-pinned peers, fail-closed on every handshake error — there is no
//! plaintext-fallback code path.
//!
//! Trust model (deliberate): the peer certificate is NOT validated
//! against system roots, hostnames or time windows — the `--pin` list IS the
//! trust anchor (sha256 over the full cert DER, first 16 hex). A pinned
//! cert is exactly the cert the operator chose; pins outlive leaf validity
//! windows, so validity checking is intentionally bypassed by our verifier.
//! A non-pinned cert refuses the handshake, typed.
//!
//! Pin enforcement (dispatcher-ruled 2026-12-08): pins configured → enforce;
//! no pins + non-test network → refuse to dial (fail-closed); no pins +
//! `vidi/test` → warn once and allow (the transition window rides the
//! network identity, so the mainnet flip lands strict with zero ops steps).
//!
//! File format note (deviation from the design doc, receipted 2026-12-08):
//! the cert/key persist as raw DER (`tls-cert.der`/`tls-key.der`), not PEM
//! — zero PEM-parsing dependency, and the fingerprint hashes the exact
//! stored bytes.
//!
//! Plumbing (structural core of this wave): a rustls session cannot be
//! split the way `TcpStream::try_clone` splits a socket — reader and writer
//! share one connection state. `GossipLink`/`GossipWriter` wrap either a
//! plain socket or an `Arc<Mutex<StreamOwned<..>>>`; the reader loop and
//! the fan/uplink writers lock the same session. Writes serialize against
//! reads; gossip frames are small, so contention is bounded.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};

pub const CERT_FILE: &str = "tls-cert.der";
pub const KEY_FILE: &str = "tls-key.der";
/// Read timeout applied around the TLS handshake itself; the caller's own
/// HELLO timeout takes over afterwards (same socket, same semantics).
/// v0.4.5.1: 10s -> 3s. The per-read timeout resets on every progress
/// byte, so this bounds ONE silent stall, not the whole handshake (the
/// 60s total budget still governs it). The pre-hotfix 10s stall was the
/// dial-side half of the probe storm: a wedged peer pinned every
/// follower redial for 10s before the read-error verdict (mirror
/// diagnosis 2026-12-22); 3s keeps the redial loop turning and stays
/// generous for real handshake flights.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 3;

// ---------------- pin enforcement policy (pure, unit-pinned) ----------------

/// What the dial side does about peer-cert pinning (ruled 2026-12-08).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PinEnforcement {
    /// pins configured: every dial verifies the peer fingerprint against them
    Enforce,
    /// no pins + testnet transition window: warn once, allow any cert
    WarnAllow,
    /// no pins + TLS-only (non-test) network: refuse to dial — fail-closed
    RefuseDial,
}

/// Pure decision so the two states stay unit-pinned without flipping the
/// build's network identity. `vidi/test` is the ONLY lenient network by
/// name: the mainnet flip (NETWORK -> anything else) lands strict at the
/// same commit with zero extra ops steps.
pub fn pin_enforcement(has_pins: bool, network: &str) -> PinEnforcement {
    if has_pins {
        PinEnforcement::Enforce
    } else if network == "vidi/test" {
        PinEnforcement::WarnAllow
    } else {
        PinEnforcement::RefuseDial
    }
}

/// Fingerprint = sha256 over the FULL certificate DER, first 16 hex.
pub fn fingerprint_hex16(cert_der: &[u8]) -> String {
    let h = Sha256::digest(cert_der);
    format!("{:x}", h)[..16].to_string()
}

// ---------------- server face: generate once, persist, reload ----------------

#[derive(Debug)]
pub struct TlsServerFace {
    pub config: Arc<rustls::ServerConfig>,
    pub fingerprint: String,
}

/// Load `tls-cert.der`/`tls-key.der` from the data dir, generating a fresh
/// self-signed pair on first boot (rcgen, ECDSA P-256, wide validity window
/// — the pin model does not consult time). The key lands owner-only at the
/// write point (key-file discipline: the group-readable class dies at
/// birth, not at the first restart).
pub fn server_face(data_dir: &Path) -> Result<TlsServerFace, String> {
    let (cert_der, key_der) = load_or_generate_pair(data_dir)?;
    let fingerprint = fingerprint_hex16(&cert_der);
    // ring provider (pure-Rust stack): deprecation note = no PQ KEX;
    // the TLS plane carries confidentiality + pinned identity, chain
    // signatures are already ML-DSA-87. PQ-KEX upgrade rides the aws-lc
    // provider move (needs cmake infra decision) — tracked for a later
    // wave.
    #[allow(deprecated)] // ring provider: see note above
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .map_err(|e| format!("tls: server cert/key rejected: {e}"))?;
    Ok(TlsServerFace {
        config: Arc::new(config),
        fingerprint,
    })
}

fn load_or_generate_pair(data_dir: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let cert_p = data_dir.join(CERT_FILE);
    let key_p = data_dir.join(KEY_FILE);
    if cert_p.exists() || key_p.exists() {
        // both must exist when either does — a half-written pair regenerates
        if !(cert_p.exists() && key_p.exists()) {
            return Err(format!(
                "tls: {} and {} must exist together; remove both to regenerate",
                cert_p.display(),
                key_p.display()
            ));
        }
        let cert = fs::read(&cert_p).map_err(|e| format!("tls: read {}: {e}", cert_p.display()))?;
        let key = fs::read(&key_p).map_err(|e| format!("tls: read {}: {e}", key_p.display()))?;
        return Ok((cert, key));
    }
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("tls: keygen: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec!["vidi-peer".to_string()])
        .map_err(|e| format!("tls: cert params: {e}"))?;
    // wide validity window — the pin model never consults time (see above)
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("tls: self-sign: {e}"))?;
    let cert_der = cert.der().as_ref().to_vec();
    let key_der = key_pair.serialize_der();
    fs::write(&cert_p, &cert_der).map_err(|e| format!("tls: write {}: {e}", cert_p.display()))?;
    fs::write(&key_p, &key_der).map_err(|e| format!("tls: write {}: {e}", key_p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_p, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("tls: chmod key: {e}"))?;
    }
    Ok((cert_der, key_der))
}

// ---------------- client face: pin verifier (two states) ----------------

pub struct TlsClientFace {
    pub config: Arc<rustls::ClientConfig>,
    pub enforcement: PinEnforcement,
    /// warn-once flag for the transition window (WarnAllow)
    pub warned: Mutex<bool>,
}

pub fn client_face(pins: &[String], network: &str) -> Result<TlsClientFace, String> {
    let enforcement = pin_enforcement(!pins.is_empty(), network);
    // ring provider (pure-Rust stack): deprecation note = no PQ KEX;
    // the TLS plane carries confidentiality + pinned identity, chain
    // signatures are already ML-DSA-87. PQ-KEX upgrade rides the aws-lc
    // provider move (needs cmake infra decision) — tracked for a later
    // wave.
    #[allow(deprecated)] // ring provider: see note above
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PeerVerifier {
            pins: pins.to_vec(),
            provider,
        }))
        .with_no_client_auth();
    Ok(TlsClientFace {
        config: Arc::new(config),
        enforcement,
        warned: Mutex::new(false),
    })
}

/// The custom verifier: pins are the trust anchor. Signature checks (the
/// TLS 1.3 handshake transcript signatures) still run via the ring
/// provider — only CERTIFICATE AUTHORITY trust is replaced by pins.
#[derive(Debug)]
struct PeerVerifier {
    pins: Vec<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let got = fingerprint_hex16(end_entity.as_ref());
        if self.pins.iter().any(|p| p.trim().eq_ignore_ascii_case(&got)) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "tls: peer cert fingerprint {got} not in the pin list ({} pins configured) — refusing",
                self.pins.len()
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // only CERT trust is replaced by pins — transcript signatures still
        // verify through the ring provider's algorithm table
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
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

// ---------------- handshakes (fail-closed, timeout-bounded) ----------------

/// Total handshake budget (2026-12-12 audit): the per-read timeout resets on
/// every progress byte, so a trickling client (1 byte per <10s) holds a
/// listen slot for tens of minutes. The absolute deadline drops the session.
const HANDSHAKE_TOTAL_SECS: u64 = 60;

fn drive_server_handshake(
    stream: &mut StreamOwned<ServerConnection, TcpStream>,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    while stream.conn.is_handshaking() {
        if started.elapsed() > std::time::Duration::from_secs(HANDSHAKE_TOTAL_SECS) {
            return Err(format!(
                "tls: handshake exceeded the {HANDSHAKE_TOTAL_SECS}s total budget \
                 (trickle hold — dropping)"
            ));
        }
        let (rd, wr) = stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("tls: handshake: {e} (dropping — never falling back to plaintext)"))?;
        if rd == 0 && wr == 0 {
            return Err("tls: handshake stalled (peer went quiet) — dropping".to_string());
        }
    }
    Ok(())
}

fn drive_client_handshake(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    while stream.conn.is_handshaking() {
        if started.elapsed() > std::time::Duration::from_secs(HANDSHAKE_TOTAL_SECS) {
            return Err(format!(
                "tls: handshake exceeded the {HANDSHAKE_TOTAL_SECS}s total budget \
                 (trickle hold — dropping)"
            ));
        }
        let (rd, wr) = stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("tls: handshake: {e} (dropping — never falling back to plaintext)"))?;
        if rd == 0 && wr == 0 {
            return Err("tls: handshake stalled (peer went quiet) — dropping".to_string());
        }
    }
    Ok(())
}

pub fn server_handshake(
    sock: TcpStream,
    cfg: &Arc<rustls::ServerConfig>,
) -> Result<StreamOwned<ServerConnection, TcpStream>, String> {
    let conn = ServerConnection::new(Arc::clone(cfg))
        .map_err(|e| format!("tls: server conn: {e}"))?;
    let mut stream = StreamOwned::new(conn, sock);
    let _ = stream
        .sock
        .set_read_timeout(Some(std::time::Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)));
    drive_server_handshake(&mut stream)?;
    Ok(stream)
}

pub fn client_handshake(
    sock: TcpStream,
    cfg: &Arc<rustls::ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let conn = ClientConnection::new(Arc::clone(cfg), server_name_placeholder())
        .map_err(|e| format!("tls: client conn: {e}"))?;
    let mut stream = StreamOwned::new(conn, sock);
    let _ = stream
        .sock
        .set_read_timeout(Some(std::time::Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)));
    drive_client_handshake(&mut stream)?;
    Ok(stream)
}

/// The pin model never validates names — rustls still wants a syntactically
/// valid SNI, so every dial presents the same neutral placeholder.
fn server_name_placeholder() -> ServerName<'static> {
    ServerName::try_from("vidi-peer".to_string())
        .expect("static placeholder name is always valid")
}

// ---------------- link/writer plumbing (plain or TLS) ----------------

/// One live gossip connection. TLS variants share the session through an
/// Arc<Mutex>: the conn-loop reader and the fan/uplink writers lock the
/// same state (no try_clone exists for TLS).
pub enum GossipLink {
    Plain(TcpStream),
    Server(Arc<Mutex<StreamOwned<ServerConnection, TcpStream>>>),
    Client(Arc<Mutex<StreamOwned<ClientConnection, TcpStream>>>),
}

pub enum GossipWriter {
    Plain(TcpStream),
    Server(Arc<Mutex<StreamOwned<ServerConnection, TcpStream>>>),
    Client(Arc<Mutex<StreamOwned<ClientConnection, TcpStream>>>),
}

fn poison() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, "tls session mutex poisoned")
}

impl Read for GossipLink {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            GossipLink::Plain(s) => s.read(buf),
            GossipLink::Server(a) => a.lock().map_err(|_| poison())?.read(buf),
            GossipLink::Client(a) => a.lock().map_err(|_| poison())?.read(buf),
        }
    }
}

impl Write for GossipLink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            GossipLink::Plain(s) => s.write(buf),
            GossipLink::Server(a) => a.lock().map_err(|_| poison())?.write(buf),
            GossipLink::Client(a) => a.lock().map_err(|_| poison())?.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            GossipLink::Plain(s) => s.flush(),
            GossipLink::Server(a) => a.lock().map_err(|_| poison())?.flush(),
            GossipLink::Client(a) => a.lock().map_err(|_| poison())?.flush(),
        }
    }
}

impl Write for GossipWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            GossipWriter::Plain(s) => s.write(buf),
            GossipWriter::Server(a) => a.lock().map_err(|_| poison())?.write(buf),
            GossipWriter::Client(a) => a.lock().map_err(|_| poison())?.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            GossipWriter::Plain(s) => s.flush(),
            GossipWriter::Server(a) => a.lock().map_err(|_| poison())?.flush(),
            GossipWriter::Client(a) => a.lock().map_err(|_| poison())?.flush(),
        }
    }
}

impl GossipWriter {
    /// Second writer handle for the same connection. Plain sockets clone the
    /// descriptor; TLS handles share the session (Arc clone) — writers from
    /// different threads then serialize on the session mutex, so a write is
    /// atomic at the whole-call granularity and lines never interleave
    /// mid-frame (E6 RPC TLS: the hit-heartbeat thread needs this face).
    pub fn try_clone(&self) -> io::Result<GossipWriter> {
        match self {
            GossipWriter::Plain(s) => s.try_clone().map(GossipWriter::Plain),
            GossipWriter::Server(a) => Ok(GossipWriter::Server(Arc::clone(a))),
            GossipWriter::Client(a) => Ok(GossipWriter::Client(Arc::clone(a))),
        }
    }
}

impl GossipLink {
    /// Writer handle for the fan table / uplink slot. Plain sockets clone
    /// as before; TLS handles share the session (serialized by the mutex).
    pub fn writer_handle(&self) -> io::Result<GossipWriter> {
        match self {
            GossipLink::Plain(s) => s.try_clone().map(GossipWriter::Plain),
            GossipLink::Server(a) => Ok(GossipWriter::Server(Arc::clone(a))),
            GossipLink::Client(a) => Ok(GossipWriter::Client(Arc::clone(a))),
        }
    }

    /// Socket-level read timeout. The conn loops set their idle/cadence
    /// timeouts through this (BufReader::get_ref() yields the link, and the
    /// timeout semantics live on the underlying socket either way).
    pub fn set_read_timeout(&self, d: Option<std::time::Duration>) -> io::Result<()> {
        match self {
            GossipLink::Plain(s) => s.set_read_timeout(d),
            GossipLink::Server(a) => a
                .lock()
                .map_err(|_| poison())?
                .sock
                .set_read_timeout(d),
            GossipLink::Client(a) => a
                .lock()
                .map_err(|_| poison())?
                .sock
                .set_read_timeout(d),
        }
    }
}

// ---------------- internal unit pins ----------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Two-state pin decision + the enforce face (sibling policy to the
    /// key-file permission rule):
    /// pins -> Enforce regardless of network; no pins -> strict off-testnet,
    /// warning-pass on testnet. The mainnet flip changes nothing here —
    /// the decision is a pure function of (has_pins, network).
    #[test]
    fn pin_enforcement_two_states() {
        assert_eq!(pin_enforcement(true, "vidi/test"), PinEnforcement::Enforce);
        assert_eq!(pin_enforcement(true, "vidi/mainnet"), PinEnforcement::Enforce);
        // transition window: testnet warns and allows
        assert_eq!(
            pin_enforcement(false, "vidi/test"),
            PinEnforcement::WarnAllow
        );
        // TLS-only network: no pins = refuse to dial (fail-closed)
        assert_eq!(
            pin_enforcement(false, "vidi/mainnet"),
            PinEnforcement::RefuseDial
        );
        assert_eq!(pin_enforcement(false, "vidi/whatever"), PinEnforcement::RefuseDial);
    }

    /// sha256("abc") = ba7816bf8f01cfea414140de5dae2223... — first 16 hex.
    #[test]
    fn fingerprint_kat() {
        assert_eq!(fingerprint_hex16(b"abc"), "ba7816bf8f01cfea");
    }

    /// Cert KAT: first boot generates + persists; second boot reloads the
    /// SAME fingerprint byte-for-byte; the half-pair state refuses.
    #[test]
    fn cert_persist_roundtrip_and_fingerprint_stability() {
        let dir = std::env::temp_dir().join(format!("vidi-tls-gen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let face1 = server_face(&dir).expect("first boot generates");
        assert!(dir.join(CERT_FILE).exists() && dir.join(KEY_FILE).exists());
        assert_eq!(face1.fingerprint.len(), 16, "fingerprint is sha16");
        let face2 = server_face(&dir).expect("second boot reloads");
        assert_eq!(
            face1.fingerprint, face2.fingerprint,
            "the persisted cert must reload byte-identically"
        );
        // half-pair (cert only) refuses — regenerate by removing BOTH, never
        // silently rekeying one side
        std::fs::remove_file(dir.join(KEY_FILE)).unwrap();
        let err = server_face(&dir).unwrap_err();
        assert!(err.contains("must exist together"), "typed refusal: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// TLS 1.3-only handshake roundtrip in-process: server face + client
    /// face with the right pin shakes hands; the wrong pin refuses typed.
    #[test]
    fn tls_handshake_roundtrip_and_wrong_pin_refuses() {
        let dir = std::env::temp_dir().join(format!("vidi-tls-hs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = server_face(&dir).expect("server face");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();

        // server side thread: accept both probe connections, handshake each
        // on its own thread (results collected on a channel)
        let cfg = Arc::clone(&server.config);
        let srv = std::thread::spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel::<bool>();
            for i in 0..2 {
                let cfg2 = Arc::clone(&cfg);
                let (sock, _) = listener.accept().unwrap();
                let tx2 = tx.clone();
                std::thread::spawn(move || {
                    let _ = tx2.send(server_handshake(sock, &cfg2).is_ok());
                });
                let _ = i;
            }
            drop(tx);
            (rx.recv().unwrap(), rx.recv().unwrap())
        });

        // client with the RIGHT pin: handshake completes
        let right = client_face(&[server.fingerprint.clone()], "vidi/test").expect("client face");
        let csock = std::net::TcpStream::connect(addr).unwrap();
        let cstream = client_handshake(csock, &right.config).expect("right pin handshakes");
        assert!(!cstream.conn.is_handshaking(), "handshake complete");

        // client with a WRONG pin: typed refusal, no session
        let wrong = client_face(&["0000000000000000".to_string()], "vidi/test").expect("client face");
        let csock = std::net::TcpStream::connect(addr).unwrap();
        let err = client_handshake(csock, &wrong.config).unwrap_err();
        assert!(
            err.contains("not in the pin list"),
            "wrong pin must refuse typed: {err}"
        );
        let (first, second) = srv.join().unwrap();
        assert!(first, "right-pin server handshake completes");
        assert!(!second, "wrong-pin server side also fails (alert)");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// v0.4.5.1 hotfix pin (mirror diagnosis, client face): against a
    /// server that accepts TCP and then goes silent, the dial-side
    /// handshake must reach its verdict within the handshake budget —
    /// the pre-hotfix shape held the follower for the full 10s read
    /// timeout on every redial against a wedged peer. The per-read
    /// timeout (HANDSHAKE_TIMEOUT_SECS) bounds ONE silent stall; the
    /// 60s total budget still governs the whole handshake.
    #[test]
    fn client_handshake_verdict_lands_within_budget_against_silent_server() {
        let dir = std::env::temp_dir().join(format!("vidi-tls-silent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = server_face(&dir).expect("server face");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        // the maximally slow server: accept, then never send a byte
        std::thread::spawn(move || {
            let (_sock, _) = listener.accept().expect("accept");
            std::thread::sleep(std::time::Duration::from_secs(60));
        });
        let client = client_face(&[server.fingerprint.clone()], "vidi/test").expect("client face");
        let sock = std::net::TcpStream::connect(addr).expect("connect");
        let started = std::time::Instant::now();
        let verdict = client_handshake(sock, &client.config);
        let elapsed = started.elapsed();
        assert!(
            verdict.is_err(),
            "a silent server can never complete a handshake"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "dial verdict must land within the handshake budget \
             (HANDSHAKE_TIMEOUT_SECS + scheduling), took {elapsed:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
