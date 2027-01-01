//! keys — ML-DSA-87 (FIPS 204) keys and addresses (v0.2, single parameter set).
//! Signing library = fips204 0.5 (pure Rust; deterministic keygen_from_seed + SerDes + pk verification).
//! Key file = the private key's SerDes bytes (4896B), stored locally, never enters a conversation.
//! Address (v2) = "vidi1" + ver + hex(sha256(pk)[..32]); ver = "01" for ML-DSA-87.
//! Scheme binding byte: 0x57 ('W') — carried as a `scheme` line inside every signature
//! preimage (tx and block) so a byte string signed under one parameter set can never be
//! reinterpreted under another (type-confusion guard). Expected key/signature lengths are
//! derived from that scheme field, fail-closed (see [`scheme_lens`]).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Single-source network identity (user-ratified 2026-11-20)
//
// NETWORK is the ONE network constant: the v0.3 signature context and the
// chain id are DERIVED from it (const fn — a parallel literal is structurally
// impossible to mis-flip). A mainnet build flips `NETWORK` (and the chain id
// beside it); the wire layout never changes (chain_id only changes value).
//
// `CTX_V02` is deliberately NOT derived: it is a FROZEN AUDIT SPECIMEN — the
// byte-exact context the paused v0.2 chain signed under — so vidi-verify /
// vidi-index / vidi-sdk keep replaying that chain forever, on any build. It
// never changes and never follows NETWORK.
// ---------------------------------------------------------------------------

/// The network this build targets. Flipped to the mainnet identity at the
/// 2026-12-14 launch-window commit (the NETWORK and CHAIN_ID constants
/// below): everything derives from these two values or is frozen by design;
/// the derivation made the flip byte-visible and cross-replay-rejecting
/// with no other edit site.
pub const NETWORK: &str = "vidi/mainnet";

/// chain id for the wire `hello` gate (v03.rs). Derived source adjacency:
/// one flip site per network migration, adjacent to NETWORK by construction
/// (see the `net_identity_consistent` test below).
pub const CHAIN_ID: u64 = 2;

/// Frozen signature context of the PAUSED v0.2 chain — audit specimen, never
/// derived, never changed (vidi-verify replays the frozen ledgers with it).
///
/// **DO NOT** "unify" this with [`CTX_V03`], and **DO NOT** make it follow
/// [`NETWORK`]: on the pre-flip testnet build the two happened to be the
/// same bytes, but they are DIFFERENT THINGS — CTX_V02 is a network-
/// independent frozen specimen (a mainnet build must still verify the
/// paused TESTNET chain's signatures), while CTX_V03 follows the network.
/// On the mainnet build they differ and the frozen face rejects. Unifying
/// them silently kills the frozen-chain audit on every non-testnet build.
pub const CTX_V02: &[u8] = b"vidi/test/v0.1/sig/v1";

/// The `/v0.1/` segment inside the context is the SIGNATURE-SCHEME generation
/// tag (SCHEME_HEX 0x57, first ML-DSA-87 generation) — it is not a chain
/// version and does not move with the network flip.
const CTX_V03_TAIL: &[u8] = b"/v0.1/sig/v1";

/// v0.3 signature context, DERIVED from NETWORK: `NETWORK || "/v0.1/sig/v1"`.
/// On testnet this is byte-identical to the historical `vidi/test/v0.1/sig/v1`
/// (pinned by the `ctx_v03_mainnet_bytes_are_frozen` test — the structural
/// guarantee behind the frozen-ledger audits).
pub const CTX_V03: [u8; CTX_V03_LEN] = make_ctx_v03();

pub const CTX_V03_LEN: usize = NETWORK.len() + CTX_V03_TAIL.len();

const fn make_ctx_v03() -> [u8; CTX_V03_LEN] {
    let net = NETWORK.as_bytes();
    let mut out = [0u8; CTX_V03_LEN];
    let mut i = 0;
    while i < net.len() {
        out[i] = net[i];
        i += 1;
    }
    let mut j = 0;
    while j < CTX_V03_TAIL.len() {
        out[i + j] = CTX_V03_TAIL[j];
        j += 1;
    }
    out
}

/// Scheme binding byte on the wire/preimage: hex of 0x57 (ASCII 'W' = 87 = ML-DSA-87).
/// PROTOCOL surface — changing this value is a consensus-visible migration.
pub const SCHEME_HEX: &str = "57";
/// Address version byte (hex) for ML-DSA-87 addresses.
pub const ADDR_VER_HEX: &str = "01";
/// Address wire length: "vidi1" + 2 (ver hex) + 64 (32B digest hex) = 71 chars.
pub const ADDR_LEN: usize = 5 + ADDR_VER_HEX.len() + 64;

// Single source of truth: derive the byte lengths from the fips204 module so the
// protocol can never drift from the library.
pub const PK_LEN: usize = ml_dsa_87::PK_LEN; // 2592
pub const SK_LEN: usize = ml_dsa_87::SK_LEN; // 4896
pub const SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4627

/// Derive the expected (pk_len, sig_len) for a scheme field value. Fail-closed:
/// any scheme other than [`SCHEME_HEX`] is rejected outright.
pub fn scheme_lens(scheme: &str) -> Result<(usize, usize), String> {
    match scheme {
        SCHEME_HEX => Ok((PK_LEN, SIG_LEN)),
        other => Err(format!("unknown signature scheme: {other}")),
    }
}

/// Extract the `scheme` line from a canonical preimage. Position-independent: tx
/// preimages are flush-left while the block canonical string indents its field
/// lines, so the parser matches the first line whose trimmed form starts with
/// `scheme ` (fail-closed when absent).
pub fn scheme_of(preimage: &str) -> Result<String, String> {
    for line in preimage.lines() {
        if let Some(v) = line.trim_start().strip_prefix("scheme ") {
            return Ok(v.trim().to_string());
        }
    }
    Err("missing scheme line in preimage".to_string())
}

pub fn addr_of_pk(pk: &[u8]) -> String {
    let h = Sha256::digest(pk);
    let mut s = String::with_capacity(ADDR_LEN);
    s.push_str("vidi1");
    s.push_str(ADDR_VER_HEX);
    for b in &h[..32] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Seed (32B) -> deterministic (sk_bytes, pk_bytes). Seed file and address derivation share one origin.
pub fn keypair_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
    (sk.into_bytes().to_vec(), pk.into_bytes().to_vec())
}

/// Key-file envelope: magic+format-tag, then sha256(sk), then the bare
/// secret-key bytes. The seed region of an ML-DSA-87 secret key is
/// unconstrained material — a flipped byte there (bad sector, partial
/// restore, sloppy copy) parses as a perfectly VALID key that self-verifies
/// against a DIFFERENT public key, so the old bare-4896-byte file turned
/// silent bit rot into a different identity: `show` printed a new address
/// with exit 0 while the funded address became unsignable. The integrity
/// digest turns any corruption into a loud typed load failure.
pub const KEYFILE_MAGIC: &[u8; 9] = b"VIDIKEY1\n";
/// Envelope overhead: magic + 32-byte sha256 of the key bytes.
pub const KEYFILE_OVERHEAD: usize = KEYFILE_MAGIC.len() + 32;

fn keyfile_envelope(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(KEYFILE_OVERHEAD + bytes.len()));
    buf.extend_from_slice(KEYFILE_MAGIC);
    let digest = Sha256::digest(bytes);
    buf.extend_from_slice(&digest);
    buf.extend_from_slice(bytes);
    buf
}

/// Exclusive-create write of a fresh key file, in envelope form. The
/// overwrite refusal is now enforced ATOMICALLY by the filesystem (the old
/// `exists()` pre-check raced: two concurrent keygens both passed it and the
/// second CREATE_ALWAYS silently clobbered the first — the printed address
/// was orphaned with no error surfaced). Unix: the bytes land 0600 from
/// birth — this is the shared write path for every key file (miner key,
/// wallet keys); an incident once hit a 664 miner key that had been
/// generated with a permissive umask and only exploded at the FIRST RESTART.
pub fn bytes_save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(&keyfile_envelope(bytes))?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Birth-write step 1: create the key file EXCLUSIVE and EMPTY. The caller
/// (wallet keygen) hardens and verifies the ACL on this empty file BEFORE
/// any key bytes exist, closing the Windows exposure window where the
/// plaintext key sat under the directory's inherited wide ACL while icacls
/// ran.
pub fn bytes_create_exclusive(path: &std::path::Path) -> std::io::Result<()> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Birth-write step 2: write the envelope-form key bytes into the file the
/// caller already created and hardened (no create, no clobber of a foreign
/// file — the path must exist).
pub fn bytes_write_existing(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(&keyfile_envelope(bytes))?;
    f.sync_all()?;
    Ok(())
}

fn invalid_key_file(why: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("not a usable key file: {why}"),
    )
}

/// Load a key file. Two forms are accepted:
/// - envelope (`KEYFILE_MAGIC` + sha256 + key bytes): the integrity digest
///   is verified, and any mismatch is a typed load failure — corrupted key
///   material never reaches key parsing;
/// - legacy bare key bytes (the pre-envelope format every pre-existing
///   miner/wallet key on disk uses): passed through unchanged, so a
///   software upgrade never orphans an existing key.
///
/// Everything else (wrong length, garbage) fails typed at the length gate
/// downstream, exactly as before.
pub fn sk_load(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let raw = std::fs::read(path)?;
    if !raw.starts_with(KEYFILE_MAGIC) {
        return Ok(raw); // legacy bare face — validation stays downstream
    }
    if raw.len() < KEYFILE_OVERHEAD {
        return Err(invalid_key_file(
            "envelope too short for magic + integrity digest",
        ));
    }
    let sk = raw[KEYFILE_OVERHEAD..].to_vec();
    let want = &raw[KEYFILE_MAGIC.len()..KEYFILE_MAGIC.len() + 32];
    if Sha256::digest(&sk).as_slice() != want {
        return Err(invalid_key_file(
            "integrity digest mismatch — the key file is corrupted (a damaged \
             key must never be re-derivable into a DIFFERENT identity; restore \
             from backup or generate a new key)",
        ));
    }
    Ok(sk)
}

/// Startup key-permission check (security hardening, consensus-irrelevant).
/// Returns Err(reason) when the key file is readable beyond its owner:
/// - Linux/macOS: any group/other rwx bit set
/// - Windows: the ACL grants access to a group wider than the owner
///   (Everyone / BUILTIN Users / Authenticated Users)
///
/// A world-readable ML-DSA secret key must refuse to load - fail-closed.
/// Outcome of the primary (SDDL) ACL gate. `tool_failed` marks a failure
/// to OBTAIN or parse the SDDL (environment/shape) — those may fall back
/// to the inheritance face; a real VERDICT (a judged wide ACE, a missing
/// owner in a parsed answer) is final.
#[cfg(windows)]
struct AclGateFailure {
    verdict: String,
    tool_failed: bool,
}

/// The primary Windows ACL gate: PowerShell Get-Acl → SDDL → judge every
/// allow-ACE by trustee SID. The child's stderr rides the tool-failure
/// verdict so a production failure names its cause instead of a bare exit
/// code (a fleet incident once showed exactly that bare face).
#[cfg(windows)]
fn windows_sddl_gate(path: &std::path::Path) -> Result<(), AclGateFailure> {
    let ps = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("(Get-Acl -LiteralPath '{}').Sddl", path.display()),
        ])
        .output()
        .map_err(|e| AclGateFailure {
            verdict: format!("powershell spawn failed: {e}"),
            tool_failed: true,
        })?;
    if !ps.status.success() {
        return Err(AclGateFailure {
            verdict: format!(
                "the ACL query exited with {} (stderr: {})",
                ps.status,
                String::from_utf8_lossy(&ps.stderr).trim()
            ),
            tool_failed: true,
        });
    }
    let sddl = String::from_utf8_lossy(&ps.stdout).trim().to_string();
    // SDDL shape: O:<owner-sid>G:<group-sid>D:<dacl>(...aces...)
    let owner = sddl
        .split("O:")
        .nth(1)
        .and_then(|rest| rest.split("G:").next())
        .and_then(|o| o.split("D:").next())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let dacl_start = match sddl.find("D:") {
        Some(i) => i,
        None => {
            return Err(AclGateFailure {
                verdict: "the ACL answer carries no DACL".to_string(),
                tool_failed: true,
            })
        }
    };
    let dacl = &sddl[dacl_start..];
    // Trustees any allow-ACE may NOT name: everyone, authenticated
    // users, built-in users (aliases and raw SID forms), plus any
    // account that is not the file owner, SYSTEM or Administrators.
    const WIDE: [&str; 6] = ["WD", "NU", "AU", "BU", "S-1-1-0", "S-1-5-32-545"];
    const TRUSTED: [&str; 5] = ["SY", "BA", "CO", "S-1-5-18", "S-1-5-32-544"];
    let trustee_allowed = |t: &str| -> bool {
        let t = t.trim();
        if WIDE.contains(&t) {
            return false;
        }
        if TRUSTED.contains(&t) {
            return true;
        }
        !owner.is_empty() && t == owner
    };
    for ace in dacl.split('(').skip(1) {
        let Some(body) = ace.split(')').next() else {
            continue;
        };
        let fields: Vec<&str> = body.split(';').collect();
        if fields.len() != 6 {
            return Err(AclGateFailure {
                verdict: format!("unparseable ACE ({body})"),
                tool_failed: true,
            });
        }
        let ace_type = fields[0];
        if ace_type != "A" && ace_type != "OA" {
            continue; // deny/audit ACEs are protective; only allows matter
        }
        let trustee = fields[5].trim();
        if !trustee_allowed(trustee) {
            let friendly = match trustee {
                "WD" => "WD (Everyone)",
                "NU" => "NU (Network logon)",
                "AU" => "AU (Authenticated Users)",
                "BU" => "BU (BUILTIN\\Users)",
                other => other,
            };
            return Err(AclGateFailure {
                verdict: format!(
                    "ACL grants access to {friendly} — restrict to the current \
                     user + SYSTEM (icacls /inheritance:r /grant:r \"{}:F\")",
                    std::env::var("USERNAME").unwrap_or_else(|_| "<user>".into())
                ),
                tool_failed: false,
            });
        }
    }
    if owner.is_empty() {
        return Err(AclGateFailure {
            verdict: "the ACL answer carries no owner — trustees cannot be judged".to_string(),
            tool_failed: true,
        });
    }
    Ok(())
}

pub fn sk_permissions_ok(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "key file {} is readable beyond its owner (mode {:o}); chmod 600 required",
                path.display(),
                mode & 0o777
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        // existence first: every gate below spawns tools whose failures on a
        // MISSING file are indistinguishable from real ACL trouble — the
        // SDDL gate would quote "no DACL" (powershell -Command exits 0 on a
        // Get-Acl miss) and icacls would exit 2, and the operator would be
        // diagnosing ACLs on a key that was never written.
        if !path.exists() {
            return Err(format!(
                "key file {} does not exist — the permission gate inspects the \
                 file itself; generate it first (run the miner once; the \
                 first start generates miner.key)",
                path.display()
            ));
        }
        // PRIMARY: judge ACEs by SID via Get-Acl's SDDL face (locale-
        // independent and complete — trustee names resolved by
        // LookupAccountSid localize, "Jeder" on German Windows, so name
        // matching silently passed world-readable keys on non-English
        // locales).
        match windows_sddl_gate(path) {
            Ok(()) => Ok(()),
            Err(gate) if gate.tool_failed => {
                // FALLBACK for stripped/degraded environments (a service
                // context that cannot run PowerShell): the locale-
                // independent INHERITANCE face. A key hardened at birth
                // (icacls /inheritance:r) carries NO inherited ACEs — any
                // (I) marker means the file rides its parent's ACL and
                // must refuse; explicit ACEs additionally get the English
                // wide-name scan (best effort under this degraded gate).
                let why = gate.verdict;
                let out = std::process::Command::new("icacls")
                    .arg(path)
                    .output()
                    .map_err(|e| {
                        format!(
                            "key file {}: both ACL gates failed to run ({why}; icacls: {e}) — \
                             cannot verify the ACL (fail-closed)",
                            path.display()
                        )
                    })?;
                if !out.status.success() {
                    return Err(format!(
                        "key file {}: both ACL gates failed ({why}; icacls exited with {}) — \
                         cannot verify the ACL (fail-closed)",
                        path.display(),
                        out.status
                    ));
                }
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let l = line.to_lowercase();
                    if line.contains("(I)") {
                        return Err(format!(
                            "key file {} carries INHERITED ACEs — a key must be born \
                             hardened (icacls /inheritance:r /grant:r); refusing a key \
                             that rides its parent's ACL",
                            path.display()
                        ));
                    }
                    if l.contains("everyone")
                        || l.contains("builtin\\users")
                        || l.contains("authenticated users")
                    {
                        return Err(format!(
                            "key file {} ACL grants {} — restrict to the current user + SYSTEM",
                            path.display(),
                            line.trim()
                        ));
                    }
                }
                Ok(())
            }
            Err(gate) => Err(gate.verdict),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

// `seed_random` (clock + pid + exe-path hashed into a 32-byte
// "seed") used to live here. It was never a CSPRNG — the production call
// sites all moved to `getrandom` — and keeping a weak-entropy helper under
// an attractive name is a trap, so it is REMOVED. Key generation wants
// `getrandom::fill` (OS CSPRNG); deterministic tests use fixed seeds.

pub fn addr_of_sk(sk: &[u8]) -> Result<(String, Vec<u8>), String> {
    reject_all_zero(sk).map_err(|e| e.to_string())?;
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
        .map_err(|e| SignError::Library(e).to_string())?;
    let pk = sk.get_public_key().into_bytes().to_vec();
    Ok((addr_of_pk(&pk), pk))
}

/// Signing failure taxonomy. [`SignError::SelfVerifyFailed`] is deliberately its
/// own variant: a key whose signature does not verify must never emit signatures,
/// and callers MUST treat it as fatal (stop signing / exit non-zero) instead of
/// conflating it with ordinary input errors. Error payloads never contain
/// signature or key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    BadSecretKey(&'static str),
    Library(&'static str),
    SelfVerifyFailed,
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", String::from(self.clone()))
    }
}

impl From<SignError> for String {
    fn from(e: SignError) -> String {
        match e {
            SignError::BadSecretKey(m) => format!("sk error: {m}"),
            SignError::Library(m) => format!("signing library: {m}"),
            SignError::SelfVerifyFailed => "self-verify failed: this key must not sign".into(),
        }
    }
}

/// fips204 PANICS (an internal assert, not a typed error) on an all-zero
/// key inside `PrivateKey::try_from_bytes` — the guard refuses that shape
/// first so the typed error path stays reachable for EVERY hostile key
/// shape (found by the all-zero keyfile regression pin).
fn reject_all_zero(sk: &[u8]) -> Result<(), SignError> {
    if sk.iter().all(|&b| b == 0) {
        Err(SignError::BadSecretKey("all-zero secret key refused"))
    } else {
        Ok(())
    }
}

/// Deterministic ML-DSA signing (FIPS 204 Algorithm 2 with rnd = 0^32): the
/// same secret key and message always produce the same signature bytes, so
/// block hashes are cross-machine reproducible. No RNG, no randomness reuse.
/// Signs under the NETWORK-derived v0.3 context — see [`CTX_V03`].
pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    reject_all_zero(sk).map_err(|e| e.to_string())?;
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
        .map_err(|e| SignError::Library(e).to_string())?;
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, &CTX_V03)
        .map_err(|e| SignError::Library(e).to_string())?;
    Ok(sig.to_vec())
}

/// Deterministic ML-DSA signing under the FROZEN v0.2 context
/// ([`CTX_V02`]) — replay material for the paused v0.2 chain only
/// (vidi-index / vidi-sdk legacy builders / the v0.2 test fixtures). Never
/// use it for anything the v0.3 network accepts.
pub fn sign_v02(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    reject_all_zero(sk).map_err(|e| e.to_string())?;
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
        .map_err(|e| SignError::Library(e).to_string())?;
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, CTX_V02)
        .map_err(|e| SignError::Library(e).to_string())?;
    Ok(sig.to_vec())
}

/// sign + immediate self-verification against the caller-provided public key.
/// [`SignError::SelfVerifyFailed`] is fatal by contract: the miner stops
/// producing blocks, the wallet exits non-zero. `pk` is passed in (the caller
/// already holds it) — never re-derived here.
pub fn sign_checked(sk: &[u8], pk: &[u8], msg: &[u8]) -> Result<Vec<u8>, SignError> {
    reject_all_zero(sk)?;
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr).map_err(SignError::Library)?;
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, &CTX_V03)
        .map_err(SignError::Library)?;
    let sig = sig.to_vec();
    if !verify(pk, msg, &sig) {
        return Err(SignError::SelfVerifyFailed);
    }
    Ok(sig)
}

/// Verify under the NETWORK-derived v0.3 context — see [`CTX_V03`].
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with_ctx(pk, msg, sig, &CTX_V03)
}

/// Verify under an EXPLICIT context — the auditor's face:
/// `vidi-verify --network <name>` derives `name || "/v0.1/sig/v1"` and audits
/// chains from any network with one binary. Consensus never calls this.
pub fn verify_with_ctx(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; SIG_LEN]>::try_from(sig) else {
        return false;
    };
    pk.verify(msg, &sig_arr, ctx)
}

// ---------------------------------------------------------------------------
// Gossip node-identity auth (audit P1-14) — ONLY-ADD face
// ---------------------------------------------------------------------------

/// Canonical ASCII preimage for the gossip node-identity auth challenge.
/// The `scheme 57` line keeps the ML-DSA-87 (0x57 = 'W' = 87) binding
/// machine-checkable through [`scheme_of`], same as every other signature
/// face (red line 7: single parameter set, preimage-bound). The nonce is
/// the fresh 32B challenge the verifying side generated; signing goes
/// through [`sign`] / [`verify`] (deterministic rnd=0, v0.3 context).
pub fn node_auth_preimage(nonce: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for b in nonce {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("scheme {SCHEME_HEX}\nkind node-auth\nnonce {hex}\n")
}

/// Verify under the FROZEN v0.2 context — frozen-chain replay only.
pub fn verify_v02(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; SIG_LEN]>::try_from(sig) else {
        return false;
    };
    pk.verify(msg, &sig_arr, CTX_V02)
}

// ---------------- vr (verify-response) challenge signatures ----------------
//
// ONE-implementation contract: the miner
// SIGNS and the ordering VERIFIES through THESE functions — the preimage
// builder is shared, never duplicated across the two binaries (a second
// implementation would be a drift surface on the one byte string that
// attributes a verify verdict to a key).

/// Domain-separation string for verify-response signatures. Sits at the head
/// of every preimage, so a signature made for one purpose can never verify
/// under another (same discipline as `pow_seed_with_domain`'s DOM string).
pub const DOM_VR_SIG_V1: &[u8] = b"vidi/test/v0/verify-sig/v1";

/// The exact fields a verify verdict binds: the delegated REQUEST (seed,
/// nonce, height, miner — a signature cannot be transplanted onto another
/// block or another requesting node) and the FULL VERDICT (ok + toks +
/// logits_digest + pow_digest + prompt_sha — a LYING vote, including a lying
/// rejection, is attributable to its key).
pub struct VrSignFields<'a> {
    pub seed: &'a [u8; 32],
    pub nonce: u64,
    pub height: u64,
    pub miner: &'a [u8; 33],
    pub ok: bool,
    /// ok=true: EXACTLY 4 token ids. ok=false: this field is IGNORED and the
    /// preimage carries four zero i64s (both sides through the same builder).
    pub toks: &'a [i64],
    /// ok=true: 64-hex sha256 of the logits; decoded to 32 raw bytes (decode
    /// failure = construction error, fail-closed). ok=false: ignored, zeroed.
    pub logits_digest_hex: &'a str,
    /// ok=true: 64-hex pow digest. ok=false: ignored, zeroed.
    pub pow_digest_hex: &'a str,
    /// ok=true: 64-hex prompt sha. ok=false: ignored, zeroed.
    pub prompt_sha_hex: &'a str,
    /// Additive section: (seed, logits_digest) pairs for the extra work units
    /// the leg verified alongside the block unit (the activation-gated
    /// vouch-work answers). The preimage appends a u64-LE count, then 32B
    /// seed || 32B logits per pair in slice order. An EMPTY section appends
    /// NOTHING — the preimage is byte-identical to the legacy field set
    /// (consensus-critical: every verdict minted before this section shipped
    /// keeps verifying, and a legacy leg that never heard of the section keeps
    /// signing it). The section is ok-independent: a rejection vote that
    /// carried vouch forwards still binds their (seed, logits) pairs.
    pub extra: &'a [([u8; 32], [u8; 32])],
}

fn vr_hex32(field: &str, name: &str) -> Result<[u8; 32], String> {
    let b = crate::tx::hex_to_bytes(field).map_err(|e| format!("vr sig {name} hex: {e}"))?;
    <[u8; 32]>::try_from(b).map_err(|_| format!("vr sig {name} not 32B"))
}

/// Build the signed byte string. ok=false pins toks/digests to ZEROES through
/// the same code path on both sides — a rejection vote is fully bound by
/// (request, ok) alone, by construction.
pub fn vr_sig_preimage(f: &VrSignFields) -> Result<Vec<u8>, String> {
    let mut b = Vec::with_capacity(DOM_VR_SIG_V1.len() + 32 + 8 + 8 + 33 + 1 + 32 + 96);
    b.extend_from_slice(DOM_VR_SIG_V1);
    b.extend_from_slice(f.seed);
    b.extend_from_slice(&f.nonce.to_le_bytes());
    b.extend_from_slice(&f.height.to_le_bytes());
    b.extend_from_slice(f.miner);
    b.push(u8::from(f.ok));
    if f.ok {
        if f.toks.len() != 4 {
            return Err(format!(
                "vr sig toks holds {} entries, exactly 4 required",
                f.toks.len()
            ));
        }
        for t in f.toks {
            b.extend_from_slice(&t.to_le_bytes());
        }
        b.extend_from_slice(&vr_hex32(f.logits_digest_hex, "logits_digest")?);
        b.extend_from_slice(&vr_hex32(f.pow_digest_hex, "pow_digest")?);
        b.extend_from_slice(&vr_hex32(f.prompt_sha_hex, "prompt_sha")?);
    } else {
        b.extend_from_slice(&[0u8; 32]); // toks slot (4 x i64 LE, zeroed)
        b.extend_from_slice(&[0u8; 32]); // logits_digest slot
        b.extend_from_slice(&[0u8; 32]); // pow_digest slot
        b.extend_from_slice(&[0u8; 32]); // prompt_sha slot
    }
    // Additive tail (activation-gated vouch-work answers): an EMPTY section
    // appends nothing — legacy byte-identity — while a non-empty section is
    // the u64-LE pair count, then seed (32B) || logits (32B) per pair in
    // slice order.
    if !f.extra.is_empty() {
        b.extend_from_slice(&(f.extra.len() as u64).to_le_bytes());
        for (seed, logits) in f.extra {
            b.extend_from_slice(seed);
            b.extend_from_slice(logits);
        }
    }
    Ok(b)
}

/// Miner side: sign the verdict (deterministic ML-DSA-87 under CTX_V03).
pub fn vr_sig_sign(sk: &[u8], f: &VrSignFields) -> Result<Vec<u8>, String> {
    sign(sk, &vr_sig_preimage(f)?)
}

/// Ordering side: verify the verdict against the claimed public key. Pure
/// boolean like [`verify`] — the caller supplies the pk it wants to hold
/// accountable (after its own addr_of_pk(pk) == miner binding check).
pub fn vr_sig_verify(pk: &[u8], f: &VrSignFields, sig: &[u8]) -> bool {
    match vr_sig_preimage(f) {
        Ok(msg) => verify(pk, &msg, sig),
        Err(_) => false,
    }
}

/// v2 lead byte. The v2 preimage is `[0x02] || [`vr_sig_preimage`] ||
/// duration_ms u64 LE`: the lead version-separates the two preimage spaces
/// (a v1 preimage opens with the `DOM_VR_SIG_V1` string, never 0x02, and a
/// v2 preimage never opens with the domain string), so one signature can
/// never verify under both. `duration_ms` is wall-clock verify telemetry —
/// signature payload only; consensus arithmetic never reads it.
pub const VR_SIG_V2_LEAD: u8 = 0x02;

/// v2 preimage builder: the v1 field sequence EXACTLY (through the same
/// one shared [`vr_sig_preimage`] builder — never a second field encoder),
/// with the v2 lead byte in front and the duration appended. v1 keeps its
/// exact current bytes.
pub fn vr_sig_preimage_v2(f: &VrSignFields, duration_ms: u64) -> Result<Vec<u8>, String> {
    let v1 = vr_sig_preimage(f)?;
    let mut b = Vec::with_capacity(1 + v1.len() + 8);
    b.push(VR_SIG_V2_LEAD);
    b.extend_from_slice(&v1);
    b.extend_from_slice(&duration_ms.to_le_bytes());
    Ok(b)
}

/// v2 miner side: sign the verdict with the duration bound in (same
/// deterministic ML-DSA-87 context as v1).
pub fn vr_sig_sign_v2(sk: &[u8], f: &VrSignFields, duration_ms: u64) -> Result<Vec<u8>, String> {
    sign(sk, &vr_sig_preimage_v2(f, duration_ms)?)
}

/// v2 ordering side: verify against the v2 preimage.
pub fn vr_sig_verify_v2(pk: &[u8], f: &VrSignFields, duration_ms: u64, sig: &[u8]) -> bool {
    match vr_sig_preimage_v2(f, duration_ms) {
        Ok(msg) => verify(pk, &msg, sig),
        Err(_) => false,
    }
}

/// Version dispatch (ONE entry point for faces that may carry either
/// era): a v2 verdict (`duration_ms = Some`) is verified ONLY against the
/// v2 preimage, and the v2 path fail-closes unless the built bytes open
/// with [`VR_SIG_V2_LEAD`] — a v2-labelled face whose preimage does not
/// carry the lead is refused, never coerced to v1. `duration_ms = None`
/// verifies the legacy v1 bytes exactly. An ambiguous try-both is
/// deliberately absent: a signature verifies under one preimage space or
/// it is invalid.
pub fn vr_sig_verify_dispatch(
    pk: &[u8],
    f: &VrSignFields,
    duration_ms: Option<u64>,
    sig: &[u8],
) -> bool {
    match duration_ms {
        Some(d) => match vr_sig_preimage_v2(f, d) {
            Ok(msg) if msg.first() == Some(&VR_SIG_V2_LEAD) => verify(pk, &msg, sig),
            _ => false,
        },
        None => vr_sig_verify(pk, f, sig),
    }
}

/// Domain separator for the signed pack report: a miner's
/// "running pack" claim. Deliberately independent from the verify-verdict
/// preimage ([`DOM_VR_SIG_V1`]) — that preimage is frozen by an earlier
/// ruling, and a pack report is a different fact that gets its own signed
/// string.
pub const DOM_PACK_REPORT_V1: &[u8] = b"vidi/mainnet/v0.3/pack-report/v1";

/// The fields a pack report binds: the reporting miner's address, the
/// full 64-hex wq digest of the pack it claims to run, and the height the
/// claim was made at (the verify request's height — an old report cannot be
/// replayed as fresh).
pub struct PackReportFields<'a> {
    pub addr: &'a [u8; 33],
    pub digest_hex: &'a str,
    pub height: u64,
}

fn pack_hex32(field: &str, name: &str) -> Result<[u8; 32], String> {
    let b = crate::tx::hex_to_bytes(field).map_err(|e| format!("pack report {name} hex: {e}"))?;
    <[u8; 32]>::try_from(b).map_err(|_| format!("pack report {name} not 32B"))
}

/// Fixed-slot preimage: DOM | addr(33) | height LE(8) | digest(32 raw).
pub fn pack_report_preimage(f: &PackReportFields) -> Result<Vec<u8>, String> {
    let d = pack_hex32(f.digest_hex, "digest")?;
    let mut b = Vec::with_capacity(DOM_PACK_REPORT_V1.len() + 33 + 8 + 32);
    b.extend_from_slice(DOM_PACK_REPORT_V1);
    b.extend_from_slice(f.addr);
    b.extend_from_slice(&f.height.to_le_bytes());
    b.extend_from_slice(&d);
    Ok(b)
}

/// Miner side: sign the report with its key (same ctx as every other signature).
pub fn pack_report_sign(sk: &[u8], f: &PackReportFields) -> Result<Vec<u8>, String> {
    sign(sk, &pack_report_preimage(f)?)
}

/// Ordering side: verify against the pk it holds the miner accountable for.
/// Pure boolean like [`verify`]; a malformed digest is a refusal, not a panic.
pub fn pack_report_verify(pk: &[u8], f: &PackReportFields, sig: &[u8]) -> bool {
    match pack_report_preimage(f) {
        Ok(msg) => verify(pk, &msg, sig),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Verifier recompute receipt.
//
// A verifier endpoint signs, for each full recompute, a receipt that carries the
// whole re-execution input so the receipt is itself a challenge artifact: a
// third party can take `seed`+`miner`+`height`, re-run, and check `toks`/
// `logits`/`pow`. This makes a delegated verdict ATTRIBUTABLE and
// independently re-runnable — it does NOT make the accepting node trustless
// (a lying endpoint can sign a false receipt; the value is that the lie is
// signed and recheckable).
//
// Deliberately INDEPENDENT from the frozen verdict preimage
// ([`DOM_VR_SIG_V1`], frozen by an earlier ruling) and from the pack report
// ([`DOM_PACK_REPORT_V1`]): a receipt is a different fact and gets its own
// signed string.
// ---------------------------------------------------------------------------

/// Recompute-receipt domain.
pub const DOM_VERIFY_RECEIPT_V1: &[u8] = b"vidi/mainnet/v0.3/verify-receipt/v1";

/// The fields a recompute receipt binds. Fixed slots, len-prefixed nowhere —
/// the byte string is the preimage.
pub struct VerifyReceiptFields<'a> {
    /// The verifier endpoint's 33-byte address (derived from its pk).
    pub endpoint_addr: &'a [u8; 33],
    /// The block height the recompute was for.
    pub height: u64,
    /// The PoW seed the recompute started from.
    pub seed: &'a [u8; 32],
    /// The hit miner's 33-byte address (whose block was verified).
    pub miner: &'a [u8; 33],
    /// The four output tokens (exactly four).
    pub toks: &'a [i64],
    /// The logits digest, 64 lowercase hex.
    pub logits_digest_hex: &'a str,
    /// The pow digest, 64 lowercase hex.
    pub pow_digest_hex: &'a str,
    /// The verdict (true = recompute matched the header).
    pub ok: bool,
}

fn vr_receipt_hex32(field: &str, name: &str) -> Result<[u8; 32], String> {
    let b =
        crate::tx::hex_to_bytes(field).map_err(|e| format!("verify receipt {name} hex: {e}"))?;
    <[u8; 32]>::try_from(b).map_err(|_| format!("verify receipt {name} not 32B"))
}

/// Fixed-slot preimage:
/// `DOM ‖ endpoint_addr(33) ‖ height LE(8) ‖ seed(32) ‖ miner(33) ‖ toks(4×i64 LE=32) ‖ logits(32) ‖ pow(32) ‖ ok(1)`.
pub fn verify_receipt_preimage(f: &VerifyReceiptFields) -> Result<Vec<u8>, String> {
    if f.toks.len() != 4 {
        return Err(format!("verify receipt toks length {} != 4", f.toks.len()));
    }
    let ld = vr_receipt_hex32(f.logits_digest_hex, "logits_digest")?;
    let pd = vr_receipt_hex32(f.pow_digest_hex, "pow_digest")?;
    let mut b =
        Vec::with_capacity(DOM_VERIFY_RECEIPT_V1.len() + 33 + 8 + 32 + 33 + 32 + 32 + 32 + 1);
    b.extend_from_slice(DOM_VERIFY_RECEIPT_V1);
    b.extend_from_slice(f.endpoint_addr);
    b.extend_from_slice(&f.height.to_le_bytes());
    b.extend_from_slice(f.seed);
    b.extend_from_slice(f.miner);
    for t in f.toks {
        b.extend_from_slice(&t.to_le_bytes());
    }
    b.extend_from_slice(&ld);
    b.extend_from_slice(&pd);
    b.push(if f.ok { 1 } else { 0 });
    Ok(b)
}

/// Verifier side: sign the recompute receipt (same ctx as every other signature).
pub fn verify_receipt_sign(sk: &[u8], f: &VerifyReceiptFields) -> Result<Vec<u8>, String> {
    sign(sk, &verify_receipt_preimage(f)?)
}

/// Ordering side: verify against the pk the endpoint is accountable for. Pure
/// boolean like [`verify`]; a malformed field is a refusal, not a panic.
pub fn verify_receipt_verify(pk: &[u8], f: &VerifyReceiptFields, sig: &[u8]) -> bool {
    match verify_receipt_preimage(f) {
        Ok(msg) => verify(pk, &msg, sig),
        Err(_) => false,
    }
}

#[cfg(test)]
mod pack_report_tests {
    use super::*;

    fn digest_hex() -> String {
        "ab".repeat(32)
    }

    /// Sign/verify roundtrip, then every bound field tampered one at a time
    /// must break verification.
    #[test]
    fn pack_report_binds_addr_digest_and_height() {
        let (sk, pk) = keypair_from_seed(&[0x21u8; 32]);
        let addr = crate::v03::addr_bytes_of_pk(&pk);
        let d = digest_hex();
        let f = PackReportFields {
            addr: &addr,
            digest_hex: &d,
            height: 47,
        };
        let sig = pack_report_sign(&sk, &f).expect("sign");
        assert!(pack_report_verify(&pk, &f, &sig), "honest report verifies");

        let addr2 = crate::v03::addr_bytes_of_pk(&keypair_from_seed(&[0x22u8; 32]).1);
        assert!(
            !pack_report_verify(
                &pk,
                &PackReportFields {
                    addr: &addr2,
                    digest_hex: &d,
                    height: 47
                },
                &sig
            ),
            "another address must not carry this report"
        );
        let d2 = "cd".repeat(32);
        assert!(
            !pack_report_verify(
                &pk,
                &PackReportFields {
                    addr: &addr,
                    digest_hex: &d2,
                    height: 47
                },
                &sig
            ),
            "another digest must not carry this report"
        );
        assert!(
            !pack_report_verify(
                &pk,
                &PackReportFields {
                    addr: &addr,
                    digest_hex: &d,
                    height: 48
                },
                &sig
            ),
            "another height must not carry this report"
        );
    }

    /// A malformed digest is a refusal (no panic), and the error names it.
    #[test]
    fn pack_report_rejects_a_malformed_digest() {
        let addr = [1u8; 33];
        for bad in ["", "zz", &"ab".repeat(31), &"ab".repeat(33)] {
            let f = PackReportFields {
                addr: &addr,
                digest_hex: bad,
                height: 1,
            };
            assert!(
                pack_report_preimage(&f).is_err(),
                "malformed digest accepted: {bad:?}"
            );
            assert!(!pack_report_verify(&[2u8; 2592], &f, &[0u8; 4627]));
        }
    }

    /// Domain separation: a verify-verdict signature does not verify as a pack
    /// report, even with the same key and all-zero-ish inputs — the two signed
    /// strings are distinct facts.
    #[test]
    fn pack_report_domain_is_separate_from_vr_sig() {
        let (sk, pk) = keypair_from_seed(&[0x23u8; 32]);
        let addr = crate::v03::addr_bytes_of_pk(&pk);
        let f = PackReportFields {
            addr: &addr,
            digest_hex: &"00".repeat(32),
            height: 0,
        };
        let pre = pack_report_preimage(&f).expect("preimage");
        assert!(pre.starts_with(DOM_PACK_REPORT_V1));
        assert!(!pre.starts_with(DOM_VR_SIG_V1));
        // A signature over the pack preimage must not verify under vr_sig's
        // builder for the same-shaped fields (different domain bytes).
        let sig = pack_report_sign(&sk, &f).expect("sign");
        let vr = VrSignFields {
            seed: &[0u8; 32],
            nonce: 0,
            height: 0,
            miner: &addr,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &[],
        };
        assert!(
            !vr_sig_verify(&pk, &vr, &sig),
            "cross-domain signature must fail"
        );
    }
}

#[cfg(test)]
mod vr_sig_tests {
    use super::*;

    #[allow(clippy::too_many_arguments)] // keep: the allow is the chosen fix form; a parameter struct is the alternative under the lint
    fn ok_fields<'a>(
        seed: &'a [u8; 32],
        nonce: u64,
        height: u64,
        miner: &'a [u8; 33],
        toks: &'a [i64],
        lg: &'a str,
        pw: &'a str,
        ps: &'a str,
    ) -> VrSignFields<'a> {
        VrSignFields {
            seed,
            nonce,
            height,
            miner,
            ok: true,
            toks,
            logits_digest_hex: lg,
            pow_digest_hex: pw,
            prompt_sha_hex: ps,
            extra: &[],
        }
    }

    /// Preimage pin core: sign/verify roundtrip, then EVERY preimage field
    /// tampered one at a time must break verification (the signature binds
    /// the request AND the verdict, field by field).
    #[test]
    fn vr_sig_binds_request_and_verdict_field_by_field() {
        let lg = "11".repeat(32);
        let pw = "22".repeat(32);
        let ps = "33".repeat(32);
        let seed = [7u8; 32];
        let miner = [9u8; 33];
        let toks = [35i64, 544, 863, 1773];
        let (sk, pk) = keypair_from_seed(&[3u8; 32]);
        let f = ok_fields(&seed, 42, 7, &miner, &toks, &lg, &pw, &ps);
        let sig = vr_sig_sign(&sk, &f).expect("sign");
        assert!(vr_sig_verify(&pk, &f, &sig), "honest verdict verifies");

        // request-side tampering (a signature transplanted onto another
        // block or another miner must fail)
        let seed2 = [8u8; 32];
        assert!(!vr_sig_verify(
            &pk,
            &ok_fields(&seed2, 42, 7, &miner, &toks, &lg, &pw, &ps),
            &sig
        ));
        assert!(!vr_sig_verify(
            &pk,
            &ok_fields(&seed, 43, 7, &miner, &toks, &lg, &pw, &ps),
            &sig
        ));
        assert!(!vr_sig_verify(
            &pk,
            &ok_fields(&seed, 42, 8, &miner, &toks, &lg, &pw, &ps),
            &sig
        ));
        let miner2 = [10u8; 33];
        assert!(!vr_sig_verify(
            &pk,
            &ok_fields(&seed, 42, 7, &miner2, &toks, &lg, &pw, &ps),
            &sig
        ));

        // verdict-side tampering (a lying verdict cannot ride a real key's
        // signature)
        let toks2 = [35i64, 544, 864, 1773];
        assert!(!vr_sig_verify(
            &pk,
            &ok_fields(&seed, 42, 7, &miner, &toks2, &lg, &pw, &ps),
            &sig
        ));
        let lg2 = "44".repeat(32);
        let pw2 = "23".repeat(32);
        let ps2 = "34".repeat(32);
        let mut flipped = VrSignFields {
            seed: &seed,
            nonce: 42,
            height: 7,
            miner: &miner,
            ok: true,
            toks: &toks,
            logits_digest_hex: &lg2,
            pow_digest_hex: &pw,
            prompt_sha_hex: &ps,
            extra: &[],
        };
        assert!(!vr_sig_verify(&pk, &flipped, &sig), "logits_digest flip");
        flipped.logits_digest_hex = &lg;
        flipped.pow_digest_hex = &pw2;
        assert!(!vr_sig_verify(&pk, &flipped, &sig), "pow_digest flip");
        flipped.pow_digest_hex = &pw;
        flipped.prompt_sha_hex = &ps2;
        assert!(!vr_sig_verify(&pk, &flipped, &sig), "prompt_sha flip");
    }

    /// ok=false votes are bound by (request, ok) alone — both sides see the
    /// same zeroed verdict slot, and an ok=true preimage never verifies as
    /// ok=false (the verdict flip IS the preimage flip).
    #[test]
    fn vr_sig_rejection_votes_are_bound_too() {
        let seed = [7u8; 32];
        let miner = [9u8; 33];
        let (sk, pk) = keypair_from_seed(&[4u8; 32]);
        let rej = VrSignFields {
            seed: &seed,
            nonce: 1,
            height: 2,
            miner: &miner,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &[],
        };
        let sig = vr_sig_sign(&sk, &rej).expect("sign rejection");
        assert!(vr_sig_verify(&pk, &rej, &sig));
        // same rejection for a different height must not verify
        let rej2 = VrSignFields {
            seed: &seed,
            nonce: 1,
            height: 3,
            miner: &miner,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &[],
        };
        assert!(!vr_sig_verify(&pk, &rej2, &sig));
        // ok=false with garbage hex fields constructs identically (fields ignored)
        let rej3 = VrSignFields {
            seed: &seed,
            nonce: 1,
            height: 2,
            miner: &miner,
            ok: false,
            toks: &[1, 2, 3],
            logits_digest_hex: "zz",
            pow_digest_hex: "",
            prompt_sha_hex: "not-hex",
            extra: &[],
        };
        assert_eq!(
            vr_sig_preimage(&rej).unwrap(),
            vr_sig_preimage(&rej3).unwrap()
        );
        // ok=true with a bad hex field is a CONSTRUCTION error (fail-closed),
        // never a silently-zeroed signature
        let bad = VrSignFields {
            seed: &seed,
            nonce: 1,
            height: 2,
            miner: &miner,
            ok: true,
            toks: &[1, 2, 3, 4],
            logits_digest_hex: "zz",
            pow_digest_hex: &"22".repeat(32),
            prompt_sha_hex: &"33".repeat(32),
            extra: &[],
        };
        assert!(vr_sig_preimage(&bad).is_err());
        assert!(vr_sig_sign(&sk, &bad).is_err());
        // ok=true with a wrong toks count is a construction error too
        let badcnt = VrSignFields {
            seed: &seed,
            nonce: 1,
            height: 2,
            miner: &miner,
            ok: true,
            toks: &[1, 2, 3],
            logits_digest_hex: &"11".repeat(32),
            pow_digest_hex: &"22".repeat(32),
            prompt_sha_hex: &"33".repeat(32),
            extra: &[],
        };
        assert!(vr_sig_preimage(&badcnt).is_err());
    }

    /// Legacy byte-identity pin (consensus-critical): with an EMPTY extra
    /// section the preimage bytes are EXACTLY the legacy field-set layout —
    /// DOM || seed || nonce LE || height LE || miner || ok || [4 x toks LE ||
    /// logits || pow || prompt | four zeroed slots] — with nothing appended.
    /// Hand-built expected vectors for both the ok=true and the ok=false
    /// shape, so a regression that starts appending for empty extra (or
    /// reorders any legacy field) fails here.
    #[test]
    fn vr_sig_empty_extra_preimage_is_legacy_byte_identical() {
        let seed = [7u8; 32];
        let miner = [9u8; 33];
        let toks = [35i64, 544, 863, 1773];
        let lg = "11".repeat(32);
        let pw = "22".repeat(32);
        let ps = "33".repeat(32);

        // ok=true legacy layout, hand-built
        let f = ok_fields(&seed, 42, 7, &miner, &toks, &lg, &pw, &ps);
        let mut want = Vec::new();
        want.extend_from_slice(DOM_VR_SIG_V1);
        want.extend_from_slice(&seed);
        want.extend_from_slice(&42u64.to_le_bytes());
        want.extend_from_slice(&7u64.to_le_bytes());
        want.extend_from_slice(&miner);
        want.push(1u8);
        for t in &toks {
            want.extend_from_slice(&t.to_le_bytes());
        }
        want.extend_from_slice(&[0x11u8; 32]); // logits_digest
        want.extend_from_slice(&[0x22u8; 32]); // pow_digest
        want.extend_from_slice(&[0x33u8; 32]); // prompt_sha
        assert_eq!(
            vr_sig_preimage(&f).unwrap(),
            want,
            "empty extra must append nothing on the ok=true shape"
        );

        // ok=false legacy layout, hand-built (zeroed verdict slots)
        let rej = VrSignFields {
            seed: &seed,
            nonce: 42,
            height: 7,
            miner: &miner,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &[],
        };
        let mut want_rej = Vec::new();
        want_rej.extend_from_slice(DOM_VR_SIG_V1);
        want_rej.extend_from_slice(&seed);
        want_rej.extend_from_slice(&42u64.to_le_bytes());
        want_rej.extend_from_slice(&7u64.to_le_bytes());
        want_rej.extend_from_slice(&miner);
        want_rej.push(0u8);
        want_rej.extend_from_slice(&[0u8; 32]); // toks slot
        want_rej.extend_from_slice(&[0u8; 32]); // logits_digest slot
        want_rej.extend_from_slice(&[0u8; 32]); // pow_digest slot
        want_rej.extend_from_slice(&[0u8; 32]); // prompt_sha slot
        assert_eq!(
            vr_sig_preimage(&rej).unwrap(),
            want_rej,
            "empty extra must append nothing on the ok=false shape"
        );
    }

    /// Non-empty extra section: the preimage is legacy-prefix || u64-LE count
    /// || 64 bytes (seed || logits) per pair; a sign/verify roundtrip holds,
    /// tampering ONE logits byte inside a pair breaks verification, dropping
    /// the section from the expected fields breaks verification, and the
    /// section binds on a rejection vote too (ok-independent).
    #[test]
    fn vr_sig_extra_pairs_extend_the_preimage_and_bind() {
        let seed = [7u8; 32];
        let miner = [9u8; 33];
        let toks = [35i64, 544, 863, 1773];
        let lg = "11".repeat(32);
        let pw = "22".repeat(32);
        let ps = "33".repeat(32);
        let extra: [([u8; 32], [u8; 32]); 2] =
            [([1u8; 32], [0xAAu8; 32]), ([2u8; 32], [0xBBu8; 32])];
        let (sk, pk) = keypair_from_seed(&[5u8; 32]);

        let f = VrSignFields {
            seed: &seed,
            nonce: 42,
            height: 7,
            miner: &miner,
            ok: true,
            toks: &toks,
            logits_digest_hex: &lg,
            pow_digest_hex: &pw,
            prompt_sha_hex: &ps,
            extra: &extra,
        };
        let legacy = vr_sig_preimage(&VrSignFields {
            seed: &seed,
            nonce: 42,
            height: 7,
            miner: &miner,
            ok: true,
            toks: &toks,
            logits_digest_hex: &lg,
            pow_digest_hex: &pw,
            prompt_sha_hex: &ps,
            extra: &[],
        })
        .unwrap();
        let pre = vr_sig_preimage(&f).unwrap();
        assert_eq!(
            pre.len(),
            legacy.len() + 8 + 2 * 64,
            "8B count + 64B per pair"
        );
        assert!(pre.starts_with(&legacy), "extra is an APPEND-only tail");
        // exact tail layout: u64-LE count, then seed||logits per pair
        let mut want_tail = Vec::new();
        want_tail.extend_from_slice(&2u64.to_le_bytes());
        for (s, l) in &extra {
            want_tail.extend_from_slice(s);
            want_tail.extend_from_slice(l);
        }
        assert_eq!(&pre[legacy.len()..], &want_tail[..]);

        // roundtrip, then tamper one logits byte inside a pair
        let sig = vr_sig_sign(&sk, &f).expect("sign with extra pairs");
        assert!(
            vr_sig_verify(&pk, &f, &sig),
            "honest verdict with extra pairs verifies"
        );
        let mut tampered_logits = [0xBBu8; 32];
        tampered_logits[0] = 0xBC;
        let tampered = [([1u8; 32], [0xAAu8; 32]), ([2u8; 32], tampered_logits)];
        assert!(
            !vr_sig_verify(
                &pk,
                &VrSignFields {
                    seed: &seed,
                    nonce: 42,
                    height: 7,
                    miner: &miner,
                    ok: true,
                    toks: &toks,
                    logits_digest_hex: &lg,
                    pow_digest_hex: &pw,
                    prompt_sha_hex: &ps,
                    extra: &tampered,
                },
                &sig
            ),
            "tampered extra logits byte must break verification"
        );
        assert!(
            !vr_sig_verify(
                &pk,
                &VrSignFields {
                    seed: &seed,
                    nonce: 42,
                    height: 7,
                    miner: &miner,
                    ok: true,
                    toks: &toks,
                    logits_digest_hex: &lg,
                    pow_digest_hex: &pw,
                    prompt_sha_hex: &ps,
                    extra: &[],
                },
                &sig
            ),
            "dropping the extra section from the expected fields must break verification"
        );

        // the section binds on a rejection vote too (ok-independent tail)
        let rej_extra = [([3u8; 32], [0xCCu8; 32])];
        let rej = VrSignFields {
            seed: &seed,
            nonce: 42,
            height: 7,
            miner: &miner,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &rej_extra,
        };
        let rej_sig = vr_sig_sign(&sk, &rej).expect("sign rejection with extra pairs");
        assert!(vr_sig_verify(&pk, &rej, &rej_sig));
        assert!(
            !vr_sig_verify(
                &pk,
                &VrSignFields {
                    seed: &seed,
                    nonce: 42,
                    height: 7,
                    miner: &miner,
                    ok: false,
                    toks: &[],
                    logits_digest_hex: "",
                    pow_digest_hex: "",
                    prompt_sha_hex: "",
                    extra: &[],
                },
                &rej_sig
            ),
            "a rejection signature carrying extra pairs must not verify as pair-free"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(i: u8) -> [u8; 32] {
        std::array::from_fn(|k| (k as u64 * 7 + i as u64) as u8)
    }

    /// bytes_save writes keys owner-only from birth (0600 on
    /// Unix) — the class closure at the shared write path. (The gate runs on
    /// Windows; this pin executes on the Linux deployment hosts at deploy
    /// verification.)
    #[test]
    #[cfg(unix)]
    fn bytes_save_lands_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vidi-keys-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("key.bin");
        bytes_save(&p, &[7u8; 16]).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "key bytes must land 0600, got {:o}",
            mode & 0o777
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The envelope roundtrip: bytes_save → sk_load returns the exact bytes;
    /// ANY single flipped byte anywhere in the payload is a typed load
    /// failure (the seed-region bit-rot class that used to load as a valid
    /// DIFFERENT identity); a truncated envelope is typed too; and legacy
    /// bare bytes still load unchanged (fleet compat — no pre-existing key
    /// is orphaned by the format upgrade).
    #[test]
    fn keyfile_envelope_roundtrip_tamper_and_legacy_compat() {
        let dir = std::env::temp_dir().join(format!("vidi-keys-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sk: Vec<u8> = (0..64).map(|i| (i * 7 + 3) as u8).collect();
        let p = dir.join("env.key");
        bytes_save(&p, &sk).unwrap();
        let raw = std::fs::read(&p).unwrap();
        assert!(raw.starts_with(KEYFILE_MAGIC), "envelope magic present");
        assert_eq!(
            raw.len(),
            KEYFILE_OVERHEAD + sk.len(),
            "envelope = magic + sha256 + key bytes"
        );
        assert_eq!(sk_load(&p).unwrap(), sk, "roundtrip is byte-exact");

        // flip one byte inside the KEY region (simulated seed-region rot)
        let mut rot = raw.clone();
        let key_start = KEYFILE_MAGIC.len() + 32;
        rot[key_start + 5] ^= 0x01;
        let rotp = dir.join("rot.key");
        std::fs::write(&rotp, &rot).unwrap();
        let e = sk_load(&rotp).unwrap_err();
        assert!(
            e.to_string().contains("integrity"),
            "corrupted key material must fail typed on the digest: {e}"
        );

        // flip one byte of the DIGEST itself — same typed failure
        let mut dig = raw.clone();
        dig[KEYFILE_MAGIC.len()] ^= 0x80;
        let digp = dir.join("dig.key");
        std::fs::write(&digp, &dig).unwrap();
        assert!(sk_load(&digp).is_err(), "tampered digest must fail typed");

        // truncated envelope: magic present, body short
        let tp = dir.join("trunc.key");
        std::fs::write(&tp, &raw[..KEYFILE_MAGIC.len() + 10]).unwrap();
        assert!(sk_load(&tp).is_err(), "truncated envelope must fail typed");

        // legacy bare bytes load unchanged
        let lp = dir.join("bare.key");
        std::fs::write(&lp, &sk).unwrap();
        assert_eq!(
            sk_load(&lp).unwrap(),
            sk,
            "legacy bare key files must keep loading (fleet compat)"
        );

        // exclusive create: a second save on the same path is an error
        assert!(
            bytes_save(&p, &sk).is_err(),
            "bytes_save must refuse to clobber an existing key file"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The load-time gate refuses a group-readable key and
    /// accepts a 0600 one (Unix face; Windows face = the icacls ACL check).
    #[test]
    #[cfg(unix)]
    fn sk_permissions_ok_enforces_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vidi-keys-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("key.bin");
        std::fs::write(&p, vec![0u8; 32]).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(sk_permissions_ok(&p).is_err(), "0644 key must be refused");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(sk_permissions_ok(&p).is_ok(), "0600 key must pass");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Windows face of the same gate — the SDDL-by-SID scan has no Unix
    /// counterpart, so without this test it ran with zero coverage on every
    /// platform (the mode-bit pins above are all #[cfg(unix)]). Faces:
    /// a file hardened to owner-only (what keygen births) passes; a file
    /// granted to Everyone must be refused, with the offending trustee SID
    /// named in the verdict. Both the grant and the harden use the *SID
    /// form (*S-1-1-0 = Everyone), locale-independent. A raw temp-dir file
    /// is NOT the control: profile-inherited ACLs legitimately vary per
    /// machine (this box's temp carries inherited grants to foreign
    /// account SIDs), and the gate refuses any trustee beyond
    /// owner/SYSTEM/Administrators — the hardened face is the real
    /// pass face, exactly the state keygen produces.
    #[test]
    #[cfg(windows)]
    fn sk_permissions_ok_windows_acl_faces() {
        let dir = std::env::temp_dir().join(format!("vidi-keys-perm-win-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok_key = dir.join("ok.key");
        std::fs::write(&ok_key, vec![0u8; 32]).unwrap();
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrator".into());
        let harden = std::process::Command::new("icacls")
            .arg(&ok_key)
            .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
            .output()
            .expect("run icacls");
        assert!(
            harden.status.success(),
            "icacls harden failed: {}",
            String::from_utf8_lossy(&harden.stdout)
        );
        assert!(
            sk_permissions_ok(&ok_key).is_ok(),
            "an owner-hardened file (the birth state) must pass the gate"
        );

        let bad_key = dir.join("bad.key");
        std::fs::write(&bad_key, vec![0u8; 32]).unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&bad_key)
            .args(["/grant", "*S-1-1-0:(R)"]) // Everyone, by SID — locale-neutral grant
            .output()
            .expect("run icacls");
        assert!(
            grant.status.success(),
            "icacls grant Everyone failed: {}",
            String::from_utf8_lossy(&grant.stdout)
        );
        let err = sk_permissions_ok(&bad_key).unwrap_err();
        assert!(
            err.contains("S-1-1-0") || err.to_lowercase().contains("everyone"),
            "the refusal must name the wide trustee (err: {err})"
        );
        assert!(
            err.contains("ACL grants"),
            "the refusal names the ACL face (err: {err})"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Keygen gate: deterministic keygen, exact -87 sizes, sign/verify roundtrip,
    /// SerDes roundtrip, negative cases (tampered / truncated sig, wrong-length pk).
    /// Frozen deterministic-signing KAT (v0.2, rnd=0). If any fips204 upgrade
    /// changes signature output, this test explodes BEFORE anything ships.
    /// These values are cross-checked against an independent cross-machine probe
    /// (same seed formula -> identical pk fingerprint across machines).
    /// Also walks the FROZEN v0.2 face (`sign_v02`/`verify_v02`) — the
    /// pinned signature sha256 is UNCHANGED from when this walked `sign`:
    /// the frozen context bytes are identical, which is the byte-freeze
    /// evidence for the frozen audit surface itself.
    #[test]
    fn kat_frozen_deterministic_signing() {
        const KAT_SIG_SHA256: &str =
            "0038855571549c78a630d82ecd2dd04a0d23e2ffb3d230e872f9ffe577062a07";
        const KAT_PK_SHA256: &str =
            "0a5c7ad16b1638378c4f77a87e0537741752ecf4021a2b6faef6ebc6f98342e5";
        let seed: [u8; 32] = std::array::from_fn(|i| (i as u64 * 31 + 5) as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        assert_eq!(crate::tx::hex(&Sha256::digest(&pk)), KAT_PK_SHA256);
        let msg = b"vidi/test/v0.1/sig/v1 KAT probe";
        let sig = sign_v02(&sk, msg).unwrap();
        assert_eq!(crate::tx::hex(&Sha256::digest(&sig)), KAT_SIG_SHA256);
        assert!(
            verify_v02(&pk, msg, &sig),
            "the frozen face must verify its own KAT"
        );
        // same (sk, preimage) -> bitwise-identical signature, twice
        let sig2 = sign_v02(&sk, msg).unwrap();
        assert_eq!(sig, sig2);
    }

    /// The pinned fips204 version is 0.5.1 (RUSTSEC-2026-0682: possible 32-bit
    /// overflow in ML-DSA verification, no triggering input known). The bump was
    /// re-baselined against the frozen signing KAT: signature output bytes are
    /// unchanged, so this remains a dependency event, not a protocol event.
    #[test]
    fn fips204_version_pinned() {
        let lock =
            std::fs::read_to_string(format!("{}/../../Cargo.lock", env!("CARGO_MANIFEST_DIR")))
                .unwrap();
        let block = lock
            .split("[[package]]")
            .find(|b| b.contains("name = \"fips204\""))
            .expect("fips204 in Cargo.lock");
        assert!(
            block.contains("version = \"0.5.1\""),
            "fips204 version changed: re-baseline the signing KAT first"
        );
    }

    /// Cross-network replay defense (acceptance pin): a signature
    /// verifies ONLY under its own network-derived context — a MAINNET-flipped
    /// context (or any other string) rejects it. The frozen v0.2 face behaves
    /// EXACTLY when the contexts coincide: on the testnet build CTX_V03 ==
    /// CTX_V02 (the byte-freeze — a v0.3 signature also verifies under the
    /// frozen face, that identity is itself pinned), on a MAINNET build they
    /// differ and the frozen face rejects.
    #[test]
    fn cross_context_signature_rejected() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        let msg = b"vidi/test/msg/ctx-test";
        let sig = sign(&sk, msg).unwrap();
        let pk_arr: [u8; PK_LEN] = pk.try_into().unwrap();
        let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr).unwrap();
        let sig_arr: [u8; SIG_LEN] = sig.try_into().unwrap();
        assert!(pk.verify(msg, &sig_arr, &CTX_V03), "own context accepts");
        // the cross-network pin: any OTHER network's derived context rejects.
        // The name is chosen against the build's own identity so the drill
        // survives the identity flip (mainnet build -> the paused testnet;
        // testnet build -> the mainnet example).
        let other = if NETWORK == "vidi/test" {
            "vidi/mainnet"
        } else {
            "vidi/test"
        };
        assert!(!pk.verify(msg, &sig_arr, format!("{other}/v0.1/sig/v1").as_bytes()));
        // frozen-face behavior follows the context identity (testnet freeze)
        let same = &CTX_V03[..] == CTX_V02;
        assert_eq!(pk.verify(msg, &sig_arr, CTX_V02), same);
        // frozen face: sign_v02 always verifies under verify_v02...
        let sig_v02 = sign_v02(&sk, msg).unwrap();
        let sig_v02_arr: [u8; SIG_LEN] = sig_v02.try_into().unwrap();
        assert!(pk.verify(msg, &sig_v02_arr, CTX_V02));
        // ...and under the v0.3 face exactly when the contexts are identical
        assert_eq!(pk.verify(msg, &sig_v02_arr, &CTX_V03), same);
    }

    /// Structural guarantee, re-pinned at the mainnet flip (2026-12-14):
    /// the DERIVED v0.3 context is the mainnet context bytes, and the
    /// frozen v0.2 specimen stays at the historical testnet bytes — old
    /// ledgers keep auditing under `--network vidi/test` / CTX_V02.
    /// If this goes red, mainnet and testnet signatures have bled into
    /// each other — stop and re-adjudicate.
    #[test]
    fn ctx_v03_mainnet_bytes_are_frozen() {
        assert_eq!(
            &CTX_V03, b"vidi/mainnet/v0.1/sig/v1",
            "CTX_V03 must derive to the historical testnet bytes"
        );
        assert_eq!(CTX_V02, b"vidi/test/v0.1/sig/v1");
    }

    /// The identity constants are one coherent set (single source): the
    /// derived context really is NETWORK || "/v0.1/sig/v1" and the chain id
    /// sits beside NETWORK for the one-site mainnet flip.
    #[test]
    fn net_identity_consistent() {
        let derived = format!("{NETWORK}/v0.1/sig/v1");
        assert_eq!(&CTX_V03, derived.as_bytes());
        assert_eq!(NETWORK, "vidi/mainnet");
        assert_eq!(CHAIN_ID, 2);
    }

    /// Deterministic signing makes the block hash cross-machine reproducible:
    /// the same canonical block signed twice yields the same hash bytes.
    #[test]
    fn block_hash_deterministic_under_rnd0() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        let mk_block = |sig: String| crate::Block {
            height: 1,
            prev: "11".repeat(32),
            ts: 1_700_000_000,
            bits: 4,
            unit: crate::Unit {
                seed: "22".repeat(32),
                nonce: 9,
                prompt_sha: "33".repeat(32),
                toks: vec![1, 2, 3, 4],
                logits_digest: "44".repeat(32),
                pow_digest: "55".repeat(32),
            },
            miner: crate::tx::hex(&Sha256::digest(&pk)),
            coinbase_miner: 350_000_000_000,
            coinbase_stake: 150_000_000_000,
            txs: vec![],
            tx_root: String::new(),
            miner_pk: crate::tx::hex(&pk),
            sig,
        };
        let canon = crate::canonical_block_without_sig(&mk_block(String::new()));
        let s1 = crate::tx::hex(&sign(&sk, canon.as_bytes()).unwrap());
        let s2 = crate::tx::hex(&sign(&sk, canon.as_bytes()).unwrap());
        assert_eq!(s1, s2);
        assert_eq!(
            crate::block_hash_hex(&mk_block(s1)),
            crate::block_hash_hex(&mk_block(s2))
        );
    }

    #[test]
    fn kat_87_roundtrip_and_negatives() {
        let s = seed(0);
        let (sk, pk) = keypair_from_seed(&s);
        assert_eq!(sk.len(), SK_LEN);
        assert_eq!(pk.len(), PK_LEN);
        assert_eq!(PK_LEN, 2592);
        assert_eq!(SK_LEN, 4896);
        let addr = addr_of_pk(&pk);
        assert!(addr.starts_with("vidi1") && addr.len() == ADDR_LEN);
        let msg = b"vidi/test/msg/001";
        let sig = sign(&sk, msg).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        assert_eq!(SIG_LEN, 4627);
        assert!(verify(&pk, msg, &sig));
        // deterministic signing: same key + same message -> identical signature bytes
        let sig_again = sign(&sk, msg).unwrap();
        assert_eq!(sig, sig_again);
        // deterministic: same seed -> same key material and address
        let (sk2, pk2) = keypair_from_seed(&s);
        assert_eq!(sk, sk2);
        assert_eq!(pk, pk2);
        assert_eq!(addr_of_sk(&sk).unwrap().0, addr);
        // SerDes roundtrip (pk and sk)
        let pk2 = ml_dsa_87::PublicKey::try_from_bytes(pk.clone().try_into().unwrap()).unwrap();
        assert_eq!(pk2.into_bytes().to_vec(), pk);
        let sk2 = ml_dsa_87::PrivateKey::try_from_bytes(sk.clone().try_into().unwrap()).unwrap();
        assert_eq!(sk2.into_bytes().to_vec(), sk);
        // negatives: tampered sig, truncated sig, wrong-length pk
        let mut bad = sig.clone();
        bad[100] ^= 0x80;
        assert!(!verify(&pk, msg, &bad));
        assert!(!verify(&pk, msg, &sig[..sig.len() - 1]));
        assert!(!verify(&pk[..pk.len() - 1], msg, &sig));
        // wrong message rejected
        let mut m2 = msg.to_vec();
        m2[0] ^= 0x80;
        assert!(!verify(&pk, &m2, &sig));
    }

    /// Scheme-table gate: the scheme table is closed and drives the expected lengths.
    #[test]
    fn scheme_table_fail_closed() {
        assert_eq!(scheme_lens(SCHEME_HEX).unwrap(), (PK_LEN, SIG_LEN));
        assert!(scheme_lens("44").is_err());
        assert!(scheme_lens("65").is_err());
        assert!(scheme_lens("").is_err());
        assert!(scheme_lens("58").is_err());
        // frozen v0.2 domain string: scheme-extraction test material only
        // (the string itself is a frozen audit specimen, see tx.rs)
        let pre = format!("vidi/test/v0.1/tx/v1\nscheme {SCHEME_HEX}\ntype lock\n");
        assert_eq!(scheme_of(&pre).unwrap(), SCHEME_HEX);
        // block-canonical style: indented field lines, scheme not at a fixed position
        let blockish = format!(
            "VIDI-TESTNET\n         version 2\n         scheme {SCHEME_HEX}\n         height 1\n"
        );
        assert_eq!(scheme_of(&blockish).unwrap(), SCHEME_HEX);
        assert!(scheme_of("domain\nno-scheme-line\n").is_err());
        assert!(scheme_of("single-line").is_err());
    }

    /// Address gate: address v2 = vidi1 + ver("01") + 32B digest hex; old 160-bit
    /// addresses and unknown versions are rejected.
    #[test]
    fn address_v2_format() {
        let (sk, pk) = keypair_from_seed(&seed(1));
        let _ = sk;
        let addr = addr_of_pk(&pk);
        assert_eq!(addr.len(), ADDR_LEN);
        assert!(addr.starts_with(&format!("vidi1{ADDR_VER_HEX}")));
        assert!(addr[7..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        // deterministic digest binding: same pk -> same address, different pk -> different
        assert_eq!(addr_of_pk(&pk), addr);
        let (_sk2, pk2) = keypair_from_seed(&seed(2));
        assert_ne!(addr_of_pk(&pk2), addr);
    }
}

#[cfg(test)]
mod verify_receipt_tests {
    use super::*;

    fn seed(b: u8) -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_add(b))
    }

    #[test]
    fn verify_receipt_sign_verify_roundtrip() {
        let (sk, pk) = keypair_from_seed(&seed(1));
        let seedb = seed(7);
        let miner = [9u8; 33];
        let ep = crate::v03::addr_bytes_of_pk(&pk);
        // Build with owned hex strings (lifetime-safe).
        let ldh = "ab".repeat(32);
        let pdh = "cd".repeat(32);
        let f = VerifyReceiptFields {
            endpoint_addr: &ep,
            height: 42,
            seed: &seedb,
            miner: &miner,
            toks: &[1, -2, 3, -4],
            logits_digest_hex: &ldh,
            pow_digest_hex: &pdh,
            ok: true,
        };
        let sig = verify_receipt_sign(&sk, &f).unwrap();
        assert!(verify_receipt_verify(&pk, &f, &sig));
        // A different endpoint key does not verify.
        let (_sk2, pk2) = keypair_from_seed(&seed(2));
        assert!(!verify_receipt_verify(&pk2, &f, &sig));
    }

    #[test]
    fn verify_receipt_tamper_and_wrong_toks_fail() {
        let (sk, pk) = keypair_from_seed(&seed(3));
        let seedb = seed(8);
        let miner = [5u8; 33];
        let ep = crate::v03::addr_bytes_of_pk(&pk);
        let ldh = "11".repeat(32);
        let pdh = "22".repeat(32);
        let mut f = VerifyReceiptFields {
            endpoint_addr: &ep,
            height: 10,
            seed: &seedb,
            miner: &miner,
            toks: &[1, 2, 3, 4],
            logits_digest_hex: &ldh,
            pow_digest_hex: &pdh,
            ok: true,
        };
        let sig = verify_receipt_sign(&sk, &f).unwrap();
        assert!(verify_receipt_verify(&pk, &f, &sig));
        // Changing the output tokens invalidates the receipt.
        f.toks = &[1, 2, 3, 5];
        assert!(!verify_receipt_verify(&pk, &f, &sig));
        // The token count is part of the contract: not four = refusal.
        f.toks = &[1, 2, 3];
        assert!(verify_receipt_preimage(&f).is_err());
    }

    #[test]
    fn verify_receipt_domain_is_separate() {
        let seedb = seed(4);
        let miner = [0u8; 33];
        let ep = [0u8; 33];
        let ldh = "00".repeat(32);
        let pdh = "00".repeat(32);
        let f = VerifyReceiptFields {
            endpoint_addr: &ep,
            height: 1,
            seed: &seedb,
            miner: &miner,
            toks: &[0, 0, 0, 0],
            logits_digest_hex: &ldh,
            pow_digest_hex: &pdh,
            ok: true,
        };
        let p = verify_receipt_preimage(&f).unwrap();
        assert!(p.starts_with(DOM_VERIFY_RECEIPT_V1));
        assert!(!p.starts_with(DOM_VR_SIG_V1));
        assert!(!p.starts_with(DOM_PACK_REPORT_V1));
    }
}

#[cfg(test)]
mod all_zero_key_tests {
    use super::*;

    /// The all-zero secret-key shape must be refused TYPED by
    /// every entry face: fips204 panics on it inside try_from_bytes, so
    /// without the guard the typed error path was unreachable for this
    /// hostile shape (found by the wallet regression pin, exit 101 → typed).
    #[test]
    fn all_zero_secret_key_is_refused_typed_everywhere() {
        let zero = vec![0u8; SK_LEN];
        let e = addr_of_sk(&zero).unwrap_err();
        assert!(e.contains("all-zero"), "addr_of_sk: {e}");
        let e = sign(&zero, b"msg").unwrap_err();
        assert!(e.contains("all-zero"), "sign: {e}");
        let e = sign_v02(&zero, b"msg").unwrap_err();
        assert!(e.contains("all-zero"), "sign_v02: {e}");
        let e = sign_checked(&zero, &[0x01u8; 33], b"msg").unwrap_err();
        match e {
            SignError::BadSecretKey(m) => assert!(m.contains("all-zero"), "{m}"),
            other => panic!("expected BadSecretKey, got {other:?}"),
        }
        // a NON-zero key of the right length must still load (the guard is
        // shape-only, not a new restriction on honest keys)
        let (sk, _pk) = keypair_from_seed(&[7u8; 32]);
        assert!(addr_of_sk(&sk).is_ok(), "an honest key still loads");
    }
}

/// v2 seal-vote signature space: preimage layout, v1 byte-identity, the
/// dispatch fail-closed faces.
#[cfg(test)]
mod vr_sig_v2_tests {
    use super::*;

    #[allow(clippy::too_many_arguments)] // the verdict's field set is the shape under test
    fn fields<'a>(
        seed: &'a [u8; 32],
        nonce: u64,
        height: u64,
        miner: &'a [u8; 33],
        ok: bool,
        logits: &'a str,
        pow: &'a str,
        prompt: &'a str,
    ) -> VrSignFields<'a> {
        VrSignFields {
            seed,
            nonce,
            height,
            miner,
            ok,
            toks: &[1, 2, 3, 4],
            logits_digest_hex: logits,
            pow_digest_hex: pow,
            prompt_sha_hex: prompt,
            extra: &[],
        }
    }

    #[test]
    fn vr_sig_v2_preimage_layout_leads_with_0x02_and_appends_duration() {
        let seed = [0xA5; 32];
        let miner = [0x33u8; 33];
        let (lg, pw, pr) = ("ab".repeat(32), "cd".repeat(32), "ef".repeat(32));
        let f = fields(&seed, 7, 700, &miner, true, &lg, &pw, &pr);
        let v1 = vr_sig_preimage(&f).unwrap();
        let v2 = vr_sig_preimage_v2(&f, 12_345).unwrap();
        assert_eq!(v2[0], VR_SIG_V2_LEAD, "the v2 preimage leads with 0x02");
        assert_eq!(
            &v2[1..1 + v1.len()],
            &v1[..],
            "the v1 field sequence rides EXACTLY"
        );
        assert_eq!(v2.len(), 1 + v1.len() + 8);
        assert_eq!(
            &v2[1 + v1.len()..],
            &12_345u64.to_le_bytes(),
            "duration_ms rides as u64 LE at the tail"
        );
        // v1 keeps its exact current bytes: it still opens with the domain
        assert!(v1.starts_with(DOM_VR_SIG_V1));
    }

    #[test]
    fn vr_sig_v2_verify_and_dispatch_fail_closed() {
        let (sk, pk) = keypair_from_seed(&[0x77; 32]);
        let seed = [0xA5; 32];
        let miner = [0x33u8; 33];
        let (lg, pw, pr) = ("ab".repeat(32), "cd".repeat(32), "ef".repeat(32));
        let f = fields(&seed, 7, 700, &miner, true, &lg, &pw, &pr);
        let sig = vr_sig_sign_v2(&sk, &f, 3_000).unwrap();
        assert!(vr_sig_verify_v2(&pk, &f, 3_000, &sig), "honest v2 verifies");
        assert!(
            vr_sig_verify_dispatch(&pk, &f, Some(3_000), &sig),
            "dispatch picks v2"
        );
        assert!(
            !vr_sig_verify(&pk, &f, &sig),
            "a v2 signature never verifies under the v1 preimage"
        );
        // a different duration is a different preimage: fail closed
        assert!(!vr_sig_verify_v2(&pk, &f, 3_001, &sig), "duration is bound");
        // flipped verdict field fails
        let flipped = fields(&seed, 7, 700, &miner, false, &lg, &pw, &pr);
        assert!(!vr_sig_verify_v2(&pk, &flipped, 3_000, &sig));
        // a v1 signature dispatches through the None arm and NEVER through v2
        let sig_v1 = vr_sig_sign(&sk, &f).unwrap();
        assert!(
            vr_sig_verify_dispatch(&pk, &f, None, &sig_v1),
            "None arm = exact v1"
        );
        assert!(
            !vr_sig_verify_dispatch(&pk, &f, Some(3_000), &sig_v1),
            "v1 bytes never verify under the v2 preimage"
        );
        // duration changes the verdict space: re-signing with a new duration
        // verifies only at that duration
        let sig2 = vr_sig_sign_v2(&sk, &f, 9_000).unwrap();
        assert!(!vr_sig_verify_v2(&pk, &f, 3_000, &sig2));
        assert!(vr_sig_verify_v2(&pk, &f, 9_000, &sig2));
    }

    #[test]
    fn node_auth_preimage_binds_scheme_and_nonce() {
        let (sk, pk) = keypair_from_seed(&[0x91; 32]);
        let nonce = [0x3du8; 32];
        let pre = node_auth_preimage(&nonce);
        // the 0x57 scheme binding is machine-checkable through scheme_of
        assert_eq!(scheme_of(&pre).unwrap(), SCHEME_HEX);
        assert!(pre.contains("kind node-auth"));
        // the nonce rides the preimage as hex
        let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        assert!(pre.contains(&format!("nonce {nonce_hex}")));
        // a different nonce is a different preimage: the challenge is bound
        let other = [0x3eu8; 32];
        assert_ne!(node_auth_preimage(&other), pre);
        // the full face signs and verifies through the standard sign/verify
        let sig = sign(&sk, pre.as_bytes()).unwrap();
        assert!(verify(&pk, pre.as_bytes(), &sig));
        assert!(!verify(&pk, node_auth_preimage(&other).as_bytes(), &sig));
    }
}
