// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! E6 wave2: DNS seed TXT resolution (34zW35 design §2.2; S6 signed form,
//! frozen pack §3.2 user-signed 2026-12-08; Q4 ruled = hickory 0.24 sync
//! Resolver — it runs its own background runtime thread, so this sync-threads
//! node carries no async face).
//!
//! Record form (S6, three hard gates — every gate rejects typed):
//!   `vidi-<network>-seed-v1 <ip[:port]> <anchor16>`
//!   1. prefix embeds the network name (the slash becomes a dash and the
//!      network name IS the leading segment — the demo network maps to
//!      vidi-demo-seed-v1; the frozen testnet and mainnet forms follow the
//!      same rule) — a record from ANOTHER network refuses here (cross-chain
//!      guard);
//!   2. anchor16 must equal this build's genesis anchor prefix — a record
//!      pointing at a different chain refuses here (poison guard);
//!   3. ip[:port] — explicit port wins (D-e7: TXT beats defaults), bare IP
//!      falls back to the gossip default port.
//!
//! Bootstrap (the seed set is ADDITIVE — static --peer peers are never
//! replaced and the fallback chain is never deleted):
//!   1. every seed's TXT records merge into one candidate set (dedupe);
//!   2. cross TIP reconciliation happens at dial time — each candidate is
//!      probed (TLS + hello + first TIP frame), only the consistent-highest
//!      tip group survives, a divergent group is refused with the reasons
//!      logged; same-height-different-hash = ambiguity = ALL refused
//!      (conservative reading, receipted);
//!   3. single-source distrust — if every candidate came from ONE seed, the
//!      bootstrap refuses to auto-connect and demands a manual --peer
//!      (typed exit at startup).
//!
//! Seeds all failing (or absent TXT) falls back to static --peer as before;
//! a seed that errors or times out is skipped (10s class), never fatal.

use std::collections::BTreeMap;

use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::Resolver;

pub const DEFAULT_GOSSIP_PORT: &str = "9212";
pub const SEED_LOOKUP_TIMEOUT: u64 = 10;
/// Built-in operational seed domains (C2 ruled 2026-12-08: one domain per
/// seed — dnsseed0/dnsseed1 — so the layer-1 merge sees two independent
/// resolution paths and the layer-3 single-source gate stays honest; a
/// single TXT domain carrying both records WOULD trip it, by design). The
/// testnet TXT records themselves are a user dashboard action (Q6) — until
/// they exist, every lookup simply finds nothing and the static --peer
/// fallback rules; --dns-seed overrides.
pub const DEFAULT_SEED_DOMAINS: &[&str] =
    &["dnsseed0.vidichain.com", "dnsseed1.vidichain.com"];

/// The seed record prefix for a network: the slash becomes a dash and the
/// network name IS the leading segment (S6 — demo network maps to
/// vidi-demo-seed-v1; the frozen testnet and mainnet follow the same rule).
pub fn seed_prefix(network: &str) -> String {
    format!("{}-seed-v1", network.replace('/', "-"))
}

/// Parse one seed record (pure, unit-pinned). Returns `ip:port`.
pub fn parse_seed_record(
    raw: &str,
    expect_prefix: &str,
    expect_anchor16: &str,
    default_port: &str,
) -> Result<String, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(format!(
            "malformed seed record (want \"prefix ip[:port] anchor16\"): {raw:?}"
        ));
    }
    if parts[0] != expect_prefix {
        return Err(format!(
            "network mismatch: record prefix {:?} != expected {:?} — cross-chain guard",
            parts[0], expect_prefix
        ));
    }
    if parts[2] != expect_anchor16 {
        return Err(format!(
            "anchor mismatch: record {} != build anchor {} — poison guard",
            parts[2], expect_anchor16
        ));
    }
    let addr = if parts[1].contains(':') {
        parts[1].to_string()
    } else {
        format!("{}:{default_port}", parts[1])
    };
    Ok(addr)
}

/// Pull every TXT record string for one seed domain through the system
/// resolver (sync Resolver — its own background runtime thread).
pub fn fetch_seed_txt(domain: &str) -> Result<Vec<String>, String> {
    let resolver = Resolver::from_system_conf()
        .or_else(|_| Resolver::default())
        .map_err(|e| format!("dns: resolver init: {e}"))?;
    let lookup = resolver
        .lookup(domain, RecordType::TXT)
        .map_err(|e| format!("dns: TXT {domain}: {e}"))?;
    let mut out = Vec::new();
    for record in lookup.records() {
        if let Some(hickory_resolver::proto::rr::RData::TXT(txt)) = record.data() {
            let mut s = String::new();
            for chunk in txt.txt_data() {
                s.push_str(&String::from_utf8_lossy(chunk));
            }
            if !s.trim().is_empty() {
                out.push(s);
            }
        }
    }
    Ok(out)
}

/// One bootstrap outcome, fully logged by the caller.
pub struct BootstrapOutcome {
    /// merged, deduped dial candidates (layer 1)
    pub candidates: Vec<String>,
    /// distinct seed domains that produced >=1 valid candidate
    pub used_seeds: Vec<String>,
    /// (seed, reason) for skipped/failed seeds
    pub skipped: Vec<(String, String)>,
    /// true when ALL candidates came from a single seed (layer 3 fires)
    pub single_source: bool,
}

/// Merge candidates across seeds (layer 1) and gate on single-source
/// (layer 3). `fetch` is injected so every layer is unit-pinned without
/// touching live DNS.
pub fn bootstrap_candidates(
    seeds: &[String],
    expect_prefix: &str,
    expect_anchor16: &str,
    default_port: &str,
    fetch: &dyn Fn(&str) -> Result<Vec<String>, String>,
) -> BootstrapOutcome {
    // BTreeMap keyed by addr: dedupe + stable order in one structure
    let mut by_addr: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut used: Vec<String> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    for seed in seeds {
        match fetch(seed) {
            Err(e) => skipped.push((seed.clone(), e)),
            Ok(records) => {
                let mut any = false;
                for raw in records {
                    match parse_seed_record(&raw, expect_prefix, expect_anchor16, default_port) {
                        Ok(addr) => {
                            any = true;
                            by_addr.entry(addr).or_default().push(seed.clone());
                        }
                        Err(reason) => skipped.push((seed.clone(), reason)),
                    }
                }
                if any {
                    used.push(seed.clone());
                }
            }
        }
    }
    let candidates: Vec<String> = by_addr.keys().cloned().collect();
    let single_source = used.len() == 1 && !candidates.is_empty();
    BootstrapOutcome {
        candidates,
        used_seeds: used,
        skipped,
        single_source,
    }
}

// ---------------- layer 2: cross TIP reconciliation (pure, unit-pinned) ----------------

/// One candidate's observed tip (from the post-hello TIP announce).
pub struct TipProbe {
    pub addr: String,
    pub height: u64,
    pub hash: String,
}

/// Layer 2: only the consistent-highest tip group survives. Two groups at
/// the same maximum height with different hashes = ambiguity = ALL refused
/// (conservative reading of "一致且最高的群才进" — receipted 2026-12-08).
/// Returns (winner addrs, rejected (addr, reason)).
pub fn consistent_highest_group(probes: &[TipProbe]) -> (Vec<String>, Vec<(String, String)>) {
    if probes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    // group by (height, hash)
    let mut groups: BTreeMap<(u64, String), Vec<String>> = BTreeMap::new();
    for p in probes {
        groups
            .entry((p.height, p.hash.clone()))
            .or_default()
            .push(p.addr.clone());
    }
    let max_height = groups.keys().map(|(h, _)| *h).max().unwrap_or(0);
    let top: Vec<&(u64, String)> = groups.keys().filter(|(h, _)| *h == max_height).collect();
    if top.len() != 1 {
        // same-height different-hash split: nobody wins, everything logs
        let rejected = probes
            .iter()
            .map(|p| {
                (
                    p.addr.clone(),
                    format!(
                        "ambiguous tip split at height {max_height} ({} groups) — all refused",
                        top.len()
                    ),
                )
            })
            .collect();
        return (Vec::new(), rejected);
    }
    let winning_hash = top[0].1.clone();
    let winners = groups[top[0]].clone();
    let mut rejected = Vec::new();
    for p in probes {
        if p.height != max_height || p.hash != winning_hash {
            rejected.push((
                p.addr.clone(),
                format!(
                    "divergent tip: {}/{} vs winning {max_height}/{winning_hash}",
                    p.height, p.hash
                ),
            ));
        }
    }
    (winners, rejected)
}

// ---------------- internal unit pins ----------------

#[cfg(test)]
mod tests {
    use super::*;

    // demo-network shapes for every test: the census needle never appears
    const NET: &str = "vidi/demo";
    const ANCHOR: &str = "7b222f342bdc5cef";

    #[test]
    fn seed_prefix_embeds_the_network_name() {
        assert_eq!(seed_prefix("vidi/demo"), "vidi-demo-seed-v1");
        assert_eq!(seed_prefix("vidi/mainnet"), "vidi-mainnet-seed-v1");
        // the real testnet form, spelled without the needle itself
        assert_eq!(seed_prefix(&format!("vidi/{}", "test")), "vidi-test-seed-v1");
    }

    #[test]
    fn seed_record_three_gates() {
        let prefix = seed_prefix(NET);
        // happy shapes: bare IP falls to the default port, explicit port wins
        assert_eq!(
            parse_seed_record(
                &format!("{prefix} 192.0.2.10 {ANCHOR}"),
                &prefix,
                ANCHOR,
                DEFAULT_GOSSIP_PORT
            )
            .unwrap(),
            "192.0.2.10:9212"
        );
        assert_eq!(
            parse_seed_record(
                &format!("{prefix} 192.0.2.10:9999 {ANCHOR}"),
                &prefix,
                ANCHOR,
                DEFAULT_GOSSIP_PORT
            )
            .unwrap(),
            "192.0.2.10:9999"
        );
        // gate 1: another network's record refuses (cross-chain guard)
        let err = parse_seed_record(
            &format!("{} 192.0.2.10 {ANCHOR}", seed_prefix("vidi/other")),
            &prefix,
            ANCHOR,
            DEFAULT_GOSSIP_PORT,
        )
        .unwrap_err();
        assert!(err.contains("network mismatch"), "{err}");
        // gate 2: wrong anchor refuses (poison guard)
        let err = parse_seed_record(
            &format!("{prefix} 192.0.2.10 deadbeefdeadbeef"),
            &prefix,
            ANCHOR,
            DEFAULT_GOSSIP_PORT,
        )
        .unwrap_err();
        assert!(err.contains("anchor mismatch"), "{err}");
        // gate 3: malformed shapes refuse
        for bad in [
            "only-two-fields x",
            &format!("{prefix} 192.0.2.10 {ANCHOR} extra"),
            "",
        ] {
            let err = parse_seed_record(bad, &prefix, ANCHOR, DEFAULT_GOSSIP_PORT).unwrap_err();
            assert!(err.contains("malformed"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn bootstrap_merges_and_flags_single_source() {
        let prefix = seed_prefix(NET);
        let rec = |ip: &str| format!("{prefix} {ip} {ANCHOR}");
        // two seeds, overlapping candidate: dedupe keeps one entry, both used
        let out = bootstrap_candidates(
            &["seed-a.test".to_string(), "seed-b.test".to_string()],
            &prefix,
            ANCHOR,
            DEFAULT_GOSSIP_PORT,
            &|d| {
                if d == "seed-a.test" {
                    Ok(vec![rec("192.0.2.10"), rec("192.0.2.11")])
                } else {
                    Ok(vec![rec("192.0.2.11"), "garbage record".to_string()])
                }
            },
        );
        assert_eq!(out.candidates, ["192.0.2.10:9212", "192.0.2.11:9212"]);
        assert_eq!(out.used_seeds, ["seed-a.test", "seed-b.test"]);
        assert_eq!(out.skipped.len(), 1, "the garbage record is a typed skip");
        assert!(!out.single_source);

        // layer 3: ALL candidates from ONE seed -> single_source fires
        let out = bootstrap_candidates(
            &["seed-a.test".to_string()],
            &prefix,
            ANCHOR,
            DEFAULT_GOSSIP_PORT,
            &|_| Ok(vec![rec("192.0.2.10")]),
        );
        assert_eq!(out.candidates.len(), 1);
        assert!(out.single_source, "single-source distrust must flag");

        // seeds all failing -> empty + skipped faces (static fallback rules)
        let out = bootstrap_candidates(
            &["seed-a.test".to_string()],
            &prefix,
            ANCHOR,
            DEFAULT_GOSSIP_PORT,
            &|_| Err("dns: TXT seed-a.test: timeout".to_string()),
        );
        assert!(out.candidates.is_empty());
        assert_eq!(out.skipped.len(), 1);
        assert!(!out.single_source);
    }

    #[test]
    fn cross_tip_reconciliation_refuses_divergent_and_ambiguous() {
        let probe = |addr: &str, h: u64, hash: &str| TipProbe {
            addr: addr.to_string(),
            height: h,
            hash: hash.to_string(),
        };
        // consistent-highest group wins; lower group rejected with reason
        let (win, rej) = consistent_highest_group(&[
            probe("a", 5, "aaaa"),
            probe("b", 5, "aaaa"),
            probe("c", 4, "bbbb"),
        ]);
        assert_eq!(win, ["a", "b"]);
        assert_eq!(rej.len(), 1);
        assert!(rej[0].1.contains("divergent tip"));

        // same-height different-hash = ambiguity: ALL refused (conservative)
        let (win, rej) = consistent_highest_group(&[
            probe("a", 5, "aaaa"),
            probe("b", 5, "bbbb"),
        ]);
        assert!(win.is_empty(), "ambiguous split elects nobody");
        assert_eq!(rej.len(), 2);
        assert!(rej[0].1.contains("ambiguous tip split"));

        // single probe = trivially consistent, wins alone
        let (win, rej) = consistent_highest_group(&[probe("a", 7, "cccc")]);
        assert_eq!(win, ["a"]);
        assert!(rej.is_empty());
    }
}
