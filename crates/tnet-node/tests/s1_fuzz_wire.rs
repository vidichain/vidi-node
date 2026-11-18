// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! S1 fuzz expansion: gossip wire surface (frame unframing + hello decode).
//!
//! Complements the three v0.3 decoder drills (tx/seal/block in
//! s1_fuzz_v03_decoders.rs): the gossip binary faces — `unframe` over raw
//! frame bytes and `hello_decode` over hello payloads — get the same
//! truncation / trailing / length-lie / bitflip families. Pass criteria
//! identical: zero panics, zero hangs, bounded memory across the family.

use std::time::Instant;
use tnet_core::wire_bin::{frame, hello_decode, hello_encode, unframe, PROTOCOL_VERSION};

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn flip_bits(buf: &[u8], mut rng: u64, flips: usize) -> Vec<u8> {
    let mut v = buf.to_vec();
    for _ in 0..flips {
        let i = (xorshift(&mut rng) as usize) % v.len().max(1);
        let b = (xorshift(&mut rng) & 7) as u8;
        if !v.is_empty() {
            v[i] ^= 1 << b;
        }
    }
    v
}

struct Stats {
    ok: u64,
    err: u64,
    panics: u64,
}

/// Run `probe` (returns true when the input was ACCEPTED) over every case;
/// a panic is caught per-case and counted, so one class does not mask the
/// rest of the family.
fn run(name: &str, cases: Vec<Vec<u8>>, probe: &dyn Fn(&[u8]) -> bool) -> Stats {
    let mut stats = Stats {
        ok: 0,
        err: 0,
        panics: 0,
    };
    let t0 = Instant::now();
    let total = cases.len();
    for case in &cases {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| probe(case)));
        match result {
            Ok(true) => stats.ok += 1,
            Ok(false) => stats.err += 1,
            Err(_) => stats.panics += 1,
        }
    }
    println!(
        "==== S1 FUZZ REPORT [{name}] inputs={} (ok={} rejected={} PANICS={}) wall={:.1}s ====",
        total,
        stats.ok,
        stats.err,
        stats.panics,
        t0.elapsed().as_secs_f64()
    );
    assert_eq!(
        stats.panics, 0,
        "S1 [{name}]: panic class found — real bug, see the families below"
    );
    stats
}

fn frame_cases() -> Vec<Vec<u8>> {
    let mut rng = 0xf00du64;
    let payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0u8; 1],
        vec![0xa5u8; 64],
        vec![0x5au8; 4096],
        vec![7u8; 300_000],
    ];
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // valid frames of several message types
    for p in &payloads {
        for mtype in [1u8, 2, 3, 4, 5, 6, 7, 8] {
            cases.push(frame(mtype, p));
        }
    }
    // truncations at every scale
    for p in &payloads {
        let f = frame(3, p);
        let mut r = rng;
        for _ in 0..40 {
            let cut = (xorshift(&mut r) as usize) % f.len();
            cases.push(f[..cut].to_vec());
        }
        for cut in [0usize, 1, 2, 3, 5, 9] {
            if cut < f.len() {
                cases.push(f[..cut].to_vec());
            }
        }
    }
    // trailing garbage after a valid frame
    for p in [&payloads[1], &payloads[3]] {
        let mut f = frame(4, p);
        f.extend_from_slice(&[0xff; 64]);
        cases.push(f);
    }
    // length-varint lies: claims far beyond the buffer and MAX_FRAME
    let mut lie = vec![4u8, 0xff, 0xff, 0xff, 0xff, 0x7f]; // huge varint length
    lie.extend_from_slice(&[0u8; 16]);
    cases.push(lie.clone());
    let mut lie2 = vec![4u8, 0xff, 0xff, 0xff, 0x0f]; // >16MiB class
    lie2.extend_from_slice(&[0u8; 16]);
    cases.push(lie2);
    // bitflips across valid frames
    for p in [&payloads[1], &payloads[2]] {
        let f = frame(5, p);
        let mut r = rng ^ 0xbeef;
        for _ in 0..60 {
            cases.push(flip_bits(&f, xorshift(&mut r), 1));
            cases.push(flip_bits(&f, xorshift(&mut r), 3));
        }
        rng = r;
    }
    cases
}

fn hello_cases() -> Vec<Vec<u8>> {
    let mut rng = 0x5eedu64;
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // valid hellos across roles/versions
    for role in [1u8, 2, 3] {
        for v in [PROTOCOL_VERSION, PROTOCOL_VERSION.wrapping_add(1), 0, 0xff] {
            cases.push(hello_encode(1, v, role));
        }
    }
    // truncations and trailing bytes
    let base = hello_encode(1, PROTOCOL_VERSION, 2);
    let mut r = rng;
    for _ in 0..60 {
        let cut = (xorshift(&mut r) as usize) % base.len();
        cases.push(base[..cut].to_vec());
    }
    let mut trail = base.clone();
    trail.extend_from_slice(&[0x00; 32]);
    cases.push(trail);
    let mut trail2 = base.clone();
    trail2.extend_from_slice(&[0xff; 9]);
    cases.push(trail2);
    // bitflips (bad chain_id / version / role classes)
    for _ in 0..80 {
        cases.push(flip_bits(&base, xorshift(&mut r), 1));
        cases.push(flip_bits(&base, xorshift(&mut r), 2));
    }
    rng = r;
    cases
}

#[test]
fn s1_fuzz_wire_frame() {
    let cases = frame_cases();
    run("wire-frame", cases, &|b: &[u8]| {
        // unframe may legitimately accept or reject; it must never panic,
        // never allocate unbounded, never hang
        unframe(b).is_ok()
    });
}

#[test]
fn s1_fuzz_wire_hello() {
    let cases = hello_cases();
    run("wire-hello", cases, &|b: &[u8]| hello_decode(b).is_ok());
}
