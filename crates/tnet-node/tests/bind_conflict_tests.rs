// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 15 M2: a node whose rpc or gossip port is already taken must exit
//! non-zero with a typed line — never "alive but deaf".
//!
//! The batch-14 soak measured the old gossip shape (bind `expect` inside the
//! spawned thread): an occupied port panicked only the thread and the process
//! kept serving without its listener — a crippled node that looks healthy in
//! every other respect. Both listeners now bind on the MAIN thread and exit(2)
//! with a typed stderr line on failure.
//!
//! ```text
//! cargo test -p tnet-node --test bind_conflict_tests
//! ```

// common is shared across the drill tests; this file only uses reserve_port,
// so the unused FleetLock surface warns without this allow.
#[path = "common/mod.rs"]
#[allow(dead_code)]
mod common;

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Spawn an ordering node with `occupied` bound by THIS test (a live socket
/// the node cannot take) and require: exit code 2 + the typed bind line on
/// stderr, within a bounded window. A node that stays alive is the exact
/// "alive but deaf" regression this drill exists to catch.
fn node_must_refuse_occupied_port(occupied: &str, face: &str, rpc: &str, gossip: &str) {
    let dir = std::env::temp_dir().join(format!(
        "bindconflict_{}_{}_{}",
        face,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(&dir)
        .arg("--rpc")
        .arg(rpc)
        .arg("--gossip")
        .arg(gossip);
    cmd.env("TN_TEST_SKIP_GPU", "1");
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn node");
    let deadline = Instant::now() + Duration::from_secs(20);
    let code = loop {
        match child.try_wait().expect("try_wait") {
            Some(st) => break st.code(),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "{face}: node did NOT exit on an occupied port ({occupied}) — alive but deaf"
                    );
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    };
    assert_eq!(code, Some(2), "{face}: the refusal exit must be the typed 2");
    let mut err = String::new();
    child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut err)
        .expect("read stderr");
    assert!(
        err.contains(&format!("bind {occupied}")),
        "{face}: stderr must carry the typed bind line naming the port, got: {err}"
    );
    assert!(
        err.contains("refusing to start deaf"),
        "{face}: stderr must carry the refusal marker, got: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rpc_port_occupied_exits_typed_2() {
    // the occupier is a live socket held by this test; gossip gets a released
    // reservation so the failure isolates to the rpc face
    let occupier = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy rpc port");
    let occupied = occupier.local_addr().expect("addr").to_string();
    let gossip_guard = common::reserve_port();
    let gossip = format!("127.0.0.1:{}", gossip_guard.port());
    drop(gossip_guard); // release: the NODE must bind this one successfully
    node_must_refuse_occupied_port(&occupied, "rpc", &occupied, &gossip);
}

#[test]
fn gossip_port_occupied_exits_typed_2() {
    let occupier = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy gossip port");
    let occupied = occupier.local_addr().expect("addr").to_string();
    let rpc_guard = common::reserve_port();
    let rpc = format!("127.0.0.1:{}", rpc_guard.port());
    drop(rpc_guard); // release: the NODE must bind this one successfully
    node_must_refuse_occupied_port(&occupied, "gossip", &rpc, &occupied);
}

#[test]
fn missing_gossip_flag_warns_exactly_once_and_runs() {
    // batch 17 M3: ordering WITHOUT --gossip falls back to the hardcoded
    // 9212 default — allowed (single-machine), but it must print EXACTLY ONE
    // explicit warning line and the node must come up normally (the warning
    // was previously only evidenced in bind_conflict_v15.txt; now it is a
    // pinned test).
    let dir = std::env::temp_dir().join(format!(
        "bindconflict_warn_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let rpc_guard = common::reserve_port();
    let rpc = format!("127.0.0.1:{}", rpc_guard.port());
    drop(rpc_guard); // release: the node binds this rpc; gossip uses the default
    let mut child = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(&dir)
        .arg("--rpc")
        .arg(&rpc)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");
    // the node must come UP (no fail-fast refusal — 9212 is free here)
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if std::net::TcpStream::connect(&rpc).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("node without --gossip did not come up on a free default port");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut err = String::new();
    child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut err)
        .expect("read stderr");
    let warns = err.matches("no --gossip given").count();
    assert_eq!(
        warns, 1,
        "exactly one fallback warning expected, got {warns}: {err}"
    );
    assert!(
        err.contains("single-machine setups only"),
        "the warning must name the single-machine boundary: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_gossip_flag_never_warns() {
    // batch 19 M2: the negative half of the batch-17 pin. With an explicit
    // --gossip on free ports the fallback warning must not appear at all —
    // the warning is printed before the listeners bind on the main thread
    // (batch 15 shape), so by the time rpc accepts a connection its presence
    // or absence in stderr is already settled.
    let dir = std::env::temp_dir().join(format!(
        "bindconflict_nowarn_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let rpc_guard = common::reserve_port();
    let rpc = format!("127.0.0.1:{}", rpc_guard.port());
    drop(rpc_guard); // release: the node binds this rpc
    let gossip_guard = common::reserve_port();
    let gossip = format!("127.0.0.1:{}", gossip_guard.port());
    drop(gossip_guard); // release: the node binds this gossip too
    let mut child = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(&dir)
        .arg("--rpc")
        .arg(&rpc)
        .arg("--gossip")
        .arg(&gossip)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");
    // the node must come UP on both explicit ports (no fail-fast refusal)
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if std::net::TcpStream::connect(&rpc).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("node with an explicit --gossip did not come up on free ports");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut err = String::new();
    child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut err)
        .expect("read stderr");
    assert!(
        !err.contains("no --gossip given"),
        "explicit --gossip must never print the fallback warning, got: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
