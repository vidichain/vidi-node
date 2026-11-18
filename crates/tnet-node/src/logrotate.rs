// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Log-rotation helper for node-side logs (E5, 2026-11-18).
//!
//! Scope note — the operative contract: the node process logs to STDOUT;
//! any redirection into a file is done by the STARTUP SCRIPT. This module
//! therefore must NEVER be called in-process on the redirected stdout file:
//! the writer keeps its own fd offset, so after a rename the process would
//! keep appending at its old byte offset into the renamed file (splitting
//! the stream) or interleave with the fresh file. In-process rotation of a
//! file the process holds open is unfixable at this layer. This helper is
//! for OPS-SIDE scripts and tools instead: run it between node restarts, on
//! a schedule against an idle file, or before archiving — never from inside
//! a process that currently writes `path`.
//!
//! Naming scheme: `path` -> `path.1` -> `path.2` -> ... `.1` is the most
//! recent archived generation. On rotation the archive chain shifts
//! downward from the highest index (`path.k-1` -> `path.k`), so every rename
//! targets either a free name or an already-consumed one, the oldest
//! generations beyond `keep` are overwritten (dropped) by the shift rather
//! than accumulated, and finally the live file becomes `path.1`. Only
//! generations 1..=keep are managed; higher-numbered leftovers from a
//! previous configuration with a larger `keep` are left untouched rather
//! than pattern-deleted (deleting by glob could eat unrelated files).
//!
//! Semantics of `rotate_if_over(path, max_bytes, keep)`:
//! - live file missing or `len <= max_bytes` -> `Ok(false)`, nothing done;
//! - `keep == 0` -> the live file is deleted outright, `Ok(true)`
//!   (nothing archived);
//! - otherwise the shift described above runs, `Ok(true)`;
//! - renames stay inside `path`'s own directory (replace-on-rename only).
//!
//! Pure `std::fs`; no new dependencies. `max_bytes == 0` means "rotate
//! anything non-empty".

// Deliberately unwired from the node process (see scope note): the API is
// for ops-side scripts/tools, so the non-test build sees it as dead code.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// The archived name for generation `n` of `path` (`path.3` for n=3), built
/// by suffixing the whole original name so `node.log` -> `node.log.3`.
fn gen_path(path: &Path, n: usize) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

/// Rotate `path` if it has grown over `max_bytes`, keeping at most `keep`
/// archived generations (`path.1` newest .. `path.keep` oldest). Returns
/// `Ok(true)` iff a rotation happened (or the file was deleted for keep=0).
pub fn rotate_if_over(path: &Path, max_bytes: u64, keep: usize) -> std::io::Result<bool> {
    let len = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        // Missing live file: nothing to rotate — an idempotent no-op for the
        // ops caller, not an error.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if len <= max_bytes {
        return Ok(false);
    }
    if keep == 0 {
        std::fs::remove_file(path)?;
        return Ok(true);
    }
    for i in (1..keep).rev() {
        let from = gen_path(path, i);
        if from.exists() {
            std::fs::rename(from, gen_path(path, i + 1))?;
        }
    }
    std::fs::rename(path, gen_path(path, 1))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Process-unique scratch dir: pid + monotonically increasing counter,
    /// so concurrent test processes never collide. Best-effort cleanup at
    /// the end of each test (an assert-abort may leave the dir behind —
    /// acceptable temp garbage, the repo has no tempfile dependency).
    fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "logrotate-test-{}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst),
            tag
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(path: &Path, content: &[u8]) {
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn under_limit_is_a_noop() {
        let dir = scratch("under");
        let log = dir.join("node.log");
        put(&log, b"short line\n");
        assert!(!rotate_if_over(&log, 100, 3).unwrap(), "must not rotate");
        assert_eq!(std::fs::read(&log).unwrap(), b"short line\n");
        assert!(!gen_path(&log, 1).exists(), "no archive created");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exact_limit_is_still_a_noop() {
        let dir = scratch("exact");
        let log = dir.join("node.log");
        put(&log, &[b'x'; 100]);
        assert!(!rotate_if_over(&log, 100, 3).unwrap(), "len == max: not over");
        assert!(log.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn over_limit_rotates_live_file_to_generation_one() {
        let dir = scratch("rot");
        let log = dir.join("node.log");
        put(&log, b"first body");
        assert!(rotate_if_over(&log, 5, 3).unwrap(), "must rotate");
        assert!(!log.exists(), "live name freed");
        assert_eq!(
            std::fs::read(gen_path(&log, 1)).unwrap(),
            b"first body",
            "archive.1 carries the old content"
        );
        // Second rotation: .1 shifts to .2, live becomes .1.
        put(&log, b"second body");
        assert!(rotate_if_over(&log, 5, 3).unwrap());
        assert_eq!(std::fs::read(gen_path(&log, 1)).unwrap(), b"second body");
        assert_eq!(std::fs::read(gen_path(&log, 2)).unwrap(), b"first body");
        assert!(!gen_path(&log, 3).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keep_truncates_the_oldest_generation() {
        let dir = scratch("keep");
        let log = dir.join("node.log");
        // Four rotations with keep=2: g1..g4 written; only .1 (g4) and
        // .2 (g3) may survive; g2/g1 fall off.
        let bodies: [&[u8]; 4] = [b"gen1", b"gen2", b"gen3", b"gen4"];
        for (n, body) in bodies.iter().enumerate() {
            put(&log, body);
            assert!(rotate_if_over(&log, 2, 2).unwrap(), "rotation {n}");
        }
        assert_eq!(std::fs::read(gen_path(&log, 1)).unwrap(), b"gen4");
        assert_eq!(std::fs::read(gen_path(&log, 2)).unwrap(), b"gen3");
        assert!(!gen_path(&log, 3).exists(), "oldest dropped, not accumulated");
        assert!(!log.exists(), "live file archived");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keep_zero_deletes_instead_of_archiving() {
        let dir = scratch("keep0");
        let log = dir.join("node.log");
        put(&log, b"body to discard");
        assert!(rotate_if_over(&log, 1, 0).unwrap());
        assert!(!log.exists(), "live file deleted");
        assert!(!gen_path(&log, 1).exists(), "nothing archived");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_path_is_a_clean_noop() {
        let dir = scratch("missing");
        let log = dir.join("never-written.log");
        assert!(!rotate_if_over(&log, 1, 3).unwrap(), "Ok(false), no error");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
