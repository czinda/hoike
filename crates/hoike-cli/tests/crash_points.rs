//! The process dies at every step of an installation; the node must come
//! back on its own.
//!
//! `hoike import` is run once per crash point with `HOIKE_CRASH_AT` set, so
//! it aborts — no unwinding, no cleanup — at that point. The directory it
//! leaves is then put through [`durability_support::check_recovery`].
//!
//! This covers process death: a crash, an OOM kill, `kill -9`. Everything
//! the process wrote before dying is still there, because the page cache
//! outlives the process. Losing power also loses what was never synced;
//! `power_loss.rs` covers that.
//!
//! Needs the `crash-points` feature, which builds the crash points into the
//! `hoike` binary under test (`storage::crash_point`). No release build has
//! them.
#![cfg(feature = "crash-points")]

mod durability_support;

use durability_support::{Material, Node, check_recovery, text};
use std::fs;

/// The crash points an import passes through, in order.
fn trace(node: &Node, epoch: u64) -> Vec<String> {
    let trace = node.dir.join("crash-trace.txt");
    let out = node.import(epoch, &[("HOIKE_CRASH_TRACE", trace.to_str().unwrap())]);
    assert!(out.status.success(), "traced import: {}", text(&out));
    let lines = fs::read_to_string(&trace)
        .unwrap()
        .lines()
        .map(|line| line.split_once(' ').unwrap().1.to_string())
        .collect();
    fs::remove_file(&trace).unwrap();
    lines
}

/// Prepare a node with `installed` generations already imported.
fn prepared<'a>(dir: &std::path::Path, material: &'a Material, installed: &[u64]) -> Node<'a> {
    let node = Node::at(dir, material);
    node.init_state();
    for epoch in installed {
        let out = node.import(*epoch, &[]);
        assert!(out.status.success(), "setup import: {}", text(&out));
    }
    node
}

/// Kill an import of `new` at every crash point, on a node that already
/// has `installed`, and check what is left each time.
fn kill_everywhere(installed: &[u64], new: u64) {
    let material = Material::new();
    let old = installed.last().copied();

    let scratch = tempfile::tempdir().unwrap();
    let points = trace(
        &prepared(&scratch.path().join("trace"), &material, installed),
        new,
    );
    assert!(
        points.len() >= 12,
        "an import should pass the snapshot, descriptor and publication writes: {points:?}"
    );
    if std::env::var_os("HOIKE_CRASH_POINTS_SHOW").is_some() {
        eprintln!("crash points for {installed:?} -> {new}: {points:#?}");
    }
    let committed = points
        .iter()
        .position(|name| name == "commit: descriptor durable")
        .expect("the commit point is traced");

    let mut recorded_new_from = None;
    for (n, name) in points.iter().enumerate() {
        let context = format!("killed at point {n} ({name})");
        let node = prepared(
            &scratch.path().join(format!("at-{n}")),
            &material,
            installed,
        );
        let out = node.import(new, &[("HOIKE_CRASH_AT", &n.to_string())]);
        assert!(
            !out.status.success(),
            "{context}: the import was meant to die: {}",
            text(&out)
        );

        let recorded = check_recovery(&node, old, new, false, &context);
        if recorded == Some(new) {
            recorded_new_from.get_or_insert(n);
        } else {
            assert!(
                recorded_new_from.is_none(),
                "{context}: the node went back to {recorded:?} after a later generation \
                 was recorded at an earlier point"
            );
        }
        // Once the descriptor is durable the installation has happened,
        // whatever the process was doing when it died.
        if n >= committed {
            assert_eq!(recorded, Some(new), "{context}: past the commit point");
        }
    }
    assert!(recorded_new_from.is_some());
}

#[test]
fn first_installation_survives_a_kill_at_every_point() {
    kill_everywhere(&[], 1);
}

#[test]
fn replacing_a_generation_survives_a_kill_at_every_point() {
    kill_everywhere(&[1], 2);
}

/// A third generation: the snapshot of the first has already been
/// collected once, and the second is collected during this import.
#[test]
fn a_later_generation_survives_a_kill_at_every_point() {
    kill_everywhere(&[1, 2], 3);
}
