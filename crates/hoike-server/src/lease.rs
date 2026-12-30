// SPDX-License-Identifier: GPL-3.0-or-later
//! Keeping the signer lease on a running node.
//!
//! One task per node acquires the lease for every CA the node signs and
//! renews it every third of its TTL (`hoike_core::lease::LeaseKeeper::tick`).
//! Whether the node may sign is never remembered here: every signing path
//! asks `SignerControl::hold`, which asks the keeper, which looks at its own
//! clock. This task only keeps the lease alive, says what changed, and wakes
//! the signer loop when the node has just become the holder.

use std::sync::Arc;

use hoike_core::lease::Tick;

use crate::state::AppState;

/// Start renewing. `gained` is notified when this node becomes the holder,
/// so the signer loop signs at once instead of at its next interval.
pub fn spawn_keeper(state: AppState, gained: Arc<tokio::sync::Notify>) {
    let Some(keeper) = state
        .signer
        .as_ref()
        .and_then(|ctx| ctx.control.lease().cloned())
    else {
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(keeper.renew_every());
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut unavailable = false;
        loop {
            tick.tick().await;
            let Some(ctx) = state.signer.as_ref() else {
                return;
            };
            // A standby does not compete.
            if ctx.control.is_standby() {
                continue;
            }
            let round = {
                let keeper = keeper.clone();
                tokio::task::spawn_blocking(move || keeper.tick()).await
            };
            let Ok(round) = round else {
                continue;
            };
            // A release that arrived while this round was on its way to the
            // store must win, or the lease this node no longer wants would
            // sit out its whole TTL.
            if ctx.control.is_standby() {
                let keeper = keeper.clone();
                let _ = tokio::task::spawn_blocking(move || keeper.release()).await;
                continue;
            }
            report(&keeper, round, &mut unavailable);
            if round == (Tick::Held { gained: true }) {
                gained.notify_one();
            }
        }
    });
}

/// Say what one round changed. Split out so the first round, which `hoike
/// serve` runs before anything else, reports the same way.
pub fn report(keeper: &hoike_core::lease::LeaseKeeper, round: Tick, unavailable: &mut bool) {
    let was_unavailable = std::mem::replace(unavailable, matches!(round, Tick::Unavailable { .. }));
    match round {
        Tick::Held { gained: true } => {
            crate::obs::audit!(
                event = "signer_lease_acquired",
                holder = keeper.holder(),
                scopes = keeper.scopes().len(),
                "this node holds the signer lease"
            );
            tracing::warn!(
                holder = keeper.holder(),
                "signer lease acquired: this node signs"
            );
        }
        Tick::NotHeld { lost: true } => {
            crate::obs::audit!(
                event = "signer_lease_lost",
                holder = keeper.holder(),
                "the signer lease is held by another node"
            );
            tracing::warn!(
                holder = keeper.holder(),
                "signer lease lost: this node follows the holder's generations"
            );
        }
        Tick::Unavailable { holding } => {
            crate::obs::record_lease_renew_failure();
            if !was_unavailable {
                let error = keeper.last_error().unwrap_or_default();
                crate::obs::audit!(
                    event = "signer_lease_unavailable",
                    holder = keeper.holder(),
                    holding,
                    error = %error,
                    "the lease store cannot be reached"
                );
                tracing::error!(
                    holder = keeper.holder(),
                    holding,
                    error = %error,
                    "the lease store cannot be reached: no signer signs until it can"
                );
            }
        }
        Tick::Held { gained: false } | Tick::NotHeld { lost: false } => {}
    }
    if was_unavailable && !*unavailable {
        tracing::info!(
            holder = keeper.holder(),
            "the lease store is reachable again"
        );
    }
}

/// Run `work` — a signing pass — with the lease renewed around it by a
/// thread of its own, every [`LeaseKeeper::renew_every`], until `work` ends.
///
/// For a pass that runs where the renewal task does not: at start, before
/// the server and [`spawn_keeper`] are up. Without it such a pass has the one
/// grant it started with, and a pass longer than `ttl - margin` is thrown
/// away by its own confirmation however healthy the node is.
///
/// [`LeaseKeeper::renew_every`]: hoike_core::lease::LeaseKeeper::renew_every
pub fn renew_while<T>(keeper: &hoike_core::lease::LeaseKeeper, work: impl FnOnce() -> T) -> T {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|threads| {
        threads.spawn(move || {
            let mut unavailable = false;
            // Ends when `done` is dropped: at the end of `work`, or if it
            // panics.
            while wait.recv_timeout(keeper.renew_every())
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                report(keeper, keeper.tick(), &mut unavailable);
            }
        });
        let out = work();
        drop(done);
        out
    })
}

/// Run blocking `work` — a signing pass — from a task without holding the
/// runtime's worker: the worker's other tasks move to another thread first
/// (`tokio::task::block_in_place`). The lease renewal is one of those tasks,
/// and on a runtime with one worker (one CPU, or a container limited to one)
/// a pass that kept the worker stopped every renewal for as long as it ran.
///
/// On a current-thread runtime, which has no other thread to move them to,
/// `work` runs where it is, as it did before.
pub fn off_the_worker<T>(work: impl FnOnce() -> T) -> T {
    let multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|rt| rt.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    if multi_thread {
        tokio::task::block_in_place(work)
    } else {
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hoike_core::lease::{LeaseKeeper, MemoryLease, monotonic_clock};
    use std::time::Duration;

    const SCOPE: &str = "hoike-combined:aa";

    /// A lease of 600 ms that the node stops relying on 150 ms early.
    fn keeper() -> LeaseKeeper {
        let clock = monotonic_clock();
        LeaseKeeper::new(
            Arc::new(MemoryLease::new(clock.clone())),
            "a".into(),
            vec![SCOPE.into()],
            Duration::from_millis(600),
            Duration::from_millis(150),
            clock,
        )
    }

    /// The pass a node runs at start is longer than the lease: its
    /// generation is cleared for publication all the same.
    #[test]
    fn a_pass_longer_than_the_lease_is_renewed_around() {
        let keeper = keeper();
        keeper.tick();
        let cleared = renew_while(&keeper, || {
            let issued = keeper.issue(SCOPE, 0).expect("the lease is held");
            std::thread::sleep(Duration::from_millis(1500));
            keeper.confirm(SCOPE, issued.epoch, &[7; 32])
        });
        assert_eq!(
            cleared,
            Ok(()),
            "the pass outlasted the grant it began with"
        );
        // And renewal stops with the pass: nothing extends the lease now.
        std::thread::sleep(Duration::from_millis(900));
        assert!(!keeper.holds());
    }

    /// With one worker, a pass that blocks does not stop the other tasks —
    /// the renewal among them.
    #[test]
    fn a_blocking_pass_leaves_the_only_worker_to_other_tasks() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let rounds = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ran = runtime.block_on(async {
            let counted = rounds.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(20));
                loop {
                    tick.tick().await;
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
            let counted = rounds.clone();
            // On the worker, as the signer loop is.
            tokio::spawn(async move {
                let before = counted.load(std::sync::atomic::Ordering::SeqCst);
                off_the_worker(|| std::thread::sleep(Duration::from_millis(600)));
                counted.load(std::sync::atomic::Ordering::SeqCst) - before
            })
            .await
            .unwrap()
        });
        assert!(
            ran >= 5,
            "{ran} rounds of the other task ran during the pass"
        );
    }

    #[tokio::test]
    async fn a_current_thread_runtime_runs_the_pass_in_place() {
        assert_eq!(off_the_worker(|| 7), 7);
    }
}
