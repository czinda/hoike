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
