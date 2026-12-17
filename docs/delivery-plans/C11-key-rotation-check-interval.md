# C11 — `key_rotation.check_interval_hours` is parsed and never used

- **Tracking:** [czinda/hoike#11](https://github.com/czinda/hoike/issues/11)
- **Class:** open defect · **Severity:** low · **Size:** S (under a day)
- **Decision needed:** none (a recommendation is made below; either exit closes the finding)
- **Verified at:** `d7dd932`

## Problem

`KeyRotationConfigToml.check_interval_hours` (`crates/hoike-core/src/config.rs:408`,
default 1 at `:418`) has no reader anywhere in the workspace. The responder
certificate is checked in `prepare_signer_material` (`crates/hoike-cli/src/main.rs:592`),
which runs once at startup (`:289`), before every full signer pass (`:730`) and
before an urgent-revocation pass (`:856`). The effective cadence is therefore
`batch_interval`. An operator who sets `check_interval_hours = 1` with
`batch_interval = 86400` gets a daily check and no hint that the setting did
nothing. `docs/operations.md:631` documents the wart.

## Approach — consume the setting

Rejecting the key would break every config that carries it (the struct is
`deny_unknown_fields`, so removal turns an accepted file into a startup
failure). Consuming it is small and gives the setting the meaning its name
already claims.

1. In `run_signer_loop` (`main.rs:657`), compute
   `rotation_interval = min(check_interval_hours * 3600)` across CAs that have a
   `key_rotation` block, and fold it into `poll_interval` (`:674`) the same way
   `URGENT_POLL_SECS` is.
2. Track `last_rotation_check` per CA. On a wake where the full pass is not
   due but the rotation interval has elapsed, run only the rotation half of
   `prepare_signer_material` — split it into `check_rotation(ca)` (expiry
   check, `rotation_command`, re-read and validity window) and the existing
   live-signer reload.
3. A full pass keeps calling the whole function and resets the timer, so the
   check never runs less often than today.
4. Reject `check_interval_hours = 0` in `Config::validate_for_mode` with a
   message naming the key.
5. `hoike check`: print the effective check cadence per CA
   (`min(check_interval_hours, batch_interval)`).

## Also fix while here

- The doc comment at `config.rs:410` says the rotation command "receives CA
  label and cert path as arguments". It does not: `rotation.rs:84` runs
  `sh -c <command>` with no arguments, and `docs/operations.md:626` says so.
  Correct the comment.
- `prepare_signer_material` validates live-signing material through
  `load_live_signer` (`main.rs:645`, `:940`), which uses
  `LiveSignerState::from_config` — the compatibility policy, not the configured
  `[crypto]` (`hoike-server/src/state.rs:186`). Tracked under C18; do not fix
  it twice.

## Tests

- Unit: interval selection — `check_interval_hours = 1`, `batch_interval = 86400`
  gives a one-hour poll; no `key_rotation` block leaves the poll unchanged.
- Integration (tokio paused time): a certificate inside `renew_before_days`
  triggers `rotation_command` on the rotation tick with no generation produced
  between full passes.
- Config: `check_interval_hours = 0` is refused by `hoike check`.

## Documentation

Remove the caveat at `docs/operations.md:631`; describe the real cadence in §11.
Changelog entry. Remove the row from the site's Delivery Status "Open defects"
table and from `README.md` if listed.

## Exit criterion

With `check_interval_hours = 1` and a daily `batch_interval`, a certificate
that enters its renewal window is noticed, logged and (when configured)
rotated within the hour, and a test pins that.
