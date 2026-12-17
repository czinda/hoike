# C17 — an unrecognised `server.mode` is accepted

- **Tracking:** [czinda/hoike#13](https://github.com/czinda/hoike/issues/13)
- **Class:** open defect · **Severity:** medium (silent loss of signing) · **Size:** S
- **Decision needed:** none
- **Verified at:** `d7dd932`

## Problem

`ServerConfig.mode` is a free `String` defaulting to `"edge"`
(`crates/hoike-core/src/config.rs:124`, `:542`). Only three comparisons exist:
`is_combined()` (`:588`), `is_signer()` (`:652`) and the edge-only nonce check
at `hoike-core/src/router.rs:385`. Nothing rejects another value.

With `mode = "signr"`:

- `needs_signing()` is false, so there is no signer loop, no initial pass, no
  PKCS#11 probe, and **no validation of `source` or `signing_key`**
  (`validate_for_mode`, `config.rs:806`).
- `router.rs:385` does not match `"edge"` either, so `nonce_policy = "live"` is
  *allowed*, and live signers are loaded regardless of mode (`main.rs:367`).
  The typo is therefore not equivalent to edge: it is a fourth, undefined mode.
- `hoike check` prints `Config: OK` and `Mode: signr` (`main.rs:1406`, printed
  before validation).

The node serves its last bundle until it ages out.

## Approach

1. Replace the string with an enum in `hoike-core/src/config.rs`:

   ```rust
   #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
   #[serde(rename_all = "lowercase")]
   pub enum ServerMode { #[default] Edge, Signer, Combined }
   ```

   serde then rejects an unknown value at parse time with the list of accepted
   ones. Implement `Display` so the existing log lines and the admin status
   JSON (`hoike-server/src/admin/status.rs:27`, `:287`) keep emitting the same
   lowercase strings — the web UI compares `status.mode === 'edge'`
   (`webui/src/pages/Signing/index.tsx:67`) and must not change.
2. Rewrite `is_combined` / `is_signer` / `needs_signing` and `router.rs:385` as
   matches on the enum, so a future fourth mode is a compile error at each site.
3. Decide case handling explicitly: accept exact lowercase only (current
   documented values). `Signer` and ` signer` are errors, with the message
   showing the accepted spellings.
4. `hoike check`: print the `Mode:` line only after the config has parsed (it
   now cannot hold an invalid value) and add what the mode implies —
   `Mode: signer (signs: yes, serves OCSP: no)`.

## Tests

- `mode = "signr"`, `"Signer"`, `""`: `Config::from_file` fails, the error
  names `server.mode` and lists `edge`, `signer`, `combined`.
- Omitted `mode` still parses as edge.
- Admin status JSON snapshot still contains `"mode":"signer"`.
- CLI test: `hoike check` exits non-zero on the typo.

## Compatibility

A config with a mistyped mode that "works" today as a serving-only node will
refuse to start after upgrade. That is the intent, and needs a changelog entry
under **Changed** with the exact error text, plus an upgrade note in
`docs/operations.md` (remove the known-issue text at `:824`).

## Exit criterion

No string other than `edge`, `signer`, `combined` survives config parsing, in
`hoike check` or `hoike serve`.
