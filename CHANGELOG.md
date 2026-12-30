# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Status words in this file describe *implementation*, never production
qualification or any certification. See
[`docs/delivery-gap-analysis-2026-12-15.md`](docs/delivery-gap-analysis-2026-12-15.md)
for what is built versus what is qualified.

## [Unreleased]

### Added

- **Seal key on a PKCS#11 token.** `[ca.seal_signing_key]` (`type = "pkcs11"`,
  the fields of `[ca.signing_key]`) replaces the `seal_key` file, so a signer
  needs no private key on disk. It requires `seal_cert`, is mutually
  exclusive with `seal_key`, and is held to the same policy, pair preflight
  and signing-key separation check. ECDSA P-256, RSA and ML-DSA as far as the
  token offers them; no fallback when the token is unavailable. Tests:
  `crates/hoike-sign/tests/pkcs11_softhsm.rs`, `pkcs11_kryoptic.rs`
  (ML-DSA-65).

- **A chained generation admitted across a gap is reported.** With
  `chain_generations`, a full bundle more than one epoch ahead of the one a
  node holds names a predecessor the node never saw and is admitted on its
  epoch and seal; its descent from the generation held is not checked. That
  was silent, so an edge that is always a generation or more behind — for
  which the chain detects little — looked like one that follows every
  generation. Each such admission now logs `bundle_chain_skipped` on the
  `audit` target and counts in `hoike_bundle_chain_skipped_total{producer}`.
  What is admitted has not changed. Tests:
  `a_generation_admitted_across_a_gap_is_counted`
  (`crates/hoike-core/tests/anti_rollback.rs`),
  `an_installation_across_a_gap_is_counted_once`
  (`crates/hoike-core/tests/installation.rs`).
- **`hoike_signer_lease_unpublished_epochs_total`.** Under a lease the
  database hands out the epoch before a pass signs, so a pass that fails or
  is discarded leaves a gap in the numbering. A signer failing every pass
  for long enough can use up the jump an edge accepts (10,000) while the
  fleet waits. The counter makes that visible per signer; the runbook has a
  starting expression for an alert. No rule ships yet, and the lease's
  numbering is unchanged. Test: `epochs_issued_and_never_cleared_are_counted`
  (`crates/hoike-core/src/lease.rs`).

### Security

These are findings of a review of 0.4.0's bundle transport and fleet
statements. None lets a node serve a bundle its seal trust does not admit, or
an older generation than it holds; each is a way for a gossip peer, or a
client of the OCSP listener, to stop a node doing its work.

- **A pulled bundle is installed only for the scope that was announced.**
  With `[gossip.pull]` on and more than one `[[ca]]`, a gossip peer could
  announce the next epoch of one CA under the manifest digest and URL of
  another CA's current bundle. The node fetched that bundle — sealed, and
  exactly the digest announced — and installed it under the first CA's
  label, overwriting its bundle file; the first CA then went unanswered
  until its bundle was delivered again by hand, because the node no longer
  held a generation of it to compare announcements with. A pulled bundle, and
  a pulled delta, must now be of the announced producer and issuer key (and,
  for a bundle, at the announced epoch) or it is counted `rejected` and
  nothing is installed. Test:
  `a_bundle_of_another_ca_is_not_installed_for_the_announced_scope`
  (`crates/hoike-server/tests/bundle_pull.rs`).

- **One peer can no longer stop a node pulling from a host.** The back-off
  after a failed fetch was kept per host. Any peer could announce a
  generation "at" the signer's URL under a digest the signer does not hold;
  the fetch failed with 404, and the node then skipped the signer's own
  announcements for 30 seconds to 10 minutes — indefinitely, if the peer
  repeated itself. The back-off is now kept per announcing peer and host: a
  peer whose announcements fail is left alone, and nobody else's are.
  `bundle_pull_rejected` and its `backoff_secs` are unchanged. Test:
  `a_peer_that_lies_about_a_host_does_not_stop_pulls_from_it`.

- **`signer.other_signers`: say which nodes may stall a signer.** With
  `on_foreign_signer = "stall"`, a signer stopped on an announcement from
  *any* node naming one of its CAs at a later epoch, or under a producer it
  had no generation from. Since 0.4.0 every node announces what it holds, so
  one compromised edge identity — or, with `auth_mode = "permissive"`,
  anything that can reach the gossip port — could stop signing with one
  packet, and again after each activation. `other_signers` lists the gossip
  node names of the other signer hosts; when it is set, only their
  announcements stall this node, and any other node's is reported
  (`foreign_signer_seen`, `action="alert"`) while signing continues. **The
  default is unchanged — an empty list, any node stalls — so a signer that
  uses `"stall"` is exposed until the list is set;** `hoike check` now says
  so. `GET /api/admin/signer` gains `other_signers`. Tests:
  `only_a_listed_signer_stalls_when_the_other_signers_are_listed`
  (`signer_control.rs`), `signer_block_is_for_signing_nodes_and_stall_needs_gossip`.

- **The bundle route's transfer limit now bounds memory.** With
  `server.publish_bundles`, each of the 8 transfer slots was given back when
  the request handler returned — before any of the bundle had been written
  to the client. Any number of clients could ask for a bundle and not read
  it, and each unread response was a whole bundle in memory. A slot is now
  kept until the body has been handed to the connection, the client goes
  away, or five minutes pass (the rest of the body is then dropped and the
  connection closed); further requests meanwhile get 503. A range request no
  longer copies the part it sends. Tests:
  `an_unread_bundle_keeps_its_transfer_slot`
  (`crates/hoike-server/tests/bundle_publish_slots.rs`),
  `a_transfer_keeps_its_slot_until_the_body_is_sent_or_the_deadline`.

- **Permissive gossip: a node that signs cannot be spoken for unsigned.**
  With `gossip.auth_mode = "permissive"`, an unsigned broadcast was accepted
  under any node name, including the name of a peer whose key is provisioned
  and which signs. Anything that could reach the gossip port could announce
  as the signer — dated five minutes ahead, which made every receiver drop
  the signer's own announcements as "not later" — or state what a stale edge
  holds. A node now drops unsigned broadcasts under the name of any peer it
  has heard a signed broadcast from since it started. A peer that has not
  started signing is still accepted unsigned, as the staged rollout needs;
  `"required"` is unchanged. **If you switch a peer back from signing to not
  signing, restart the nodes that heard it sign.** The per-node fleet gauges
  (`hoike_fleet_node_epochs_behind`, `hoike_fleet_node_last_heard_seconds`)
  are both limited to the first 4096 node names a process sees; the first of
  them had no limit. Test:
  `permissive_handler_decodes_signed_and_unsigned_from_provisioned_peer`
  (`crates/hoike-gossip/src/broadcast.rs`).

- **An announced bundle URL may not carry encoded characters.** The puller
  refused `..` in the path of an announced URL but not `%2e%2e%2f`, which a
  reverse proxy in front of an allowed host may decode into a path outside
  `/.well-known/ahu/`. The path after that prefix must now consist of ASCII
  letters, digits, `.`, `-`, `_` and `/` — every URL hoike announces does —
  or the URL is not requested (`result="refused_url"`). Test:
  `only_the_bundle_route_on_an_allowed_host_is_fetched` (`pull.rs`).

- **`gossip.pull.allowed_hosts` entries match however they are written.** An
  entry was compared as typed with the host of the parsed URL, so
  `ocsp.example:443`, `ocsp.example.`, an internationalised name and an
  IPv6 address without brackets passed `hoike check` and matched nothing:
  every offer was `refused_url` and the node never pulled. Entries are now
  read the way a URL's host is. An entry with a port still admits only that
  port, and one without only the scheme's own. `hoike check` warns about an
  entry that is not a host or host:port; the node still starts. Test:
  `an_allowed_host_matches_however_it_is_written` (`pull.rs`).

- **A busy publishing node is asked again, not backed off; asking for deltas
  takes no transfer slot.** `GET /.well-known/ahu/delta/<hex>` took one of
  the 8 transfer slots and read every delta file before finding that it held
  no such delta, so a client asking for invented digests could keep the
  slots taken; other nodes then got 503 for the bundle itself, counted it as
  a failed host, and stopped asking for 30 seconds to 10 minutes. The delta
  search now has its own limit of two and takes a transfer slot only to
  send a delta it found. A puller that is answered 503 waits for
  `Retry-After` (at most 10 seconds), tries once more, and if the peer is
  still busy records `result="error"` with `backoff_secs=0`: the next
  announcement or catch-up pass asks again. Test:
  `a_busy_peer_is_asked_again_and_not_backed_off`.

- **One gossip node cannot fill the tables of what nodes have said.** The
  tables a node keeps of announcements (4096 entries each) were bounded as a
  whole and keyed by whatever producer and issuer key a sender wrote. One
  node could fill them with invented scopes and keep them fresh; a node that
  restarted, or a node new to the fleet, was then never heard by it — no
  pull, no relay, no line in the fleet view. A node now gets at most 256
  scopes in each table. In `"permissive"` mode a sender can still use many
  node names; that is bounded only as a whole, as before. Tests:
  `handler_bounds_new_scopes_and_payloads`,
  `generation_storage_is_bounded_and_expires` (`crates/hoike-gossip`).

- **Announcements that will not be fetched no longer hold up the puller.**
  The one pull worker waited up to `gossip.pull.jitter_secs` before every
  announcement newer than what it held, including one whose URL it refuses
  or whose peer is in its back-off; a peer repeating such announcements kept
  the worker asleep with real ones queued behind it. Only an announcement
  that will be fetched waits now. Urgent revocation notices, which gossip
  delivers in several copies and any peer can send, each ran a pass over
  everything announced at once; a burst now runs one pass at once and one
  more two seconds later. Tests:
  `announcements_that_will_not_be_fetched_do_not_wait_out_the_jitter`,
  `a_burst_of_urgent_notices_is_two_passes_not_one_each`.

- **Requests to the bundle route do not wait for an installation.** With
  `server.publish_bundles`, every `GET /.well-known/ahu/…` took the lock an
  installation or a reload holds while it verifies and stores a bundle, and
  took it on a thread that also answers OCSP. A few such requests during a
  generation change could hold every such thread until the change was done.
  What a node holds is now answered from a copy made when the working set
  is put into service. Test:
  `what_a_node_holds_is_answered_while_an_installation_holds_the_store`
  (`crates/hoike-core/src/install.rs`).

The following are findings of a review of 0.4.0's delta generations,
incremental signing and chained admission.

- **A delta cannot make a node write out more than it holds.** A delta is
  not authenticated — what it rebuilds is — and its index could name one
  range of its data section from any number of records. A node that held
  the delta's base copied that range once per record before it found that
  the result was not the bundle named: a few megabytes dropped in the bundle
  directory as `<label>.delta.ahu`, or sent by a peer answering a pull, asked
  for terabytes, the node was killed, and on restart it read the file again.
  A node now refuses a delta whose records claim more payload than its data
  section holds, rebuilds without copying a payload per record, and checks
  the seal, epoch and predecessor of the manifest the delta names *before*
  rebuilding anything, so a delta for a bundle the node would refuse costs
  it one seal verification. `ahu-format-spec.md` §4.1 says so for other
  readers. Tests:
  `a_delta_whose_records_claim_more_than_its_data_is_refused_before_any_copy`
  (`crates/ahu/src/ops.rs`),
  `a_delta_cannot_carry_a_bundle_admission_would_refuse`
  (`crates/hoike-core/src/install.rs`).

- **A node serves the generation it committed, also when it cannot write
  its bundle file.** A pulled bundle, a pulled delta or a delta file is
  committed to the state directory and then written to
  `<bundle_dir>/<label>.ahu`. When that write failed — a read-only or full
  bundle volume — the node rebuilt its working set from the file all the
  same, found the generation before in it, refused that as a rollback, and
  went on serving it: the installation was committed and reported failed, a
  certificate the new generation revokes was still answered `good`, and
  nothing tried again until a restart. The same happened when another CA's
  bundle file did not load. The working set is now built from the committed
  snapshots in that case, as it is at a start; the audit event is
  `bundle_served_from_snapshot`, and the directory poll goes on reporting
  the stale file until it is replaced. Test:
  `a_running_node_serves_what_it_committed_when_publication_fails`
  (`crates/hoike-core/src/install.rs`).

- **A delta file no longer stops a node without `[[ca]]` blocks loading
  its bundle.** Such a node serves the `.ahu` file with the highest epoch
  in its bundle directory. A delta has that extension and the epoch of the
  bundle it produces: copied there alone it was chosen and refused on every
  poll, and copied with its bundle the two tied and the directory's listing
  order decided — so an urgent generation could go unserved until the next
  scheduled one. Deltas are now passed over in that choice. Such a node
  still does not apply them (`docs/operations.md`, "Delta generations").
  Test: `a_delta_in_the_directory_is_not_chosen_as_the_bundle`
  (`crates/hoike-core/tests/bundle_selection.rs`).

- **A revocation is not missed by the urgent pass because of when it
  happened.** With `urgent_revocation` on, the signer compares the source
  with the revocations it takes as dealt with. That set was read from the
  source again *after* each scheduled pass, whether the pass had succeeded
  or not, and at startup. A certificate revoked while a scheduled pass was
  signing, during a pass that failed, or while the signer was stopped was
  therefore "known" without being in any generation, and stayed `good` until
  the next scheduled pass — one `batch_interval`, or as long as scheduled
  passes kept failing. The set is now what the last pass signed, is left
  alone by a failed pass, and at startup is what the held generation states.
  A signer restarted after such a revocation signs an off-cycle generation
  at its first poll. This predates 0.4.0. Tests:
  `the_urgent_baseline_follows_what_a_pass_signed`
  (`crates/hoike-cli/src/main.rs`),
  `a_generation_says_which_revocations_it_holds`
  (`crates/hoike-sign/tests/incremental_signing.rs`).

- **`hoike check` says what a cleartext `dogtag-sync` directory costs.** With
  `tls = "none"` (still the default) the check warned only when a bind
  password was configured, and only about the password. The larger exposure
  is the data: certificate records are not signed, so anyone on the path can
  turn `REVOKED` into `VALID` in the search and the signer signs `good`. The
  warning now says so, and is printed for an anonymous read too; an
  `ldaps://` URL, which is TLS whatever `tls` says, no longer draws it. It
  stays a warning: `hoike check` is used as a readiness gate, and failing it
  would stop deployments that run today. Whether `"none"` becomes an explicit
  opt-in is the owner's decision (README, `dogtag-sync`). Test:
  `check_warns_about_a_cleartext_directory_with_or_without_a_bind`
  (`crates/hoike-cli/src/main.rs`).

These are findings of a review of 0.4.0's audit file.

- **A start no longer signs, unremarked, for records it did not write.** The
  audit writer took the chain up from the last line of the file, and a node
  with a `checkpoint_key` signed a checkpoint at each start "for whatever the
  last run left unsigned". Someone able to write the file and not the key
  could change or replace the records after the last checkpoint — or write
  the whole file again without checkpoints — while the node was stopped; the
  next start signed for it and `hoike audit verify --checkpoint-key` printed
  "the chain holds". The node now keeps the number and digest of its last
  record in `<state_db>/audit-head` and holds the file to it at each start.
  `audit_log_opened` gains `resume` (`new`, `continues`, `no_head`,
  `mismatch`) and, for a mismatch, `expected_head` and `found_head`; a
  mismatch is said on stderr and `verify` reports it as a fault. Files
  written by 0.4.0 verify as before, and their first start under this version
  records `no_head`. Tests:
  `a_file_changed_while_the_node_was_stopped_is_reported_by_the_next_start`
  (`crates/hoike-core/src/audit_log.rs`),
  `a_pass_reports_an_audit_file_changed_since_the_one_before`
  (`crates/hoike-cli/tests/sign_pass.rs`).

- **A rotation followed by a restart no longer starts the audit chain
  again.** The chain crossed a rename only in the running writer's memory. A
  node that restarted before writing to the new path (a restart in
  logrotate's `postrotate`, a `hoike sign --config` host) found an empty
  file and began at sequence 1 from the genesis value: the rotated set then
  failed `verify` at the join, and the new file alone read as a complete
  chain — which is also exactly what removing the audit file and restarting
  the node left behind. A start on an empty file now numbers on from the
  head kept in the state directory (`resume = "new_file"`), so its first
  record names the last record of the file that is gone. Test:
  `the_chain_goes_on_through_a_rotation_and_a_restart`
  (`crates/hoike-core/src/audit_log.rs`).

- **Requests no longer set the size and pace of the audit trail.** Every
  request for a serial no bundle holds wrote a `request_rejected` audit
  event, and every hit on a serial two scopes hold a `routing_collision`.
  With `[audit]` each is a line in a kept file, written under a lock every
  other audit record waits for, on the thread that answers the request: a
  client of the unauthenticated listener could grow the file without bound,
  and once the disk filled, the records of logins, installations and key
  changes were the ones lost. Both events are now recorded at most once
  every 10 seconds, with `unrecorded_since_last`; the request counters count
  every one as before. **If you count `request_rejected` records, count
  `hoike_requests_total{status="unauthorized"}` instead.** Tests:
  `requests_do_not_set_the_pace_of_the_audit_trail`
  (`crates/hoike-server/tests/audit_volume.rs`),
  `a_paced_event_is_recorded_once_an_interval_with_the_count_between`
  (`crates/hoike-core/src/audit_log.rs`).

- **A POST body is read only as far as a request may be long, and only for
  10 seconds.** `server.max_request` (8192) was compared with a body after
  all of it had been taken into memory, up to the HTTP framework's own limit
  of 2 MiB, and nothing bounded how long a client could take to send it: a
  client of the OCSP listener could park 2 MiB per connection for as long as
  it kept the connection. The body is now read to `max_request` and refused
  at that point, and a body that has not arrived in 10 seconds is given up
  on; both are answered `malformedRequest` as an over-long request was
  before. Tests: `crates/hoike-server/tests/request_limits.rs`.

- **Nonce work is bounded per CA.** Any request with a nonce for a stored
  serial of a `live` or `forward` CA — or for any serial at all in an
  authoritative-complete scope — cost a signature behind the responder key's
  lock or an upstream request of up to ten seconds, with nothing limiting how
  many were under way. A client of the OCSP listener could queue requests on
  the key without bound, or have an edge hold ten times its request rate in
  open requests to the signer. A CA now has at most 64 such requests under
  way; one beyond that is answered `tryLater` at once
  (`hoike_nonce_requests_total{outcome="shed"}`). Requests without a nonce
  are untouched. Test: `crates/hoike-server/tests/nonce_work_bound.rs`.

- **A checkpoint key others can read is warned about.** The audit
  checkpoint key was loaded whatever its mode, although a checkpoint is worth
  only what the key's secrecy is, and the audit file beside it is
  group-readable by design. `hoike check`, `hoike serve` and `hoike sign
  --config` now warn when `audit.checkpoint_key` is readable or writable by
  its group or by everyone. The key is still used: refusing it would stop
  nodes that start today. Tests:
  `a_checkpoint_key_others_can_read_is_said_to_be_exposed`
  (`crates/hoike-core/src/audit_log.rs`),
  `a_pass_signs_for_what_it_wrote_in_the_audit_file`
  (`crates/hoike-cli/tests/sign_pass.rs`).

### Fixed

- **A journald that stops reading no longer stops the node.** With `[audit]
  journal = true` each record was handed to journald with a send that waits
  when journald's socket queue is full, made while holding the audit file's
  lock on the thread that raised the event. A journald that was stopped or
  hung, with its socket still there, would in time block every thread that
  had something to record, request threads included; the documentation
  promised the node keeps serving when journald is away. The hand-over no
  longer waits: a record journald has no room for stays in the file and is
  counted in `hoike_audit_log_journal_failures_total`. Test:
  `a_journal_that_is_not_reading_does_not_hold_the_writer`
  (`crates/hoike-server/src/audit_log.rs`).

- **`hoike audit verify` no longer passes an emptied audit file.** Files with
  no record in them printed `records: 0`, `result: the chain holds` and
  exited 0 unless a checkpoint key was given. That is now a fault (exit 1).
  **A script that verifies a file which may legitimately be empty must check
  for that first.** New: `--from-start` makes it a fault for the first
  record given not to be the first of its chain — the way to notice the
  oldest records having been removed, which otherwise reads as a rotated
  file given alone (a note, exit 0, as before). Tests:
  `verify_does_not_pass_a_file_with_no_records`,
  `verify_from_start_wants_the_first_record`
  (`crates/hoike-cli/tests/audit_verify.rs`).

- **A failed audit write no longer takes the next record with it.** A write
  that put part of a line down before failing (a full disk) left the writer
  where it was, and the next record was written on the end of that part: one
  line holding both, which `hoike audit verify` could not read, and a record
  after it naming a line that was not in the file — two faults for good, and
  a genuine record unreadable. The writer now ends the partial line first
  and chains to it, as a start does after a crash: one damaged line is
  reported and nothing else is lost. Test:
  `a_write_that_fails_part_way_costs_one_line`
  (`crates/hoike-core/src/audit_log.rs`).

- **A delta file is looked at again when it may have become useful.** The
  directory poll remembered a `<label>.delta.ahu` by size and time before it
  knew what came of it. A delta copied to a node ahead of the generation it
  applies to was `other_base` then and never read again, though the base
  arrived a poll later; and one whose installation failed on a full state
  directory was not retried. The poll now remembers a file together with
  the generation the node held, and does not remember a failure to read the
  file or write state. Tests:
  `a_delta_that_came_before_its_base_is_applied_when_the_base_arrives`
  (`crates/hoike-core/tests/installation.rs`),
  `a_delta_file_is_tried_again_after_a_failure_that_was_not_its_own`
  (`crates/hoike-core/src/install.rs`).

- **An urgent delta pass does not mix signature algorithms in one
  generation.** After `sig_alg` was changed on the same key and responder
  certificate (RSA PKCS#1 to PSS, say), an `urgent_revocation = "delta"`
  pass signed the newly revoked certificates the new way and kept every
  other response of the generation before, signed the old way; that lasted
  until the next scheduled pass. It now signs a whole generation, as a pass
  with `incremental_signing` already did. Test:
  `an_urgent_pass_does_not_mix_signature_algorithms`
  (`crates/hoike-sign/tests/incremental_signing.rs`).

- **A signing pass with `sign_threads` above 1 stops when one thread
  fails.** The other threads went on to sign their whole share against the
  key — on an HSM or a KMS, every remaining signature of a generation that
  was already lost — before the error was reported. And a signing thread
  that panicked while an earlier one had returned an error was never
  joined, which turned the error into a panic of the signer process. All
  threads are now told to stop and are joined, and the pass returns the
  error. Tests: `a_failed_signing_thread_stops_the_others`,
  `a_panic_in_a_signing_thread_is_an_error_not_a_panic`
  (`crates/hoike-sign/src/generate.rs`).

- **Syncrepl: a server's silence no longer empties the mirror.** An
  incremental refresh from 389 DS names nothing as present and ends with
  `refreshDeletes` false; 0.4.0 applied it as changes only when the root DSE
  said the server was a 389 DS, and asked after the refresh had been read. A
  connection that failed at that point, or a root DSE the bind could not read,
  counted as "not 389 DS": every certificate the refresh had not mentioned was
  deleted, the revoked ones with them, the mirror was marked complete and the
  cookie advanced, so nothing brought them back. The server is now asked
  before the refresh, and a failed read fails the sync. An incremental
  refresh that names nothing present is applied as changes only from a 389 DS
  and, from any other server, is not applied: the signer reads the population
  again instead. Absence deletes only after a present phase. Test:
  `an_incremental_exchange_without_a_present_phase_never_prunes_by_absence`
  (`crates/hoike-sign/src/dogtag_sync.rs`); the 389 DS exchange itself is
  shown by `dogtag_live.rs` in the lab only.

- **Timestamp feed: a change that arrives late is still read.** The feed
  searched `modifyTimestamp >= cursor`, the cursor being the newest stamp
  seen. A revocation replicated from another supplier keeps that supplier's
  stamp and can arrive after a newer one has been seen; after a
  reconciliation the cursor is the signer's clock, which the directory's may
  be behind. Either way the change was below the search, the certificate
  stayed `good`, and only the next reconciliation corrected it — never, with
  no `reconcile_secs`. The search now starts five minutes before the cursor
  (rows that have not changed are not rewritten). A later arrival still needs
  a reconciliation, and `hoike check` warns about a timestamp feed without
  `reconcile_secs`. Tests: `timestamp_search_reaches_back_past_the_cursor`
  (`crates/hoike-sign/src/dogtag_sync.rs`),
  `check_warns_about_a_timestamp_feed_that_never_reconciles`
  (`crates/hoike-cli/src/main.rs`). No replicated directory has been run.

- **A directory that stops answering no longer stops the signer.** The
  `dogtag-sync` feeds set no timeout on the connection, the bind or any
  search. A directory that accepted the connection and then said nothing, or
  a firewall that dropped the flow during a refresh, held the sync for as
  long as the process lived, and with it every later pass for that CA; the
  edges served the last generation until it expired. Connecting (with
  StartTLS and the TLS handshake) now has 30 seconds, and the bind and each
  wait for the next entry or result of a search have five minutes; the limit
  is on silence, so a long refresh that keeps arriving is not cut. The sync
  then fails with the LDAP error and the next pass tries again. Test:
  `a_directory_that_stops_answering_fails_the_sync`
  (`crates/hoike-sign/src/dogtag_sync.rs`).

- **CRL by URL: a cache left by another key no longer blocks the CA's
  CRLs.** The cache in `state_db/crl-cache/` was read back without being
  checked against `issuer_cert`, and its `cRLNumber` was what every fetched
  CRL had to beat. After a CA was re-keyed or replaced under the same label,
  the new CA's CRLs (numbered from 1) were refused as `replayed` against a
  cached CRL that itself no longer verified, and the signer produced nothing
  for that CA until the cache files were deleted. A cache that does not
  authenticate under the configured issuer is now ignored (audit event
  `crl_cache_discarded`); an authentic one that has expired still stands. The
  `replayed` error names `cRLNumber` when that is what decided. A CA whose
  numbers restart under the *same* key is still refused, as a replay would
  be. Test: `a_cache_from_another_issuer_key_is_not_a_replay_floor`
  (`crates/hoike-sign/tests/crl_fetch.rs`).

- **Changelog feed: a backlog is read in one sync whatever the server's size
  limit.** The feed asks for 5,000 changes at a time and took fewer as the end
  of the log. 389 DS stops a search by a non-root bind at 2,000 entries, so
  each sync applied 2,000 changes and stopped; after an outage or a bulk load
  a revocation at the end of the backlog waited one batch interval per 2,000
  changes ahead of it (the changelog covers the whole directory). The feed
  now keeps reading while the directory answers `sizeLimitExceeded`. Test:
  `a_read_cut_short_by_the_server_is_not_caught_up`
  (`crates/hoike-sign/src/dogtag_sync.rs`); a backlog above 2,000 changes has
  not been run against a directory.

- **A full read of the directory refuses one serial on two records.** The
  syncrepl, timestamp and changelog batches already refused it; the
  `fullpoll` feed and every reconciliation did not, and the mirror kept
  whichever record the search returned last — a `VALID` and a `REVOKED`
  record with one serial were signed by the order of a search. The sync now
  fails with `duplicate certificate serial <hex> in source` and the mirror is
  left as it was. Test:
  `a_full_read_with_one_serial_twice_is_refused_before_any_write`
  (`crates/hoike-sign/src/dogtag_sync.rs`).

- **Changelog feed: a record the bind cannot read is not taken for a deleted
  one.** For an add or modify the feed reads the record again, and treated
  "success, no entry" like `noSuchObject`: the certificate's row was deleted
  from the mirror. A directory answers that way for an entry that exists and
  that an access rule hides, so a rule change could take revoked certificates
  out of the mirror one modify at a time. Only `noSuchObject` now means gone;
  the other answer fails the sync, which falls back to a full read as for any
  changelog failure. Test:
  `a_target_the_bind_cannot_read_is_not_a_deleted_one`
  (`crates/hoike-sign/src/dogtag_sync.rs`). How 389 DS answers for a hidden
  entry has not been run in the lab.

- **Dogtag serials are read one way.** `serialno`, the fallback for a record
  whose `cn` is not a serial, was read in Dogtag's length-prefixed form when
  the first two digits matched the length of the rest and as a plain decimal
  otherwise. A plain decimal such as `101234567890` matches by accident and
  lost its first two digits, so its status went to another serial. `serialno`
  is now read only in the prefixed form or as `0x` hex; a record with neither
  that nor a serial `cn` fails the sync (`missing or invalid certificate
  serial`) instead of being guessed at. Dogtag writes the prefixed form. And a
  changelog deletion read the `cn` of the deleted entry as decimal, then as
  bare hex, where a record's `cn` is decimal or `0x` hex: both now use one
  parser. Test: `a_serial_is_read_one_way_wherever_it_is_written`
  (`crates/hoike-sign/src/dogtag_sync.rs`).

- **CRL by URL: `fetch_timeout_secs` covers the redirects too.** Each
  request of a redirect chain had the whole timeout to itself, so a fetch
  through three redirects could take four times `fetch_timeout_secs`. The
  time is now counted once from the first request. Test:
  `the_timeout_covers_the_whole_redirect_chain`
  (`crates/hoike-sign/tests/crl_fetch.rs`).

- **Signer lease: a pass longer than the lease is no longer thrown away.**
  Two places signed with nothing renewing the lease. The pass a node runs at
  start had the one grant it began with, so a first pass longer than
  `ttl_secs - margin_secs` (45 s by default) was refused its own
  publication; in `signer` mode the node then exited, and a supervisor
  restarted it into the same pass. And every later pass ran on the runtime
  thread it was started from, so on a host with one CPU (or a container
  limited to one) the renewal task could not run while a pass did. The
  start-up pass now renews around itself, and scheduled, urgent and
  on-demand passes leave their thread to the runtime's other tasks. Tests:
  `a_pass_longer_than_the_lease_is_renewed_around`,
  `a_blocking_pass_leaves_the_only_worker_to_other_tasks`
  (`crates/hoike-server/src/lease.rs`). Not run against two real processes:
  the lease tests with a database have no pass that long.

- **A stalled signer is still stalled after a restart.** With
  `on_foreign_signer = "stall"` a signer that saw a second signer stops
  "until an administrator activates it" — but the stall was held in memory,
  so a crash, a supervisor restart or a reboot ended it, and the node signed
  its start-up pass before gossip was up to show it the other signer again.
  The stall is now recorded in `<state_db>/signer-stalled.json` when it
  happens; a node that starts with the record runs no start-up pass, reports
  `stalled`, and `hoike sign --config` refuses. `POST
  /api/admin/signer/activate` removes the record. Tests:
  `a_stalled_signer_is_still_stalled_after_a_restart`
  (`crates/hoike-cli/tests/signer_failover.rs`),
  `a_stall_outlives_the_process_and_ends_with_activation`
  (`crates/hoike-server/src/signer_control.rs`).

- **Signer lease: a new holder is not stalled by the fleet catching up.**
  With `[signer.lease]` and `on_foreign_signer = "stall"`, a signer that took
  the lease over while a generation behind — it was not delivered the last
  holder's last one, or that holder published it late — stalled on the first
  announcement of that generation, from the old holder or from any edge
  re-announcing what it holds. It then kept the lease and signed nothing more
  until an operator activated it, which is the failover the lease exists to
  make unattended. A holder now leaves out the epochs its lease accounts
  for: all of them until one of its own generations is cleared, and after
  that any epoch below its own. An epoch past its own, its own epoch under
  another manifest, and another producer are a second signer as before; a
  node without a lease is unchanged. Tests:
  `a_new_holder_behind_the_fleet_is_not_stalled_by_what_the_lease_numbered`
  (`crates/hoike-server/src/signer_control.rs`),
  `a_holder_accounts_for_what_the_one_counter_numbered`
  (`crates/hoike-core/src/lease.rs`).

- **A stall stops the pass that is running, not only the next one.** A
  signer checked whether it was held once, before a pass. A second signer
  seen while the pass was signing — minutes, for a large CA or several — was
  audited as `signer_stalled`, and the pass still signed, wrote and
  announced every CA it had left. A pass now asks again before each CA and
  before each generation is cleared and written: the generation in hand is
  dropped (`signer_generation_discarded`, and the sign routes answer with the
  reason), and the remaining CAs are not signed. Tests:
  `a_node_held_in_the_middle_of_a_pass_publishes_nothing`
  (`crates/hoike-sign/tests/signer_lease.rs`),
  `a_pass_under_way_is_told_of_a_stall`
  (`crates/hoike-server/src/signer_control.rs`).

- **One CA that cannot be signed no longer holds back the others.** A pass
  over every CA (scheduled, or `POST /api/admin/sign/all`) stopped at the
  first CA that failed and reported only the failure. The CAs signed before
  it were already in the bundle directory, but the node neither loaded nor
  announced them: a combined signer went on serving their old generation,
  pull-on-announce edges were never told, and — without a lease — the node's
  own mark did not move, so the next pass gave the same epoch to a different
  manifest, which an edge reading a shared directory refuses as a fork. The
  CAs after it were not signed at all. A pass now tries every CA, loads and
  announces what it signed, and reports each failure under its CA
  (`signer_generation_failed` now carries `ca` for these passes).
  `sign/all` still answers `500` when any CA failed; the body adds `failed`
  and lists the `scopes` that were signed. The start-up pass is unchanged.
  Test: `a_pass_publishes_the_cas_it_signed_when_another_fails`
  (`crates/hoike-server/tests/e2e.rs`). The scheduled loop shares the
  function but has no test of its own.

- **Signer lease: a store that is behind the fleet is said, not found out.**
  The lease's counter keeps a holder's epochs above the fleet's only once it
  has caught up with them. On a store that is new, emptied or restored, the
  holder's own mark is all there is, and a holder that is not level repeats
  epochs every other node refuses. `hoike check --online` now warns for a CA
  whose counter is behind the epoch this node holds, and for a CA with no
  counter on a node that holds none of its generations; a holder's first
  generation on a store that has cleared none is audited as
  `signer_lease_first_generation`. The runbook's restore procedure now
  covers first enabling the lease. Nothing is refused. Test:
  `a_store_behind_the_node_is_said_before_the_lease_is_taken`
  (`crates/hoike-core/src/lease.rs`).

- **Signer lease: a database that never answers cannot hold a signer.** A
  call to the lease store was bounded by the database client's and the
  server's own timeouts, and for PostgreSQL the server's statement timeout
  was the only bound on a statement once sent. A server that accepted the
  call and then went silent — frozen, or behind a device that acknowledges
  and drops — could hold a renewal, and the signing pass waiting on it,
  indefinitely, with nothing logged. A signer now gives a call up itself,
  after three call timeouts and a second (16 s with the default `ttl_secs`),
  reports the store unreachable, and uses a new connection for the next
  call. Test: `a_call_the_store_never_answers_is_given_up`
  (`crates/hoike-sign/src/mirror/lease.rs`), against a stand-in connection;
  not exercised against a real hung PostgreSQL or MariaDB server.

- **Signer lease: a lost lease and a failed release are reported.** Two
  reports were missing. A lease that a signing pass found gone (the store
  refused the epoch or the confirmation) was dropped quietly, and the
  renewal after it reported "not held" without `signer_lease_lost` — the
  audit record of the takeover as this node saw it. And `POST
  /api/admin/signer/release` answered `ok` when the database could not be
  told: the node stopped signing, but the lease stayed live in the database
  for up to a TTL while the operator expected the other signer at once. The
  renewal now reports the loss, and the release answer and
  `signer_lease_released` carry `store_error` when the store was not told.
  The runbook now says that every signer of a lease needs the same `[[ca]]`
  set. Tests: `a_lease_a_pass_found_lost_is_reported_lost`,
  `a_release_the_store_did_not_hear_is_said`
  (`crates/hoike-core/src/lease.rs`).

- **Signer lease: the database account needs the right to create a table
  only once.** The runbook said so; the code ran `CREATE TABLE IF NOT
  EXISTS` on every new connection, and both PostgreSQL and MariaDB refuse
  that to an account without the right to create even when the table is
  there. A signer whose account had been reduced to the rights on the table
  could not connect, so no signer held the lease and none signed. A
  connection now goes on when the table answers. Test:
  `an_account_that_cannot_create_the_table_uses_the_one_that_is_there`
  (`crates/hoike-sign/src/mirror/lease.rs`), on the rule alone: what each
  server answers to an account without the right is for the SQL lab to show.

- **Signer lease: the database clears one bundle per epoch.** The
  confirmation that lets a signed bundle out checked the holder, the term
  and that the epoch was the last one handed out, not whether that epoch had
  already been cleared for a different bundle. The statement now refuses
  that, in PostgreSQL, MariaDB and the in-memory store; asking again for
  the same bundle is still answered yes. It is the store's last word when
  two hosts run under one `holder` name, which the runbook now warns
  against. The table is unchanged, and a signer on 0.4.0 and one on this
  release share it. Test: `an_epoch_is_cleared_for_one_bundle`
  (`crates/hoike-core/src/lease.rs`) for the in-memory store; the SQL
  statements have the same assertion in the SQL lab tests, not run here.

## [0.4.0] — 2026-12-28

Running more than one signer, moving only what changed, and seeing what a
fleet holds. A signer can stand by, or share a lease that fails over on its
own; a pass can keep the responses that are still good, and an urgent
revocation can travel as a delta; bundles can be pulled over gossip; a CRL
source can be a URL or a directory entry. Nodes gain health probes, a
chained audit file that can be verified, and metrics for how far behind each
node is and how long a revocation took to arrive. Every one of these is off
until it is configured. Bundles a 0.3.2 node writes and reads are unchanged
with the new settings off.

Four defects carried forward from 0.3.2 are fixed, and a combined node no
longer stops answering OCSP because its first signing pass failed. Four
serving-path defects are fixed as well: what a node answers for a serial its
bundle does not hold now follows the generation it is serving, a CertID is
matched whether or not its digest algorithm carries a NULL parameter, the
forwarding paths count the answer the client was sent, and two `[[ca]]`
settings that never did anything are removed.

A node also does less work for each request it answers from a bundle
([#31](https://github.com/czinda/hoike/issues/31)): about 2.0 µs of its own
time where it took 4.6 µs (ECDSA P-256) or 6.6 µs (ML-DSA-87), and 18
allocations where it made 62, measured in process on one laptop. What it
sends is unchanged, octet for octet. Two metric labels changed on the way —
see "Changed" and "Security".

**Four things can stop a node or a script that ran on 0.3.2**, each with an
error that names the fix: a mistyped `server.mode`, `issuer_name_hash` or
`issuer_key_hash` under `[[ca]]` (delete the lines), an unreadable line in
`--good-serials`, and `check_interval_hours = 0`. Run the new binary's
`hoike check` on every node before upgrading it. A signer with a
`dogtag-sync` source re-reads its whole directory once after the upgrade.
**Upgrade every edge before switching on `chain_generations`**: readers from
0.3.2 and earlier refuse every chained generation after one they missed. A
node on 0.3.2 applies no delta and pulls no bundle; it needs the full bundle
delivered as before (runbook §9, "0.3.2 → 0.4.0 and back").

Both test suites pass — 628 on default features and 709 with
`tls,metrics,pkcs11,dogtag-sync`, none failed and none ignored. The signer
lease, pull-on-announce and delta generations are tested between processes on
one host; none has run across hosts or at scale, and no vendor HSM is
exercised by these tests.

### Added

- **Health probes** ([#53](https://github.com/czinda/hoike/issues/53)).
  `server.health_listen` opens a plain-HTTP listener, in every build, with
  `GET /healthz` (the process serves HTTP) and `GET /readyz` — 200 when
  every configured CA has a bundle loaded and the clock is inside its
  validity window, 503 with the reason for each CA otherwise. A load
  balancer can now take a node with an expired bundle out of rotation. The
  routes are also on the metrics listener, and never on the OCSP port.
  Readiness does not say the bundle is the newest one. Runbook §6 has the
  Kubernetes probes, and why liveness must not point at `/readyz`.
- **How long a revocation takes to reach a node**
  ([#53](https://github.com/czinda/hoike/issues/53)). The signer writes the
  latest revocation time among a generation's entries into the manifest
  extension `ahu.source.newest-revocation`; it is advisory, and nothing
  admits, refuses or orders a bundle by it. A node records the lag from that
  time when a generation with a later one arrives:
  `hoike_revocation_propagation_seconds`,
  `hoike_bundle_newest_revocation_timestamp_seconds`, and the same on
  `/api/admin/bundles`. The clock starts at the CA's revocation time; the
  generation a node starts with, a revocation dated earlier than one already
  served and a hold release are not measured; no alert rule ships.
- **Fleet freshness from one node**
  ([#53](https://github.com/czinda/hoike/issues/53)). A node reduces the
  announcements it has heard to one line for each other node — how many
  epochs behind the newest it is, and when it last said so:
  `hoike_fleet_node_epochs_behind`, `hoike_fleet_node_last_heard_seconds`,
  and `nodes` on `/api/admin/gossip`. Scraping one node that hears the fleet
  covers every edge. Alerts `HoikeFleetNodeBehind` (two epochs for 15
  minutes) and `HoikeFleetNodeSilent` (no announcement for 30 minutes).
  Runbook §1 gains recovery objectives for each failure, derived from the
  outage budget and not measured.
- **A chained audit file, and `hoike audit verify`**
  ([#75](https://github.com/czinda/hoike/issues/75)). `[audit] path` keeps a
  second copy of every audit event in a file of its own: one JSON record a
  line, each carrying a sequence number and the SHA-256 of the line before.
  The chain continues across restarts and across rotation by rename, and
  ignores `RUST_LOG`. A node told to keep the file and unable to open it
  does not start; a later write that fails is counted
  (`hoike_audit_log_write_failures_total`) and the node keeps serving.
  `hoike audit verify FILE...` reports the line after any record that was
  changed, removed or inserted and exits 1; `--expect-head` checks a file
  against a head kept elsewhere, which is what shows a file cut short or
  written again — the chain alone does not. The shipped units gain
  `LogsDirectory=hoike`.
- **Signed audit checkpoints, and the records off the host**
  ([#75](https://github.com/czinda/hoike/issues/75)). `[audit]
  checkpoint_key` names an Ed25519 key of its own (the gossip identity key
  is refused); the node writes `audit_checkpoint` records signing for every
  record before them, one at each start and then at most `checkpoint_secs`
  after a record that has none over it. `hoike audit verify
  --checkpoint-key PUB` requires every checkpoint to be signed by that key
  and at least one to be present. It is a file key: it does not hold against
  the service account or root. `[audit] journal = true` also hands each
  record to journald as `hoike-audit`, to be forwarded by
  `systemd-journal-upload`; hoike opens no connection. A node told to use
  journald and finding none does not start; a record journald refuses is
  counted (`hoike_audit_log_journal_failures_total`) and stays in the file.
  CI job "Audit records off the host" (`scripts/audit-journal-lab.sh`), over
  loopback and plain HTTP; the TLS configuration is documented, not tested.
- **Audit events that were missing.** Login, failed login, logout and an
  operator's reload write audit events with the operator's name; on-demand
  signing events carry the operator; key rotation writes an event.
- **`[signer] sign_threads`** signs a pass on several threads (default 1),
  for scheduled, on-demand and delta passes. The bundle does not depend on
  the thread count. With a PKCS#11 key the session pool bounds the useful
  count. One million ECDSA P-256 entries on one laptop: 47.2 s on one
  thread, 10.0 s on eight (`docs/performance.md`, single runs).
- **A performance harness**, `hoike-perf`, in the source tree and in no
  release artifact: a signer-pass breakdown by phase, an open-loop load
  driver and an in-process measurement of the request path (time and
  allocations for each request). `docs/performance.md` records the first
  figures and their limits — one laptop, loopback, single runs, software
  keys.

- **Signer lease: automatic failover between signer hosts**
  ([#20](https://github.com/czinda/hoike/issues/20)). Off by default.
  `[signer.lease]` (`backend = "postgres"` or `"mariadb"`, `dsn_env`,
  `tls_ca`, `holder`, `ttl_secs`, `margin_secs`) lets several signer hosts
  for a CA all run as active signers; one row per CA in the shared database
  decides which one signs. The database hands out every epoch and clears
  every sealed bundle for publication, to the current holder only, so a
  signer that was paused or partitioned past its lease **discards the bundle
  it signed** instead of publishing it — one epoch has at most one published
  generation, which is what every edge already checks. Nothing changes on an
  edge, in the bundle format or in gossip. A node without the lease behaves
  like a standby (`state: "no_lease"`), and signs a whole generation the
  moment it gains it; an unplanned takeover takes up to `ttl_secs` plus a
  renewal interval (80 s by default). `POST /api/admin/signer/release`
  (Administrator) hands the lease over on purpose. `GET /api/admin/signer`
  gains a `lease` object, `hoike check` a lease section (`--online` prints
  each CA's row), and there are `hoike_signer_lease_held`,
  `hoike_signer_lease_renew_failures_total`, five `signer_lease_*` audit
  events and three alerts (`HoikeSignerLeaseStoreUnreachable`,
  `HoikeSignerLeaseNotHeld`, `HoikeSignerLeaseFlapping`). **The lease
  database becomes a signing dependency**: while it is unreachable no signer
  signs, and it must not lose acknowledged writes (runbook §5, "Signer
  lease"). Tested with two signer processes against PostgreSQL and MariaDB
  on one host; no clustered or managed database and no real partition.
- **`mirror-postgres` and `mirror-mariadb` are features of the `hoike`
  binary.** They existed on `hoike-sign` only, so a release build could not
  be given a PostgreSQL or MariaDB issuance mirror without naming the
  dependency's feature. `cargo build --features mirror-postgres` now works,
  for the mirror and for the signer lease.
- **A delta between any two generations, and one signing pass on demand**
  ([#17](https://github.com/czinda/hoike/issues/17)). `ahu delta BASE TARGET
  -o OUT` builds the delta that carries one full bundle to a holder of an
  earlier one. It needs no key: the delta names the target's manifest and
  seal, and applying it gives back the target itself. `hoike sign --config
  PATH [--ca LABEL] [--delta-out FILE]` runs one signing pass from a signer's
  configuration and exits — the pass a running signer runs, with its
  sources, epoch numbering and `incremental_signing` — installs the
  generation as `hoike import` would, so one the node's own trust policy
  refuses is a failed pass and never reaches the bundle directory, and with
  `--delta-out` writes the delta from the generation held before. With
  `[audit]` the pass is in the audit file (`signer_generation`,
  `trigger = "command"`). Together the two commands carry a later generation
  to an air-gapped edge as only what changed; the enclave job now does this.
  A delta between two whole generations is larger than the bundle: the
  saving needs `incremental_signing`, and passes less than half a response's
  validity apart. The format spec gains delta test vectors
  (`testdata/wire-profile-0.1/delta*.ahu`), assembled independently of the
  writer, and says that a delta which names its target may carry no seal of
  its own.
- **Incremental signing on scheduled passes**
  ([#17](https://github.com/czinda/hoike/issues/17)). Off by default;
  `incremental_signing = true` on a `[[ca]]`. A pass keeps a certificate's
  responses when they still state the source's status and have half their
  validity left, signs the rest and the oldest kept up to the pass's share,
  and publishes a whole bundle. Needs `batch_interval` under half of
  `validity_secs`. A new signing key, responder certificate or algorithm
  means a whole generation. New: `hoike_signer_certificates_total{ca,how}`,
  and `signed` / `kept` on `signer_generation`.
- **CRL source from a directory**
  ([#76](https://github.com/czinda/hoike/issues/76)). A `[ca.source]` CRL
  `url` may be `ldap://` or `ldaps://` (RFC 4516; builds with
  `dogtag-sync`). StartTLS is the default on `ldap://`, a bind never goes
  over cleartext, and the fetched CRL is cached and authenticated exactly as
  one fetched over HTTP. Run against 389 DS in the `dogtag-live` job.
- **Delta generations for urgent revocation**
  ([#17](https://github.com/czinda/hoike/issues/17)). Off by default.
  `urgent_revocation = "delta"` on a `[[ca]]` makes the off-cycle pass sign
  only the newly revoked certificates, keep every other response of the
  current generation, and write the result as a full bundle and as
  `<label>.delta.ahu`. A node never serves a delta: it rebuilds the signer's
  full bundle from the delta and the generation it holds — byte for byte, or
  not at all — and admits that bundle as it would any other, so there is no
  new trust rule and every node ends on the same manifest digest. Deltas
  arrive by pull-on-announce (`GET /.well-known/ahu/delta/<digest>`, fetched
  in place of the full bundle by a node that holds the delta's base; the
  announced URL names that base in a `#delta-from=` fragment), as a file in the bundle directory, or through
  `hoike import`; `ahu apply` rebuilds one offline without a key. A delta
  applies to the one generation before it, and a delta generation expires
  with the generation it was built on. New: `hoike_bundle_delta_total`, audit
  events `bundle_delta_materialized` / `_applied` / `_rejected`, `form`,
  `bundle_bytes` and `delta_bytes` on `signer_generation`, `ahu inspect`
  showing the manifest a delta produces, and `HOIKE_URGENT_POLL_SECS`.
  `urgent_revocation` still takes `true` and `false`; `"full"` is the same as
  `true`. Format: `ahu-format-spec.md` §4.1. Scheduled and on-demand passes
  are unchanged, and nothing here has run at scale or across hosts.
- **Bundles can travel over gossip: pull-on-announce**
  ([#21](https://github.com/czinda/hoike/issues/21)). Off by default, in two
  halves. `server.publish_bundles = true` serves the bundles a node holds at
  `GET /.well-known/ahu/<label>.ahu` and
  `/.well-known/ahu/by-digest/<manifest digest>` on the OCSP listener
  (unauthenticated; ETag, single byte ranges, at most 8 transfers at once),
  and `gossip.advertise_bundle_url` puts the by-digest URL in the node's
  generation announcements and repeats them every `gossip.reannounce_secs`.
  `[gossip.pull] enabled = true` makes a node fetch an announced generation
  that is newer than the one it holds and install it with the admission
  `hoike import` performs — seal trust, scope authorization, rollback and
  continuity. `allowed_hosts` and `max_bundle_bytes` are required; a URL on
  another host, off the bundle route, or `http://` without `insecure` is not
  requested; redirects are not followed; a failing host is backed off. An
  active signer never pulls, a standby does. New metrics
  `hoike_bundle_pull_total{ca,result}`, `hoike_bundle_pull_bytes_total`,
  `hoike_bundle_pull_duration_seconds`, `hoike_bundle_publish_total`; audit
  events `bundle_pull_started` / `_installed` / `_rejected` / `_fork`; alerts
  `HoikeBundlePullFailing` and `HoikeBundlePullFork`; `Publish:` and `Pull:`
  lines in `hoike check`. Limits: a node's first bundle still arrives by file
  or `hoike import`; full bundles only; the download is held in memory; a
  late node catches up from repeated announcements, not a catalog; tested
  between processes on one host over `http://` — the TLS fetch and a real
  network are not. Runbook §5, "Pulling bundles over gossip".
- **A standby signer, and a written failover**
  ([#20](https://github.com/czinda/hoike/issues/20), phase A). A new
  `[signer]` block for signer and combined nodes. `standby = true` starts a
  node that loads and checks all its signing material, follows the bundles
  delivered to its bundle directory, and signs nothing — at startup, on
  schedule, on a new revocation or on demand — until an Administrator calls
  `POST /api/admin/signer/activate`. Activation is refused while another node
  has announced a generation the standby does not hold (`{"force": true}`
  overrides). `GET /api/admin/signer` reports the state. A signer that
  receives another node's generation announcement for a CA it signs, ahead of
  or forked from its own, writes the audit event `foreign_signer_seen` and
  counts it in `hoike_signer_foreign_generation_total{ca}`;
  `on_foreign_signer = "stall"` (needs gossip) also stops it signing until it
  is activated again. New gauge `hoike_signer_state{state}`; alerts
  `HoikeForeignSignerSeen`, `HoikeSignerStalled` and `HoikeNoActiveSigner`;
  `hoike check` prints the signer role. The procedure is `docs/operations.md`
  §5, "Signer failover". There is still no election and no lease: proving
  the old signer is stopped is the operator's step.
- **Chained generations** (`signer.chain_generations = true`, off by
  default). Each generation carries the digest of the manifest it follows, so
  an edge refuses a next-epoch generation built on a different predecessor.
  **Upgrade every edge before switching it on**: readers from 0.3.2 and
  earlier refuse every chained generation after one they missed.
- **A CRL source can be a URL.** `[ca.source] type = "crl"` takes `url`
  instead of `path`, and the signer fetches the CRL itself: conditional
  requests, the last accepted CRL cached under `state_db/crl-cache/`, and
  signing from that cache while the CRL host is down, until the CRL's
  `nextUpdate`. A fetched CRL is cached only if it verifies and is current,
  and is refused if it is older than the cached one. Size and time limits,
  at most three redirects, never from https to http, no proxy from the
  environment. `hoike check` reports the cache; `hoike check --online`
  fetches and verifies; `hoike sign --crl-url` fetches once. New metrics
  `hoike_crl_fetch_total{ca,result}`, `hoike_crl_fetch_age_seconds{ca}` and
  `hoike_crl_next_update_seconds{ca}`, alerts `HoikeCrlFetchFailing` and
  `HoikeCrlExpiringSoon`, and audit events `crl_fetched`,
  `crl_fetch_rejected`, `crl_fetch_replayed`. Tested against a test HTTP
  server only.

- **`server.multi_certid`** decides what happens to an OCSP request with more
  than one `CertID`: `"first"` (default, unchanged behaviour) answers for the
  first, `"reject"` answers `malformedRequest`. Both count the request in the
  new `hoike_requests_multi_certid_total{ca,handling}` and log it at most once
  every ten seconds — until now nothing recorded that a client did this. One
  `CertID` per request is the RFC 9919 profile and is now the documented
  design, not an unbuilt promise.

- **ML-DSA is checked against three more implementations.** Bouncy Castle
  1.87 issues an ML-DSA CA, a delegated responder certificate and a CRL;
  hoike authenticates the CRL and signs with the Bouncy Castle key file; and
  Bouncy Castle, the Go standard library (`crypto/mldsa`, Go 1.27) and Python
  `cryptography` 51 verify the batch and live nonce responses and refuse
  altered ones, at all three levels. No defect found. Tests in
  `crates/hoike-sign/tests/crypto_agility.rs`, peer programs in `tests/pqc/`,
  CI job `pqc`. Versions, method and what is still untested (NSS, GnuTLS, a
  Dogtag ML-DSA CA, clients over HTTP): `docs/qualification/pqc-verifiers.md`.

- **`hoike_signer_generation_failures_total{trigger}`** counts failed signing
  passes (`startup`, `scheduled`, `urgent`, `on_demand`, `on_demand_all`),
  exported at zero from startup. The `HoikeSignerPassFailing` alert rule in
  `deploy/prometheus/` fires on it. The `signer_generation_failed` audit event
  gains `trigger = "startup"`.
- **TLS for the PostgreSQL and MariaDB issuance mirrors.** `sslmode=verify-full`
  (PostgreSQL) and `ssl-mode=VERIFY_IDENTITY` (MariaDB) in the DSN connect over
  TLS 1.2 or 1.3 and verify the server certificate and host name against the
  CA named by the new `mirror_tls_ca` setting. `mirror_tls_cert` and
  `mirror_tls_key` present a client certificate. `verify-ca` / `VERIFY_CA` is
  accepted with a warning. `hoike check` reports the channel each mirror would
  use. Tested against PostgreSQL 14 and 17 and MariaDB 10.11 and 11.4 in CI
  (`docs/qualification/sql-mirrors.md`); managed and clustered databases are
  not tested. **The MariaDB client also accepts a certificate from a public
  web CA**, not only `mirror_tls_ca`; PostgreSQL trusts only `mirror_tls_ca`.
- `scripts/sql-mirror-tls-lab.sh` starts the database servers the TLS tests
  use.
- **The 389 DS change feeds run against a live directory.**
  `crates/hoike-sign/tests/dogtag_live.rs` runs all four feeds against
  389 DS 2.5 and 3.1 in CI (job `dogtag-live`); `scripts/389ds-lab.sh` starts
  the servers. The records are written by the tests in Dogtag's form — no
  Dogtag CA has been used. `docs/qualification/389ds.md` lists the scenarios,
  the findings and what is not tested.

- **Crash and power-loss tests for the state directory.**
  `crates/hoike-cli/tests/crash_points.rs` kills `hoike import` at every step
  of an installation; `crates/hoike-cli/tests/power_loss.rs` records an
  installation with `strace` and checks every directory a power cut could
  leave under a strict POSIX durability model. CI job `durability`.
  `docs/qualification/durability.md` has the method, the findings and what is
  not shown — no run on a real block layer, and nothing about storage that
  acknowledges a flush it did not perform.

### Changed

- **`issuer_name_hash` and `issuer_key_hash` under `[[ca]]` are refused**
  ([#62](https://github.com/czinda/hoike/issues/62)). They were documented as
  explicit routing and were never read: a CA has always been routed by the
  scopes in its admitted bundle's manifest, whatever these said. `hoike
  check`, `hoike serve` and reload now stop on either, whatever its value,
  with a message that points at `[[storage.seal_authorizations]]` — the
  setting that does restrict which producer and seal signer may supply a
  scope. Routing itself is unchanged.
- **A nonce request for an absent serial outside the generation's window is
  answered `tryLater`** on an `authoritative-complete` scope, as a stored
  entry already was. It used to be signed or forwarded.
- **A live `unknown` that cannot be signed is answered `internalError`**, not
  `unauthorized`. The `HoikeInternalErrors` alert covers it.
- **`hoike_requests_total{status}` on a forwarding node** is `tryLater` or
  `internalError` when the node answered in the upstream's place, and
  `forwarded` only when the upstream's answer was relayed. Dashboards that
  read `forwarded` as "requests sent upstream" should read
  `hoike_nonce_requests_total{outcome="forwarded"}` instead.
- `GET /api/admin/bundles` reports `configured_completeness` next to
  `completeness` for each bundle; `completeness` is now the value in force.
- **The request path does less for each request**
  ([#31](https://github.com/czinda/hoike/issues/31)). For a stored response
  a node no longer decodes the response to label the request counter (what
  each record states is found once and kept for the generation), no longer
  formats `ETag`, `Cache-Control`, `Last-Modified` and `Expires` with
  allocations of their own (the two dates are rendered when the bundle goes
  into service), copies the response once and not twice, and, for bundles
  whose responses average 1,024 octets or more (ML-DSA), hashes a response
  once a generation and not once a request. Header values and bodies are
  unchanged. On one core of a laptop, in process: 4.6 → 2.0 µs and 62 → 18
  allocations a request for P-256, 6.6 → 2.0 µs for ML-DSA-87; over a
  loopback socket 29,500 → 34,600 requests a second on one connection and
  182,600 → 227,700 on sixteen. Method, limits and what is left:
  [`docs/performance.md`](docs/performance.md). The kept state is one octet
  for each index record of a bundle, and 32 more where responses are large.
- **`hoike_requests_total{status}` for a response that covers several
  certificates** is `good`, `revoked` or `unknown`, as the response says of
  the certificate that was asked for. Such responses were all counted as
  `served`. `served` remains for a stored answer the node cannot read as an
  OCSP response.
- **`hoike_certid_hash_alg_total{alg}` is `other` for a digest hoike has no
  name for** (see "Security"). The OIDs of SHA-1, SHA-224, SHA-256, SHA-384
  and SHA-512 are reported as before, so the `HoikeSha1CertIdsPersist` alert
  and the dashboard's digest panel read what they read.
- **A chained full bundle may skip generations.** A full bundle that names a
  predecessor (`prev_manifest_digest`) and is more than one epoch above the
  reader's high-water mark is admitted on its epoch and seal; until now any
  full bundle whose predecessor was not the recorded generation was refused
  as a fork. A full bundle at the next epoch, and every delta, is still held
  to the link. Only `ahu apply` output carried a link on a full bundle before
  this release. `ahu-format-spec.md` §3 step 5 says the same.

- **A combined node keeps serving when its first signing pass fails.**
  `hoike serve` in `combined` mode used to exit there, so a revocation source
  that was unreachable or stale at restart took the responder down with a
  valid generation on disk. It now prints `Initial signer pass failed: …` and
  `Continuing in combined mode`, serves the generation it has, and retries at
  the next `batch_interval`. A `signer` still exits, a combined node with no
  loadable generation still exits, and unusable signing material stops both
  at the preflight. **A supervisor that relied on the exit to notice a
  failed first pass must watch the metric or the audit event instead.**
- **A line in `--good-serials` that is not a serial stops `hoike sign`** with
  the file and line number, and nothing is written. It used to be skipped
  with a warning, which left that certificate answering `unauthorized`. Blank
  lines and `#` comments are still skipped; a serial longer than 20 octets is
  refused.
- `key_rotation.check_interval_hours = 0` is a configuration error.
- A signing pass now runs `batch_interval` seconds after the previous one. It
  used to be rounded up to a multiple of the 300-second urgent poll when
  `urgent_revocation` was on.
- The Prometheus recorder is installed before the first signing pass, so a
  failure there is counted.
- **A signer with a `dogtag-sync` source re-reads the whole directory on its
  first sync after this upgrade.** The set of attributes read changed, and it
  is part of each mirror's binding. The re-read replaces the wrong revocation
  times and reasons stored by earlier versions. Plan for one full read per CA.
- The syncrepl feed on 389 DS needs the retro changelog to record
  `nsuniqueid:targetUniqueId`. Without it the server reports no changes and
  no error.
- `sslmode=require` and `ssl-mode=REQUIRED` are refused with an error that
  names the verifying mode: they encrypt without authenticating the server.
  Before this release every TLS-requesting value was refused, so no working
  configuration changes.
- A MariaDB DSN carrying the client library's own TLS parameters
  (`root_cert_path`, `danger_accept_invalid_certs` and the like) is refused;
  trust material comes from the config file.
- `mirror_tls_*` with the SQLite mirror, or with a cleartext DSN, is a
  configuration error.
- The `mirror-mariadb` feature now builds the `mysql` client with rustls,
  which adds `webpki-roots`, `webpki` 0.22 and `ring` to that feature's
  dependency tree. Default builds are unchanged.

- **The reload poll loads a bundle only when its file changed.** An edge and
  a standby signer used to read, digest and verify every bundle every 15
  seconds whether or not anything had been published; on a 343 MiB bundle
  that held an idle node between 348 MiB and 1.6 GiB resident. The poll now
  compares the file's size, modification time, device and inode first.
  Bundles are published by rename, so a new generation is always seen; a
  failed load is still retried every poll.
- **Every gossip node announces what it holds**, every
  `gossip.reannounce_secs`, with a URL only when it publishes its bundles.
  A node that did not publish used to say nothing. Announcements carry a
  time (`announced_at`); a receiver takes each node's statement once and
  drops an echo, an earlier one, and one dated more than an hour back or
  five minutes ahead. A higher-epoch announcement no longer displaces
  another node's lower-epoch one from the relay queue. Nodes from 0.3.2
  interoperate: their undated messages are handled as before.

### Fixed

- **Manifest extensions are written in canonical order.** A manifest with two
  or more extensions was encoded in the order the producer added them, not
  the key order deterministic CBOR requires (format spec §2.2). Only deltas
  that name their target carry two, and none has been released; a delta
  written by an earlier build of `main` still applies. Found by assembling
  the delta test vectors independently of the writer.
- **A server that could not take the state directory wrote to the audit
  file.** `hoike serve` opened the audit file and recorded its start before
  it took the state directory's lock, so a second server started on a node
  by mistake appended to the chain the first was extending, and `hoike audit
  verify` reported a break from there. The file is now opened after the
  lock; a process refused the lock writes nothing. `audit_log_opened`
  carries `command` (`serve` or `sign`).
- **A miss is answered from the generation being served**
  ([#59](https://github.com/czinda/hoike/issues/59)). Whether a serial with no
  entry may be called `unknown` was decided by the CA's *configured*
  `completeness`, read separately from the entry search and without the
  generation's validity window. A node serving a generation the signer had
  downgraded to `partial`, or one that had expired, could still sign — or an
  edge could still forward for — a fresh `unknown` with a new validity
  interval. The entry search and the scope now come from one snapshot; a
  scope is `authoritative-complete` only when the configuration and the
  admitted manifest both say so; and a signed `unknown` never outlives the
  generation's `nextUpdate`. A downgraded generation is answered
  `unauthorized` on every node that admits it, across reloads and restarts,
  until a complete one replaces it. Tests:
  `crates/hoike-server/tests/miss_resolution.rs`.
- **CertIDs match with or without the NULL digest parameter**
  ([#60](https://github.com/czinda/hoike/issues/60)). A request whose CertID
  names SHA-1 or SHA-256 with the parameter absent missed an entry stored
  with an explicit NULL, and the reverse; on an authoritative live scope the
  client was then told `unknown` for a certificate the bundle held. Both
  forms now find the same entry, pre-signed and live, over GET and POST, for
  SHA-1 and SHA-224/256/384/512. Bundles do not change: stored keys and
  signed bytes are as before, and the second key is computed only after the
  first one misses. Other digests, and parameters that are neither absent
  nor NULL, match nothing. Agreement with Synta-encoded requests
  ([czinda/synta#6](https://github.com/czinda/synta/issues/6)) is not tested
  here.
- **Forwarding paths count the answer the client was sent**
  ([#63](https://github.com/czinda/hoike/issues/63)). A `tryLater` or
  `internalError` that the node generated while forwarding was recorded as
  `status="forwarded"`, so an upstream outage looked like successful
  forwarding and `HoikeInternalErrors` could not fire for a refused forward.
  The forward of a miss now also counts in `hoike_nonce_requests_total`.
  Tests: `crates/hoike-server/tests/forward_metrics.rs`, and a rule test in
  `deploy/prometheus/tests/`.
- **The interoperability page says what the live-nonce scenario measures**
  ([#66](https://github.com/czinda/hoike/issues/66)). It claimed delegated
  chains verified "on the pre-signed and the live-nonce paths" with EC and
  RSA keys. Two answers in the matrix are signed on demand — `revoked`, to
  OpenSSL and to Java, from an ECDSA P-256 delegated responder. The page and
  the status table now say so and list what is not measured, and the interop
  run counts the on-demand signatures and fails if the number changes.
- **`hoike check` loads signing material the way the first pass does**
  ([#14](https://github.com/czinda/hoike/issues/14)). On a signer or combined
  node it now loads each CA's signing key (file, PKCS#11 or demo), applies
  `[crypto]` policy to `sig_alg` and `certid_compat`, checks that
  `responder_cert` certifies the key, loads the seal pair and the live-nonce
  signer, and prints a `Signing Material` section. A failure exits 1 with the
  message `hoike serve` would stop with. Until now a file signing key was not
  loaded at all, so a policy violation or a key that did not match `sig_alg`
  passed the check and failed at the restart. `hoike serve` runs the same
  preflight before its first pass. The check does not read the revocation
  source.
- **An unrecognised `server.mode` is refused**
  ([#13](https://github.com/czinda/hoike/issues/13)). The value is `edge`,
  `signer` or `combined`, exact lowercase; anything else fails `hoike check`
  and `hoike serve` with
  `invalid server.mode "signr" — expected one of: edge, signer, combined (exact lowercase)`.
  A typo used to validate and run as a node that never signed. `hoike check`
  now prints what the mode implies (`produces bundles: yes` / `no, holds no
  signing key`).
- **One serial is one entry, however it is written**
  ([#12](https://github.com/czinda/hoike/issues/12)). `0A`, `000A`, `0x0a` and
  `00:0a` are the same serial in a CRL and in `--good-serials`. A serial in
  both is signed once, as revoked, and `hoike sign` prints how many there
  were. It used to write a bundle with a duplicate entry key, which readers
  refuse at load. The generator and the `ahu` bundle builder now refuse a
  repeated entry key themselves, so no caller can write such a bundle.
- **`key_rotation.check_interval_hours` takes effect**
  ([#11](https://github.com/czinda/hoike/issues/11)). A CA with a
  `[ca.X.key_rotation]` block and a `responder_cert` has its certificate
  checked on that interval between signing passes, and `rotation_command`
  runs when it is due. The setting used to be parsed and ignored, so the
  cadence was `batch_interval`. `hoike check` prints the resulting cadence.

Found by the crash and power-loss tests.

- **A retried import could leave a node that does not start.** An import that
  died between renaming a snapshot into place and syncing its directory left
  a file the retry trusted. A power cut could then leave the state file
  pointing at a snapshot that no longer existed, and the node needed a
  restore from backup. An existing snapshot is now synced before it is
  referenced.
- **A newly created state directory was not made durable.** The directory
  containing it was never synced, so a power cut after `init-state` and a
  first import could, on a filesystem that does not do this implicitly, lose
  the state directory. Directories hoike creates are now synced into their
  parents.
- **Temporary files from an interrupted write were never removed.** The
  writer removes `.hoike-<pid>-<n>.tmp` files when it takes the
  state-directory lock.

Found by the live 389 DS runs. All affect signers using a `dogtag-sync`
source.

- **Revocation times read from Dogtag were wrong.** `revokedOn` is a date
  (`yyyyMMddHHmmssZ`); it was read as a count of milliseconds, which put every
  revocation in January 1970. OCSP responses carried that time.
- **Revocation reasons were never read.** The reason is inside `revInfo`;
  the code asked for a `revReason` attribute Dogtag does not have, so every
  revocation was served as `unspecified`.
- **The syncrepl feed dropped every unchanged certificate on its second
  sync** against 389 DS Content Synchronization, leaving the signer to answer
  *unknown* for them.
- **The changelog feed missed deletions** when the retro changelog records
  `targetUniqueId`.
- **The changelog feed did not notice a change missing from the middle** of
  the changelog; only the start of each read was checked.
- **A repository above the directory's size limit (2,000 entries by default)
  failed to load.** The changelog, timestamp and full-poll feeds now page
  their searches. The syncrepl feed cannot; it stops with an error naming
  `nsSizeLimit`.
- **`serialno` was read with its length prefix.** Dogtag writes it with a
  two-digit length in front. It is only a fallback for a record whose `cn`
  is not a serial; the prefix is now stripped.

### Security

- **A metric label no longer takes its value from requests.**
  `hoike_certid_hash_alg_total{alg}` was the CertID digest's OID exactly as
  a request carried it, including for requests answered `unauthorized`,
  which anyone who reaches the responder can send. Every distinct OID
  became a time series that the node held until it was restarted and that
  every scrape repeated, so a client sending CertIDs under made-up OIDs
  could grow a node's memory without limit. Builds with `metrics` are
  affected, which the released binaries and image of 0.3.0, 0.3.1 and 0.3.2
  are. The label is now one of six values. Found while measuring the request
  path; the rule — a label of a per-request series comes from the
  configuration or a literal — is in `AGENTS.md`, and
  `crates/hoike-server/tests/request_metrics.rs` holds the digest label to
  it.
- The container image's base, `gcr.io/distroless/cc-debian13`, carries
  `libc6 2.41-12+deb13u6`, which the image scan reports for CVE-2026-146838
  (glibc, CP1255 character set; HIGH) as of 2026-12-18. Debian 13 has no
  fixed package yet. The scan accepts this one finding until 2027-01-17
  (`.trivyignore.yaml`) and fails on it again after that date; every other
  HIGH or CRITICAL finding still fails it. hoike does not convert text in
  CP1255.

## [0.3.2] — 2026-12-17

Bundle seals in ML-DSA and RSA, ML-DSA signing keys in the encoding OpenSSL
writes, and a client interoperability matrix run in CI. The container layout
and `format_minor` are unchanged; the set of seal signature algorithms grows,
which older edges refuse rather than misread — **upgrade every edge before
changing a seal key's algorithm** (`ahu-format-spec.md` §2.3.2).

One change can stop a signer that ran on 0.3.1: `[crypto] policy` now applies
to the seal key and refuses one outside the profile (see Changed). A
deployment on the default `compatibility` policy, or on `enterprise`, with a
P-256 seal is unaffected.

Both test suites pass — 407 on default features and 462 with
`tls,metrics,pkcs11,dogtag-sync` (the PKCS#11 tests against SoftHSM2 and
Kryoptic). ML-DSA on a token is exercised on Kryoptic, a software token;
vendor HSMs are not exercised by these tests.

### Known issues carried forward

Open against 0.3.1 and not fixed in this release:

- `hoike check` does not load file **signing** keys or apply `[crypto]`
  policy to them, so a file signing key that violates the policy shows at the
  first signing pass, not at check time. (It does now check seal keys.)
- An unrecognised `server.mode` is accepted, and the node then does not sign.
- A revoked serial repeated in `--good-serials` with different zero-padding
  yields a bundle with a duplicate entry key, which a reader rejects.
- `key_rotation.check_interval_hours` is parsed and never used; the check
  cadence is `batch_interval`.

### Added

- **ML-DSA and RSA seal keys.** `seal_key`, `hoike sign --seal-key` and
  `ahu apply --seal-key` now take an ECDSA P-256, ML-DSA-44/65/87 or RSA
  (2048–8192 bit) PKCS#8 key, detected from the file — including the
  encodings OpenSSL writes. Until now every loader read P-256 only, so a
  deployment signing responses with ML-DSA still authenticated each bundle to
  its edges with ECDSA. ML-DSA seals follow RFC 9882; RSA seals are
  RSASSA-PSS or PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512.
- **`seal_alg`** (per CA) and **`--seal-alg`** (`hoike sign`, `ahu apply`)
  choose the seal algorithm of an RSA key: `rsa-pss-sha256` (the default),
  `rsa-pss-sha384`, `rsa-pss-sha512`, `rsa-pkcs1-sha256`, `rsa-pkcs1-sha384`,
  `rsa-pkcs1-sha512`. P-256 and ML-DSA keys have one algorithm each and need
  no setting. A value that does not fit the key, or names an algorithm no
  reader verifies a seal with (`ecdsa-p384`, for instance), is refused.
- **The `ahu` reader verifies RSA seals**, in pure Rust (`rsa` crate, public-key
  operations only — the crate still links no C). It accepts
  `sha*WithRSAEncryption`, the bare `rsaEncryption` identifier other CMS
  producers write, and `id-RSASSA-PSS` with one parameter shape (the seal's
  digest, MGF1 with the same digest, salt as long as the digest); RSA keys
  must be 2048–8192 bits with a public exponent of at least 65537. The
  manifest digest is bound to the signature algorithm before any public-key
  operation.
- **Mixed-algorithm seal trust.** `seal_trust_anchors` admits a signer
  certificate of one algorithm issued by a CA of another — a classical CA can
  certify an ML-DSA seal signer during a migration, and the reverse.
  `seal_signer_pins` and `seal_authorizations` work with every key type.
- **`hoike check` validates seal keys.** For each CA with a seal pair it
  loads the key as a signing pass will, makes a seal and verifies it against
  `seal_cert`, applies `[crypto]` policy, and prints the algorithm, key size
  and signer fingerprint; a failure exits 1. It warns when `sig_alg` is
  ML-DSA and the seal is classical.
- **The seal algorithm is reported**: `ahu inspect` has a Seal section
  (algorithm, signer key, manifest digest, signer and fingerprint — described,
  not trusted), `ahu verify --config` and `hoike check` print the algorithm
  of an authenticated seal, the admin verify route returns `seal_algorithm`,
  and the admission audit event carries `seal_alg`.
- **Tests.** Every seal algorithm by pin and by anchor (25 issuer/signer
  pairings); an edge migrating its seal from P-256 to ML-DSA and to RSA
  through `install_bundle`, with replay of the old generation refused; the
  CLI paths; and both directions against `openssl cms` — OpenSSL verifies
  every seal Hoike makes, and the reader verifies seals OpenSSL makes (ML-DSA
  in the `pqc` CI job, which has OpenSSL 3.5). Three new golden vectors under
  `testdata/wire-profile-0.1/` are RSA-PSS, RSA PKCS#1 and ML-DSA-87 seals
  made by OpenSSL around the hand-assembled container.
- Runbook: **Changing the seal key or algorithm** (`docs/operations.md` §11).
- **ML-DSA is tested against independent implementations.** Until now ML-DSA
  responses were checked only by Hoike's own verifier, and no test put an
  ML-DSA key on a token. A new CI job (`pqc`, Debian 13) does both. Against
  OpenSSL 3.5: OpenSSL generates ML-DSA-44/65/87 keys and certificates,
  Hoike signs with them, and `openssl ocsp` verifies every response, batch
  and live nonce; Hoike authenticates ML-DSA CRLs OpenSSL signed and rejects
  an altered one. Against Kryoptic 1.5.5, a PKCS#11 token with `CKM_ML_DSA`:
  keys are generated on the token and taken through mechanism discovery, the
  startup probe, batch and live nonce signing and `[crypto] policy`, with
  P-256, P-384 and RSA keys repeated there as a second PKCS#11
  implementation beside SoftHSM2.
- **The PostgreSQL and MariaDB mirror tests run.** The ten live-database
  tests were `#[ignore]`d and no CI job enabled their features, so they had
  never run in CI. A new job (`sql-mirrors`) runs the mirror suite against
  PostgreSQL 14 and 17 and MariaDB 10.11 and 11.4 service containers and
  fails if any of the ten is skipped. Locally they run whenever
  `HOIKE_TEST_PG_DSN` / `HOIKE_TEST_MY_DSN` are set.
- README **Running tests** lists the tests that need outside software, what
  each needs, and the `HOIKE_REQUIRE_*` variable that makes a skip a failure.
  Both new jobs gate image publication.

### Changed

- **`[crypto] policy` now applies to the seal key, and refuses.** A signer
  whose policy excludes its seal key's algorithm no longer signs: `cnsa-2.0`
  requires an ML-DSA-87 seal, `pqc-only` an ML-DSA seal, `cnsa-1.0` an RSA
  seal of at least 3072 bits with SHA-384 (`seal_alg = "rsa-pss-sha384"`),
  `high-assurance` RSA-4096 with SHA-384/512 or ML-DSA. Previously the policy
  ignored the seal, so those profiles ran with a P-256 seal. **A deployment
  on one of those profiles with a P-256 seal key must provision a conforming
  seal key before upgrading its signer** — `hoike check` on the new version
  says so before anything is signed. The default `compatibility` profile and
  `enterprise` accept a P-256 seal as before. Demo signing without a seal
  pair generates its ephemeral seal inside the policy.
- **ML-DSA seals carry SHA-512** as the manifest digest, the digest RFC 9882
  requires every implementation to support, instead of SHA-256. The reader
  accepts both. ML-DSA seals could be made only through the library API
  before this release; a 0.3.1 or earlier reader does not verify the new form.
- `AdmissionTrust::Authenticated` and `ahu::SealVerification` gained fields
  for the seal algorithm (`seal_algorithm`; `signature_algorithm`,
  `digest_algorithm`, `signer_key`). Library callers constructing or
  exhaustively matching them need the new fields.
- `ahu`'s `seal-verify` feature now pulls in the `rsa` crate (0.10, pure
  Rust). `--no-default-features` builds are unaffected.
- **Red Hat Enterprise Linux is supported from RHEL 10.** RHEL 9 is not a
  supported platform. This settles what the glibc 2.38 floor of the `-gnu`
  archives left open: they start on RHEL 10 (glibc 2.39; measured on
  AlmaLinux 10) and do not start on RHEL 9. PKCS#11 signing from that archive
  is measured against SoftHSM2, not yet on a RHEL 10 host. The RPM spec
  targets RHEL 10 and is still unbuilt there. The archives are built as
  before; this is a statement of support.

### Security

- **The web UI and admin API now send security headers.** UI documents carry
  a Content-Security-Policy (scripts, styles and API calls from the same
  origin only; no framing), `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. Admin API
  responses — which include session tokens — are `Cache-Control: no-store`.
  Until now neither sent any of these. A `static_dir` UI gets the same
  headers; a customised UI that loads scripts or fonts from another origin
  will be blocked by the policy.

### Fixed

- **ML-DSA signing keys written by OpenSSL load.** `openssl genpkey
  -algorithm ML-DSA-65` writes the private key in the `both` form of RFC 9881
  §6 — the 32-byte seed and the expanded key together — and Hoike read only
  the bare `seed` form, so the file an operator is most likely to have was
  refused — on 0.3.0 and 0.3.1 with `key does not contain a valid ML-DSA-44,
  ML-DSA-65, or ML-DSA-87 PKCS#8 private key`. Both forms now load, for
  ML-DSA-44, -65 and -87, in batch signing, live nonce signing and the
  `hoike sign --pq-signing-key` path.
  With the `both` form the seed must derive the expanded key stored beside
  it, or the key is refused. A file holding only the expanded key
  (`expandedKey`, OpenSSL's `priv-only`) is still refused, because no seed can
  be recovered from it, and the error now says so and names the forms that
  work.
- **A CA appeared twice on the dashboard and Bundles page** under the default
  `certid_compat = "dual"`: `GET /api/admin/bundles` returned one row per
  CertID scope. It now returns one row per loaded bundle.
- **The console header was unreadable** — white text on a light background.
- A request for a UI asset that does not exist is answered 404, not with the
  application shell. The shell is served `no-cache` and content-hashed assets
  `immutable`, so an upgraded server is not masked by a cached old console.

### Qualification

- **Client interoperability matrix.** `tests/interop/run.sh` starts hoike in
  seven configurations and has OpenSSL, NSS, Go, Java and Python clients query
  it and verify the answers; the `interop` CI job requires all five. Results
  and findings are in `docs/interop-matrix.md`. Three things an operator
  should know: `certid_compat = "sha256"` is answered `unauthorized` by
  default-configured OpenSSL, NSS, Go and Java clients, which send SHA-1
  CertIDs; Go's and Python's OCSP libraries cannot verify `rsa-pss-*`
  responses; and Python `cryptography`'s single-response properties raise on
  the two-entry answers `certid_compat = "dual"` produces.
- **Web UI tests.** The console had none, and its lint script had never run.
  It now has 55 unit and component tests and a Chromium smoke test against a
  real node (`scripts/webui-smoke.sh`), both in CI.
- **Status table.** `docs/status.toml` records, per capability, what is
  implemented and what is qualified, with evidence; the README table is
  generated from it and CI fails when the two disagree.

## [0.3.1] — 2026-12-17

Cryptographic agility: more signature algorithms, on file keys and on HSMs.
The ahu bundle format is unchanged and existing configurations parse
unchanged. Both test suites pass — 373 on default features and 427 with
`tls,metrics,pkcs11,dogtag-sync` (the PKCS#11 test against SoftHSM2).
Hardware ML-DSA and vendor HSMs are not exercised by these tests.

### Known issues in the 0.3.1 artifacts

- **ML-DSA key files in OpenSSL's default encoding do not load.** `openssl
  genpkey -algorithm ML-DSA-65` writes the RFC 9881 `both` form, and 0.3.1,
  like 0.3.0, reads only the bare `seed` form. Fixed in [0.3.2].

### Added

- **RSA and larger-curve OCSP signing.** `sig_alg` (and `hoike sign
  --sig-alg`) now accepts `ecdsa-p384`, `ecdsa-p521`,
  `rsa-pkcs1-sha256|384|512` and `rsa-pss-sha256|384|512` for file-based
  signing keys, alongside `ecdsa-p256` and ML-DSA. RSA keys from 2048 to 8192
  bits are accepted. RSASSA-PSS identifiers carry full RFC 4055 parameters.
  Demo keys remain P-256/ML-DSA only and are refused, not substituted, for
  the new algorithms.
- **`hoike check` and `hoike serve` probe PKCS#11 tokens.** For each signing
  CA with a PKCS#11 key, `hoike check` opens the token, reports the mechanism
  `sig_alg` will use, locates the key, verifies an on-token self-test
  signature, applies `[crypto]` policy and confirms `responder_cert`
  certifies the key; any failure exits 1. `hoike serve` runs the same probe
  at startup and refuses to start on failure. Mechanism discovery now asks
  the token only about the mechanisms Hoike can use.
- **Live nonce signing for every algorithm.** `nonce_policy = "live"` now
  works with every `sig_alg` on file and PKCS#11 keys (previously ECDSA P-256
  only), using the same provider path, mechanisms and `[crypto]` policy as
  batch signing. The demo key stays P-256 only.
- **PKCS#11 signing for every algorithm.** HSM keys now sign `ecdsa-p384`,
  `ecdsa-p521`, RSA PKCS#1 v1.5 and RSASSA-PSS as well as `ecdsa-p256` and
  ML-DSA, through a `pkcs11` crypto provider: signing mechanisms are
  discovered from the token (combined mechanisms preferred, raw mechanisms
  with in-process hashing otherwise, an error if neither exists — never a
  software fallback), keys are found by `key_label` and/or `key_id` with
  ambiguity rejected, sessions are pooled (`session_pool_size`, default 4)
  and recovered once after a lost session or stale key handle, and provider
  open, key load and session recovery are audit-logged. A SoftHSM2-backed
  test covers ECDSA on three curves and both RSA paddings end to end and
  runs in CI.
- **Cryptographic provider layer** (`hoike_sign::crypto`): a central
  algorithm/OID registry, a `CryptoProvider` trait with opaque key handles
  and capability reporting, and a software provider. File-key signing for
  every algorithm, OCSP response verification and CRL authentication now go
  through it. P-256 signing still uses the same deterministic implementation.
- **`[crypto]` policy.** Profiles `compatibility` (default), `enterprise`,
  `high-assurance`, `cnsa-1.0`, `pqc-only`, `cnsa-2.0`, with
  `minimum_rsa_bits`, `allowed_curves` and `allow_sha1_certid` overrides,
  enforced on every signing pass before a key is used.
- **Wider verification.** `ahu verify` and CRL sources accept ECDSA
  P-384/P-521 and RSASSA-PSS issuers and responders.
- Interoperability tests against the OpenSSL command line
  (`crates/hoike-sign/tests/crypto_agility.rs`), and a cryptographic
  inventory and gap analysis (`docs/crypto-inventory-2026-12-16.md`).
- **A glibc floor for the `-gnu` archives, gated in CI.**
  `scripts/check-glibc-floor.sh` fails a release build whose `hoike` or `ahu`
  needs a newer glibc than 2.38, counting only strong references (weak ones,
  such as std's `pidfd_spawnp`, are probed at run time). The floor had been
  whatever the runner's headers made it. GitHub only: GitLab builds on Debian 13
  (glibc 2.41), whose floor has not been measured.
- **`THIRD-PARTY-LICENSES.md`**: the licence texts of the 307 Rust crates the
  binaries statically link (from `Cargo.lock` via `cargo about`, for the
  shipped feature set on all four release targets, workspace crates excluded)
  and the 24 npm packages the embedded web UI is built from (from
  `webui/package-lock.json`; the minifier strips all but React's banner, so the
  bundle did not carry them). `scripts/third-party-licenses.sh` regenerates
  it, and the Security Audit job fails a dependency change that does not.
- README **Which release artifact**: which archive runs on which distribution,
  and that the musl build cannot sign through PKCS#11.

### Changed

- **PKCS#11 batch signing now establishes the key's public half at load.**
  The token signs a self-test message and Hoike binds the public key that
  verifies it (token public-key object, `responder_cert`, or the CA key).
  A token that exposes no public key for a delegated responder key now needs
  `responder_cert` configured; previously such a key was used unverified.
- A file-based signing key whose type does not match `sig_alg`, or a
  configured `responder_cert` that does not certify the file-based signing
  key, now fails the signing pass. Previously a mismatched responder
  certificate was embedded and produced responses relying parties could not
  verify.
- OCSP response verification checks the responder certificate's key type and
  curve against the signature algorithm instead of assuming P-256.

### Fixed

- **Release archives and the container image carry the licence texts.** The
  0.3.0 archives held `hoike` and `ahu` and nothing else, and the image held
  no licence text at all — though GPL-3.0 §4 and §6 convey the licence with
  the object code, and `ahu`'s Apache-2.0 OR MIT grant travels with it too.
  Archives now add `LICENSE`, `LICENSE-APACHE`, `LICENSE-MIT`,
  `THIRD-PARTY-LICENSES.md`, `README.md` and `CHANGELOG.md`, and the packaging
  step fails if any is missing. The image carries the licence files and the
  notices in `/usr/share/doc/hoike/`, which `scripts/container-smoke.sh` now
  checks. GitLab's archive carries the same files.

- **Documentation corrected against the running 0.3.0 binaries.** The runbook
  said `rotation_command` receives the CA label and certificate path — it is
  run as `sh -c <command>` with no arguments; that the all-CA signing route is
  `POST /api/admin/sign` — it is `/api/admin/sign/all`; and that any serial in
  both the CRL and `--good-serials` yields a duplicate entry key — only a
  serial repeated with different zero-padding does, a byte-identical repeat
  resolves to revoked. The README's shipped `hoike` size was ~16 MB; the
  released x86-64 binary is 19.4 MB (default features: 12.9 MB). The runbook's
  back-out advice now excepts the 0.2.0 release, whose binaries are not
  qualified to read 0.3.0 state.

- **Runbook: the outage budget for CRL sources was wrong.** `docs/operations.md`
  gave `validity_secs − batch_interval` for every deployment. That holds for a
  directory source. With a CRL source a response's `thisUpdate` is the CRL's
  own, so re-signing an unchanged CRL does not move the window: the budget is
  `validity_secs` minus the age of the newest CRL, and `validity_secs` must
  exceed the CA's CRL publication interval. The runbook also now says that a
  directory snapshot is good for 24 hours (so `validity_secs` above 86400 has
  no effect there, and at 86400 the jitter is capped away), and that a signer
  or combined node whose initial pass fails exits instead of serving the
  bundle on disk. `hoike-design.md` records the same.

- **Runbook covers the 0.3.1 cryptographic settings.** New in
  `docs/operations.md` §11: what `sig_alg` and `[crypto]` policy govern (the
  policy is signer-side and does not filter what an edge serves), how to
  change a CA's algorithm, the order in which to tighten a policy and what a
  violation looks like at startup, what `certid_compat = "sha256"` does to
  SHA-1 CertID clients, and what to expect from the PKCS#11 probe and session
  recovery. §9 records that a 0.3.0 binary rejects a `[crypto]` section.

## [0.3.0] — 2026-12-16

### Known issues in the 0.3.0 artifacts

Found by running the published artifacts after release. The tag is immutable;
what has changed since is under [0.3.1] — the licence gap is fixed, the
glibc floor stays at 2.38 by decision and is now gated and documented, and the
musl limitation is documented.

- **The `-gnu` archives need glibc 2.38 or later.** They do not start on
  RHEL 9, Debian 12 or Ubuntu 22.04 (`version 'GLIBC_2.38' not found`). AWS-LC's
  C sources, compiled against the runner's glibc 2.39 headers, bind `sscanf`
  and `strtol` to their C23 `__isoc23_*` variants. They run on RHEL 10,
  Debian 13 and Ubuntu 24.04.
- **The musl archive cannot sign through PKCS#11.** It runs anywhere, but a
  static binary cannot load the vendor module, so a PKCS#11 signer stops at
  its first pass with `Dynamic loading not supported`. It is fine for edge
  nodes and file-key signers. There is therefore no 0.3.0 archive that can sign
  through an HSM on RHEL 9; build from source there.
- **No licence texts in the archives or the image.** See [0.3.1].
- The container image is unaffected by the first two: it carries glibc 2.41,
  and `ghcr.io/czinda/hoike:0.3.0` (also `:0.3` and `:latest`,
  `sha256:62cd6f4f…`) passed the smoke test and a clean OS vulnerability scan
  before it was pushed.
- **An unrecognised `server.mode` is accepted.** Found on 2026-12-17 and not
  specific to the artifacts: only `signer` and `combined` enable signing, and
  any other string — a typo of either included — validates and runs
  serving-only, so a misconfigured signer never produces a generation. Read the
  `Mode:` line of `hoike check`. Still open (gap analysis C17).

Release-readiness and operability work (phases 1 and 2 of the delivery gap
analysis). The OCSP data plane's decisions are unchanged: request parsing,
routing, bundle admission and status selection answer exactly as before. Both
test suites pass — 345 on default features and 394 with
`tls,metrics,pkcs11,dogtag-sync`, up from 333 and 382 by the regression tests
added below — alongside a clean `cargo clippy --all-features -D warnings`,
`cargo audit` and `cargo deny`.

### Security

- **Dependency advisories closed.** `cargo audit` reported seven advisories
  and five yanked crates. All are resolved: `serde_json` 1.0.151 → 1.0.157
  (RUSTSEC-2026-0650 stack overflow parsing untrusted input, plus
  RUSTSEC-2026-0649 and -0659), `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592),
  `rustix` 1.1.4 → 1.1.6 (RUSTSEC-2026-0486), `quinn-udp` 0.5.15 → 0.5.16
  (RUSTSEC-2026-0538), and the yanked `ecdsa` 0.17.0 → 0.17.1,
  `serde`/`serde_core`/`serde_derive` 1.0.229 → 1.0.230 and `pin-project-lite`.

  Two needed dependency bumps rather than a lockfile refresh. `ed25519-dalek`
  2 → 3 carries `curve25519-dalek` 4.1.3 → 5.1.0, closing RUSTSEC-2026-0620
  (scalar-multiplication bug in the AVX-512 backend) under the Ed25519
  verification that authenticates gossip broadcasts. `rusqlite` 0.32 → 0.44
  carries `libsqlite3-sys` to 0.41, closing RUSTSEC-2026-0459
  (CVE-2026-119375) in the issuance mirror. Neither required a source change.

  The gossip decoder reads a typed `GossipMessage`. The JSON stack overflow
  concerns deserialization into `Value`, and its reachability through gossip
  has not been established. The affected curve25519-dalek 4.1.3 backend
  requires a nightly compiler and specific AVX-512 hardware.

- **Web UI dependencies.** Update React Router to 7.18.7, Vite to 6.4.6,
  cross-spawn to 7.1.2 and typescript-eslint to 8.76.0. CI and the image
  builder use Node 24 LTS. High and critical npm findings block publication.

- **Release checks.** Pull requests run the container smoke test and scan
  runtime OS packages for high and critical vulnerabilities. Publication
  waits for the audit, platform tests, all archive builds, deployment checks
  and container checks. The release verifies all four archive checksums.

- **Serials query parameters are bounded.** `?ca=` is capped at 256 bytes and
  `?cursor=`, `?since=` and the `/{serial}` path segment at 1 KiB, checked
  before the audit line is written and before any hex decode. Hyper applies no
  default URI-length cap, so an authenticated Viewer could previously spend
  arbitrary allocation and audit-log volume on one request. Closes LOW-1 of the
  2026-12-09 differential review.

- **`rustls-pemfile` removed from first-party code.** PEM loading in
  `hoike-server/src/tls.rs` and the LDAPS CA bundle loader in
  `hoike-sign/src/dogtag_sync.rs` now use `rustls::pki_types::pem::PemObject`.
  The crate is unmaintained (RUSTSEC-2025-0134) with no fixed upgrade; it
  remains in the tree only transitively, through `axum-server`.

### Added

- `CHANGELOG.md` (this file).
- `deny.toml` and a `cargo-deny` gate covering licences, banned crates
  (a second TLS stack: `openssl`, `openssl-sys`, `native-tls`) and source
  provenance. The workspace's deliberate licence split — `ahu` under
  Apache-2.0 OR MIT so other responders can implement against the reference
  reader, server crates under GPL-3.0-or-later — is now enforced, not just
  documented.
- `[profile.release]`: thin LTO, one codegen unit, symbol stripping, and
  `panic = "abort"` so a panicking signer crashes cleanly rather than
  unwinding while holding the writer lock.
- **Bundle identity.** The signer assigns each generation a UUIDv7 `bundle_id`
  (the format spec's recommendation; previously every bundle shipped with the
  nil UUID, indistinguishable from every other). It is surfaced in
  `ahu inspect`, in the `signer_generation` and `bundle_install*` audit events,
  in `POST /api/admin/sign*` responses, in `GET /api/admin/bundles`, and as a
  Bundle ID column in the web UI's bundle table. A bundle materialized by
  `ahu apply` no longer inherits its base's identity: it gets one derived from
  the delta-chain head digest (UUIDv8, the application-defined version), so the
  pure function stays pure — replaying a chain reproduces the same identity —
  while two distinct artifacts never share one id.
- **`deploy/`: reference packaging.** Hardened systemd units for the edge,
  signer and combined profiles — empty capability bounding set, the `Protect*`
  / `Restrict*` set, a `@system-service` syscall filter, `PrivateUsers` on the
  edge — scoring 1.1 (edge) and 1.5 (signer, combined) under
  `systemd-analyze security`, with sysusers and tmpfiles fragments. An RPM spec
  that builds with the shipped feature set and splits `ahu` into its own
  Apache-2.0 OR MIT subpackage. A two-tier compose example (one signer, two
  keyless edges, bundles mounted read-only, separate state directories) with a
  material generator. A configuration template that deliberately will not
  start: it declares no CA scope, because a default that happens to serve
  something is worse than one that refuses. Closes D2, except that the RPM has
  not been built or installed on RHEL 9 — there is no RPM toolchain in CI, and
  `deploy/README.md` says so rather than implying otherwise.
- **`deploy/prometheus/hoike.rules.yml` and a Grafana dashboard.** Seventeen
  alerts: the two design §9 calls out as needing a human immediately (a
  rejected rollback, a detected fork), bundle expiry and staleness, a flat
  epoch, ordinary load failures, routing collisions, completeness downgrades,
  process-down, internal errors, an `unauthorized` surge, p99 latency, SHA-1
  CertIDs still arriving, slow signer passes and fleet membership. Each one
  has a promtool unit test that drives the series and asserts it fires, which
  is better evidence than watching a demo go stale. The dashboard (twelve
  graphs in three rows) uses only metrics `obs.rs` actually emits. Closes D3.
- **`deploy-assets` CI job** (both pipelines): `promtool check rules`,
  `promtool test rules`, the dashboard's PromQL parsed as rules, and — on
  GitHub — `systemd-analyze verify` plus a sandbox-exposure threshold, so
  loosening a `Protect*` directive has to be argued for in review. promtool is
  pinned by digest.
- **Enclave (air-gapped) CI job.** `scripts/enclave-smoke.sh` runs the whole
  offline path from an empty directory: it generates a CA, two end-entity
  certificates, a CRL and a seal pair; signs a sealed bundle; carries one file
  across a simulated gap; installs it with `hoike import`; and serves from it
  with no admin plane, no metrics listener, no revocation source, no forwarding
  and no gossip. It asserts the authenticated installation, the
  `None configured` trusted-channel posture, an anti-rollback rejection of a
  replayed older generation (the sneakernet failure mode), GOOD / REVOKED /
  Unauthorized answers, `ahu verify` against the pin, and that no private key
  material reached the enclave side. Wired into both pipelines (`Enclave
  deployment` / `enclave-deployment`) at default features — an enclave edge is
  the build with no management plane at all — and the GitHub release job now
  depends on it. Design §6.3 asked for exactly this. Closes D4.
- **`hoike query` takes certificate files.** `--cert FILE` supplies the serial
  number and `--issuer FILE` both issuer hashes (PEM or DER), derived with the
  rules the signer uses: the issuing certificate's subject DER and the raw bits
  of its SPKI key. Given both, the query is refused when the issuer did not
  issue the certificate — previously the responder answered `unauthorized` with
  nothing to say why. The derived SHA-256 issuer name and key hashes are printed,
  so a failing query can be compared against `ahu inspect`'s CA scopes.
  `--issuer-name-b64` / `--issuer-key-b64` still work for cases with no issuer
  certificate at hand, and produce a byte-identical CertID (pinned by a test).
  `demo/scripts/extract-certid-params.py` is removed: the native demo and the
  Compose client (which reproduced the preimages with an `openssl asn1parse`
  offset walk) now both pass certificate files, so the derivation has one
  implementation instead of three that could drift.
- **Routing-collision metric.** `hoike_routing_collisions_total{ca}` and
  `hoike_routing_collision_scopes{ca}` record the case design §3.2 names: two
  configured scopes answering for one serial under the same issuer hashes. The
  responder already logged it and answered from the first scope by
  configuration order; it now also emits the audit event
  `routing_collision` and the metric, so a misconfigured fleet is visible on a
  dashboard rather than only in a log a level filter may drop. The count rides
  out of `hoike-core` on `LookupResult.scopes_matched` (that crate has no
  metrics dependency) and the server records it.

### Changed

- **Shipped artifacts now carry the management plane.** Every crate defaults
  to `features = []`, and both the release build and the container image built
  with cargo's defaults — so the published binaries and image had no admin or
  metrics TLS, no `/metrics`, no directory source, no HSM support and no web
  UI, three of which the NIAP matrix credits as implemented. Both now build
  with `tls,metrics,pkcs11,dogtag-sync,embed-webui` (`RELEASE_FEATURES`), the
  Containerfile builds the web UI in its own stage first, and the release job
  fails if the resulting binary cannot serve a `metrics_listen` config.

- **`metrics_listen` without the `metrics` feature is refused.** It previously
  bound the port and answered every scrape with HTTP 503, with no startup
  warning and nothing from `hoike check` — an operator would wire up a
  Prometheus job that silently never worked. It is now a config error at
  startup and in `hoike check`, the same contract `admin_tls` already had.
  `Config::validate_transport` takes a second `metrics_supported` argument.

- **CI runs on pushes.** The GitHub workflow had no `push` trigger beyond
  tags, so branch pushes ran nothing, and the `container` and `audit` jobs
  were unreachable by their own `if:` conditions — `Security Audit` reported
  `skipped` on every pull request, meaning the one gate that would have caught
  the advisories above had never gated anything. `push: branches: ['**']` is
  added and the audit job now runs on every event. GitLab gained an equivalent
  `supply-chain-audit` job, which it had lacked entirely.

- **CI checks `hoike-sign` with `pkcs11` on its own**, in addition to the
  existing multi-package check, which unified features and hid the break
  below.

- `hoike check` labels build and transport failures `Build/transport:` rather
  than `Mode:`, which described the wrong thing.

### Fixed

- **`cargo check -p hoike-sign --features pkcs11` no longer fails.**
  `signature` 2.2.0 gates `Error::from_source` behind its `std` feature, and
  `hoike-sign` declared a bare `signature = "2"`; the workspace build only
  worked because another member happened to enable `std`. Any downstream crate
  depending on `hoike-sign` with `pkcs11` alone hit `E0599`. Open since the
  2026-12-09 differential review (LOW-3).

- **Bundle errors in `hoike check` name the file.** A missing bundle produced
  a bare `I/O error: No such file or directory (os error 2)` with no path,
  leaving no way to see which `bundle_dir/<label>.ahu` was expected.

- **The empty NIAP heading in `hoike check`.** An edge with no management or
  inter-component channels printed
  `── Transport / Trusted Channels (NIAP PPCA) ──` with nothing under it, which
  reads as "the check did not run" rather than "there is nothing to check". It
  now says which it is, naming the OCSP data plane as the only channel and why
  it is plaintext by design. The enclave CI job asserts that line.

- **The security target declared the wrong TOE version and a stale runtime
  base.** The 0.3.0 bump left `docs/security-target/` naming hoike 0.2.0 and
  `cc-debian12`; both PP targets and the README now say 0.3.0 and
  `cc-debian13`, and the FPT_IDV_EXT.1 row moves from Gap to Met.

- **The container image could not start, and never could.** The build stage
  (`rust:1.97-slim`, which floats to the current Debian — trixie, glibc 2.41)
  and the runtime stage (`gcr.io/distroless/cc-debian12`, which provides
  GLIBC_2.36 at most) had drifted apart, so the binary's dynamic linking could
  not be satisfied:

  ```
  hoike: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required by hoike)
  ```

  The `Container Image` job reported success regardless, because it pushed
  straight from the builder and nothing executed the result — the image
  published from the `v0.2.0` tag on 2026-08-29 has this defect *and* was built
  with cargo's default features, so it has no `/metrics`, no admin TLS, no
  directory source, no HSM and no web UI.

  Both bases are now pinned to an explicit, matching Debian release
  (`rust:1.97-slim-trixie` and `distroless/cc-debian13`, glibc 2.41 on each),
  and the job builds with `load: true`, runs `scripts/container-smoke.sh`, and
  pushes only the exact image that passed. The script checks the entrypoint and
  dynamic linking, signs a bundle with the image's own `hoike sign`, inspects it
  with the image's own `ahu`, serves it and reads back REVOKED and GOOD, scrapes
  `/metrics` for `hoike_*` series (which a cargo-default build cannot serve),
  and asserts the nonroot posture. Verified in both directions: the fixed image
  passes, the `cc-debian12` one fails on the first check with the production
  error.

- **`hoike-edge.service` referenced a man page that does not exist.**
  `Documentation=man:hoike(8)` named a page the project does not ship (and
  that the signer and combined units did not claim), so
  `systemd-analyze verify` failed the unit with
  `Command 'man hoike(8)' failed with code 16`. The line is removed, and the
  CI job now also asserts directly that no unit declares a `man:` URI — the
  check is otherwise invisible on a minimized image whose `man` exits 0 for
  any argument.

- **The shipped RPM configuration template could not be initialised.**
  `deploy/rpm/hoike.toml` set `state_db = "/var/lib/hoike"` while the package
  also creates `/var/lib/hoike/bundles` inside it, so `hoike init-state`
  refused the directory with *"directory already contains 'bundles' — restore
  state and recovery material together instead of re-initializing"* — a first
  start that could never succeed. The template now uses
  `/var/lib/hoike/state`, which is also the built-in default, and the RPM,
  tmpfiles and unit comments create and name that directory. Found by running
  the template, not by reading it.

- **Duplicate CI runs.** Listing every branch under `push` while also running
  on `pull_request` ran the whole pipeline twice per commit: the two events
  produce different `github.ref` values (`refs/heads/…` vs `refs/pull/N/merge`),
  so the concurrency group added in phase 1 could not collapse them. `push` is
  now scoped to `main` and `v*` tags — the refs with no pull request of their
  own — and branch work is gated through its pull request, supply-chain audit
  included.

### Documentation

- README: the build section now states that the crates default to no
  features, gives the shipped feature set, tabulates what each feature gates,
  and corrects the binary sizes — `hoike` is ~12 MB at default features and
  ~16 MB with the shipped set, not the ~8 MB claimed, and `ahu` is ~3 MB, not
  ~1 MB.
- README: documents that `[ca.source] tls` defaults to `"none"`, which sends
  the directory bind password in cleartext, and that this is inconsistent with
  the explicit opt-outs required for cleartext forwarding and the SQL mirror
  backends. Making `"none"` an explicit opt-in is a breaking configuration
  change, deferred to a decision rather than applied silently. Closes LOW-2 of
  the 2026-12-09 review as documented-not-fixed.
- README: new limitations for gaps that were real but undisclosed — no delta
  production, no signer election, CRL sources read a local file rather than a
  URL, only two revocation adapters exist, and `hoike query` needs
  pre-extracted CertID parameters. (The `bundle_id` limitation listed here in
  phase 1 is now fixed, and the bullet is replaced by a description of what
  bundle identity is.)
- README: the M2 and M5 milestone rows are qualified rather than bare "Done".
- `docs/delivery-gap-analysis-2026-12-15.md`: the gap register and the phased
  plan this work implements.
- **`hoike --version` and `ahu --version`.** Both binaries wire clap's
  `version` attribute from `CARGO_PKG_VERSION`; previously each answered
  `error: unexpected argument '--version' found`, so a released binary or image
  could not say what it was and an operator had only the tag to go on. Closes
  the FPT_IDV_EXT.1 gap the App PP security target carried as open.
  `crates/hoike-cli/tests/version.rs` pins the exact output of both binaries
  and of `-V`, and fails a partial workspace version bump;
  `scripts/container-smoke.sh` asserts the published image reports a version
  too.
- `scripts/container-smoke.sh`: runs a built container image end to end before
  it is published.
- `deploy/README.md`: a container-image section covering the published tags,
  the `linux/amd64`-only platform, the uid-65532 volume-ownership requirement
  and the pinned-base rule.
- **`docs/operations.md`: the runbook.** Deployment topologies, the signer
  outage budget (`validity_secs − batch_interval`, 23 hours at the defaults)
  that design §6.1 asks be stated for operators, the state-directory layout,
  bringing a CA online, steady-state behaviour of the signer loop and the
  15-second edge reload poll, an alert-by-alert response table keyed to the
  shipped rules, triage for each `hoike_bundle_load_failures_total` reason,
  paired backup and restore of state and snapshots, upgrade and rollback
  (including that there is no rollback override — roll forward), key and seal
  rotation ordering, measured capacity anchors, air-gapped operation, and the
  operational sharp edges that cost time to discover. Also records two honest
  findings from writing it: `key_rotation.check_interval_hours` is parsed but
  never consumed (the effective cadence is `batch_interval`), and a serial
  appearing in both the CRL and `--good-serials` yields a duplicate entry key
  that `hoike sign` writes without complaint and only fails at load.

### Known gaps carried forward

Nothing in this release closes the architecture gaps: gossip still announces
without pulling, deltas have no producer, there is no signer election, and no
live 389 DS, SQL, HSM, interop or load qualification exists. See the gap
analysis §4 phase 4 for the open scope decisions.

## [0.2.0] — 2026-08-29

[GitHub release v0.2.0](https://github.com/czinda/hoike/releases/tag/v0.2.0)
published four platform archives with checksums. Subsequent development
continued under the same crate version until the 0.3.0 preparation.
