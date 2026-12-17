# Q9 — the web UI has no automated tests

- **Tracking:** [czinda/hoike#32](https://github.com/czinda/hoike/issues/32)
- **Class:** not qualified · **Phase:** 3.8 · **Gap:** D5 · **Size:** M (1–1.5 weeks)
- **Decision needed:** none
- **Verified at:** `d7dd932`

## What exists

`webui/`: 31 TypeScript/TSX sources (`api/` 9, `auth/` 3, pages for Bundles,
CAs, Config, Dashboard, Gossip, Query, Signing), React 19, react-router 7,
PatternFly, Vite 6. `package.json` has `dev`, `build`, `lint`, `preview` — no
`test` script and no test runner. CI runs `npm ci`, `npm audit`, `tsc
--noEmit` and `npm run build`; **`npm run lint` is not run.** The UI is
embedded with `include_dir!` behind `embed-webui`
(`hoike-server/src/lib.rs:183`) and shipped in every release artifact since
0.3.0. GitLab does not build it.

It is an *administrative* interface: it logs in, triggers signing and
rotation, uploads bundles for inspect/verify/diff/apply, and shows fleet
state. Untested, it is the part of the product most likely to break silently
on a dependency bump — and the admin API it calls has Rust tests that do not
cover the browser's use of it (cookies, CSRF posture, content types).

## Plan

**Task 1 — lint in CI (an hour).** Add `npm run lint` to the `check` job; fix
what it reports.

**Task 2 — unit and component tests.** Vitest + React Testing Library +
`jsdom`; `msw` to mock the admin API at the network layer.

- `api/`: every client function — request shape, error mapping, 401 →
  logged-out state, non-JSON error bodies.
- `auth/`: login, logout, session expiry mid-use, role gating (a Viewer never
  sees or can trigger Operator/Admin actions; the server enforces it too, the
  test is that the UI does not offer it).
- Pages: render with fixture data for the states that matter — empty,
  loading, error, and the "something is wrong" states (stale epoch colours on
  Gossip, a `completeness_downgrade`, an expiring responder certificate, a
  failed verify).
- **API contract fixtures.** Generate the fixtures from the Rust side: a test
  in `hoike-server` serialises each admin response type to
  `webui/src/test/fixtures/*.json`, and CI fails if they are stale. That is
  what stops the server and the UI drifting apart without a schema tool.

**Task 3 — end-to-end smoke (Playwright, Chromium).** Against a **real**
`hoike` built with `embed-webui`, started by the test with a demo config
(reuse `scripts/container-smoke.sh` setup): log in → dashboard shows the CA →
trigger a signing pass and see the epoch advance → upload a bundle to inspect
and to verify → diff two bundles → run a query → gossip page renders → log
out → a protected route redirects to login. Plus the negative: a wrong
password is rejected and rate limiting surfaces a usable message. Chromium and
a matching Playwright are preinstalled in the project's cloud development
environment; CI installs its own.

**Task 4 — accessibility.** `@axe-core/playwright` on every page in the smoke
run; fail on serious/critical violations. (The repository already has an
`accessibility` label; federal deployments carry Section 508 expectations.)

**Task 5 — security checks specific to an embedded admin UI.** Assert the
response headers on the embedded assets and the SPA shell (CSP, `nosniff`,
frame-ancestors, cache policy for hashed assets vs `index.html`), that the
session cookie is `HttpOnly`/`Secure`/`SameSite`, and that the SPA fallback
does not shadow `/api/admin/*` or the OCSP catch-all. Rust-side tests where
the header is set by the server.

**Task 6 — CI wiring.** `webui-test` job: lint, vitest with coverage (report,
then a floor once a baseline exists), Playwright smoke with traces off and
screenshots as artifacts on failure. GitLab: at least build and unit-test the
UI, or document that the GitLab pipeline does not cover it.

**Task 7 — dependency hygiene.** Move the PatternFly ranges off the
pre-release (lockfile already resolves stable 6.6.1 — see
[B4](B4-prerelease-dependencies.md)); add Dependabot/Renovate config for
`webui/` so bumps arrive as pull requests that the new tests gate.

## Exit criterion

`npm test` exists and runs in CI; a Playwright smoke run drives the embedded
UI against a real server on every pull request; the fixtures are generated
from the Rust types; the "web UI has no automated tests" bullet is removed.
