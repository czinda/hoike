// SPDX-License-Identifier: GPL-3.0-or-later
// End-to-end smoke of the admin console against a running hoike.
//
//   HOIKE_UI_URL=http://127.0.0.1:2560 HOIKE_UI_PASSWORD=... node e2e/smoke.mjs
//
// The server needs an `administrator` operator named `admin`, a `viewer`
// operator named `viewer` (same password), signer or combined mode, and at
// least one CA. scripts/webui-smoke.sh sets all of that up.
//
// It fails on: a page that does not render its heading, any console error,
// any failed request, any Content-Security-Policy violation, a signing pass
// that does not advance the epoch, and a viewer who is offered or can reach
// an operator page.
import { createRequire } from 'node:module';

// Resolved with require so a Playwright installed outside this package (a
// development machine's global one, matched to its browser) is found too.
const { chromium } = createRequire(import.meta.url)('playwright');

const base = process.env.HOIKE_UI_URL ?? 'http://127.0.0.1:2560';
const password = process.env.HOIKE_UI_PASSWORD ?? 'test-password';
const shots = process.env.HOIKE_UI_SCREENSHOTS;

const problems = [];
function check(ok, what) {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) problems.push(what);
}

function watch(page, who) {
  page.on('console', m => {
    if (m.type() === 'error') problems.push(`${who}: console error: ${m.text()}`);
  });
  page.on('pageerror', e => problems.push(`${who}: page error: ${e.message}`));
  page.on('requestfailed', r => {
    // Logout navigates away as soon as the DELETE's headers arrive, so the
    // browser may report that one request as aborted. The test asserts the
    // session really ended; nothing else is excused.
    const logout = r.method() === 'DELETE' && r.url().endsWith('/api/admin/session');
    if (logout && r.failure()?.errorText === 'net::ERR_ABORTED') return;
    problems.push(`${who}: request failed: ${r.method()} ${r.url()} (${r.failure()?.errorText})`);
  });
  page.on('response', r => {
    if (r.status() >= 500) problems.push(`${who}: ${r.status()} from ${r.url()}`);
  });
}

async function login(page, name, pass = password) {
  await page.goto(`${base}/ui/login`);
  await page.getByLabel(/username/i).fill(name);
  await page.locator('input[type=password]').fill(pass);
  await page.getByRole('button', { name: /sign in/i }).click();
}

async function heading(page, name) {
  try {
    await page.getByRole('heading', { name, level: 1 }).waitFor({ timeout: 10_000 });
    return true;
  } catch {
    return false;
  }
}

const browser = await chromium.launch();
try {
  // ── Logged out ─────────────────────────────────────────────────────────
  const anon = await browser.newPage();
  await anon.goto(`${base}/ui/gossip`);
  await anon.waitForURL(/\/ui\/login$/);
  check(true, 'a protected route sends a logged-out visitor to the login page');

  // A refused login is expected to log a 401 in the console; do not watch.
  await login(anon, 'admin', 'not-the-password');
  await anon.locator('.pf-v6-c-alert').waitFor();
  check(/\/ui\/login$/.test(anon.url()), 'a wrong password is refused with a message');
  await anon.close();

  // ── Administrator ──────────────────────────────────────────────────────
  const admin = await browser.newPage();
  watch(admin, 'admin');
  await login(admin, 'admin');
  check(await heading(admin, 'Dashboard'), 'administrator logs in and sees the dashboard');
  const caRows = admin.getByRole('grid', { name: 'CA status table' }).getByRole('row');
  const caRow = caRows.nth(1);
  await caRow.waitFor();
  const labels = await caRows.locator('td:first-child').allInnerTexts();
  check(new Set(labels).size === labels.length, `each CA is listed once (${labels.join(', ')})`);

  // The header's text must be readable against its background (WCAG AA, 4.5:1).
  const contrast = await admin.evaluate(() => {
    const lum = css => {
      const [r, g, b] = css.match(/[\d.]+/g).slice(0, 3).map(Number).map(v => {
        v /= 255;
        return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const masthead = document.querySelector('.pf-v6-c-masthead');
    const brand = masthead.querySelector('.pf-v6-c-masthead__brand');
    const a = lum(getComputedStyle(brand).color);
    const b = lum(getComputedStyle(masthead).backgroundColor);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  });
  check(contrast >= 4.5, `header text contrast is ${contrast.toFixed(1)}:1`);
  const epochBefore = Number(await caRow.getByRole('gridcell').nth(1).innerText());
  if (shots) await admin.screenshot({ path: `${shots}/dashboard.png` });

  const pages = [
    ['Bundles', /Bundles/],
    ['CAs', /Certificate Authorities|CAs/],
    ['Query', /Query/],
    ['Gossip', /Gossip/],
    ['Config', /Config/],
    ['Signing', /Signing/],
  ];
  for (const [label, title] of pages) {
    await admin.getByRole('navigation').getByRole('link', { name: label, exact: true }).click();
    check(await heading(admin, title), `${label} page renders`);
    if (shots) await admin.screenshot({ path: `${shots}/${label.toLowerCase()}.png` });
  }

  // Still on Signing: run a pass and see the epoch move on the dashboard.
  await admin.getByRole('button', { name: 'Sign All CAs' }).click();
  await admin.locator('.pf-v6-c-alert.pf-m-success').waitFor({ timeout: 30_000 });
  await admin.getByRole('navigation').getByRole('link', { name: 'Dashboard' }).click();
  await caRow.waitFor();
  const epochAfter = Number(await caRow.getByRole('gridcell').nth(1).innerText());
  check(epochAfter > epochBefore, `a signing pass advances the epoch (${epochBefore} → ${epochAfter})`);

  // Logout clears the session (a client-side redirect) and then reloads the
  // login page; wait for that reload before navigating again.
  const oldToken = await admin.evaluate(() => JSON.parse(sessionStorage.getItem('hoike_auth')).token);
  const reloaded = admin.waitForEvent('load');
  await admin.getByRole('button', { name: 'Logout' }).click();
  await reloaded;
  await admin.waitForURL(/\/ui\/login$/);
  await admin.goto(`${base}/ui/config`);
  await admin.waitForURL(/\/ui\/login$/);
  check(true, 'logout returns to the login page and protected routes stay closed');
  const afterLogout = await fetch(`${base}/api/admin/status`, {
    headers: { Authorization: `Bearer ${oldToken}` },
  });
  check(afterLogout.status === 401, `the server no longer accepts the old session token (${afterLogout.status})`);
  await admin.close();

  // ── Viewer ─────────────────────────────────────────────────────────────
  const viewer = await browser.newPage();
  watch(viewer, 'viewer');
  await login(viewer, 'viewer');
  check(await heading(viewer, 'Dashboard'), 'viewer logs in');
  const offered = await viewer.getByRole('navigation').getByRole('link').allInnerTexts();
  check(!offered.includes('Signing'), `viewer is not offered Signing (sees: ${offered.join(', ')})`);
  await viewer.goto(`${base}/ui/signing`);
  check(await heading(viewer, 'Dashboard'), 'viewer who types /ui/signing lands on the dashboard');
  const refused = await viewer.evaluate(async () => {
    const { token } = JSON.parse(sessionStorage.getItem('hoike_auth'));
    const r = await fetch('/api/admin/sign/all', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    return r.status;
  });
  check(refused === 403, `the server refuses a viewer's signing request (${refused})`);
  await viewer.close();
} finally {
  await browser.close();
}

// The viewer's deliberate 403 logs a console error; it is the one expected.
const unexpected = problems.filter(p => !/viewer: console error: .*403/.test(p));
for (const p of unexpected) console.log(`FAIL ${p}`);
console.log(unexpected.length ? `\n${unexpected.length} problem(s)` : '\nweb UI smoke passed');
process.exit(unexpected.length ? 1 : 0);
