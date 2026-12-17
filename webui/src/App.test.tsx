import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import App from './App';
import { mockApi, renderAt, signIn } from './test/helpers';

afterEach(() => vi.unstubAllGlobals());

const status = {
  version: '0.3.1', mode: 'combined', listen: '127.0.0.1:2560',
  uptime_secs: 120, bundle_count: 1, total_entries: 42, scope_count: 1,
};
const dashboardApi = {
  'GET /api/admin/status': { json: status },
  'GET /api/admin/bundles': { json: { bundles: [] } },
  'GET /api/admin/rotation': { json: { rotation: [] } },
};

const navLabels = () =>
  within(screen.getByRole('navigation', { hidden: true }))
    .getAllByRole('link', { hidden: true }).map(a => a.textContent);

describe('application shell', () => {
  it('sends a visitor with no session to the login page', async () => {
    mockApi({});
    renderAt('/cas', <App />);
    expect(await screen.findByText('Sign in to the admin console')).toBeInTheDocument();
  });

  it('offers a viewer no Signing entry', async () => {
    signIn('viewer');
    mockApi(dashboardApi);
    renderAt('/', <App />);
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument();
    expect(navLabels()).toEqual(['Dashboard', 'Bundles', 'CAs', 'Query', 'Gossip', 'Config']);
  });

  it('offers an operator the Signing entry', async () => {
    signIn('operator');
    mockApi(dashboardApi);
    renderAt('/', <App />);
    await screen.findByRole('heading', { name: 'Dashboard' });
    expect(navLabels()).toContain('Signing');
  });

  it.each(['/signing', '/bundles/apply', '/bundles/diff'])(
    'returns a viewer who types %s to the dashboard without calling its API',
    async path => {
      signIn('viewer');
      // Only the dashboard's endpoints are routed: a request from the guarded
      // page would fail the test.
      const calls = mockApi(dashboardApi);
      renderAt(path, <App />);
      expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument();
      expect(calls.every(c => c.method === 'GET')).toBe(true);
    },
  );

  it('shows who is signed in and with which role', async () => {
    signIn('administrator');
    mockApi(dashboardApi);
    renderAt('/', <App />);
    await screen.findByRole('heading', { name: 'Dashboard' });
    const banner = screen.getByRole('banner');
    expect(within(banner).getByText('administrator')).toBeInTheDocument();
    expect(within(banner).getByText('administrator-user')).toBeInTheDocument();
  });

  it('shows a not-found page for an unknown route', async () => {
    signIn('viewer');
    mockApi({});
    renderAt('/nope', <App />);
    expect(await screen.findByText('404 — Page Not Found')).toBeInTheDocument();
  });
});
