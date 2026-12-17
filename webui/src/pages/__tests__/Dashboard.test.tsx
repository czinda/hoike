import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import Dashboard from '../Dashboard';
import { mockApi, renderAt, signIn } from '../../test/helpers';

afterEach(() => vi.unstubAllGlobals());

const now = () => Math.floor(Date.now() / 1000);
const status = {
  version: '0.3.1', mode: 'combined', listen: '127.0.0.1:2560',
  uptime_secs: 7200, bundle_count: 1, total_entries: 50000, scope_count: 1,
};
const bundle = (nextUpdateIn: number) => ({
  ca_label: 'internal-ca', producer_id: 'p', bundle_id: 'b', epoch: 12,
  completeness: 'partial', entry_count: 50000,
  window: {
    produced_at: now() - 600, this_update_min: now() - 600,
    next_update_min: now() + nextUpdateIn, next_update_max: now() + nextUpdateIn,
  },
});
const api = (bundles: unknown[], rotation: unknown[] = []) =>
  mockApi({
    'GET /api/admin/status': { json: status },
    'GET /api/admin/bundles': { json: { bundles } },
    'GET /api/admin/rotation': { json: { rotation } },
  });

describe('Dashboard', () => {
  it('shows a fresh bundle without an alert', async () => {
    signIn('viewer');
    api([bundle(86400)]);
    renderAt('/', <Dashboard />);
    expect(await screen.findByText('internal-ca')).toBeInTheDocument();
    expect(screen.getByText('50,000')).toBeInTheDocument();
    expect(screen.queryByText(/stale responses/)).not.toBeInTheDocument();
    expect(screen.queryByText(/due for re-signing/)).not.toBeInTheDocument();
  });

  it('raises a danger alert when a bundle is past next-update', async () => {
    signIn('viewer');
    api([bundle(-60)]);
    renderAt('/', <Dashboard />);
    expect(
      await screen.findByText('1 bundle past next-update — serving stale responses'),
    ).toBeInTheDocument();
  });

  it('warns when a bundle is due within the hour', async () => {
    signIn('viewer');
    api([bundle(1800)]);
    renderAt('/', <Dashboard />);
    expect(
      await screen.findByText('1 bundle due for re-signing within the hour'),
    ).toBeInTheDocument();
  });

  it('shows the rotation state of the responder certificate', async () => {
    signIn('viewer');
    api([bundle(86400)], [{ ca_label: 'internal-ca', status: 'renew_soon', expires_in_secs: 86400 }]);
    renderAt('/', <Dashboard />);
    expect(await screen.findByText(/renew_soon/)).toBeInTheDocument();
  });

  it('renders with no bundles loaded', async () => {
    signIn('viewer');
    api([]);
    renderAt('/', <Dashboard />);
    expect(await screen.findByRole('heading', { name: 'CA Status' })).toBeInTheDocument();
  });

  it('shows the server error instead of an empty page', async () => {
    signIn('viewer');
    mockApi({
      'GET /api/admin/status': { status: 500, json: { detail: 'state store unreadable' } },
      'GET /api/admin/bundles': { json: { bundles: [] } },
      'GET /api/admin/rotation': { json: { rotation: [] } },
    });
    renderAt('/', <Dashboard />);
    expect(await screen.findByText('Server error: state store unreadable')).toBeInTheDocument();
  });
});
