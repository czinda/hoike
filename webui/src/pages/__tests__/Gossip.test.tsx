import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import Gossip from '../Gossip';
import { mockApi, renderAt, signIn } from '../../test/helpers';

afterEach(() => vi.unstubAllGlobals());

const generation = (origin: string, epoch: number, behind: number, age: number) => ({
  origin_node: origin, producer_id: 'signer-1', issuer_key_hash: 'ab'.repeat(20),
  epoch, manifest_digest: 'cd'.repeat(32), last_seen_unix: 0,
  age_secs: age, epochs_behind: behind, stale: behind > 0,
});
const enabled = (generations: unknown[]) => ({
  enabled: true, configured: true,
  self: { name: 'edge-1', addr: '10.0.0.1:7946', incarnation: 3 },
  member_count: 2,
  members: [
    { name: 'edge-1', addr: '10.0.0.1:7946', incarnation: 3, state: 'alive', is_self: true },
    { name: 'edge-2', addr: '10.0.0.2:7946', incarnation: 1, state: 'suspect', is_self: false },
  ],
  generations,
});

const row = (name: string) => screen.getByRole('row', { name: new RegExp(name) });
// PatternFly renders a label's colour as a class on its outer element.
const labelClass = (el: HTMLElement) => el.closest('.pf-v6-c-label')?.className ?? '';

describe('Gossip', () => {
  it('lists members with their liveness', async () => {
    signIn('viewer');
    mockApi({ 'GET /api/admin/gossip': { json: enabled([]) } });
    renderAt('/gossip', <Gossip />);
    expect(await screen.findByText('2 members')).toBeInTheDocument();
    expect(within(row('edge-2')).getByText('suspect')).toBeInTheDocument();
    expect(within(row('edge-1')).getByText('self')).toBeInTheDocument();
    expect(screen.getByText('No generation announcements received yet.')).toBeInTheDocument();
  });

  it('flags a node that trails the newest epoch', async () => {
    signIn('viewer');
    mockApi({
      'GET /api/admin/gossip': {
        json: enabled([generation('edge-1', 12, 0, 20), generation('edge-2', 10, 2, 20)]),
      },
    });
    renderAt('/gossip', <Gossip />);
    expect(await screen.findByText('1 node/scope behind')).toBeInTheDocument();
    const table = screen.getByRole('grid', { name: 'Gossip generations' });
    const behind = within(table).getByRole('row', { name: /edge-2/ });
    expect(within(behind).getByText('−2')).toBeInTheDocument();
    expect(labelClass(within(behind).getByText('10'))).toMatch(/pf-m-red/);
    const current = within(table).getByRole('row', { name: /edge-1/ });
    expect(labelClass(within(current).getByText('12'))).toMatch(/pf-m-green/);
  });

  it('marks a current node that has gone quiet as a warning, not as behind', async () => {
    signIn('viewer');
    mockApi({ 'GET /api/admin/gossip': { json: enabled([generation('edge-2', 12, 0, 900)]) } });
    renderAt('/gossip', <Gossip />);
    const table = await screen.findByRole('grid', { name: 'Gossip generations' });
    expect(labelClass(within(table).getByText('12'))).toMatch(/pf-m-yellow/);
    expect(within(table).getByText('15m ago')).toBeInTheDocument();
    expect(screen.queryByText(/behind$/)).not.toBeInTheDocument();
  });

  it('says so when gossip is off in the configuration', async () => {
    signIn('viewer');
    mockApi({ 'GET /api/admin/gossip': { json: { enabled: false, configured: false } } });
    renderAt('/gossip', <Gossip />);
    expect(await screen.findByText(/Gossip is not enabled in the server configuration/)).toBeInTheDocument();
  });

  it('distinguishes configured-but-not-running', async () => {
    signIn('viewer');
    mockApi({
      'GET /api/admin/gossip': {
        json: { enabled: false, configured: true, message: 'gossip node failed to start' },
      },
    });
    renderAt('/gossip', <Gossip />);
    expect(await screen.findByText(/no gossip node is running/)).toBeInTheDocument();
    expect(screen.getByText('gossip node failed to start')).toBeInTheDocument();
  });

  it('shows the error when the request fails', async () => {
    signIn('viewer');
    mockApi({ 'GET /api/admin/gossip': { status: 500, json: { detail: 'lock poisoned' } } });
    renderAt('/gossip', <Gossip />);
    expect(await screen.findByText('Server error: lock poisoned')).toBeInTheDocument();
  });
});
