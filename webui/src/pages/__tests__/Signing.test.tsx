import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import Signing from '../Signing';
import { mockApi, renderAt, signIn } from '../../test/helpers';

afterEach(() => vi.unstubAllGlobals());

const status = (mode: string) => ({
  version: '0.3.1', mode, listen: '127.0.0.1:2560',
  uptime_secs: 1, bundle_count: 1, total_entries: 1, scope_count: 1,
});
const ca = (label: string) => ({
  label, nonce_policy: 'ignore', completeness: 'partial', sig_alg: 'ecdsa-p256',
  batch_interval: 3600, validity_secs: 86400, has_signing_key: true,
  has_responder_cert: false, has_seal_key: true, source_type: 'crl',
});
const config = {
  server: { mode: 'combined', listen: '127.0.0.1:2560', max_request: 65536 },
  storage: { bundle_dir: '/b', state_db: '/s', seal_trust_anchors: null },
  cas: [ca('internal-ca'), ca('device ca/2')],
  gossip: null,
};

describe('Signing', () => {
  it('offers no signing controls on an edge', async () => {
    signIn('operator');
    mockApi({
      'GET /api/admin/status': { json: status('edge') },
      'GET /api/admin/config': { json: config },
    });
    renderAt('/signing', <Signing />);
    expect(await screen.findByText(/not available in edge mode/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /sign/i })).not.toBeInTheDocument();
  });

  it('signs one CA and reports the result', async () => {
    signIn('operator');
    const calls = mockApi({
      'GET /api/admin/status': { json: status('combined') },
      'GET /api/admin/config': { json: config },
      'POST /api/admin/sign/internal-ca': {
        json: { status: 'ok', ca_label: 'internal-ca', message: 'signed epoch 13' },
      },
    });
    renderAt('/signing', <Signing />);
    const buttons = await screen.findAllByRole('button', { name: 'Sign Now' });
    await userEvent.click(buttons[0]);
    expect(await screen.findByText('signed epoch 13')).toBeInTheDocument();
    expect(calls.filter(c => c.method === 'POST')).toHaveLength(1);
  });

  it('escapes a CA label in the request path', async () => {
    signIn('operator');
    const calls = mockApi({
      'GET /api/admin/status': { json: status('combined') },
      'GET /api/admin/config': { json: config },
      'POST /api/admin/sign/device%20ca%2F2': { json: { status: 'ok', message: 'done' } },
    });
    renderAt('/signing', <Signing />);
    const buttons = await screen.findAllByRole('button', { name: 'Sign Now' });
    await userEvent.click(buttons[1]);
    expect(await screen.findByText('done')).toBeInTheDocument();
    expect(calls[calls.length - 1].path).toBe('/api/admin/sign/device%20ca%2F2');
  });

  it('signs all CAs', async () => {
    signIn('operator');
    mockApi({
      'GET /api/admin/status': { json: status('signer') },
      'GET /api/admin/config': { json: config },
      'POST /api/admin/sign/all': { json: { status: 'ok', cas: ['a'], message: 'signed 2 CAs' } },
    });
    renderAt('/signing', <Signing />);
    await userEvent.click(await screen.findByRole('button', { name: 'Sign All CAs' }));
    expect(await screen.findByText('signed 2 CAs')).toBeInTheDocument();
  });

  it('shows why a signing pass was refused', async () => {
    signIn('operator');
    mockApi({
      'GET /api/admin/status': { json: status('combined') },
      'GET /api/admin/config': { json: config },
      'POST /api/admin/sign/all': {
        status: 500,
        json: { detail: 'CRL nextUpdate is in the past' },
      },
    });
    renderAt('/signing', <Signing />);
    await userEvent.click(await screen.findByRole('button', { name: 'Sign All CAs' }));
    expect(await screen.findByText('Server error: CRL nextUpdate is in the past')).toBeInTheDocument();
  });
});
