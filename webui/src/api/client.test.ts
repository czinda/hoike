import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, apiJson, apiVoid, errorMessage } from './client';
import { mockApi, signIn } from '../test/helpers';

afterEach(() => vi.unstubAllGlobals());

describe('request shape', () => {
  it('sends the session token as a bearer credential', async () => {
    signIn('viewer');
    const calls = mockApi({ 'GET /api/admin/status': { json: { mode: 'edge' } } });
    await expect(apiJson('/api/admin/status')).resolves.toEqual({ mode: 'edge' });
    expect(calls[0].headers.Authorization).toBe('Bearer test-token');
  });

  it('sends no credential when logged out', async () => {
    const calls = mockApi({ 'GET /api/admin/status': { json: {} } });
    await apiJson('/api/admin/status');
    expect(calls[0].headers.Authorization).toBeUndefined();
  });

  it('labels a string body as JSON', async () => {
    const calls = mockApi({ 'POST /api/admin/session': { json: {} } });
    await apiJson('/api/admin/session', { method: 'POST', body: '{"name":"a"}' });
    expect(calls[0].headers['Content-Type']).toBe('application/json');
  });

  it('discards unreadable stored session data instead of sending it', async () => {
    sessionStorage.setItem('hoike_auth', '{not json');
    const calls = mockApi({ 'GET /api/admin/status': { json: {} } });
    await apiJson('/api/admin/status');
    expect(calls[0].headers.Authorization).toBeUndefined();
    expect(sessionStorage.getItem('hoike_auth')).toBeNull();
  });
});

describe('401 handling', () => {
  it('ends the session when a request that carried a token is refused', async () => {
    signIn('operator');
    mockApi({ 'GET /api/admin/status': { status: 401, json: { detail: 'expired' } } });
    await expect(apiJson('/api/admin/status')).rejects.toMatchObject({
      status: 401,
      message: 'session expired',
    });
    expect(sessionStorage.getItem('hoike_auth')).toBeNull();
  });

  it('reports a refused login as an error, not as an expired session', async () => {
    mockApi({
      'POST /api/admin/session': { status: 401, json: { detail: 'invalid credentials' } },
    });
    await expect(
      apiJson('/api/admin/session', { method: 'POST', body: '{}' }),
    ).rejects.toMatchObject({ status: 401, message: 'invalid credentials' });
  });
});

describe('error messages', () => {
  const failing = (status: number, reply: { json?: unknown; text?: string }) => {
    mockApi({ 'GET /x': { status, ...reply } });
    return apiJson('/x').then(
      () => { throw new Error('request unexpectedly succeeded'); },
      (e: unknown) => e as ApiError,
    );
  };

  it('prefixes the server detail by status class', async () => {
    expect((await failing(403, { json: { detail: 'operator role required' } })).message)
      .toBe('Access denied: operator role required');
    expect((await failing(404, { json: { detail: 'no such CA' } })).message)
      .toBe('Not found: no such CA');
    expect((await failing(400, { json: { detail: 'bad serial' } })).message)
      .toBe('Bad request: bad serial');
    expect((await failing(503, { json: { detail: 'signer busy' } })).message)
      .toBe('Server error: signer busy');
  });

  it('reads `message` when a handler uses it instead of `detail`', async () => {
    expect((await failing(501, { json: { message: 'signing not built in' } })).message)
      .toBe('Server error: signing not built in');
  });

  it('passes a non-JSON body through as text', async () => {
    expect((await failing(502, { text: 'Bad Gateway' })).message).toBe('Bad Gateway');
  });

  it('never shows raw JSON it cannot interpret as an object', async () => {
    const e = await failing(500, { json: { code: 7 } });
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(500);
  });

  it('applies to calls that return no body', async () => {
    mockApi({ 'DELETE /x': { status: 403, json: { detail: 'no' } } });
    await expect(apiVoid('/x', { method: 'DELETE' })).rejects.toMatchObject({
      message: 'Access denied: no',
    });
  });
});

describe('errorMessage', () => {
  it('explains a network failure', () => {
    expect(errorMessage(new TypeError('Failed to fetch'))).toMatch(/Network error/);
  });
  it('uses the fallback for a non-error', () => {
    expect(errorMessage('boom', 'fallback')).toBe('fallback');
  });
});
