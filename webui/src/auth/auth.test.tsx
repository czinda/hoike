import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import LoginPage from './LoginPage';
import RoleGuard from './RoleGuard';
import { useAuth } from './AuthContext';
import { mockApi, renderAt, signIn } from '../test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function WhoAmI() {
  const { role, operatorName } = useAuth();
  return <p>session: {role ? `${operatorName} (${role})` : 'none'}</p>;
}

function LoginRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/" element={<WhoAmI />} />
    </Routes>
  );
}

async function submit(name: string, password: string) {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText(/username/i), name);
  await user.type(screen.getByLabelText(/password/i, { selector: 'input' }), password);
  await user.click(screen.getByRole('button', { name: /sign in/i }));
}

describe('login', () => {
  it('stores the session and leaves the login page', async () => {
    const calls = mockApi({
      'POST /api/admin/session': {
        json: { session_token: 't1', role: 'operator', operator: 'kai', expires_in_secs: 900 },
      },
    });
    renderAt('/login', <LoginRoutes />);
    await submit('kai', 'correct horse');

    expect(await screen.findByText('session: kai (operator)')).toBeInTheDocument();
    expect(calls[0].body).toEqual({ name: 'kai', password: 'correct horse' });
    const stored = JSON.parse(sessionStorage.getItem('hoike_auth')!);
    expect(stored.token).toBe('t1');
    expect(stored.role).toBe('operator');
  });

  it('shows the server reason for a refused login and stays put', async () => {
    mockApi({
      'POST /api/admin/session': { status: 401, json: { detail: 'invalid credentials' } },
    });
    renderAt('/login', <LoginRoutes />);
    await submit('kai', 'wrong');

    expect(await screen.findByText('invalid credentials')).toBeInTheDocument();
    expect(sessionStorage.getItem('hoike_auth')).toBeNull();
    expect(screen.getByRole('button', { name: /sign in/i })).toBeEnabled();
  });

  it('shows a rate-limit refusal as a message', async () => {
    mockApi({
      'POST /api/admin/session': {
        status: 429,
        json: { detail: 'too many attempts, retry in 30s' },
      },
    });
    renderAt('/login', <LoginRoutes />);
    await submit('kai', 'wrong');
    expect(await screen.findByText('too many attempts, retry in 30s')).toBeInTheDocument();
  });
});

describe('session lifetime', () => {
  it('restores a stored session on load', () => {
    signIn('administrator');
    renderAt('/', <WhoAmI />);
    expect(screen.getByText('session: administrator-user (administrator)')).toBeInTheDocument();
  });

  it('drops the session when it expires while the page is open', () => {
    vi.useFakeTimers();
    signIn('operator', 60);
    renderAt('/', <WhoAmI />);
    expect(screen.getByText(/operator-user/)).toBeInTheDocument();
    act(() => { vi.advanceTimersByTime(61_000); });
    expect(screen.getByText('session: none')).toBeInTheDocument();
    expect(sessionStorage.getItem('hoike_auth')).toBeNull();
  });

  it('does not restore a session that expired while the page was closed', async () => {
    signIn('operator', -5);
    renderAt('/', <WhoAmI />);
    await waitFor(() => expect(screen.getByText('session: none')).toBeInTheDocument());
  });

  it('treats unreadable stored data as logged out', () => {
    sessionStorage.setItem('hoike_auth', 'garbage');
    renderAt('/', <WhoAmI />);
    expect(screen.getByText('session: none')).toBeInTheDocument();
  });
});

describe('RoleGuard', () => {
  const guarded = (
    <Routes>
      <Route path="/" element={<p>dashboard</p>} />
      <Route
        path="/signing"
        element={<RoleGuard minRole="operator"><p>signing controls</p></RoleGuard>}
      />
    </Routes>
  );

  it('sends a viewer away from an operator page', () => {
    signIn('viewer');
    renderAt('/signing', guarded);
    expect(screen.getByText('dashboard')).toBeInTheDocument();
    expect(screen.queryByText('signing controls')).not.toBeInTheDocument();
  });

  it('lets an operator through', () => {
    signIn('operator');
    renderAt('/signing', guarded);
    expect(screen.getByText('signing controls')).toBeInTheDocument();
  });
});
