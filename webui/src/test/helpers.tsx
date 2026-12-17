import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { render } from '@testing-library/react';
import { vi } from 'vitest';
import { AuthProvider } from '../auth/AuthContext';
import type { Role } from '../nav';

/** Put a session in storage the way a successful login does. */
export function signIn(role: Role, expiresInSecs = 3600): void {
  sessionStorage.setItem(
    'hoike_auth',
    JSON.stringify({
      token: 'test-token',
      role,
      operatorName: `${role}-user`,
      expiresAt: Date.now() + expiresInSecs * 1000,
    }),
  );
}

export function renderAt(path: string, ui: ReactElement) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>{ui}</AuthProvider>
    </MemoryRouter>,
  );
}

type Reply = { status?: number; json?: unknown; text?: string };
type Route = Reply | ((init: RequestInit | undefined) => Reply);

export interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

/**
 * Replace `fetch` with a table of "METHOD /path" routes. A request with no
 * route fails the test: a page must not call an endpoint the test did not
 * expect.
 */
export function mockApi(routes: Record<string, Route>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      const path = String(input);
      calls.push({
        method,
        path,
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : init?.body,
      });
      const route = routes[`${method} ${path}`];
      if (!route) throw new Error(`unexpected request: ${method} ${path}`);
      const reply = typeof route === 'function' ? route(init) : route;
      const body = reply.text ?? JSON.stringify(reply.json ?? {});
      return new Response(body, { status: reply.status ?? 200 });
    }),
  );
  return calls;
}
