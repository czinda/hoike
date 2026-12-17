import { describe, expect, it } from 'vitest';
import { NAV_ITEMS, canAccess, hasRole, type Role } from './nav';

describe('role ordering', () => {
  it('ranks viewer < operator < administrator', () => {
    expect(hasRole('viewer', 'viewer')).toBe(true);
    expect(hasRole('viewer', 'operator')).toBe(false);
    expect(hasRole('operator', 'operator')).toBe(true);
    expect(hasRole('operator', 'administrator')).toBe(false);
    expect(hasRole('administrator', 'operator')).toBe(true);
  });

  it('grants nothing without a role', () => {
    expect(hasRole(null, 'viewer')).toBe(false);
    expect(canAccess(null, { minRole: 'viewer' })).toBe(false);
  });

  it('grants nothing to a role name it does not know', () => {
    // The server could add a role this build has never heard of; it must not
    // be read as privileged.
    expect(hasRole('auditor' as Role, 'viewer')).toBe(false);
  });
});

describe('navigation', () => {
  const visible = (role: Role | null) =>
    NAV_ITEMS.filter(item => canAccess(role, item.access)).map(item => item.label);

  it('hides Signing from a viewer and shows it to an operator', () => {
    expect(visible('viewer')).not.toContain('Signing');
    expect(visible('operator')).toContain('Signing');
    expect(visible('administrator')).toContain('Signing');
  });

  it('shows nothing when logged out', () => {
    expect(visible(null)).toEqual([]);
  });
});
