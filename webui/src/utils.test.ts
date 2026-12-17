import { describe, expect, it } from 'vitest';
import { fmtBytes, fmtDuration, fmtTs } from './utils';

describe('formatting', () => {
  it('prints timestamps in UTC and a dash for zero', () => {
    expect(fmtTs(1797552000)).toBe('2026-12-18 00:00:00 UTC');
    expect(fmtTs(0)).toBe('—');
  });

  it('prints durations at the two largest units', () => {
    expect(fmtDuration(59)).toBe('0m');
    expect(fmtDuration(3600 + 120)).toBe('1h 2m');
    expect(fmtDuration(2 * 86400 + 3 * 3600)).toBe('2d 3h');
    expect(fmtDuration(-1)).toBe('expired');
  });

  it('prints byte sizes', () => {
    expect(fmtBytes(512)).toBe('512 B');
    expect(fmtBytes(1536)).toBe('1.5 KB');
    expect(fmtBytes(24.75 * 1024 * 1024)).toBe('24.8 MB');
    expect(fmtBytes(3 * 1024 ** 3)).toBe('3.00 GB');
  });
});
