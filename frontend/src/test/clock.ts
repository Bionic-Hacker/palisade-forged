/**
 * The fixed moment every test runs at (src/test/setup.ts fakes Date to it). Fixtures carry fixed
 * dates, so tests read "now" from here, never from the real clock.
 */
export const TEST_NOW = new Date("2026-12-01T12:00:00Z");
