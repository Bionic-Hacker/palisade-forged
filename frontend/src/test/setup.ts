import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";
import { TEST_NOW } from "./clock";

// Tests run against a fixed clock. Fixtures carry fixed dates (deadlines, expiries, sign-in
// times), so with the real clock a test passes until one of those dates goes by and then fails
// on every branch: a deadline of 13 December read "overdue" from the 14th. Only Date is faked:
// timers stay real, so user-event and findBy* behave as they always have. Code that runs while a
// test file is collected (outside a test) sees the real clock: pass TEST_NOW there.

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: TEST_NOW });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});
