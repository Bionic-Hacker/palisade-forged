import { describe, expect, it } from "vitest";
import { daysUntil, dueText } from "./deadline";

const NOW = Date.parse("2026-12-01T12:00:00Z");

describe("deadlines", () => {
  it("counts whole days either side of now", () => {
    expect(daysUntil("2026-12-04T12:00:00Z", NOW)).toBe(3);
    expect(daysUntil("2026-12-01T13:00:00Z", NOW)).toBe(1);
    expect(daysUntil("2026-11-30T12:00:00Z", NOW)).toBe(-1);
  });
  it("says it plainly", () => {
    expect(dueText("2026-12-04T12:00:00Z", NOW)).toBe("due in 3 days");
    expect(dueText("2026-12-01T13:00:00Z", NOW)).toBe("due in 1 day");
    expect(dueText("2026-11-28T12:00:00Z", NOW)).toBe("overdue by 3 days");
    expect(dueText(null, NOW)).toBe("no deadline");
  });
});
