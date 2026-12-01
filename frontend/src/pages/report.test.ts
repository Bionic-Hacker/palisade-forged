import { describe, expect, it } from "vitest";
import { periodFor } from "./Report";

describe("report periods", () => {
  const now = new Date("2026-03-15T23:30:00Z");
  it("this month so far, through today", () => {
    expect(periodFor("this-month", now)).toEqual(["2026-03-01", "2026-03-16"]);
  });
  it("last month, across a year end too", () => {
    expect(periodFor("last-month", now)).toEqual(["2026-02-01", "2026-03-01"]);
    expect(periodFor("last-month", new Date("2026-01-10T00:00:00Z"))).toEqual([
      "2025-12-01",
      "2026-01-01",
    ]);
  });
  it("the last 90 days, through today", () => {
    expect(periodFor("90-days", now)).toEqual(["2025-12-16", "2026-03-16"]);
  });
});
