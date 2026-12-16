import { describe, expect, it } from "vitest";
import { severityForScore } from "./severity";

describe("severity from a CVSS base score", () => {
  it("follows FIRST's bands", () => {
    expect(severityForScore(10)).toBe("critical");
    expect(severityForScore(9.0)).toBe("critical");
    expect(severityForScore(8.9)).toBe("high");
    expect(severityForScore(7.0)).toBe("high");
    expect(severityForScore(6.9)).toBe("medium");
    expect(severityForScore(4.0)).toBe("medium");
    expect(severityForScore(3.9)).toBe("low");
    expect(severityForScore(0.1)).toBe("low");
  });
  it("leaves no score, or a score of zero, unscored", () => {
    expect(severityForScore(null)).toBeNull();
    expect(severityForScore(0)).toBeNull();
  });
});
