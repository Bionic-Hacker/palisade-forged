import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { authenticated, fakeApi, SHELL } from "../test/fakeApi";
import { csvCell, toCsv } from "./table";

describe("CSV export", () => {
  it("never lets a cell run as a spreadsheet formula", () => {
    for (const evil of [
      '=HYPERLINK("http://x")',
      "+1+1",
      "-2+3",
      "@SUM(A1)",
      "\t=1",
      "\r=1",
    ])
      expect(csvCell(evil).replace(/^"/, "").startsWith("'")).toBe(true);
    expect(csvCell("web01")).toBe("web01");
    expect(csvCell("10.0.0.1")).toBe("10.0.0.1");
    expect(csvCell(-5)).toBe("'-5");
  });

  it("quotes commas, quotes and line breaks, and leaves empty cells empty", () => {
    expect(csvCell('say "hi", then')).toBe('"say ""hi"", then"');
    expect(csvCell("two\nlines")).toBe('"two\nlines"');
    expect(csvCell(null)).toBe("");
    expect(toCsv(["Host", "Groups"], [["web01", "a; b"]])).toBe(
      "Host,Groups\r\nweb01,a; b\r\n",
    );
  });
});

function at(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

const counts = {
  total: 120,
  active: 120,
  disconnected: 0,
  never_connected: 0,
  other: 0,
  removed: 0,
};
const host = (n: number) => ({
  id: `a-${n}`,
  hostname: `host${String(n).padStart(3, "0")}.corp.example`,
  ip_address: `10.0.0.${n}`,
  os_name: "Ubuntu",
  os_version: "24.04",
  os_platform: "ubuntu",
  agent_status: "active",
  agent_version: "v4.14.11",
  last_seen_at: "2026-11-30T10:00:00Z",
  groups: ["default"],
  provenance: "LIVE",
  integration_name: "Wazuh lab",
  source_ref: String(n),
  registered_at: "2026-11-01T10:00:00Z",
  first_synced_at: "2026-11-01T10:00:00Z",
  last_synced_at: "2026-11-30T10:00:00Z",
  observed_at: "2026-11-30T10:00:00Z",
  integration_id: "in-1",
  connector: "wazuh",
  removed_at: null,
  exposure: "internal",
  exposure_set_at: null,
  exposure_set_by: null,
});
const pageOf = (from: number, n: number) => ({
  status: 200,
  body: {
    items: Array.from({ length: n }, (_, i) => host(from + i)),
    total: 120,
    counts,
  },
});

describe("list tables: paging, columns and export", () => {
  it("pages through the hosts, and starts again at page one with a new page size", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": {
        status: 200,
        body: authenticated("SECURITY_ENGINEER"),
      },
      ...SHELL,
      "GET /api/v1/assets?limit=50": pageOf(1, 50),
      "GET /api/v1/assets?limit=50&offset=50": pageOf(51, 50),
      "GET /api/v1/assets?limit=50&offset=100": pageOf(101, 20),
      "GET /api/v1/assets?limit=25": pageOf(1, 25),
    });
    const user = userEvent.setup();
    at("/assets");
    const pages = await screen.findByRole("navigation", {
      name: "Hosts pages",
    });
    expect(within(pages).getByText("1–50 of 120")).toBeInTheDocument();
    expect(
      within(pages).getByRole("button", { name: "Previous page" }),
    ).toBeDisabled();

    await user.click(within(pages).getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("host051.corp.example")).toBeInTheDocument();
    expect(within(pages).getByText("51–100 of 120")).toBeInTheDocument();

    await user.click(within(pages).getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("host120.corp.example")).toBeInTheDocument();
    expect(within(pages).getByText("101–120 of 120")).toBeInTheDocument();
    expect(
      within(pages).getByRole("button", { name: "Next page" }),
    ).toBeDisabled();

    await user.selectOptions(
      within(pages).getByLabelText("Rows per page"),
      "25",
    );
    expect(await within(pages).findByText("1–25 of 120")).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain("/api/v1/assets?limit=25");
  });

  it("hides a column on request, and exports only the columns on screen", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": {
        status: 200,
        body: authenticated("SECURITY_ENGINEER"),
      },
      ...SHELL,
      "GET /api/v1/assets?limit=50": {
        status: 200,
        body: {
          items: [{ ...host(1), hostname: "=cmd|' /C calc'!A0" }],
          total: 1,
          counts,
        },
      },
    });
    const files: Blob[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation((b) => {
      files.push(b as Blob);
      return "blob:test";
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});
    const user = userEvent.setup();
    at("/assets");
    const table = await screen.findByRole("table");
    expect(
      within(table).getByRole("columnheader", { name: "Groups" }),
    ).toBeInTheDocument();

    await user.click(screen.getByText("Columns"));
    await user.click(
      screen.getByRole("checkbox", { name: "Show the Groups column" }),
    );
    expect(
      within(table).queryByRole("columnheader", { name: "Groups" }),
    ).toBeNull();

    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    expect(click).toHaveBeenCalled();
    const file = files.at(0);
    if (!file) throw new Error("nothing was exported");
    const csv = await file.text();
    const [header, row] = csv.split("\r\n");
    expect(header).not.toContain("Groups");
    expect(header?.startsWith("Host,Address,Operating system")).toBe(true);
    // A host name a tool reported is data, never a formula.
    expect(row?.startsWith("'=cmd")).toBe(true);
  });
});
