import { aiFilterToPatch, dependenciesNeeded, looksLikeQuestion, filtersToApi, filtersToSearch, groupJobs, humaniseKind, installCommands, isActiveJob, parseFilters, priorityOf, relativeTime, updateSource, whyMatched, fixLabel, type Job } from "./lib";

describe("priorityOf", () => {
  it("mirrors the server thresholds and lets KEV override", () => {
    expect([priorityOf(80, false), priorityOf(60, false), priorityOf(30, false), priorityOf(5, false)]).toEqual(["fix-now", "next", "planned", "low"]);
    expect(priorityOf(10, true)).toBe("fix-now");
  });
});

describe("formatting", () => {
  const now = Date.parse("2026-10-25T12:00:00Z");
  it("treats zone-less API timestamps as UTC", () => {
    expect(relativeTime("2026-10-25T09:00:00", now)).toBe("3 hours ago");
    expect(relativeTime("2026-10-24T12:00:00", now)).toBe("yesterday");
    expect(relativeTime("2026-10-25T11:59:50", now)).toBe("just now");
  });
  it("explains why a finding matched", () => {
    expect(whyMatched({ installed_version: "3.0.11-1~deb12u1", fixed_version: "3.0.11-1~deb12u2", advisory_ids: ["DSA-5532"], vuln_id: "CVE-1" }))
      .toBe("Installed 3.0.11-1~deb12u1 < fixed 3.0.11-1~deb12u2 per DSA-5532");
    expect(whyMatched({ installed_version: "1", fixed_version: null, advisory_ids: [], vuln_id: "CVE-1" })).toMatch(/No fixed version/);
  });
});

describe("findings filters <-> URL", () => {
  it("never says no fix yet for a setting, an end of support or an exposure", () => {
    expect(fixLabel({ fixed_version: null, ecosystem: "WinConfig" })).toBe("change the setting");
    expect(fixLabel({ fixed_version: null, ecosystem: "Lifecycle" })).toBe("move to a supported version");
    expect(fixLabel({ fixed_version: null, ecosystem: "External" })).toBe("close or restrict it");
    expect(fixLabel({ fixed_version: null, ecosystem: "WinDriver" })).toBe("update or remove the driver");
    expect(fixLabel({ fixed_version: null, ecosystem: "Debian:12" })).toBe("no fix yet");
    expect(fixLabel({ fixed_version: "1.2", ecosystem: "Debian:12" })).toBe("1.2");
  });
  it("defaults to every open finding with a clean URL", () => {
    const f = parseFilters({});
    expect(f).toMatchObject({ status: "open", fixable: false, priority: [], q: "" });
    expect(filtersToSearch(f)).toEqual({ q: undefined, priority: undefined, fixable: undefined, status: undefined, asset: undefined, f: undefined });
  });
  it("round-trips non-default state", () => {
    const raw = { q: "openssl", priority: "fix-now,next", fixable: "1", status: "resolved", asset: "a1", eco: "Debian:13", package: "openssl", vuln: "CVE-2026-1234", f: "x9", kev: "1", overdue: "1", ce: "1", owner: "Payments", running: "listening", sort: "host", group: "vuln" };
    const f = parseFilters(raw);
    expect(f).toEqual({ q: "openssl", priority: ["fix-now", "next"], fixable: true, kev: true, status: "resolved", asset: "a1", ecosystem: "Debian:13", pkg: "openssl", vuln: "CVE-2026-1234", open: "x9", overdue: true, ceLate: true, ceSoon: false, owner: "Payments", noOwner: false, running: "listening", sort: "host", group: "vuln" });
    expect(new URLSearchParams(filtersToApi(f)).get("owner")).toBe("Payments");
    expect(new URLSearchParams(filtersToApi(f)).get("ecosystem")).toBe("Debian:13");
    expect(new URLSearchParams(filtersToApi(f)).get("package")).toBe("openssl");
    expect(new URLSearchParams(filtersToApi(f)).get("vuln_id")).toBe("CVE-2026-1234");
    expect(new URLSearchParams(filtersToApi(f)).get("overdue")).toBe("true");
    expect(new URLSearchParams(filtersToApi(f)).get("ce_late")).toBe("true");  // past Cyber Essentials' 14 days, as the pack counts them
    expect(new URLSearchParams(filtersToApi(parseFilters({}))).has("ce_late")).toBe(false);
    // the week before that deadline: its own value of the same key, since a finding is never both
    const soon = parseFilters({ ce: "soon" });
    expect([soon.ceLate, soon.ceSoon]).toEqual([false, true]);
    expect(new URLSearchParams(filtersToApi(soon)).get("ce_soon")).toBe("true");
    expect(new URLSearchParams(filtersToApi(soon)).has("ce_late")).toBe(false);
    expect(filtersToSearch(soon).ce).toBe("soon");
    expect(new URLSearchParams(filtersToApi(f)).get("sort")).toBe("host");
    expect(new URLSearchParams(filtersToApi(f, false)).has("limit")).toBe(false);  // count and groups take the filters only
    expect(filtersToSearch(f)).toEqual(raw);
  });
  it("ignores junk and builds the API query", () => {
    expect(parseFilters({ priority: "bogus,low", status: "nope" })).toMatchObject({ priority: ["low"], status: "open" });
    const qs = new URLSearchParams(filtersToApi(parseFilters({ q: "ssl", priority: "next", asset: "a1", fixable: "1" })));
    expect(Object.fromEntries(qs)).toMatchObject({ status: "open", q: "ssl", priority: "next", asset_id: "a1", fixable: "true" });
    expect(new URLSearchParams(filtersToApi(parseFilters({ fixable: "0" }))).has("fixable")).toBe(false);  // an old link: every finding
    expect(new URLSearchParams(filtersToApi(parseFilters({}))).has("fixable")).toBe(false);
  });
  it("asks for findings with no owner as an empty owner, and never sends both", () => {
    const none = parseFilters({ noowner: "1", owner: "Payments" });
    expect(new URLSearchParams(filtersToApi(none)).get("owner")).toBe("");  // the API reads owner= as "no owner"
    expect(filtersToSearch(none)).toMatchObject({ owner: undefined, noowner: "1" });
    expect(new URLSearchParams(filtersToApi(parseFilters({}))).has("owner")).toBe(false);
  });
});

describe("install commands", () => {
  it("renders every command with origin and token, the token never in a program's arguments", () => {
    const c = installCommands("https://nim.example", "nme_abc");
    expect(c.curl).toBe("export NIMSTEAD_TOKEN=nme_abc; curl -fsSL --proto '=https' https://nim.example/install.sh | sudo --preserve-env=NIMSTEAD_TOKEN sh; unset NIMSTEAD_TOKEN");
    expect(c.windows).toBe('$env:NIMSTEAD_TOKEN = "nme_abc"; irm https://nim.example/install.ps1 | iex');
    expect(c.python).toBe("export NIMSTEAD_TOKEN=nme_abc; python3 nimstead_agent.py enroll --server https://nim.example && python3 nimstead_agent.py report; unset NIMSTEAD_TOKEN");
    for (const cmd of Object.values(c)) expect(cmd).not.toContain("--token"); // ps and sudo logs show every argument
  });
});

describe("remediation helpers", () => {
  const job = (status: string) => ({ id: status, status }) as unknown as Job;
  it("groups jobs by state and drops nothing", () => {
    const jobs = ["planned", "approved", "dispatched", "verifying", "succeeded", "failed", "rolled_back", "rollback_failed", "not_fixed", "aborted"].map(job);
    const g = Object.fromEntries(groupJobs(jobs).map((x) => [x.key, x.jobs.map((j) => j.status)]));
    expect(g.approval).toEqual(["planned"]);
    expect(g.progress).toEqual(["approved", "dispatched", "verifying"]);
    expect(g.done).toEqual(["succeeded"]);
    expect(g.attention).toEqual(["failed", "rolled_back", "rollback_failed", "not_fixed", "aborted"]);
    expect(isActiveJob(job("verifying"))).toBe(true);
    expect(isActiveJob(job("planned"))).toBe(false);
  });
  it("humanises ledger kinds", () => {
    expect(humaniseKind("remediation_not_fixed")).toBe("Remediation not fixed");
    expect(humaniseKind("inventory_received")).toBe("Inventory received");
    expect(humaniseKind("policy_changed")).toBe("Policy changed");
  });
});

describe("AI search helpers", () => {
  it("detects questions", () => {
    expect(looksLikeQuestion("openssl")).toBe(false);
    expect(looksLikeQuestion("CVE-2024-1")).toBe(false);
    expect(looksLikeQuestion("what is exploited?")).toBe(true);
    expect(looksLikeQuestion("show me exploited openssl bugs")).toBe(true);
  });
  it("maps an AI filter to URL filters, dropping junk", () => {
    expect(aiFilterToPatch({ q: "ssl", priority: ["fix-now", "bogus"], status: "resolved", fixable: null, kev: true }))
      .toEqual({ q: "ssl", priority: ["fix-now"], kev: true, fixable: false, status: "resolved" });
  });
});

it("reads the dependencies a refused dry run needs", () => {
  expect(dependenciesNeeded("No changes made: change limited to planned packages failed: would also change: musl, libcrypto3")).toEqual(["musl", "libcrypto3"]);
  expect(dependenciesNeeded("No changes made: drifted: openssl")).toEqual([]);
  expect(dependenciesNeeded(null)).toEqual([]);
});

describe("updateSource (plan T12)", () => {
  it("says where updates come from, any deferral, and the last install", () => {
    expect(updateSource({ wsus: "http://wsus.corp:8530", wufb_quality_deferral_days: 7 })).toBe("Updates from WSUS (http://wsus.corp:8530), deferred 7 days by policy");
    expect(updateSource({ wsus: null })).toBe("Updates from Windows Update");
    expect(updateSource({})).toBe("");
    expect(updateSource(undefined)).toBe("");
    // Windows' zero date, from a real VM that had never installed an update
    expect(updateSource({ wsus: null, last_update_success: "1601-01-01T00:00:00.0000000" })).toBe("Updates from Windows Update · nothing installed through it yet");
  });
});

describe("saved views", () => {
  it("round-trip through this browser's storage and survive junk", async () => {
    const { savedViews, saveViews } = await import("./lib");
    localStorage.setItem("nimstead:findings-views", "not json");
    expect(savedViews()).toEqual([]);
    saveViews([{ name: "KEV", search: { kev: "1" } }]);
    expect(savedViews()).toEqual([{ name: "KEV", search: { kev: "1" } }]);
  });
});
