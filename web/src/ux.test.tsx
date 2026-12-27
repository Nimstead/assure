// UX rounds 1 and 2 (tasks/plan-0.5-ux.md, plan-0.6-ux.md): behaviour that keeps the reviews' fixes fixed.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState, type ReactNode } from "react";
import { afterEach, vi } from "vitest";
import { SsoSection } from "./integrations";
import { ApiError, autoUpdates, fixLabel, meQ, NO_OWNER, whyMatched, type Action, type Asset, type Finding, type Job, type Settings } from "./lib";
import { ActionCard, Home } from "./home";
import { PlanFixButton } from "./planfix";
import { foldRuns } from "./evidence";
import { ApproveDialog, byPackage, jobsEvery, PackageList, RemediationPage, RolloutCard, ringFailures, sections } from "./remediation";
import { AgentUpdateSummary, AssetRow, AssetsPage, Baselines, before, baselineSummary, filterAssets, NotAssessed, UnmanagedDevices } from "./assets";
import { AttackPathsPage, AttackPathsSummary, CRITICALITY, layoutFlow, linkName, pointText, splitAction, viaLabel, type ChokePoint } from "./paths";
import { cmdGroup, HelpPanel, Palette, Shell } from "./shell";
import { Done, errorLead } from "./ui";
import { Onboarding, TROUBLESHOOT_AFTER_MS } from "./onboarding";
import { ApiTokensSection, MfaEnrol, QrCode, UsersSection } from "./people";
import { JobCard, KbFleet, machineContext, plainRefusal, stepState } from "./remediation";
import { AcceptRisk, Due, FindingDetail, FindingsPage } from "./findings";
import { EvidencePage } from "./evidence";
import { LinkCounts, SettingsPage } from "./settings";
import { linkState } from "./lib";

const navigate = vi.fn();
// Link keeps its search and hash in the href, so tests can check where a link really goes.
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to, search, hash, className }: { children: ReactNode; to: string; search?: Record<string, string | undefined>; hash?: string; className?: string }) => {
    const qs = new URLSearchParams(Object.entries(search ?? {}).filter((e): e is [string, string] => e[1] !== undefined)).toString();
    return <a href={`${to}${qs ? `?${qs}` : ""}${hash ? `#${hash}` : ""}`} className={className}>{children}</a>;
  },
  useNavigate: () => navigate,
  Navigate: () => null,
  Outlet: () => null,
  useRouter: () => ({ latestLocation: { pathname: "/" } }),
  useSearch: () => ({}),
  useRouterState: ({ select }: { select: (r: { location: { pathname: string } }) => unknown }) => select({ location: { pathname: "/" } }),
}));

/** fetch mock answering by "METHOD /path" (query string ignored); records every call. */
function serve(routes: Record<string, unknown>) {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? "GET", path = String(url).split("?")[0]!;
    calls.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const hit = routes[`${method} ${path}`];
    return hit === undefined ? new Response("{}", { status: 404 }) : new Response(JSON.stringify(hit), { status: 200 });
  }));
  return calls;
}
const ME = { email: "admin@example.com", org: "Acme", admin: true, origin: "password" as const, mfa: true, recovery_codes_left: 10 };
function wrap(ui: ReactNode, me = ME) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, me);
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

const SETTINGS: Settings = {
  remediation_mode: "approve", canary_soak_hours: 24, sla_days: { "fix-now": 14, next: 30, planned: 90, low: 180 },
  agent_updates_paused: false, signed_agent_release: true, production_remediation_allowed: false,
  platform: { version: "0.4.0", latest: "0.4.0", latest_url: null, update_available: false, checked: null, last_update: null, channel: "stable", running_channel: "stable", latest_channel: null },
} as unknown as Settings;
const HOSTS = [{ id: "h1", kind: "host", ring: 0 }, { id: "h2", kind: "host", ring: 1 }, { id: "h3", kind: "host", ring: 1 }];

it("trust ladder: choosing only selects; Auto needs a confirmation naming the machines", async () => {
  const calls = serve({ "GET /api/settings": SETTINGS, "GET /api/assets": HOSTS, "GET /api/enroll-tokens": [], "GET /api/users": [], "GET /api/tokens": [],
    "GET /api/settings/notifications": { recent: [], emails: [], emails_confirmed: [] }, "GET /api/settings/sso": { domains: [], domain_checks: [] },
    "PATCH /api/settings": { ...SETTINGS, remediation_mode: "auto" } });
  wrap(<SettingsPage />);
  const ladder = await screen.findByRole("radiogroup", { name: "Trust ladder" });
  // Selecting (by click here; e2e covers arrow keys in a real browser) only changes the selection.
  await userEvent.click(within(ladder).getByRole("radio", { name: /Auto/ }));
  expect(within(ladder).getByRole("radio", { name: /Auto/ })).toBeChecked();
  expect(calls.filter((c) => c.method === "PATCH")).toHaveLength(0);  // selecting saves nothing

  const save = within(ladder.parentElement!).getByRole("button", { name: "Save trust level" });
  await userEvent.click(save);
  const dialog = await screen.findByRole("alertdialog", { name: "Let Nimstead fix machines without asking?" });
  expect(dialog).toHaveTextContent("your 3 machines");
  expect(dialog).toHaveTextContent("1 canary machine first");
  expect(calls.filter((c) => c.method === "PATCH")).toHaveLength(0);
  await userEvent.click(within(dialog).getByRole("button", { name: "Switch to Auto" }));
  await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ remediation_mode: "auto" }));
});

it("trust ladder: Suggest saves without a dialog", async () => {
  const calls = serve({ "GET /api/settings": SETTINGS, "GET /api/assets": HOSTS, "GET /api/enroll-tokens": [], "GET /api/users": [], "GET /api/tokens": [],
    "GET /api/settings/notifications": { recent: [], emails: [], emails_confirmed: [] }, "GET /api/settings/sso": { domains: [], domain_checks: [] },
    "PATCH /api/settings": { ...SETTINGS, remediation_mode: "suggest" } });
  wrap(<SettingsPage />);
  const ladder = await screen.findByRole("radiogroup", { name: "Trust ladder" });
  await userEvent.click(within(ladder).getByRole("radio", { name: /Suggest/ }));
  await userEvent.click(within(ladder.parentElement!).getByRole("button", { name: "Save trust level" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ remediation_mode: "suggest" }));
  expect(await within(ladder.parentElement!).findByText("Saved")).toBeInTheDocument();
});

it("revoking an API token asks first, then revokes", async () => {
  const calls = serve({ "GET /api/tokens": [{ id: "t1", name: "ci export", created_by: "a@b.c", created: "2026-10-01T00:00:00", expires: "2027-01-01T00:00:00", last_used: null }], "DELETE /api/tokens/t1": {} });
  wrap(<ApiTokensSection />);
  await userEvent.click(await screen.findByRole("button", { name: /^Revoke\s*ci export$/ }));
  const dialog = screen.getByRole("alertdialog", { name: /Revoke “ci export”/ });
  expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  await userEvent.click(within(dialog).getByRole("button", { name: "Revoke token" }));
  await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/api/tokens/t1")).toBe(true));
});

it("people: no role or remove buttons on your own row; role changes are confirmed", async () => {
  const calls = serve({ "GET /api/users": [
    { id: "u1", email: "admin@example.com", admin: true, origin: "password", mfa: true, created: "" },
    { id: "u2", email: "member@example.com", admin: false, origin: "password", mfa: false, created: "" },
  ], "PATCH /api/users/u2": {} });
  wrap(<UsersSection />);
  const mine = (await screen.findByText(/\(you\)/)).closest("li")!;
  expect(within(mine).queryByRole("button")).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: /^Make admin\s*member@example\.com$/ }));
  const dialog = screen.getByRole("alertdialog", { name: "Make member@example.com an admin?" });
  expect(calls.some((c) => c.method === "PATCH")).toBe(false);
  await userEvent.click(within(dialog).getByRole("button", { name: "Make admin" }));
  await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ admin: true }));
});

it("a verified SSO domain is visibly marked, not ink-on-ink", async () => {
  serve({ "GET /api/settings/sso": { issuer: "", client_id: "", client_secret_set: false, domains: ["example.com"], required: false, redirect_uri: "/cb",
    domain_checks: [{ domain: "example.com", verified: true, txt_name: "", txt_value: "" }] } });
  wrap(<SsoSection />);
  const verified = await screen.findByText("Verified");
  expect(verified).toHaveClass("text-ink");
  expect(verified).not.toHaveClass("text-accent-ink");  // #FFF on #F6F6F5 / #111 on #111: invisible
  expect(verified.querySelector("svg")).not.toBeNull();
});

const job = (status: Job["status"]) => ({ id: "j1", asset_id: "a1", hostname: "web-1", status, manager: "apt", action_key: "Debian:12|openssl", packages: [], finding_ids: [],
  summary: "Upgrade openssl", created_by: "a@b.c", approved_by: null, created: "2026-10-28T00:00:00", updated: "2026-10-28T00:00:00", steps: null, error: null }) as Job;

it("only fixes no machine has picked up can be cancelled", () => {
  serve({});
  const cancellable = ["planned", "approved"] as const;
  for (const status of ["planned", "approved", "dispatched", "verifying", "succeeded", "failed"] as const) {
    const r = wrap(<ul><JobCard job={job(status)} onCancel={() => {}} onApprove={() => {}} /></ul>);
    expect(!!screen.queryByRole("button", { name: /^Cancel/ })).toBe((cancellable as readonly string[]).includes(status));
    r.unmount();
  }
});

it("a job card links its summary to that machine's findings, its host to the machine, and has an address", () => {
  serve({});
  const { container } = wrap(<ul><JobCard job={job("planned")} /></ul>);
  const summary = new URL(screen.getByRole("link", { name: "Upgrade openssl" }).getAttribute("href")!, "http://x");
  expect(summary.pathname).toBe("/findings");
  expect(summary.searchParams.get("asset")).toBe("a1");
  expect(summary.searchParams.get("package")).toBe("openssl");  // that package only, not every name with it inside
  const host = new URL(screen.getByRole("link", { name: "web-1" }).getAttribute("href")!, "http://x");
  expect(host.pathname).toBe("/assets");  // a name opens that thing's detail (DESIGN.md)
  expect(host.searchParams.get("machine")).toBe("a1");
  expect(container.querySelector("li#job-j1")).not.toBeNull();
});

it("onboarding asks test or production with no default, then posts that choice", async () => {
  const calls = serve({ "GET /api/assets": [], "POST /api/enroll-tokens": { token: "nme_t" } });
  wrap(<Onboarding />);
  const create = screen.getByRole("button", { name: "Create install command" });
  expect(create).toBeDisabled();
  expect(screen.getByRole("radio", { name: /Test machines/ })).not.toBeChecked();
  expect(screen.getByRole("radio", { name: /Production machines/ })).not.toBeChecked();
  await userEvent.click(screen.getByRole("radio", { name: /Production machines/ }));
  await userEvent.click(create);
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ sandbox: false }));
  expect(await screen.findByText(/Waiting for the first report/)).toBeInTheDocument();
});

it("onboarding shows troubleshooting when no report arrives", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  serve({ "GET /api/assets": [] as Asset[], "POST /api/enroll-tokens": { token: "nme_t" } });
  wrap(<Onboarding />);
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  await user.click(screen.getByRole("radio", { name: /Test machines/ }));
  await user.click(screen.getByRole("button", { name: "Create install command" }));
  await screen.findByText(/Waiting for the first report/);
  expect(screen.queryByText("Nothing yet? Check these:")).not.toBeInTheDocument();
  await act(async () => { vi.advanceTimersByTime(TROUBLESHOOT_AFTER_MS + 100); });
  expect(screen.getByText("Nothing yet? Check these:")).toBeInTheDocument();
  expect(screen.getAllByText("doctor").length).toBeGreaterThan(0);
  expect(screen.getByText("/var/lib/nimstead/agent.log")).toBeInTheDocument();
  expect(screen.getByText("C:\\ProgramData\\Nimstead\\agent.log")).toBeInTheDocument();
});

it("onboarding names the machine that just connected, not the last in the list, and not a device", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const zeta = { id: "h9", kind: "host", hostname: "zeta" }, lamp = { id: "d1", kind: "device", hostname: "192.0.2.7" }, alpha = { id: "h1", kind: "host", hostname: "alpha" };
  const routes: Record<string, unknown> = { "GET /api/assets": [zeta], "POST /api/enroll-tokens": { token: "nme_t" } };
  serve(routes);
  wrap(<Onboarding />);
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  await user.click(await screen.findByRole("radio", { name: /Test machines/ }));
  await user.click(screen.getByRole("button", { name: "Create install command" }));
  await screen.findByText(/Waiting for the first report/);
  routes["GET /api/assets"] = [lamp, zeta];  // a network check found a device meanwhile: not the machine being added
  await act(async () => { await vi.advanceTimersByTimeAsync(3100); });
  expect(screen.queryByText(/is connected/)).toBeNull();
  routes["GET /api/assets"] = [alpha, lamp, zeta];  // sorted by name, as the server answers
  await act(async () => { await vi.advanceTimersByTimeAsync(3100); });
  expect(await screen.findByRole("heading", { name: "alpha is connected" })).toBeInTheDocument();
});

it("a failed sign-out says so and stays on the page; one that works goes to sign in", async () => {
  const routes: Record<string, unknown> = { "GET /api/assets": [] };
  serve(routes);
  navigate.mockClear();
  wrap(<Shell />);
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByText(/Couldn't sign you out/)).toHaveAttribute("role", "alert");
  expect(navigate).not.toHaveBeenCalled();
  expect(screen.getByText(ME.email)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByText(/Couldn't sign you out/)).toBeNull();
  routes["POST /api/auth/logout"] = {};
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith({ to: "/signin" }));
});

it("Settings says where a machine's own maintenance window really is", async () => {
  serve(SETTINGS_API);
  wrap(<SettingsPage />);
  const section = (await screen.findByRole("heading", { name: "Maintenance window" })).closest("section")!;
  expect(section).toHaveTextContent("A machine can have its own window, which overrides this one. It is set through the API: no page here changes it.");
  expect(section).not.toHaveTextContent("Assets page");
});

it("Findings: a refused plan's error goes when another finding opens", async () => {
  serve({ "POST /api/remediation/jobs/batch": { jobs: [], errors: [{ asset_id: "a1", error: "Not on this machine" }] } });
  const f = { id: "f1", asset_id: "a1", asset_kind: "host", hostname: "web-1", ecosystem: "Debian:12", package: "openssl", installed_version: "1", fixed_version: "2",
    vuln_id: "CVE-1", advisory_ids: [], summary: "", cvss: null, epss: null, kev: false, score: 50, priority: "next", reasons: [], status: "open",
    first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-08T00:00:00", resolved_at: null, due: null, setting_fix: false, rule_evidence: null } as unknown as Finding;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, ME);
  const r = render(<QueryClientProvider client={qc}><FindingDetail f={f} /></QueryClientProvider>);
  await userEvent.click(screen.getByRole("button", { name: /Plan fix/ }));
  expect(await screen.findByText("Not on this machine")).toBeInTheDocument();
  r.rerender(<QueryClientProvider client={qc}><FindingDetail f={{ ...f, id: "f2", hostname: "db-1", asset_id: "a2" }} /></QueryClientProvider>);
  expect(screen.queryByText("Not on this machine")).toBeNull();
});

it("TOTP setup draws a QR code of the otpauth URI, dark on white in any theme", () => {
  render(<QrCode text="otpauth://totp/Nimstead:a%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Nimstead" />);
  const img = screen.getByRole("img", { name: "QR code for your authenticator app" });
  const path = img.querySelector("path")!;
  expect(path).toHaveAttribute("fill", "#111");
  expect(img.getAttribute("viewBox")).toMatch(/^0 0 \d+ \d+$/);
  expect(path.getAttribute("d")).toMatchSnapshot();
});

// ---- round 2 ---------------------------------------------------------------------------------------------------------
const HOST = { id: "a1", hostname: "web-1", kind: "host", os_name: "Debian 13", criticality: "high", internet_facing: true, sandbox: false, ring: 0,
  health_units: ["nginx"], open_by_priority: {}, last_seen: "2026-01-01T00:00:00", agent_version: "0.3.0", agent_update: "current" } as unknown as Asset;
const SETTINGS_API = {
  "GET /api/settings": SETTINGS, "GET /api/assets": HOSTS, "GET /api/enroll-tokens": [], "GET /api/users": [], "GET /api/tokens": [],
  "GET /api/settings/notifications": { recent: [], emails: [], emails_confirmed: [] }, "GET /api/settings/sso": { domains: [], domain_checks: [] },
};

it("non-admins read an asset's settings instead of getting controls the API refuses", () => {
  serve({});
  wrap(<ul><AssetRow a={HOST} onPatch={() => {}} onDelete={() => {}} /></ul>, { ...ME, admin: false });
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  expect(screen.queryByRole("switch")).not.toBeInTheDocument();
  expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  expect(screen.getByText(/Ring:/)).toHaveTextContent("Ring: Canary");
  expect(screen.getByText(/Health units:/)).toHaveTextContent("nginx");
});

it("Settings and onboarding name the setting that turns production remediation on", async () => {
  serve(SETTINGS_API);
  const r = wrap(<SettingsPage />);
  expect(await screen.findByText(/NIMSTEAD_ALLOW_PRODUCTION_REMEDIATION=1/)).toBeInTheDocument();
  r.unmount();
  serve({ "GET /api/assets": [] });
  wrap(<Onboarding />);
  expect(screen.getByRole("radio", { name: /Production machines/ })).toHaveTextContent("NIMSTEAD_ALLOW_PRODUCTION_REMEDIATION=1");
});

const ACTION: Action = { ecosystem: "Debian:12", package: "openssl", fixed_version: "3.0.19", hosts: ["web-1", "web-2"], asset_ids: ["a1", "a2"],
  busy_asset_ids: [], vulns: ["CVE-1"], kev: false, max_score: 80, job: null, last_attempt: null,
  summary: null, fix: "apt", plannable: true, person_only: false, forward_only: false };

it("Home: a setting fix reads as a setting, says a person approves it, and plans like any other", async () => {
  const calls = serve({ "POST /api/remediation/jobs/batch": { jobs: [{ id: "j2" }], errors: [] } });
  wrap(<ol><ActionCard a={{ ...ACTION, ecosystem: "WinConfig", package: "wdigest", fixed_version: null, vulns: ["CFG:wdigest"], summary: "WDigest keeps passwords in memory.", fix: "winconfig", person_only: true }} /></ol>);
  expect(screen.getByText(/Change setting/)).toHaveTextContent("Change setting wdigest");
  expect(screen.getByText("WDigest keeps passwords in memory.")).toBeInTheDocument();
  expect(screen.getByText(/Fixes 1 finding on 2 machines/)).toBeInTheDocument();
  expect(screen.getByText(/A person approves this one/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: /Plan fix/ }));
  await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(1));  // both hosts in one request
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ asset_ids: ["a1", "a2"], ecosystem: "WinConfig", package: "wdigest" });
  // it stays on the page and says what it planned, with the way to approve it
  expect(await screen.findByText("Planned: awaiting approval.")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /Review and approve/ })).toHaveAttribute("href", "/remediation#job-j2");
});

it("Home: a winget fix says it can't be undone; a product with no fix path offers no plan", () => {
  serve({});
  const r = wrap(<ol><ActionCard a={{ ...ACTION, ecosystem: "WinApp", package: "7-zip:7-zip", fix: "winget", person_only: true, forward_only: true }} /></ol>);
  expect(screen.getByText(/A person approves this one.*can't be undone/)).toBeInTheDocument();
  r.unmount();
  wrap(<ol><ActionCard a={{ ...ACTION, ecosystem: "Microsoft", package: "SQL Server", fix: "winget", plannable: false, person_only: true }} /></ol>);
  expect(screen.queryByRole("button", { name: /Plan fix/ })).not.toBeInTheDocument();
  expect(screen.getByText(/update it with its own updater/)).toBeInTheDocument();
});

it("Home: with production remediation off, a fix says how many of its machines can be fixed from here", async () => {
  serve({ "GET /api/settings": { production_remediation_allowed: false },
    "GET /api/assets": [{ id: "a1", hostname: "web-1", sandbox: true }, { id: "a2", hostname: "web-2", sandbox: false }] });
  // the test machine already has a fix in flight: it still counts as one this server may change
  wrap(<ol><ActionCard a={{ ...ACTION, busy_asset_ids: ["a1"], job: { id: "j1", status: "planned" } }} /></ol>);
  expect(await screen.findByText(/1 of 2 fixable here/)).toBeInTheDocument();
});

it("Home: a fix in flight on one host still lets you plan the others", () => {
  serve({});
  wrap(<ol><ActionCard a={{ ...ACTION, busy_asset_ids: ["a1"], job: { id: "j1", status: "approved" } }} /></ol>);
  expect(screen.getByRole("link", { name: /View fix/ })).toHaveAttribute("href", "/remediation#job-j1");
  expect(screen.getByRole("button", { name: /Plan fix on 1 more machine/ })).toBeInTheDocument();
});

it("Home: after an aborted attempt that needs more packages, it points to the job instead of re-planning blind", () => {
  serve({});
  const aborted = { id: "j9", status: "aborted" as const, error: "No changes made: would also change: musl" };
  const r = wrap(<ol><ActionCard a={{ ...ACTION, last_attempt: aborted }} /></ol>);
  expect(screen.getByRole("link", { name: /^Plan again including / })).toHaveAttribute("href", "/remediation#job-j9");
  expect(screen.queryByRole("button", { name: /Plan fix/ })).not.toBeInTheDocument();
  r.unmount();
  wrap(<ol><ActionCard a={{ ...ACTION, last_attempt: { ...aborted, status: "rolled_back", error: "health check failed" } }} /></ol>);
  expect(screen.getByRole("button", { name: /Plan fix again/ })).toBeInTheDocument();  // nothing extra needed: trying again is fine
});

it("Windows updates: a count per KB opens to why each machine hasn't got it, and plans only who the rollout allows", async () => {
  const row = { kb: "5127648", product: "Windows 11", title: "October 2026 cumulative KB5127648", released: "2026-10-14", build: "10.0.26200.9711", hosts: 50, fixed: 48, plan_note: "Canary machines first." };
  const calls = serve({
    "GET /api/windows-updates": [row, { ...row, kb: "5120000", title: "September 2026 cumulative KB5120000", fixed: 50 }],
    "GET /api/windows-updates/5127648": { ...row, plan_asset_ids: ["c1"], missing: [
      { asset_id: "c1", hostname: "canary-1", build: "10.0.26200.6899", ring: 0, why: "No job yet", notes: ["A restart is pending, which can change its build"], job: null },
      { asset_id: "h2", hostname: "pc-2", build: "10.0.26200.6899", ring: 1, why: "Last attempt rolled back: health check failed", notes: [], job: { id: "j7", status: "rolled_back" } },
    ] },
    "POST /api/remediation/jobs/batch": { jobs: [{ id: "j8" }], errors: [] },
  });
  wrap(<KbFleet />);
  expect(await screen.findByText("48 of 50 machines")).toBeInTheDocument();
  expect(screen.getByText("50 of 50 machines")).toBeInTheDocument();
  expect(screen.getAllByText(/machines? without it/)).toHaveLength(1);  // a fully patched update has nothing to open
  expect(calls.some((c) => c.path.endsWith("/5127648"))).toBe(false);  // the hosts load when asked for
  await userEvent.click(screen.getByText(/Show 2 machines without it/));
  expect(await screen.findByText("No job yet")).toBeInTheDocument();
  expect(screen.getByText("(canary)", { exact: false })).toBeInTheDocument();
  expect(screen.getByText(/restart is pending/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /rolled back: health check failed/ })).toHaveAttribute("href", "/remediation#job-j7");
  expect(screen.getByText("Canary machines first.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: /Plan 1 machine now/ }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ asset_ids: ["c1"], ecosystem: "Windows", package: "Windows 11" }));
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
});

it("Windows updates: nothing shows on a fleet with no Windows", async () => {
  const calls = serve({ "GET /api/windows-updates": [] });
  const r = wrap(<KbFleet />);
  await waitFor(() => expect(calls).toHaveLength(1));
  expect(r.container).toBeEmptyDOMElement();
});

it("Done is announced through the shell's live region", async () => {
  const live = document.createElement("div");
  live.id = "live";
  document.body.append(live);
  render(<Done>Saved</Done>);
  await waitFor(() => expect(live).toHaveTextContent("Saved"));
  live.remove();
});

it("an out-of-range deadline is marked invalid and says why, on that field", async () => {
  serve(SETTINGS_API);
  wrap(<SettingsPage />);
  const next = await screen.findByRole("spinbutton", { name: "Next" });
  await userEvent.clear(next);
  await userEvent.type(next, "900");
  expect(next).toHaveAttribute("aria-invalid", "true");
  expect(next).toHaveAccessibleDescription("1 to 365 days");
});

it("saving one Settings section keeps what you typed in another", async () => {
  const calls = serve({ ...SETTINGS_API, "PATCH /api/settings": { ...SETTINGS, agent_updates_paused: true } });
  wrap(<SettingsPage />);
  const next = await screen.findByRole("spinbutton", { name: "Next" });
  await userEvent.clear(next);
  await userEvent.type(next, "21");
  await userEvent.click(screen.getByRole("switch"));
  await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ agent_updates_paused: true }));
  await screen.findByText("Saved");
  expect(screen.getByRole("spinbutton", { name: "Next" })).toHaveValue(21);
});

it("the palette keeps the highlighted command when late results arrive, and finds hosts", async () => {
  let release: ((v: Response) => void) | null = null;
  vi.stubGlobal("fetch", vi.fn(async (url: string) => String(url).startsWith("/api/assets")
    ? new Response(JSON.stringify([{ ...HOST, hostname: "go-web-1" }]), { status: 200 })
    : String(url).includes("by=package") ? new Response(JSON.stringify([{ key: "go", package: "go", ecosystem: "Go", packages: 1, vulns: 2, hosts: 3, findings: 6 },
        { key: "go", package: "go", ecosystem: "Debian:13", packages: 1, vulns: 1, hosts: 1, findings: 1 }]), { status: 200 })  // one package, two distributions
    : new Promise<Response>((r) => { release = r; })));
  wrap(<Palette open onOpenChange={() => {}} signOut={() => {}} nextTheme={() => {}} />);
  const box = screen.getByRole("combobox");
  await userEvent.type(box, "go");
  await screen.findByRole("option", { name: /Machine: go-web-1/ });
  await userEvent.keyboard("{ArrowDown}{ArrowDown}");
  const chosen = box.getAttribute("aria-activedescendant");
  expect(chosen).toBeTruthy();
  await waitFor(() => expect(release).not.toBeNull());  // the debounced findings search has been sent
  await act(async () => { release!(new Response(JSON.stringify([{ key: "CVE-1", vuln_id: "CVE-1", package: "go", packages: 1, hosts: 34, findings: 34 }]), { status: 200 })); });
  await screen.findByRole("option", { name: /CVE-1.*34 assets/ });  // the real total, from the grouped count
  expect(screen.getByRole("option", { name: /Package: go.*2 distributions · 4 assets/ })).toBeInTheDocument();  // one row, both distributions
  const ids = within(screen.getByRole("listbox")).getAllByRole("option").map((o) => o.id);
  expect(new Set(ids).size).toBe(ids.length);  // every option has its own id, so the arrow keys can reach each
  expect(box.getAttribute("aria-activedescendant")).toBe(chosen);  // a new row arriving above didn't move the highlight
});

it("the palette opens exactly the package or vulnerability it names", async () => {
  serve({ "GET /api/assets": [], "GET /api/findings/groups": [{ key: "CVE-2026-1234", vuln_id: "CVE-2026-1234", package: "go", ecosystem: "Go", packages: 1, vulns: 1, hosts: 1, findings: 1 }] });
  wrap(<Palette open onOpenChange={() => {}} signOut={() => {}} nextTheme={() => {}} />);
  await userEvent.type(screen.getByRole("combobox"), "go");
  await userEvent.click(await screen.findByRole("option", { name: /^CVE-2026-1234/ }));
  expect(navigate.mock.lastCall![0].search).toMatchObject({ vuln: "CVE-2026-1234", q: undefined });
  await userEvent.click(screen.getByRole("option", { name: /^Package: go/ }));
  expect(navigate.mock.lastCall![0].search).toMatchObject({ package: "go", q: undefined, group: "package" });
});

it("the palette offers a device as a device, never as a machine", async () => {
  serve({ "GET /api/assets": [{ ...HOST, hostname: "go-web-1" }, { ...HOST, id: "d1", kind: "device", hostname: "192.168.1.64", os_name: "Hikvision", facts: { mac: "bc:ba:c2:11:22:33", vendor: "Hikvision" } }], "GET /api/findings/groups": [] });
  wrap(<Palette open onOpenChange={() => {}} signOut={() => {}} nextTheme={() => {}} />);
  await userEvent.type(screen.getByRole("combobox"), "go");
  await screen.findByRole("option", { name: /Machine: go-web-1/ });
  await userEvent.clear(screen.getByRole("combobox"));
  await userEvent.type(screen.getByRole("combobox"), "192.168");
  await screen.findByRole("option", { name: /Search findings/ });
  expect(screen.queryByRole("option", { name: /Machine: 192\.168\.1\.64/ })).toBeNull();
  expect(screen.getByRole("option", { name: /Device: 192\.168\.1\.64/ })).toBeInTheDocument();
});

it("the palette never dead-ends: any text offers a findings search, and the list is a valid listbox", async () => {
  serve({ "GET /api/assets": [], "GET /api/findings/groups": [] });
  wrap(<Palette open onOpenChange={() => {}} signOut={() => {}} nextTheme={() => {}} />);
  await userEvent.type(screen.getByRole("combobox"), "zzzzzz");
  expect(await screen.findByRole("option", { name: 'Search findings for "zzzzzz"' })).toBeInTheDocument();
  expect(screen.getByRole("combobox")).toHaveAttribute("aria-expanded", "true");
  expect(within(screen.getByRole("listbox")).getAllByRole("option").length).toBeGreaterThan(0);
});

it("error states say what kind of problem it is", () => {
  expect(errorLead(new ApiError(0, "x"))).toMatch(/Can't reach the server/);
  expect(errorLead(new ApiError(403, "x"))).toMatch(/don't have access/);
  expect(errorLead(new ApiError(502, "x"))).toMatch(/server had a problem/);
});

it("a token without an expiry says so instead of crashing Settings", async () => {
  serve({ "GET /api/tokens": [{ id: "t1", name: "old", created_by: "a@b.c", created: "2026-01-01T00:00:00", expires: null, last_used: null }] });
  wrap(<ApiTokensSection />);
  expect(await screen.findByText(/never expires/)).toBeInTheDocument();
});

it("Assets: says which installed apps weren't checked, and a host with none checked says so", async () => {
  serve({ "GET /api/coverage": { assessed: 1, inventory_only: 3, not_assessed: [{ name: "Acme Widget", publisher: "Acme", hosts: 2 }] } });
  wrap(<NotAssessed />);
  expect(await screen.findByRole("heading", { name: "3 installed apps aren't checked for vulnerabilities" })).toBeInTheDocument();
  expect(screen.getByText("Acme Widget")).toBeInTheDocument();
  wrap(<ul><AssetRow a={{ ...HOST, apps: { assessed: 0, inventory_only: 2 } }} onPatch={() => {}} onDelete={() => {}} /></ul>);
  expect(screen.getByText("None of its 2 installed apps could be checked.")).toBeInTheDocument();
});

it("Assets: nothing shows when every installed app was checked", async () => {
  const calls = serve({ "GET /api/coverage": { assessed: 4, inventory_only: 0, not_assessed: [] } });
  wrap(<NotAssessed />);
  await waitFor(() => expect(calls.some((c) => c.path === "/api/coverage")).toBe(true));
  expect(screen.queryByRole("heading")).toBeNull();
});

const KEY_R = "SSH:SHA256:RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR";
const PATH_NET = { kind: "network", start: "from the network", grade: "reasonable", steps: ["Getting in", "Becoming root", "Taking credentials"],
                   break_at: { label: "Getting in", fixes: 1, refs: ["CVE-2026-0101"] }, reaches: { root: true, users: [] } };
const WAY_R = { via: KEY_R, how: "the key /root/.ssh/id_ed25519 on A is trusted for deploy on B",
                because: "app-1's sshd ssh.service listens on 10.0.0.2:22; A had a connection open to B", grade: "confirmed", gives: "deploy", account: "deploy" };
/** web-1 is a way in; its deploy key reaches app-1, whose root key reaches db-1; vpn-1 is a way in that reaches nothing. */
const FLEET = {
  hosts: { w: { hostname: "web-1", judged: true, entry: true, paths: [PATH_NET] }, a: { hostname: "app-1", judged: true, paths: [] },
           d: { hostname: "db-1", judged: true, paths: [] }, v: { hostname: "vpn-1", judged: true, entry: true, paths: [PATH_NET] },
           n: { hostname: "new-1", judged: false, paths: [] } },
  edges: [{ from: "w", to: "a", grade: "confirmed", kind: "ssh", ways: [WAY_R] }],
  chains: [{ start: "w", why_start: "a path from the network", reach: [] }],
  choke_points: [
    { kind: "retire-key", action: "Retire the SSH key SHA256:RRRRRRRRRRRR…: delete it (/root/.ssh/id_ed25519 on web-1)", cuts: 2, hosts: ["a", "d"],
      ways_removed: 1, lower_bound: true, ref: "SHA256:RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR", grade: "confirmed" },
    { kind: "way-in", action: "Close vpn-1's way in: CVE-2026-0101", cuts: 1, hosts: ["v"], ways_removed: 0, lower_bound: false, ref: "v", grade: "reasonable" }],
  flow: {
    machines: { w: { as: "root", grade: "reasonable" }, v: { as: "root", grade: "reasonable", cut_by: [1] },
                a: { as: ["deploy"], grade: "confirmed", route: ["w", "a"], via: KEY_R, account: "deploy", cut_by: [0] },
                d: { as: "root", grade: "reasonable", route: ["w", "a", "d"], via: "SSH:SHA256:OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO", account: "root", cut_by: [0] } },
    starts: { w: { reaches: 2, through: { [KEY_R]: 1, "SSH:SHA256:OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO": 1 } }, v: { reaches: 0, through: {} } } },
  truncated: true, partial: true,
};
const OWNED = [{ id: "a", owner: "Platform", criticality: "high" }, { id: "d", owner: "Data", criticality: "critical" }];

it("Attack paths: what to cut first leads, and each change says what it cuts off, how sure, and where to act", async () => {
  serve({ "GET /api/attack-paths": FLEET, "GET /api/assets": OWNED });
  wrap(<AttackPathsPage />);
  expect(await screen.findByRole("heading", { name: "Cut these first" })).toBeInTheDocument();
  const first = screen.getByRole("button", { name: /Retire the SSH key SHA256:RRRRRRRRRRRR…/ });
  expect(first).toHaveAttribute("aria-pressed", "true");  // the top change is chosen from the start
  expect(within(first).getByText("delete it (/root/.ssh/id_ed25519 on web-1)")).toBeInTheDocument();
  expect(screen.getByText(/at least 2/).closest("li")).toHaveTextContent("at least 2 machines cut off");
  expect(screen.getByRole("link", { name: "Findings on vpn-1" })).toHaveAttribute("href", expect.stringContaining("asset=v"));
  expect(screen.getByText(/not every link was followed, so some may be missing/)).toBeInTheDocument();
  expect(screen.getByText(/1 machine hasn't been judged yet/)).toBeInTheDocument();
  // the flow: each way in with its own reach, the links machines are reached through, the machines grouped by owner
  const ways = screen.getByRole("list", { name: "Ways in" });
  expect(within(ways).getByText(/From the network · reaches 2 machines/)).toBeInTheDocument();
  expect(within(ways).getByText(/reaches no other/)).toBeInTheDocument();
  expect(within(screen.getByRole("list", { name: "Through" })).getByText("Key for deploy")).toBeInTheDocument();
  expect(within(screen.getByRole("list", { name: "Machines reached, by owner" })).getByRole("button", { name: /Platform/ })).toHaveTextContent("1 cut off");
  // every machine reached, with its route, what's held there and the changes that cut it off
  const table = screen.getByRole("table");
  expect(within(table).getByText("web-1 → app-1 → db-1")).toBeInTheDocument();
  expect(within(table).getByText("deploy")).toBeInTheDocument();
  expect(within(table).getAllByText("change 1")).toHaveLength(2);
  // choosing another change re-weights the flow and names it
  await userEvent.click(screen.getByRole("button", { name: /Close vpn-1's way in/ }));
  expect(screen.getByRole("heading", { name: "What change 2 cuts off" })).toBeInTheDocument();
});

it("Attack paths: the flow counts each machine once, whatever the fleet's size, and folds past seven rows", () => {
  const machines: Record<string, object> = { s: { as: "root", grade: "reasonable" } };
  const owner: Record<string, string> = {};
  for (let i = 0; i < 1200; i++) {
    machines[`m${i}`] = { as: "root", grade: "reasonable", route: ["s", `m${i}`], via: `SSH:SHA256:key${i % 12}`, cut_by: i < 700 ? [0] : [] };
    owner[`m${i}`] = `team-${i % 10}`;
  }
  const d = { hosts: { s: { hostname: "edge", judged: true, paths: [] } }, chains: [], flow: { machines, starts: { s: { reaches: 1200, through: {} } } } };
  const L = layoutFlow(d as never, (id) => owner[id]!, 0);
  expect(L.reached).toHaveLength(1200);
  expect(L.vias).toHaveLength(8);  // seven links and "the rest"
  expect(L.groups).toHaveLength(8);
  expect(L.bands.reduce((n, b) => n + b.n, 0)).toBe(1200);  // conserved: no machine counted twice
  expect(L.groups.reduce((n, g) => n + g.cut, 0)).toBe(700);
  expect(Math.max(...L.groups.map((g) => g.y + g.slot))).toBeLessThan(600);  // the chart stays one screen tall
});

it("Attack paths: the evidence behind each link, each machine's own path, and machines left out as unlikely", async () => {
  const fleet = { ...FLEET, hosts: { ...FLEET.hosts, u: { hostname: "web-9", judged: true, paths: [{ ...PATH_NET, steps: ["Getting in", "Taking credentials"] }], unlikely: { epss: 0.004 } } } };
  serve({ "GET /api/attack-paths": fleet, "GET /api/assets": OWNED });
  wrap(<AttackPathsPage />);
  expect(await screen.findByText(/the key \/root\/.ssh\/id_ed25519 on web-1 is trusted for deploy on app-1, which gives deploy: .*A had a connection open to B \(confirmed\)/)).toBeInTheDocument();
  expect(screen.getAllByText(/, from the network · how sure: reasonable · reaches root/).length).toBeGreaterThan(0);
  expect(screen.getByText(/reaches root · unlikely: EPSS <1%, not known to be exploited/)).toBeInTheDocument();
  expect(screen.getByText("left out as unlikely")).toBeInTheDocument();
  expect(screen.getByText(/1 machine has a way in only through flaws with no sign of exploitation/)).toBeInTheDocument();
});

it("Attack paths: with no path anywhere the page says so, and Assets says nothing", async () => {
  const calls = serve({ "GET /api/attack-paths": { hosts: { a: { hostname: "ws-1", judged: true, paths: [] } }, chains: [], flow: { machines: {}, starts: {} } }, "GET /api/assets": [] });
  wrap(<AttackPathsPage />);
  expect(await screen.findByRole("heading", { name: "No attack paths" })).toBeInTheDocument();
  wrap(<AttackPathsSummary />);
  await waitFor(() => expect(calls.filter((c) => c.path === "/api/attack-paths").length).toBeGreaterThan(0));
  expect(screen.queryByRole("link", { name: /reach/ })).toBeNull();
});

it("Assets: one line says how far the ways in reach and the top change, linking to Attack paths", async () => {
  serve({ "GET /api/attack-paths": FLEET });
  wrap(<AttackPathsSummary />);
  expect(await screen.findByRole("link", { name: "2 ways in reach 2 machines" })).toHaveAttribute("href", "/attack-paths");
  expect(screen.getByText(/Retire the SSH key SHA256:RRRRRRRRRRRR… cuts 2 machines off/)).toBeInTheDocument();
});

it("Attack paths: a key or fingerprint reads short, an action splits at its colon, and Linux settings say to change the setting", () => {
  expect(viaLabel("SSH:SHA256:abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq")).toBe("the key SHA256:abcdefghijkl…");
  expect(viaLabel("SHA256:abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq")).toBe("the key SHA256:abcdefghijkl…");
  expect(viaLabel("CFG:remote-uac")).toBe("CFG:remote-uac");
  expect(linkName("SSH:SHA256:abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq", "ansible")).toEqual({ name: "Key for ansible", id: "SHA256:abcdefghijkl…" });
  expect(linkName("CFG:remote-uac")).toEqual({ name: "Setting remote-uac" });
  // a key change is named by its account, its fingerprint apart, with who holds it and how many trust it
  const key: ChokePoint = { kind: "retire-key", action: "Retire the SSH key SHA256:abcdefghijkl…: delete it (…)", cuts: 61, hosts: [], ways_removed: 9, lower_bound: false,
                            ref: "SHA256:abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq", held_on: ["b1", "b8"], trusted_by: 68, accounts: ["ansible"] };
  const names: Record<string, string> = { b1: "bastion-prod-01", b8: "bastion-prod-08", m1: "monitor-prod-01" };
  const hn = (id: string) => names[id] ?? id;
  expect(pointText(key, hn)).toEqual({ what: "Retire the key for ansible", id: "SHA256:abcdefghijkl…", detail: "Held on bastion-prod-01, bastion-prod-08 · trusted by 68 machines" });
  expect(pointText({ ...key, kind: "untrust-key", held_on: undefined, accounts: undefined, on: "m1", account: "ansible" }, hn).what).toBe("Remove the key for ansible from monitor-prod-01");
  // criticality groups read most critical first, whatever their size
  const machines = Object.fromEntries([0, 1, 2, 3].map((i) => [`m${i}`, { as: "root", grade: "reasonable", route: ["s", `m${i}`], via: "SSH:k" }]));
  const crit: Record<string, string> = { m0: "Low", m1: "High", m2: "High", m3: "Critical" };
  const L = layoutFlow({ hosts: {}, chains: [], flow: { machines, starts: {} } } as never, (id) => crit[id]!, null, CRITICALITY);
  expect(L.groups.map((g) => g.key)).toEqual(["Critical", "High", "Low"]);
  expect(splitAction("Retire the SSH key SHA256:abc…: delete it")).toEqual(["Retire the SSH key SHA256:abc…", "delete it"]);
  expect(splitAction("Remove the key SHA256:abc… from root's authorized_keys on db-1")).toEqual(["Remove the key SHA256:abc… from root's authorized_keys on db-1", ""]);
  expect(fixLabel({ fixed_version: null, ecosystem: "LinuxConfig" })).toBe("change the setting");
  expect(whyMatched({ installed_version: "www-data (docker)", fixed_version: null, advisory_ids: [], vuln_id: "CFG:root-equivalent-group", ecosystem: "LinuxConfig" }))
    .toBe("Found www-data (docker) on this host.");
  expect(fixLabel({ fixed_version: null, ecosystem: "UpdateConfig" })).toBe("change the setting");
  expect(whyMatched({ installed_version: "dnf-automatic isn't installed", fixed_version: null, advisory_ids: [], vuln_id: "CFG:automatic-updates-off", ecosystem: "UpdateConfig" }))
    .toBe("Found on this host: dnf-automatic isn't installed.");
  expect([null, { state: "on", how: "dnf-automatic" }, { state: "off", how: "dnf-automatic isn't installed" }, { state: "unknown", how: "its settings couldn't be read" }]
    .map((u) => autoUpdates({ auto_updates: u } as never)))
    .toEqual(["", "Installs updates by itself (dnf-automatic)", "Automatic updates are off: dnf-automatic isn't installed", "Automatic updates not known: its settings couldn't be read"]);
});

const BASE = { name: "DISA STIG for Windows Server 2025", version: "V1R4", automated: 156, manual: 135, pass: 100, fail: 20, not_assessed: 16, not_applicable: 20 };

it("Assets: a baseline reads as a share of the checks we can automate, never as conformance", async () => {
  expect(baselineSummary(BASE)).toBe("100 of 136 checks we can automate pass, 20 fail, 16 not assessed");
  serve({ "GET /api/baselines": { no_baseline: 1, baselines: [{ ...BASE, baseline_id: "x", hosts: 1 }], hosts: [{ ...BASE, asset_id: "a", hostname: "srv-1" }] } });
  wrap(<Baselines />);
  expect(await screen.findByText(/A reference, not a conformance result/)).toBeInTheDocument();
  expect(screen.getByText(/manual checks are not assessed/)).toBeInTheDocument();
  expect(screen.getByText(/135 manual checks not assessed/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Download as CSV" })).toHaveAttribute("href", "/api/baselines.csv");
  expect(document.body.textContent).not.toMatch(/compliant/i);
});

it("Findings: Accept risk opens its form, asks for a reason and records the acceptance", async () => {
  const calls = serve({ "POST /api/findings/f1/accept": {} });
  wrap(<AcceptRisk f={{ id: "f1", vuln_id: "CVE-1" } as Finding} />);
  await userEvent.click(screen.getByRole("button", { name: "Accept risk" }));  // used to throw: a hook after the early return
  const reason = screen.getByRole("textbox", { name: /Reason/ });
  await userEvent.type(reason, "isolated lab box, no network");
  await userEvent.click(screen.getByRole("button", { name: /^Accept/ }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ reason: "isolated lab box, no network", days: 90 }));
});

it("Findings: accepting more than 1,000 sends them in parts, and a part that fails keeps the rest selected", async () => {
  const rows = Array.from({ length: 1500 }, (_, i) => ({ id: `f${i}`, asset_id: "a1", hostname: "web-1", asset_kind: "host", ecosystem: "Debian:12", package: "openssl", installed_version: "1", fixed_version: null,
    vuln_id: `CVE-${i}`, kev: false, score: 50, priority: "next", reasons: [], status: "open", runtime: null }));
  let failAt = 2;
  const parts: string[][] = [];
  const page = () => {
    parts.length = 0;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/findings/accept-many") {
        const { ids } = JSON.parse(String(init!.body)) as { ids: string[] };
        parts.push(ids);
        return parts.length === failAt ? new Response(JSON.stringify({ detail: "The server is busy" }), { status: 503 }) : new Response(JSON.stringify({ accepted: ids.length, skipped: 0 }));
      }
      if (url.startsWith("/api/findings?")) return new Response(JSON.stringify(url.endsWith("&offset=0") ? rows : []));  // every page at once: jsdom never scrolls to load the next
      return new Response(JSON.stringify(url.startsWith("/api/findings/count") ? { total: 1500 } : url.startsWith("/api/assets") ? [] : {}));
    }));
    return wrap(<FindingsPage search={{ group: "each" }} />);
  };
  const selectAll = async () => {
    await userEvent.click(await screen.findByRole("checkbox", { name: "Select all 1,500 loaded findings" }));
    await userEvent.click(screen.getByRole("button", { name: "Accept risk…" }));
    await userEvent.type(screen.getByRole("textbox", { name: /Reason/ }), "Not reachable here");
    await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Accept risk" }));
  };
  const r = page();
  await selectAll();
  expect(await screen.findByText("1,000 findings accepted. The other 500 are still selected: The server is busy")).toBeInTheDocument();
  expect(parts.map((p) => p.length)).toEqual([1000, 500]);
  expect(screen.getByText("500 findings selected")).toBeInTheDocument();
  failAt = 0;  // the same dialog, still open with its reason, sends only what's left
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Accept risk" }));
  expect(await screen.findByText("500 findings accepted for 90 days.")).toBeInTheDocument();
  expect(parts[2]).toEqual(rows.slice(1000).map((x) => x.id));
  r.unmount();

  page();
  await selectAll();
  expect(await screen.findByText("1,500 findings accepted for 90 days.")).toBeInTheDocument();
  expect(parts.map((p) => p.length)).toEqual([1000, 500]);
}, 30_000);  // draws 1,500 rows twice: 3 s on a PC, over the default 5 s on a busy CI runner

it("Findings: a half-typed acceptance doesn't follow you to the next finding, and the help says Fix now starts at 75", async () => {
  serve({});
  const f = { id: "f1", asset_id: "a1", hostname: "web-1", ecosystem: "Debian:12", package: "openssl", installed_version: "1", fixed_version: "2",
    vuln_id: "CVE-1", advisory_ids: [], summary: "", cvss: null, epss: null, kev: false, score: 50, priority: "next", reasons: [], status: "open",
    first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-08T00:00:00", resolved_at: null, due: null, setting_fix: false, rule_evidence: null } as unknown as Finding;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, ME);
  const r = render(<QueryClientProvider client={qc}><FindingDetail f={f} /></QueryClientProvider>);
  expect(document.body).toHaveTextContent("Fix now is 75 or more, or any KEV.");
  await userEvent.click(screen.getByRole("button", { name: "Accept risk" }));
  await userEvent.type(screen.getByRole("textbox", { name: /Reason/ }), "only true of web-1");
  r.rerender(<QueryClientProvider client={qc}><FindingDetail f={{ ...f, id: "f2", hostname: "db-1" }} /></QueryClientProvider>);
  expect(screen.queryByRole("textbox", { name: /Reason/ })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Accept risk" })).toBeInTheDocument();
});

it("Findings: a finding shows the vendor's release date and the day Cyber Essentials' 14 days end, or says no date is held", () => {
  serve({});
  vi.useFakeTimers({ now: new Date("2026-11-20T09:00:00Z"), toFake: ["Date"] });
  const f = { id: "f1", asset_id: "a1", hostname: "pc-1", ecosystem: "Windows", package: "Windows 11", installed_version: "1", fixed_version: "2",
    vuln_id: "CVE-1", advisory_ids: [], summary: "", cvss: 8.1, epss: null, kev: false, score: 50, priority: "next", reasons: [], status: "open",
    first_seen: "2026-11-12T00:00:00", last_seen: "2026-11-20T00:00:00", resolved_at: null, due: null, setting_fix: false, rule_evidence: null,
    released: "2026-11-10", vendor_severity: "important", ce_scope: "vendor", ce_clock: "release", ce_due: "2026-11-24", ce_late: false } as unknown as Finding;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, ME);
  const show = (x: Finding) => <QueryClientProvider client={qc}><FindingDetail f={x} /></QueryClientProvider>;
  // dates read in the reader's own locale, as everywhere on this page: the test must pass on any machine (CI's is en-US)
  const d = (s: string) => new Date(s + "T00:00:00Z").toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  const r = render(show(f));
  expect(document.body).toHaveTextContent(`Released by the vendor on ${d("2026-11-10")}, rated important.`);
  expect(document.body).toHaveTextContent(`Cyber Essentials' 14 days end on ${d("2026-11-24")}, counted from the vendor's release.`);
  r.rerender(show({ ...f, ce_due: "2026-11-15", ce_late: true } as Finding));
  expect(document.body).toHaveTextContent(`Cyber Essentials' 14 days ended on ${d("2026-11-15")}, counted from the vendor's release.`);
  r.rerender(show({ ...f, released: null, vendor_severity: null, ce_scope: "cvss", ce_clock: "detection", ce_due: "2026-11-26" } as Finding));
  expect(document.body).toHaveTextContent("No vendor release date is held for this fix.");
  expect(document.body).toHaveTextContent(`Cyber Essentials' 14 days end on ${d("2026-11-26")}, counted from detection.`);
  r.rerender(show({ ...f, released: null, ce_scope: "cvss", ce_clock: "fix_seen", ce_due: "2026-11-27" } as Finding));
  expect(document.body).toHaveTextContent("counted from the day Nimstead first held the fix.");
  // counted from a moment, the 14 days end partway through their last day: the server says when, and the page follows it
  r.rerender(show({ ...f, released: null, ce_scope: "cvss", ce_clock: "detection", ce_due: "2026-11-20", ce_late: true } as Finding));
  expect(document.body).toHaveTextContent(`Cyber Essentials' 14 days ended on ${d("2026-11-20")}, counted from detection.`);
  r.rerender(show({ ...f, released: null, ce_scope: "cvss", ce_clock: "detection", ce_due: "2026-11-20", ce_late: false } as Finding));
  expect(document.body).toHaveTextContent(`Cyber Essentials' 14 days end on ${d("2026-11-20")}, counted from detection.`);
  r.rerender(show({ ...f, ce_scope: null, ce_clock: null, ce_due: null } as Finding));  // out of scope: the date, and no deadline
  expect(document.body).toHaveTextContent(`Released by the vendor on ${d("2026-11-10")}`);
  expect(document.body).not.toHaveTextContent("Cyber Essentials");
  r.rerender(show({ ...f, ecosystem: "WinConfig", released: null, vendor_severity: null, ce_scope: null, ce_clock: null, ce_due: null } as Finding));
  expect(document.body).not.toHaveTextContent("release date");  // a setting has no vendor release to speak of
});

it("help: Fix now starts at 75, as the server scores it", () => {
  render(<HelpPanel open onOpenChange={() => {}} />);
  expect(screen.getByRole("dialog", { name: "Help" })).toHaveTextContent("Fix now is 75 or more, or any KEV");
});

it("Findings: a deadline a few hours gone is overdue, and one later today is due today", () => {
  vi.useFakeTimers({ now: new Date(2026, 10, 28, 8), toFake: ["Date"] });  // 8am local
  const at = (h: number) => new Date(2026, 10, 28, h).toISOString();
  const { container, rerender } = render(<Due due={at(5)} />);
  expect(container).toHaveTextContent(/^Overdue \(was due/);
  rerender(<Due due={at(21)} />);  // 13 hours away, still today
  expect(container).toHaveTextContent(/\(today\)$/);
  rerender(<Due due={new Date(2026, 10, 29, 9).toISOString()} />);
  expect(container).toHaveTextContent(/\(in 1 day\)$/);
});

it("Assets: a bulk edit waits for every answer, says which machine it failed on, and Undo covers the ones that changed", async () => {
  const hosts = [{ ...HOST, id: "h1", hostname: "web-1", criticality: "medium" }, { ...HOST, id: "h2", hostname: "db-1", criticality: "medium" }];
  const sent: [string, unknown][] = [], refused = new Set(["h2"]);
  let answer = () => {};
  const held = new Promise<void>((r) => { answer = r; });
  serve({ "GET /api/assets": hosts, "GET /api/settings": {} });
  const read = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (url, init) => {
    if (init?.method !== "PATCH") return read(url, init);
    const id = String(url).split("/").at(-1)!;
    sent.push([id, JSON.parse(String(init.body))]);
    await held;
    return refused.has(id) ? new Response(JSON.stringify({ detail: "The server is busy" }), { status: 503 }) : new Response("{}", { status: 200 });
  });
  wrap(<AssetsPage />);
  await userEvent.click(await screen.findByRole("checkbox", { name: "Select web-1" }));
  await userEvent.click(screen.getByRole("checkbox", { name: "Select db-1" }));
  const bar = screen.getByRole("region", { name: "Change selected machines" });
  await userEvent.selectOptions(within(bar).getByRole("combobox", { name: "Criticality" }), "high");
  await userEvent.click(within(bar).getByRole("button", { name: "Apply to 2 machines" }));
  await waitFor(() => expect(sent).not.toHaveLength(0));
  await new Promise((r) => setTimeout(r, 50));
  expect(sent).toHaveLength(1);  // one at a time: 200 at once can use up the server's database connections
  expect(screen.queryByText(/^Set criticality high/)).toBeNull();  // nothing is claimed before the answers
  expect(within(bar).getByRole("button", { name: "Applying…" })).toBeDisabled();
  answer();
  expect(await screen.findByText("Set criticality high on 1 of 2 machines.")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Not changed: db-1. The server is busy");

  sent.length = 0;
  refused.add("h1");
  await userEvent.click(screen.getByRole("button", { name: "Undo" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Not changed: web-1. The server is busy"));
  expect(screen.queryByText(/^Undone/)).toBeNull();
  refused.clear();
  await userEvent.click(screen.getByRole("button", { name: "Undo" }));  // the one it didn't reach can be tried again
  expect(await screen.findByText("Undone on 1 machine.")).toBeInTheDocument();
  expect(sent).toEqual([["h1", { criticality: "medium" }], ["h1", { criticality: "medium" }]]);  // never the machine that hadn't changed
  expect(screen.queryByRole("button", { name: "Undo" })).toBeNull();
});

it("Assets: a second try after a partial failure sends only what's left, and Undo covers both", async () => {
  const hosts = [{ ...HOST, id: "h1", hostname: "web-1", criticality: "medium" }, { ...HOST, id: "h2", hostname: "db-1", criticality: "low" }];
  const store = new Map(hosts.map((h) => [h.id, { ...h }])), refused = new Set(["h2"]);
  serve({ "GET /api/settings": {} });
  const read = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (url, init) => {
    if (String(url) === "/api/assets" && init?.method !== "PATCH") return new Response(JSON.stringify([...store.values()]));
    if (init?.method !== "PATCH") return read(url, init);
    const id = String(url).split("/").at(-1)!;
    if (refused.has(id)) return new Response(JSON.stringify({ detail: "The server is busy" }), { status: 503 });
    store.set(id, { ...store.get(id)!, ...JSON.parse(String(init.body)) });
    return new Response("{}", { status: 200 });
  });
  wrap(<AssetsPage />);
  await userEvent.click(await screen.findByRole("checkbox", { name: "Select web-1" }));
  await userEvent.click(screen.getByRole("checkbox", { name: "Select db-1" }));
  const bar = screen.getByRole("region", { name: "Change selected machines" });
  await userEvent.selectOptions(within(bar).getByRole("combobox", { name: "Criticality" }), "high");
  await userEvent.click(within(bar).getByRole("button", { name: "Apply to 2 machines" }));
  await screen.findByText("Set criticality high on 1 of 2 machines.");
  refused.clear();
  await userEvent.click(await within(bar).findByRole("button", { name: "Apply to 1 machine" }));
  await screen.findByText("Set criticality high on 1 machine.");
  await userEvent.click(screen.getByRole("button", { name: "Undo" }));
  expect(await screen.findByText("Undone on 2 machines.")).toBeInTheDocument();
  expect([...store.values()].map((h) => h.criticality)).toEqual(["medium", "low"]);
});

it("Assets: Undo puts back exactly what the change set, Directory source included", () => {
  const a = { ...HOST, directory_source: false, owner: null } as unknown as Asset;
  expect(before(a, { directory_source: true })).toEqual({ directory_source: false });
  expect(before(a, { owner: "ops", criticality: "high" })).toEqual({ owner: "", criticality: HOST.criticality });
});

it("Settings: when the settings can't load, This server says so instead of loading forever", async () => {
  serve({ ...SETTINGS_API, "GET /api/settings": undefined });
  wrap(<SettingsPage />);
  const server = document.getElementById("server")!;
  expect(await within(server).findByRole("button", { name: "Try again" })).toBeInTheDocument();
});

it("Findings: the search box keeps a trailing space while the URL catches up with the trimmed text", async () => {
  serve({ "GET /api/findings": [], "GET /api/assets": [] });
  const r = wrap(<FindingsPage search={{}} />);
  const box = screen.getByRole("searchbox", { name: /Search findings/ });
  await userEvent.type(box, "open ");
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, ME);
  r.rerender(<QueryClientProvider client={qc}><FindingsPage search={{ q: "open" }} /></QueryClientProvider>);  // the debounce wrote "open"
  expect(screen.getByRole("searchbox", { name: /Search findings/ })).toHaveValue("open ");
  r.rerender(<QueryClientProvider client={qc}><FindingsPage search={{ q: "ssl" }} /></QueryClientProvider>);  // a real change (back button) still wins
  expect(screen.getByRole("searchbox", { name: /Search findings/ })).toHaveValue("ssl");
});

it("Findings opened plainly lists each vulnerability once; a link that narrows it, or group=each, lists each finding", async () => {
  // the owner's call from the critique: one CVE on 35 machines was 35 crimson rows
  const row = { key: "CVE-1", findings: 35, hosts: 35, score: 100, kev: true, priority: "fix-now", fixed_version: "2", packages: 1, package: "brotli", vuln_id: "CVE-1", vulns: 1, ecosystem: "Ubuntu:24.04" };
  serve({ "GET /api/findings/groups": [row], "GET /api/findings": [], "GET /api/assets": [] });
  const urls = () => vi.mocked(fetch).mock.calls.map(([u]) => String(u));
  const r = wrap(<FindingsPage search={{}} />);
  expect(await screen.findByRole("list", { name: "Vulnerabilities" })).toHaveTextContent(/CVE-1/);
  expect(screen.getByRole("combobox", { name: "Show" })).toHaveValue("vuln");
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, ME);
  for (const search of [{ owner: "Payments" }, { group: "each" }]) {
    vi.mocked(fetch).mockClear();
    r.rerender(<QueryClientProvider client={qc}><FindingsPage search={search} /></QueryClientProvider>);
    await waitFor(() => expect(urls().some((u) => u.startsWith("/api/findings?"))).toBe(true));
    expect(urls().some((u) => u.startsWith("/api/findings/groups"))).toBe(false);
  }
});

it("Findings: opening a group lists that group only, keeps the other filters, and shows a chip that clears it", async () => {
  const row = { key: "openssl", findings: 4, hosts: 2, score: 80, kev: false, priority: "fix-now", fixed_version: "2", packages: 1, package: "openssl", vuln_id: "CVE-2026-1234", vulns: 2, ecosystem: "Debian:13" };
  serve({ "GET /api/findings/groups": [row], "GET /api/findings": [], "GET /api/findings/count": { total: 4 }, "GET /api/assets": [] });
  const r = wrap(<FindingsPage search={{ group: "package", q: "web-", overdue: "1" }} />);
  await userEvent.click(await screen.findByRole("button", { name: /openssl: list its findings/ }));
  const opened = navigate.mock.lastCall![0].search;
  expect(opened).toMatchObject({ package: "openssl", eco: "Debian:13", q: "web-", overdue: "1", group: undefined });  // the filters the group's count was made with
  r.unmount();

  // a vulnerability's group spans distributions: the one being looked at stays
  serve({ "GET /api/findings/groups": [{ ...row, key: "CVE-2026-1234" }], "GET /api/findings": [], "GET /api/assets": [] });
  const v = wrap(<FindingsPage search={{ group: "vuln", eco: "Debian:13" }} />);
  await userEvent.click(await screen.findByRole("button", { name: /CVE-2026-1234: list its findings/ }));
  expect(navigate.mock.lastCall![0].search).toMatchObject({ vuln: "CVE-2026-1234", q: undefined, eco: "Debian:13", group: undefined });
  v.unmount();

  wrap(<FindingsPage search={{ package: "openssl", vuln: "CVE-2026-1234" }} />);
  await waitFor(() => expect(vi.mocked(fetch).mock.calls.some(([u]) => /^\/api\/findings\?.*package=openssl&vuln_id=CVE-2026-1234/.test(String(u)))).toBe(true));
  expect(screen.getByRole("searchbox", { name: /Search findings/ })).toHaveValue("");  // the box stays a search for part of a name
  await userEvent.click(screen.getByRole("button", { name: /Package: openssl.*clear package filter/ }));
  expect(navigate.mock.lastCall![0].search).toMatchObject({ package: undefined, vuln: "CVE-2026-1234" });
  await userEvent.click(screen.getByRole("button", { name: /Vulnerability: CVE-2026-1234.*clear vulnerability filter/ }));
  expect(navigate.mock.lastCall![0].search).toMatchObject({ package: "openssl", vuln: undefined });
  await userEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0]!);
  expect(navigate.mock.lastCall![0].search).toMatchObject({ package: undefined, vuln: undefined });
});

it("Findings: the drawer finds a fix in progress among active jobs only, however many finished jobs there are", async () => {
  const f = { id: "f1", asset_id: "a1", hostname: "web-1", ecosystem: "Debian:12", package: "openssl", installed_version: "1", fixed_version: "2",
    vuln_id: "CVE-1", advisory_ids: [], summary: "", cvss: null, epss: null, kev: false, score: 50, priority: "next", reasons: [], status: "open",
    first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-08T00:00:00", resolved_at: null, due: null, setting_fix: false, rule_evidence: null };
  serve({ "GET /api/findings": [f], "GET /api/assets": [{ id: "a1", hostname: "web-1", kind: "host" }], "GET /api/findings/f1": f,
    "GET /api/remediation/jobs": [{ id: "j1", asset_id: "a1", action_key: "Debian:12|openssl", status: "planned" }] });
  wrap(<FindingsPage search={{ f: "f1" }} />);
  expect(await screen.findByText("Fix in progress:")).toBeInTheDocument();
  const urls = vi.mocked(fetch).mock.calls.map(([u]) => String(u)).filter((u) => u.startsWith("/api/remediation/jobs"));
  expect(urls).toEqual(["/api/remediation/jobs?status=planned,approved,dispatched,verifying"]);
});

it("Findings: the drawer's a key opens Accept risk, and never submits the open form", async () => {
  // review: the old selector clicked the first enabled button under the accept slot: with the form open, its submit
  const f = { id: "f1", asset_id: "a1", hostname: "web-1", ecosystem: "Debian:12", package: "openssl", installed_version: "1", fixed_version: "2",
    vuln_id: "CVE-1", advisory_ids: [], summary: "", cvss: null, epss: null, kev: false, score: 50, priority: "next", reasons: [], status: "open",
    first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-08T00:00:00", resolved_at: null, due: null, setting_fix: false, rule_evidence: null };
  const calls = serve({ "GET /api/findings": [f], "GET /api/assets": [{ id: "a1", hostname: "web-1", kind: "host" }], "GET /api/findings/f1": f,
    "GET /api/remediation/jobs": [], "GET /api/me": { email: "a@example.com", admin: true } });
  wrap(<FindingsPage search={{ f: "f1" }} />);
  await screen.findByRole("button", { name: "Accept risk" });
  await waitFor(() => expect(screen.getByRole("button", { name: "Accept risk" })).toBeEnabled());
  await userEvent.click(screen.getByRole("dialog"));
  await userEvent.keyboard("a");
  expect(await screen.findByLabelText(/Reason/)).toBeInTheDocument();
  screen.getByRole("button", { name: "Cancel" }).focus();
  await userEvent.keyboard("a");
  expect(screen.queryByText(/Say why in at least 10 characters/)).toBeNull();
  expect(calls.filter((c) => c.method === "POST")).toEqual([]);
});

it("Evidence: the ledger note counts the whole ledger, and says how much of it the period's pack holds", async () => {
  serve({ "GET /api/evidence/ledger": { problems: [], entries: [], total: 900 },
    "GET /api/evidence/report": { controls: [], period: { from: "2026-08-10T00:00:00+00:00", to: "2026-11-08T00:00:00+00:00" },
      metrics: { resolved: 0, resolved_within_sla: 0, overdue_open: 0, mttr_days: null }, ledger: { head_hash: "x", entries: 40 } },
    "GET /api/evidence/public-key": { pem: "", fingerprint_sha256: "ab", verifier_sha256: "cd" } });
  wrap(<EvidencePage />);
  expect(await screen.findByText(/Latest 50 of 900 entries, newest first\./)).toBeInTheDocument();
  expect(await screen.findByText(/holds all 40 entries of that period/)).toBeInTheDocument();
});

it("Evidence: Cyber Essentials' count is explained as running from the vendor's release date, and as not the assessor's test", async () => {
  serve({ "GET /api/evidence/ledger": { problems: [], entries: [], total: 0 },
    "GET /api/evidence/report": { period: { from: "2026-08-10T00:00:00+00:00", to: "2026-11-08T00:00:00+00:00" },
      controls: [{ framework: "UK Cyber Essentials", control: "Security update management", requirement: "Updates applied within 14 days of release",
        status: "not_met", evidence: "0/0 in-scope fixes within 14 days; 2 open past 14 days" }],
      metrics: { resolved: 40, resolved_within_sla: 40, overdue_open: 0, mttr_days: 2, ce_in_scope_overdue: 2 }, ledger: { head_hash: "x", entries: 0 } },
    "GET /api/evidence/public-key": { pem: "", fingerprint_sha256: "ab", verifier_sha256: "cd" }, "GET /api/summary": { open_by_priority: {}, hosts_not_reporting: 0 } });
  wrap(<EvidencePage />);
  expect(await screen.findByText("0/0 in-scope fixes within 14 days; 2 open past 14 days")).toBeInTheDocument();  // the pack's own sentence, on its card
  expect(await screen.findByText(/counts 14 days from the vendor's release date where Nimstead holds one/)).toBeInTheDocument();
  expect(screen.getByText(/in scope when its vendor rates it critical or high, when its CVSS score is 7 or more, or when Nimstead holds neither\. Microsoft's, Ubuntu's, Debian's, AlmaLinux's and Rocky Linux's ratings are read\./)).toBeInTheDocument();
  expect(screen.getByText(/It is Nimstead's count, not an assessor's test\./)).toBeInTheDocument();
  expect(screen.queryByText(/whatever the priority, so its number differs\./)).toBeNull();
});

it("Evidence: a table says, for each platform, which date Cyber Essentials' 14 days ran from", async () => {
  serve({ "GET /api/evidence/ledger": { problems: [], entries: [], total: 0 },
    "GET /api/evidence/report": { period: { from: "2026-08-10T00:00:00+00:00", to: "2026-11-08T00:00:00+00:00" },
      controls: [{ framework: "UK Cyber Essentials", control: "Security update management", requirement: "Updates applied within 14 days of release",
        status: "not_met", evidence: "0/0 in-scope fixes within 14 days; 2 open past 14 days" }],
      metrics: { resolved: 40, resolved_within_sla: 40, overdue_open: 0, mttr_days: 2, ce_in_scope_overdue: 2,
        ce_by_platform: { AlmaLinux: { in_scope: 46, from_release: 0, from_fix_seen: 0, from_detection: 46 },
          Windows: { in_scope: 723, from_release: 720, from_fix_seen: 2, from_detection: 1 } } }, ledger: { head_hash: "x", entries: 0 } },
    "GET /api/evidence/public-key": { pem: "", fingerprint_sha256: "ab", verifier_sha256: "cd" }, "GET /api/summary": { open_by_priority: {}, hosts_not_reporting: 0 },
    "GET /api/findings/count": { total: 3 } });
  wrap(<EvidencePage />);
  const table = await screen.findByRole("table", { name: "Cyber Essentials: the date each platform's 14 days ran from" });
  // and what is about to be late, while there is still time: counted as things stand now, not at the period's end
  expect(await screen.findByRole("link", { name: "3 more reach them within a week" })).toHaveAttribute("href", expect.stringContaining("ce=soon"));
  expect(vi.mocked(fetch).mock.calls.map(([u]) => String(u)).find((u) => u.includes("/api/findings/count"))).toContain("ce_soon=true");
  expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Platform", "In scope", "Vendor's release", "Fix first held", "Detection"]);
  expect(within(table).getByRole("row", { name: /^AlmaLinux/ })).toHaveTextContent("AlmaLinux460046");
  expect(within(table).getByRole("row", { name: /^Windows/ })).toHaveTextContent("Windows72372021");
  expect(screen.getByRole("link", { name: "View 2 findings past the 14 days" })).toHaveAttribute("href", expect.stringContaining("ce=1"));
});

it("Evidence: with nothing in Cyber Essentials' scope there is no platform table", async () => {
  serve({ "GET /api/evidence/ledger": { problems: [], entries: [], total: 0 },
    "GET /api/evidence/report": { period: { from: "2026-08-10T00:00:00+00:00", to: "2026-11-08T00:00:00+00:00" }, controls: [],
      metrics: { resolved: 40, resolved_within_sla: 40, overdue_open: 0, mttr_days: 2, ce_by_platform: {} }, ledger: { head_hash: "x", entries: 0 } },
    "GET /api/evidence/public-key": { pem: "", fingerprint_sha256: "ab", verifier_sha256: "cd" }, "GET /api/summary": { open_by_priority: {}, hosts_not_reporting: 0 } });
  wrap(<EvidencePage />);
  expect(await screen.findByText("Control status")).toBeInTheDocument();
  expect(screen.queryByRole("table")).toBeNull();
});

it("Evidence: the signing key says whether packs are quantum-safe, and why not", async () => {
  const page = { "GET /api/evidence/ledger": { problems: [], entries: [], total: 0 },
    "GET /api/evidence/report": { controls: [], period: { from: "2026-08-10T00:00:00+00:00", to: "2026-11-08T00:00:00+00:00" },
      metrics: { resolved: 0, resolved_within_sla: 0, overdue_open: 0, mttr_days: null }, ledger: { head_hash: "x", entries: 0 } } };
  const key = { pem: "", fingerprint_sha256: "ab", verifier_sha256: "cd" };
  serve({ ...page, "GET /api/evidence/public-key": { ...key, fingerprint_ed25519_sha256: "ef", slh_pem: "", quantum_safe: true, quantum_safe_reason: null } });
  const r = wrap(<EvidencePage />);
  expect(await screen.findByText("Quantum-safe signing (Ed25519 + SLH-DSA)")).toBeInTheDocument();
  expect(screen.getByText("Signing keys fingerprint (SHA-256 of both keys)")).toBeInTheDocument();
  // packs made before the upgrade are Ed25519-only: they verify against that key's own fingerprint
  expect(screen.getByText("Fingerprint for packs made before 0.17.0 (Ed25519 key only)")).toBeInTheDocument();
  expect(screen.getByText("ef")).toBeInTheDocument();
  r.unmount();
  serve({ ...page, "GET /api/evidence/public-key": { ...key, fingerprint_ed25519_sha256: "ab", quantum_safe: false, quantum_safe_reason: "this Vault has no SLH-DSA key" } });
  wrap(<EvidencePage />);
  expect(await screen.findByText("Ed25519 only: this Vault has no SLH-DSA key")).toBeInTheDocument();
  expect(screen.getByText("Signing key fingerprint (SHA-256)")).toBeInTheDocument();
  expect(screen.queryByText(/packs made before 0\.17\.0/)).toBeNull();  // one key, one fingerprint
});

it("a machine's link says whether it is quantum-safe, in words, and Settings counts each state", () => {
  expect(linkState({ tls_group: "X25519MLKEM768", tls_group_problem: null })).toEqual({ state: "safe", label: "Quantum-safe link (X25519MLKEM768)" });
  expect(linkState({ tls_group: "x25519" }).label).toBe("Not quantum-safe (x25519): update the reverse proxy or this machine's OpenSSL");
  expect(linkState({ tls_group: "classical", tls_group_problem: "this machine's OpenSSL 3.0.13 30 Jan 2024 has no ML-KEM" }))
    .toEqual({ state: "classical", label: "Not quantum-safe: this machine's OpenSSL 3.0.13 30 Jan 2024 has no ML-KEM. Update its OpenSSL" });
  expect(linkState({ tls_group: null, tls_group_problem: "Python 3.12 can't report it" }).label).toBe("Can't tell: Python 3.12 can't report it");
  expect(linkState({}).label).toBe("Can't tell: this agent doesn't report it (0.13.0 or later does)");
  render(<LinkCounts hosts={[{ tls_group: "X25519MLKEM768" }, { tls_group: "x25519" }, { tls_group: "classical" }, {}]} />);
  expect(screen.getByText(/Agents' links to this server: 1 quantum-safe, 2 not quantum-safe, 1 can't tell\./)).toBeInTheDocument();
});

it("the machine drawer shows its link's state", () => {
  serve({});
  wrap(<ul><AssetRow a={{ ...HOST, tls_group: "x25519" }} onPatch={() => {}} onDelete={() => {}} inDrawer /></ul>);
  expect(screen.getByText("Not quantum-safe (x25519): update the reverse proxy or this machine's OpenSSL")).toBeInTheDocument();
});

it("a step that fell back is shown as recovered, not as a plain pass", () => {
  expect(stepState({ step: "archive copy of openssl=3.5 not available (superseded); rebuilding", ok: true })).toBe("recovered");
  expect(stepState({ step: "upgrade", ok: true })).toBe("passed");
  expect(stepState({ step: "billing-api.service active after change", ok: false })).toBe("failed");
});

it("a plan awaiting approval lists the packages it changes, and self-approval is flagged", () => {
  serve({});
  const r = wrap(<ul><JobCard job={{ ...job("planned"), summary: "Upgrade acl to 2.4.0-1 on web-1", packages: [{ name: "acl", from: "2.3.1-4" }], finding_ids: ["f1"] }} onApprove={() => {}} /></ul>);
  expect(screen.getByRole("list", { name: "Packages this fix changes" })).toHaveTextContent(/acl 2.3.1-4 → 2.4.0-1 or the repository's newer/);
  r.unmount();
});

it("self-approval is said once per Remediation section, with who planned and approved still on each card", async () => {
  const mine = { ...job("succeeded"), created_by: "a@b.c", approved_by: "a@b.c" };
  serve({ "GET /api/remediation/jobs": [mine, { ...mine, id: "j2", approved_by: "x@y.z" }], "GET /api/assets": [], "GET /api/settings": {}, "GET /api/me": { email: "a@b.c" },
    "GET /api/windows-updates": [] });
  wrap(<RemediationPage />);
  expect(await screen.findByText(/1 of 2 self-approved: approved by the person who planned it/)).toBeInTheDocument();
  expect(screen.queryByText("Self-approved")).toBeNull();  // no label on each card
});

it("the machine list searches, filters and sorts the fleet", () => {
  const base = { kind: "host", os_name: "Debian 13", criticality: "medium", internet_facing: false, sandbox: false, ring: 1, health_units: [], open_by_priority: {}, last_seen: "2026-01-02T00:00:00" };
  const fleet = [
    { ...base, id: "1", hostname: "db-prod-01", criticality: "critical", open_by_priority: { low: 40 }, owner: "Data" },
    { ...base, id: "2", hostname: "web-prod-01", open_by_priority: { "fix-now": 1 }, internet_facing: true, owner: "Payments" },
    { ...base, id: "3", hostname: "web-dev-02", not_reporting: true, last_seen: "2025-12-01T00:00:00" },
  ] as unknown as Asset[];
  expect(filterAssets(fleet, "", [], "", "urgent").map((a) => a.id)).toEqual(["2", "1", "3"]);  // one fix-now outranks 40 low
  expect(filterAssets(fleet, "web", [], "", "name").map((a) => a.id)).toEqual(["3", "2"]);
  expect(filterAssets(fleet, "", ["quiet"], "", "urgent").map((a) => a.id)).toEqual(["3"]);
  expect(filterAssets(fleet, "", [], "critical", "urgent").map((a) => a.id)).toEqual(["1"]);
  expect(filterAssets(fleet, "", [], "", "seen")[0]!.id).toBe("3");
  expect(filterAssets(fleet, "", [], "", "urgent", "Payments").map((a) => a.id)).toEqual(["2"]);
  expect(filterAssets(fleet, "", [], "", "urgent", NO_OWNER).map((a) => a.id)).toEqual(["3"]);
  expect(filterAssets(fleet, "data", [], "", "urgent").map((a) => a.id)).toEqual(["1"]);  // search finds an owner too
});

it("closing the palette hands focus back to what opened it", async () => {
  serve({});
  function Harness() {
    const [open, setOpen] = useState(false);
    return <><button onClick={() => setOpen(true)}>Search</button><Palette open={open} onOpenChange={setOpen} signOut={() => {}} nextTheme={() => {}} /></>;
  }
  wrap(<Harness />);
  const opener = screen.getByRole("button", { name: "Search" });
  await userEvent.click(opener);
  await waitFor(() => expect(screen.getByRole("combobox")).toHaveFocus());
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(opener).toHaveFocus());
});

it("the approval names the target machine's criticality, ring, kind and health checks", () => {
  const a = { hostname: "db-1", criticality: "critical", ring: 0, sandbox: false, health_units: ["postgresql"] } as unknown as Asset;
  expect(machineContext(a)).toBe("db-1 · critical criticality · canary (fixed first) · production · health checks: postgresql");
  expect(machineContext(undefined)).toBeUndefined();
});

it("devices with no agent: hidden while there are none, then counted, named and said to be passive", async () => {
  const rows = [{ mac: "bc:ba:c2:11:22:33", vendor: "Hangzhou Hikvision Digital Technology Co.,Ltd.", addresses: ["192.168.1.64"], seen_by: ["web-1"], first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-11T00:00:00",
                  checked: { asset_id: "d1", at: "2026-11-11T00:00:00", from: "web-1", open: ["NIM-EXPOSED-TELNET"] } },
                { mac: "da:a1:19:00:00:01", vendor: "randomised MAC", addresses: ["192.168.1.70"], seen_by: ["web-1", "db-1"], first_seen: "2026-11-10T00:00:00", last_seen: "2026-11-11T00:00:00", checked: null }];
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  const empty = render(<QueryClientProvider client={new QueryClient()}><UnmanagedDevices /></QueryClientProvider>);
  await new Promise((r) => setTimeout(r, 20));
  expect(empty.container).toBeEmptyDOMElement();
  empty.unmount();
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(rows), { status: 200 })));
  render(<QueryClientProvider client={new QueryClient()}><UnmanagedDevices /></QueryClientProvider>);
  expect(await screen.findByRole("heading", { name: "2 devices on your networks have no agent" })).toBeInTheDocument();
  expect(screen.getByText(/1 checked for exposed services/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /^1 finding ?on 192.168.1.64$/ }).getAttribute("href")).toMatch(/^\/findings\?.*asset=d1/);
  // issues first, then the rest; a device opens its own drawer with what the check found
  expect(screen.getAllByRole("row").slice(1).map((r) => r.textContent)).toEqual([expect.stringMatching(/^192\.168\.1\.64/), expect.stringMatching(/^192\.168\.1\.70/)]);
  fireEvent.click(screen.getByRole("button", { name: "192.168.1.64: device details" }));
  const drawer = await screen.findByRole("dialog");
  expect(drawer).toHaveTextContent("NIM-EXPOSED-TELNET");
  expect(drawer).toHaveTextContent("Checked by web-1");
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.getByText(/Nothing is sent to a device to find it/)).toBeInTheDocument();  // behind "How this is judged"
  expect(screen.getByText(/1 is named by their network card's maker/)).toBeInTheDocument();
  expect(screen.getByText(/Hangzhou Hikvision/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Download as CSV" })).toHaveAttribute("href", "/api/network/unmanaged?format=csv");
  // search covers the machines that saw a device: only the second was seen by db-1
  fireEvent.change(screen.getByRole("searchbox", { name: "Search devices" }), { target: { value: "db-1" } });
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(2));
  expect(screen.getByRole("row", { name: /192\.168\.1\.70/ })).toBeInTheDocument();
  vi.unstubAllGlobals();
});

it("devices with no agent: a device checked with nothing found says who checked it (ship review 3)", async () => {
  serve({ "GET /api/network/unmanaged": [{ mac: "bc:ba:c2:11:22:33", vendor: "", addresses: ["192.168.1.64"], seen_by: ["web-1"], first_seen: "2026-11-01T00:00:00",
    last_seen: "2026-11-11T00:00:00", checked: { asset_id: "d1", at: "2026-11-11T00:00:00", from: "db-1", open: [] } }] });
  wrap(<UnmanagedDevices />);
  expect(await screen.findByText("Nothing found")).toBeInTheDocument();
  expect(screen.getByText("db-1")).toBeInTheDocument();
  expect(screen.getByText(/Unknown maker/)).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: /issue/ })).toBeNull();
});

it("assets: an org whose only assets are devices still shows the add-your-first-machine state (ship review 3)", async () => {
  serve({ "GET /api/assets": [{ id: "d1", kind: "device", hostname: "192.168.1.64", ring: 1 }], "GET /api/network/unmanaged": [] });
  wrap(<AssetsPage />);
  expect(await screen.findByText("No machines yet")).toBeInTheDocument();
  expect(screen.queryByText("192.168.1.64")).toBeNull();
});

it("devices with no agent: a list that couldn't be read says so, never reads as none (ship review 2)", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail: "The device list was read too often this hour; try again later" }), { status: 429 })));
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><UnmanagedDevices /></QueryClientProvider>);
  expect(await screen.findByRole("alert")).toHaveTextContent(/devices with no agent.*too often this hour/);
  vi.unstubAllGlobals();
});

it("Remediation asks again every 3 s while fixes run, and every minute when the list is very long", () => {
  const list = (n: number, status: Job["status"]) => Array.from({ length: n }, () => job(status));
  expect(jobsEvery(list(1, "succeeded"))).toBe(false);
  expect(jobsEvery(list(1000, "approved"))).toBe(3000);
  expect(jobsEvery(list(1001, "approved"))).toBe(60_000);  // 20,000 are 15 MB each time
});

it("Remediation says when older finished fixes aren't shown, and only then", async () => {
  const done = (n: number) => Array.from({ length: n }, (_, i) => ({ ...job("succeeded"), id: `d${i}`, action_key: `Debian:12|p${i}` }));
  const page = (jobs: Job[]) => { serve({ "GET /api/remediation/jobs": jobs, "GET /api/assets": [], "GET /api/settings": {}, "GET /api/windows-updates": [] }); return wrap(<RemediationPage />); };
  const waiting = Array.from({ length: 3 }, (_, i) => ({ ...job("planned"), id: `w${i}`, asset_id: `w${i}` }));
  const r = page([...waiting, ...done(499)]);
  await screen.findByRole("heading", { name: /Done/ });
  expect(screen.queryByText(/Older finished fixes/)).toBeNull();
  r.unmount();
  page([...waiting, ...done(500)]);
  expect(await screen.findByText(/Older finished fixes aren't shown/)).toBeInTheDocument();
});

it("rollouts: one package across machines shows canary and broad progress, and holds the rest when a canary fails", () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Debian:12|openssl", hostname: asset_id } as Job);
  const assets = [{ id: "c1", ring: 0 }, { id: "b1", ring: 1 }, { id: "b2", ring: 1 }] as Asset[];
  const r = render(<ul><RolloutCard jobs={[job("1", "c1", "succeeded"), job("2", "b1", "verifying"), job("3", "b2", "planned")]} assets={assets} /></ul>);
  expect(screen.getByRole("listitem", { name: "openssl rollout" })).toHaveTextContent(/Canary 1 of 1 fixed.*Broad 0 of 2 fixed · 1 approved or running · 1 awaiting approval.*Canary fixed: approve the broad machines/);
  r.unmount();
  render(<ul><RolloutCard jobs={[job("1", "c1", "rolled_back"), job("2", "b1", "planned")]} assets={assets} /></ul>);
  expect(screen.getByRole("listitem", { name: "openssl rollout" })).toHaveTextContent(/didn't work.*A canary didn't work: review it before the rest go/);
});

it("rollouts: each rollout shows once, in the section of its most urgent machine; a fix on one machine is a plain job", () => {
  const job = (id: string, asset_id: string, status: Job["status"], pkg = "openssl") => ({ id, asset_id, status, action_key: `Debian:12|${pkg}` } as Job);
  const s = sections([job("1", "c1", "succeeded"), job("2", "b1", "planned"), job("3", "b2", "rolled_back"), job("4", "a1", "planned", "curl"), job("5", "a2", "cancelled", "zlib")]);
  expect(s.map((g) => [g.key, g.rollouts.map((r) => r.map((j) => j.id)), g.singles.map((j) => j.id)])).toEqual([
    ["attention", [["1", "2", "3"]], []], ["approval", [], ["4"]], ["done", [], ["5"]]]);
  expect(s[0]!.jobs.map((j) => j.id)).toEqual(["3"]);  // the section counts its own status only, not the rollout's fixed or waiting machines
});

it("rollouts: each ring's waiting machines are approved in one review; held machines are left out and say why", async () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Debian:12|openssl", hostname: asset_id, summary: "s", packages: [], created_by: "x" } as unknown as Job);
  const assets = [{ id: "c1", ring: 0 }, { id: "b1", ring: 1 }, { id: "b2", ring: 1 }, { id: "b3", ring: 1 }] as Asset[];
  const onApprove = vi.fn();
  render(<ul><RolloutCard jobs={[job("1", "c1", "succeeded"), job("2", "b1", "planned"), job("3", "b2", "planned"), job("4", "b3", "planned")]} assets={assets}
    hold={(j) => j.asset_id === "b3" ? "production remediation is off" : null} onApprove={onApprove} /></ul>);
  expect(screen.getByText("1 waiting machine left out: production remediation is off")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: /Approve broad \(2\)/ }));
  expect(onApprove.mock.calls[0]![0].map((j: Job) => j.id)).toEqual(["2", "3"]);
  expect(screen.queryByRole("button", { name: /Approve canary/ })).toBeNull();  // the canary is already fixed
});

it("rollouts: the broad ring's approval waits until the canary machines are fixed (test first, then production)", () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Debian:12|openssl", hostname: asset_id } as unknown as Job);
  const assets = [{ id: "c1", ring: 0 }, { id: "b1", ring: 1 }] as Asset[];
  for (const canary of ["rolled_back", "verifying", "planned"] as const) {
    const r = render(<ul><RolloutCard jobs={[job("1", "c1", canary), job("2", "b1", "planned")]} assets={assets} onApprove={() => {}} /></ul>);
    expect(screen.getByRole("button", { name: /Approve broad \(1\)/ })).toBeDisabled();
    r.unmount();
  }
  render(<ul><RolloutCard jobs={[job("1", "c1", "succeeded"), job("2", "b1", "planned")]} assets={assets} onApprove={() => {}} /></ul>);
  expect(screen.getByRole("button", { name: /Approve broad \(1\)/ })).toBeEnabled();
});

it("approve: a production machine while production remediation is off can't be approved, and says why", () => {
  render(<ApproveDialog job={{ summary: "Upgrade curl", hostname: "api-dev-04" }} production onOpenChange={() => {}} onConfirm={() => {}} />);
  expect(screen.getByText(/api-dev-04 is a production machine/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Approve and run" })).toBeDisabled();
});

it("approve: a broad machine ahead of its canary may be approved by a person, and the dialog says so", () => {
  render(<ApproveDialog job={{ summary: "Upgrade curl", hostname: "web-9" }} ahead onOpenChange={() => {}} onConfirm={() => {}} />);
  expect(screen.getByText(/hasn't succeeded on a canary machine yet/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Approve and run" })).toBeEnabled();
});

it("? opens help: the words used here, how priority and rollouts work, and every keyboard shortcut", () => {
  render(<HelpPanel open onOpenChange={() => {}} />);
  expect(screen.getByRole("dialog", { name: "Help" })).toHaveTextContent(/Words used here.*Rollout.*canary.*How priority works.*Ctrl K.*Jump to.*j k.*Esc/);
});

it("the ledger folds a run of one kind into one row, and never folds a failure", () => {
  const e = (seq: number, kind: string) => ({ seq, kind, ts: "2026-11-13T10:00:00", subject: "x", data: {}, hash: "h", prev_hash: "p" });
  const runs = foldRuns([e(9, "password_login"), e(8, "password_login"), e(7, "sso_login"), e(6, "remediation_approved"), e(5, "password_login")] as never);
  expect(runs.map((r) => r.length)).toEqual([3, 1, 1]);
  const more = foldRuns([e(4, "remediation_approved"), e(3, "remediation_approved"), e(2, "remediation_failed"), e(1, "remediation_failed")] as never);
  expect(more.map((r) => r.length)).toEqual([2, 1, 1]);  // same kind folds; a failure never hides in a fold
  const bg = foldRuns([e(3, "break_glass_login"), e(2, "password_login"), e(1, "sso_login")] as never);
  expect(bg.map((r) => r.length)).toEqual([1, 2]);  // nothing joins a failure's run either
});

it("remediation: jobs for one package stay together, in the order they arrived", () => {
  const j = (id: string, k: string) => ({ id, action_key: k } as Job);
  expect(byPackage([j("1", "a"), j("2", "b"), j("3", "a")]).map((g) => g.map((x) => x.id))).toEqual([["1", "3"], ["2"]]);
});

it("the palette's commands sit under headings", () => {
  expect(["home", "fixnow", "out", "view-x", "machine-1", "host-1", "device-m", "pkg-p", "vuln-CVE-1", "search"].map(cmdGroup))
    .toEqual(["Go to", "Shortcuts", "Account and help", "Saved views", "Machines", "Machines", "Devices", "Packages", "Vulnerabilities", "Search"]);
});

it("planning a fix on more than two machines lists them all first", async () => {
  const calls = serve({ "POST /api/remediation/jobs/batch": { jobs: [{ id: "j3" }], errors: [] } });
  wrap(<PlanFixButton ecosystem="deb" pkg="curl" assetIds={["a", "b", "c"]} names={["web-1", "web-2", "web-3"]} label="Plan fix on 3 test machines" />);
  await userEvent.click(screen.getByRole("button", { name: /Plan fix on 3 test machines/ }));
  expect(calls.some((c) => c.method === "POST")).toBe(false);  // nothing yet
  expect(screen.getByRole("alertdialog")).toHaveTextContent(/web-1, web-2, web-3/);
  await userEvent.click(screen.getByRole("button", { name: "Plan on 3 machines" }));
  await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(1));
});

it("Fix first names the top fixes it can't plan, with their priority", async () => {
  serve({ "GET /api/summary": { assets: 2, open_by_priority: { "fix-now": 1 }, attention: [], hosts_not_reporting: 0, agents_need_attention: 0,
    top_actions: [{ ...ACTION, ecosystem: "Maven", package: "org.apache.logging.log4j:log4j-core", plannable: false, kev: true, max_score: 100 }] },
    "GET /api/settings": { production_remediation_allowed: true }, "GET /api/assets": [], "GET /api/coverage": { assessed: 0, inventory_only: 0, not_assessed: [] } });
  wrap(<Home />);
  expect(await screen.findByRole("link", { name: "log4j-core" })).toHaveAttribute("href", expect.stringMatching(/package=org\.apache\.logging\.log4j/));
  expect(screen.getAllByText("Fix now").length).toBeGreaterThan(0);  // its priority as a pill, with KEV beside it
});

it("Fix first names an urgent fix it can't plan above the cards, and a less urgent one after them", async () => {
  serve({ "GET /api/summary": { assets: 3, open_by_priority: { "fix-now": 1, next: 2 }, attention: [], hosts_not_reporting: 0, agents_need_attention: 0,
    top_actions: [{ ...ACTION, package: "curl", max_score: 60 },
      { ...ACTION, ecosystem: "Maven", package: "org.apache.logging.log4j:log4j-core", plannable: false, kev: true, max_score: 100 },
      { ...ACTION, ecosystem: "Maven", package: "org.yaml:snakeyaml", plannable: false, max_score: 30 }] },
    "GET /api/settings": { production_remediation_allowed: true }, "GET /api/assets": [], "GET /api/coverage": { assessed: 0, inventory_only: 0, not_assessed: [] } });
  wrap(<Home />);
  const urgent = await screen.findByRole("link", { name: "log4j-core" });
  const later = screen.getByRole("link", { name: "snakeyaml" });
  expect(urgent.closest("p")).toHaveTextContent(/also urgent, and it can't be planned here/i);
  const order = (a: Element, b: Element) => a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING;
  const curl = screen.getAllByText(/curl/)[0]!;
  expect(order(urgent, curl)).toBeTruthy();  // above the first card
  expect(order(curl, later)).toBeTruthy();  // the less urgent one still follows
});

it("Fix first with nothing it can plan names them once, under the empty list, never as 'also urgent'", async () => {
  // review: production locked and no test machines put every fix "ahead" of no cards at all, low ones called urgent
  serve({ "GET /api/summary": { assets: 2, open_by_priority: { low: 1 }, attention: [], hosts_not_reporting: 0, agents_need_attention: 0,
    top_actions: [{ ...ACTION, package: "curl", plannable: false, max_score: 10 }] },
    "GET /api/settings": { production_remediation_allowed: true }, "GET /api/assets": [], "GET /api/coverage": { assessed: 0, inventory_only: 0, not_assessed: [] } });
  wrap(<Home />);
  expect((await screen.findByRole("link", { name: "curl" })).closest("p")).toHaveTextContent(/One more can't be planned here/);
  expect(screen.queryByText(/also urgent/i)).toBeNull();
});

it("agent updates: an agent with no version reported is named, never an empty label", () => {
  const a = (id: string, v: string | null) => ({ id, hostname: id, kind: "host", agent_update: "reinstall", agent_version: v } as unknown as Asset);
  render(<AgentUpdateSummary assets={[a("h1", "0.6.9"), a("h2", ""), a("h3", null)]} />);
  expect(screen.getByRole("listitem")).toHaveTextContent("3 machines: Agent versions 0.6.9 (1 machine) and unknown (2 machines) predate self-update.");
});

it("approve: a ring review lists every package any chosen machine changes, and on how many", () => {
  const j = (pk: string[]) => ({ summary: "Upgrade curl to 8.5 on h", packages: pk.map((name) => ({ name, from: "8.4", to: "8.5" })) });
  render(<PackageList job={j(["libcurl4t64"])} jobs={[j(["libcurl4t64"]), j(["libcurl4t64", "curl"])]} />);
  expect(screen.getByRole("list", { name: "Packages this fix changes" })).toHaveTextContent(/libcurl4t64 8\.4 → 8\.5curl 8\.4 → 8\.5on 1 of 2 machines/);
});

it("a rolled-back job says in plain words which service didn't come back, with the machine's own text kept", () => {
  expect(plainRefusal("Change failed and was rolled back: billing-api.service active after change failed: service is activating, restarted 11 times since the change"))
    .toBe("billing-api didn't start properly after the upgrade (restarted 11 times), so the change was rolled back.");
  expect(plainRefusal("nginx.service active after change failed: inactive")).toBe("nginx didn't start properly after the upgrade, so the change was rolled back.");
});

it("rollouts: a canary that failed and was then fixed counts as fixed, so the broad ring can be approved", () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Debian:12|openssl", hostname: asset_id } as unknown as Job);
  const assets = [{ id: "c1", ring: 0 }, { id: "b1", ring: 1 }] as Asset[];
  // newest first, as the API lists them: B fixed c1 after A failed there
  render(<ul><RolloutCard jobs={[job("C", "b1", "planned"), job("B", "c1", "succeeded"), job("A", "c1", "rolled_back")]} assets={assets} onApprove={() => {}} /></ul>);
  expect(screen.getByRole("listitem", { name: "openssl rollout" })).toHaveTextContent(/Canary 1 of 1 fixed/);
  expect(screen.getByRole("button", { name: /Approve broad \(1\)/ })).toBeEnabled();
});

it("rollouts: inside each ring, what broke comes first, then what waits, then what's running, then what's done", async () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Debian:12|openssl", hostname: asset_id } as unknown as Job);
  const assets = [{ id: "b1", ring: 1 }, { id: "b2", ring: 1 }, { id: "b3", ring: 1 }, { id: "b4", ring: 1 }] as Asset[];
  render(<ul><RolloutCard jobs={[job("1", "b1", "succeeded"), job("2", "b2", "dispatched"), job("3", "b3", "planned"), job("4", "b4", "failed")]} assets={assets}
    card={(j) => <li key={j.id}>machine {j.asset_id}</li>} /></ul>);
  expect(screen.getAllByText(/^machine /).map((e) => e.textContent)).toEqual(["machine b4", "machine b3", "machine b2", "machine b1"]);
});

it("approve: a machine whose ring has a failure for this fix says so first, in either dialog", () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Ubuntu:24.04|curl", hostname: asset_id } as unknown as Job);
  const byId = new Map([["c1", { ring: 0 }], ["b1", { ring: 1 }], ["b2", { ring: 1 }]].map(([k, v]) => [k, v] as [string, Asset]));
  // newest first: b1 failed; c1 failed once and was then fixed (not counted); the canary ring's failure isn't the broad ring's
  const jobs = [job("4", "b2", "planned"), job("3", "b1", "failed"), job("2", "c1", "succeeded"), job("1", "c1", "rolled_back")];
  expect(ringFailures(jobs, jobs[0]!, byId).map((j) => j.id)).toEqual(["3"]);
  expect(ringFailures(jobs, jobs[2]!, byId)).toEqual([]);
  render(<ApproveDialog job={{ summary: "Upgrade curl", hostname: "b2" }} ringFailed={[jobs[1]!]} onOpenChange={() => {}} onConfirm={() => {}} />);
  expect(screen.getByRole("alertdialog")).toHaveTextContent(/^Approve this fix\?.*This fix didn't work on b1 in this ring/);
});

it("approve: after a failure in the ring, approving waits until the person says they reviewed it", async () => {
  const failed = { id: "3", asset_id: "b1", status: "failed", action_key: "Ubuntu:24.04|curl", hostname: "b1" } as unknown as Job;
  render(<ApproveDialog job={{ summary: "Upgrade curl", hostname: "b2" }} ringFailed={[failed]} onOpenChange={() => {}} onConfirm={() => {}} />);
  const go = screen.getByRole("button", { name: "Approve and run" });
  expect(go).toBeDisabled();
  await userEvent.click(screen.getByRole("checkbox", { name: "I've reviewed why it didn't work" }));
  expect(go).toBeEnabled();
});

it("approve: the several-machines dialog also waits for the review tick, and asks again each time it opens", async () => {
  const j = (id: string, asset_id: string, status: Job["status"]) => ({ ...job(status), id, asset_id, hostname: asset_id, action_key: "Ubuntu:24.04|curl" });
  const host = (id: string, ring: number) => ({ id, ring, kind: "host", hostname: id, health_units: ["x"], sandbox: true, open_by_priority: {} });
  serve({ "GET /api/remediation/jobs": [j("4", "b3", "planned"), j("3", "b2", "planned"), j("2", "b1", "failed"), j("1", "c1", "succeeded")],
    "GET /api/assets": [host("c1", 0), host("b1", 1), host("b2", 1), host("b3", 1)], "GET /api/settings": {}, "GET /api/me": { email: "a@b.c", admin: true },
    "GET /api/windows-updates": [] });
  wrap(<RemediationPage />);
  const open = async () => userEvent.click(await screen.findByRole("button", { name: /Approve broad/ }));
  await open();
  const go = screen.getByRole("button", { name: "Approve 2 machines and run" });
  expect(go).toBeDisabled();
  await userEvent.click(screen.getByRole("checkbox", { name: "I've reviewed why it didn't work" }));
  expect(go).toBeEnabled();
  await userEvent.keyboard("{Escape}");
  await open();
  expect(screen.getByRole("button", { name: "Approve 2 machines and run" })).toBeDisabled();
});

it("rollouts: the machine a fix didn't work on is named on the card, not only counted inside the folded list", () => {
  const job = (id: string, asset_id: string, status: Job["status"]) => ({ id, asset_id, status, action_key: "Ubuntu:24.04|curl", hostname: asset_id } as unknown as Job);
  render(<ul><RolloutCard jobs={[job("3", "b2", "planned"), job("2", "b1", "failed"), job("1", "c1", "succeeded")]} assets={[{ id: "c1", ring: 0 }, { id: "b1", ring: 1 }, { id: "b2", ring: 1 }] as Asset[]} /></ul>);
  expect(screen.getByRole("listitem", { name: "curl rollout" })).toHaveTextContent(/Didn't work on b1: review before approving more/);
});

it("a first authenticator added while signed in asks for the password, and sends it", async () => {
  const sent: unknown[][] = [];
  render(<MfaEnrol setup={{ setup: "s", secret: "ABC", uri: "otpauth://totp/x?secret=ABC" }} pending={false} password onCode={(...a) => sent.push(a)} />);
  await userEvent.type(screen.getByLabelText("Current password"), "a long pass phrase");
  await userEvent.type(screen.getByLabelText(/Code from the app/), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  expect(sent).toEqual([["123456", undefined, "a long pass phrase"]]);
});

// ---- macOS (tasks/todo-macos.md T9) ----
const MAC_APP_REFUSAL = "Nimstead doesn't update Mac apps yet. Update with the app's own updater or your MDM; the next report closes these findings.";

it("Fix first names a Mac's update among those it can't plan, and says who updates Macs", async () => {
  serve({ "GET /api/summary": { assets: 2, open_by_priority: { next: 2 }, attention: [], hosts_not_reporting: 0, agents_need_attention: 0,
    top_actions: [{ ...ACTION, package: "curl", max_score: 60 }, { ...ACTION, ecosystem: "Apple", package: "macOS 26", fixed_version: "26.7.3", plannable: false, max_score: 40 }] },
    "GET /api/settings": { production_remediation_allowed: true }, "GET /api/assets": [], "GET /api/coverage": { assessed: 0, inventory_only: 0, not_assessed: [] } });
  wrap(<Home />);
  const mac = await screen.findByRole("link", { name: "macOS 26" });
  expect(mac.closest("p")).toHaveTextContent(/One more can't be planned here: .*macOS 26\. Nimstead doesn't update Macs yet: Software Update, an app's own updater or your MDM does/);
  expect(screen.queryByRole("button", { name: /Plan fix.*macOS/ })).not.toBeInTheDocument();
});

it("Fix first says nothing about Macs when no fix is a Mac's", async () => {
  serve({ "GET /api/summary": { assets: 2, open_by_priority: { next: 1 }, attention: [], hosts_not_reporting: 0, agents_need_attention: 0,
    top_actions: [{ ...ACTION, package: "curl", plannable: false, max_score: 10 }] },
    "GET /api/settings": { production_remediation_allowed: true }, "GET /api/assets": [], "GET /api/coverage": { assessed: 0, inventory_only: 0, not_assessed: [] } });
  wrap(<Home />);
  await screen.findByRole("link", { name: "curl" });
  expect(screen.queryByText(/update Macs/)).toBeNull();
});

it("Findings: a Mac finding gives the refusal words and says how its app rule was proven", () => {
  serve({});
  const f = { id: "f1", asset_id: "a1", hostname: "mac-1", ecosystem: "MacApp", package: "google:chrome", installed_version: "158.0.8127.108", fixed_version: "158.0.8127.110",
    vuln_id: "CVE-1", advisory_ids: [], summary: "", cvss: null, epss: null, kev: false, score: 50, priority: "next", reasons: [], status: "open",
    first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-08T00:00:00", resolved_at: null, due: null, setting_fix: false, plannable: false,
    refusal: MAC_APP_REFUSAL, rule_evidence: "real name" } as unknown as Finding;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(meQ.queryKey, ME);
  render(<QueryClientProvider client={qc}><FindingDetail f={f} /></QueryClientProvider>);
  expect(screen.getByText(MAC_APP_REFUSAL)).toBeInTheDocument();
  expect(screen.getByText(/seen on a real Mac/)).toBeInTheDocument();
  expect(screen.queryByText(/registry/)).not.toBeInTheDocument();
});
