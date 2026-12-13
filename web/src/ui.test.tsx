import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { NotificationsSection } from "./integrations";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { AgentUpdateSummary, AssetRow, SbomUpload } from "./assets";
import { ApproveDialog, PlanFixButton } from "./remediation";
import { ADMIN_ONLY_ID, APPROVE_COPY, meQ, type Asset } from "./lib";
import { InstallCommands } from "./onboarding";
import { PlatformSection } from "./settings";
import { TargetReportView, TargetRow, type TargetReport } from "./targets";
import { PriorityPill } from "./ui";

it("priority pill carries a text label, not just colour", () => {
  render(<PriorityPill priority="fix-now" count={3} />);
  expect(screen.getByText("Fix now")).toBeInTheDocument();
  expect(screen.getByText("3")).toBeInTheDocument();
});

it("onboarding shows the Linux, macOS, Windows and Python commands", () => {
  render(<InstallCommands origin="http://localhost:5173" token="nme_t0k" />);
  // install.sh serves Linux and macOS alike: one line, named for both
  expect(screen.getByText(/export NIMSTEAD_TOKEN=nme_t0k; curl -fsSL http:\/\/localhost:5173\/install\.sh \| sudo --preserve-env=NIMSTEAD_TOKEN sh/)).toBeInTheDocument();
  expect(screen.getByText("Linux or macOS, one line in a terminal")).toBeInTheDocument();
  expect(screen.getByText(/export NIMSTEAD_TOKEN=nme_t0k; python3 nimstead_agent\.py enroll --server http:\/\/localhost:5173 &&/)).toBeInTheDocument();
  expect(screen.getAllByRole("button", { name: "Copy" })).toHaveLength(3);
});

it("approve dialog states exactly what will happen", () => {
  render(<ApproveDialog job={{ summary: "Upgrade openssl", hostname: "web-1" }} onOpenChange={() => {}} onConfirm={() => {}} error="Production remediation is disabled" />);
  expect(screen.getByRole("alertdialog", { name: "Approve this fix?" })).toBeInTheDocument();
  expect(screen.getByText(APPROVE_COPY)).toBeInTheDocument();
  expect(screen.getByText(/Saves a rollback copy of each package, upgrades, runs the machine's health checks if it has any, and rolls back automatically on failure\. Success is confirmed by the next inventory\./)).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Production remediation is disabled");
  expect(screen.getByRole("button", { name: "Approve and run" })).toBeEnabled();
});

it("approving your own plan says so before you approve", () => {
  const r = render(<ApproveDialog job={{ summary: "Upgrade openssl", hostname: "web-1" }} ownPlan onOpenChange={() => {}} onConfirm={() => {}} />);
  expect(screen.getByText(/You planned this fix\. Approving it yourself is recorded as self-approved/)).toBeInTheDocument();
  r.unmount();
  render(<ApproveDialog job={{ summary: "Upgrade openssl", hostname: "web-1" }} onOpenChange={() => {}} onConfirm={() => {}} />);
  expect(screen.queryByText(/You planned this fix/)).not.toBeInTheDocument();
});

it("settings show when the last alert delivery failed", async () => {
  const body = { webhook_set: true, webhook_host: "hooks.slack.com", webhook_format: "slack", emails: [], email_available: false, last_delivery_failed: true,
    recent: [{ ts: new Date().toISOString(), kind: "remediation_rolled_back", channel: "webhook", urgent: false, ok: false, error: "RuntimeError: webhook returned HTTP 500" }] };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status: 200 })));
  render(<QueryClientProvider client={new QueryClient()}><NotificationsSection /></QueryClientProvider>);
  expect(await screen.findByText("Last delivery failed")).toBeInTheDocument();
  expect(screen.getByText(/webhook returned HTTP 500/)).toBeInTheDocument();
  expect(screen.getByLabelText(/^Webhook URL/)).toHaveAttribute("placeholder", "Unchanged"); // the saved URL is never echoed back
  vi.unstubAllGlobals();
});

it("the weekly summary is off until switched on, and saves with the alert settings", async () => {
  const body = { webhook_set: true, webhook_host: "hooks.slack.com", webhook_format: "slack", emails: [], emails_confirmed: [], email_available: false,
    last_delivery_failed: false, weekly_summary: false, recent: [] };
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<QueryClientProvider client={new QueryClient()}><NotificationsSection /></QueryClientProvider>);
  const box = await screen.findByRole("checkbox", { name: /Weekly summary/ });
  expect(box).not.toBeChecked();
  await userEvent.click(box);
  await userEvent.click(screen.getByRole("button", { name: "Save alert settings" }));
  const put = (fetchMock.mock.calls as unknown as [string, RequestInit][]).find(([, init]) => init?.method === "PUT")!;
  expect(JSON.parse(String(put[1].body))).toMatchObject({ weekly_summary: true });
  vi.unstubAllGlobals();
});

const signedIn = (admin: boolean) => {
  const qc = new QueryClient();
  qc.setQueryData(meQ.queryKey, { email: "a@example.com", org: "Acme", admin, origin: "password", mfa: admin, recovery_codes_left: 10 });
  return qc;
};

it("SBOM upload is for admins only: replacing an SBOM resolves findings", () => {
  render(<QueryClientProvider client={signedIn(false)}><SbomUpload a={{ id: "a1", hostname: "billing" } as Asset} /></QueryClientProvider>);
  expect(screen.getByRole("button", { name: "Upload SBOM for billing" })).toHaveAttribute("aria-disabled", "true");
});

it("SBOM upload posts the raw file and announces the counts", async () => {
  const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ components: 5, mapped: 4, unique_packages: 3, skipped: {}, open: 2, resolved: 1 }), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const asset = { id: "a1", hostname: "billing", kind: "application" } as Asset;
  render(<QueryClientProvider client={signedIn(true)}><SbomUpload a={asset} /></QueryClientProvider>);
  expect(screen.getByRole("button", { name: "Upload SBOM for billing" })).toBeEnabled();
  const bom = '{"bomFormat":"CycloneDX"}';
  await userEvent.upload(screen.getByTestId("sbom-file-a1"), new File([bom], "bom.json", { type: "application/json" }));
  expect(await screen.findByRole("status")).toHaveTextContent("4 of 5 components recognised (3 unique packages), 1 skipped. 2 open findings, 1 resolved.");
  expect(fetchMock).toHaveBeenCalledWith("/api/assets/a1/sbom", expect.objectContaining({ method: "POST", body: bom }));
  vi.unstubAllGlobals();
});

it("SBOM upload shows the server's rejection", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "Invalid SBOM: Not a CycloneDX JSON document" }), { status: 422 })));
  render(<QueryClientProvider client={signedIn(true)}><SbomUpload a={{ id: "a1", hostname: "billing" } as Asset} /></QueryClientProvider>);
  await userEvent.upload(screen.getByTestId("sbom-file-a1"), new File(["{}"], "x.json"));
  expect(await screen.findByRole("alert")).toHaveTextContent("Not a CycloneDX JSON document");
  vi.unstubAllGlobals();
});

it("unverified target shows the TXT record and a Verify button", () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ email: "a@b.c", org: "o", admin: true }), { status: 200 })));
  const t = { id: "t1", hostname: "www.example.com", kind: "external", verified: false, txt_name: "_nimstead-verify.www.example.com", txt_value: "nimstead-verify=abc", open_by_priority: {}, last_seen: "2026-01-01T00:00:00" } as Asset;
  render(<QueryClientProvider client={new QueryClient()}><TargetRow t={t} onDelete={() => {}} /></QueryClientProvider>);
  expect(screen.getByText("Unverified")).toBeInTheDocument();
  expect(screen.getByText("_nimstead-verify.www.example.com")).toBeInTheDocument();
  expect(screen.getByText("nimstead-verify=abc")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /^Verify/ })).toBeInTheDocument();
  vi.unstubAllGlobals();
});

it("a target's report says a dropped port wasn't checked and grades each finding", () => {
  const r: TargetReport = {
    headline: { status: "vulnerable", text: "VULNERABLE: 1 issue across 1 endpoint. 1 checks couldn't be determined." },
    vulnerable: [{ product: "tcp/6379 Redis", grade: "reasonable", action: "Bind Redis to localhost.", raise_confidence: "A credentialed or agent check reads the host directly.", vulnerabilities: [{ id: "NIM-EXPOSED-REDIS" }] }],
    undetermined: [{ reason: "port-filtered", why: "the port didn't answer in time", what_to_do: "Check the firewall", count: 1, examples: ["NIM-EXPOSED-RDP"] }],
    coverage: { sources: [{ label: "tcp/3389 Remote Desktop", state: "filtered", error: "did not answer (dropped)" }, { label: "tcp/23 Telnet", state: "closed", error: null }],
                statements: ["Some ports were dropped rather than refused: those checks are not clean results, only undetermined."] },
  };
  render(<TargetReportView r={r} />);
  expect(screen.getByText(/VULNERABLE: 1 issue/)).toBeInTheDocument();
  expect(screen.getByText("reasonable")).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /3389.*no answer: not checked/ })).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /Telnet.*refused/ })).toBeInTheDocument();
  expect(screen.getByText(/Couldn't determine \(1\):/)).toBeInTheDocument();
});

it("a target's report says whether its HTTPS key exchange is quantum-safe", () => {
  const row = (k: string | null) => ({ label: "tcp/443 TLS", state: "open", error: null, key_exchange: k });
  const r = (k: string | null): TargetReport => ({ headline: { status: "clean", text: "" }, vulnerable: [], undetermined: [], coverage: { sources: [row(k)], statements: [] } });
  const { unmount } = render(<TargetReportView r={r("X25519MLKEM768")} />);
  expect(screen.getByRole("row", { name: /443.*answered · quantum-safe key exchange \(X25519MLKEM768\)/ })).toBeInTheDocument();
  unmount();
  render(<TargetReportView r={r("x25519")} />);
  expect(screen.getByRole("row", { name: /443.*not quantum-safe: classical key exchange \(x25519\)/ })).toBeInTheDocument();
});

it("admin-only buttons stay focusable, explain themselves and do nothing for non-admins", async () => {
  const fetchMock = vi.fn(async (_url: string) => new Response(JSON.stringify({ email: "a@b.c", org: "o", admin: false }), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<QueryClientProvider client={new QueryClient()}><p id={ADMIN_ONLY_ID}>Read-only.</p><PlanFixButton ecosystem="deb" pkg="openssl" assetIds={["a1"]} /></QueryClientProvider>);
  const btn = screen.getByRole("button", { name: /Plan fix/ });
  expect(btn).toBeEnabled();  // reachable by keyboard and screen reader, unlike a disabled button
  expect(btn).toHaveAttribute("aria-disabled", "true");
  expect(btn).toHaveAccessibleDescription("Read-only.");
  await userEvent.click(btn);
  expect(fetchMock.mock.calls.filter(([url]) => String(url).includes("/remediation/jobs"))).toHaveLength(0);
  vi.unstubAllGlobals();
});

it("assets say once why agents are outdated and what happens next; each row keeps its tag", () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ email: "a@b.c", org: "o", admin: true }), { status: 200 })));
  const base = { id: "a1", hostname: "web-1", kind: "host", os_name: "Debian 13", criticality: "medium", internet_facing: false, sandbox: false, ring: 1, health_units: [], open_by_priority: {}, last_seen: "2026-01-01T00:00:00", agent_version: "0.2.0" } as unknown as Asset;
  const row = (a: Partial<Asset>) => render(<QueryClientProvider client={new QueryClient()}><ul><AssetRow a={{ ...base, ...a }} onPatch={() => {}} onDelete={() => {}} /></ul></QueryClientProvider>);
  const failed = row({ agent_update: "failed", agent_update_error: "self-update failed: new agent 0.3.0 failed its self-test" });
  expect(screen.getByText("Agent update failed")).toBeInTheDocument();
  failed.unmount();
  const summary = render(<AgentUpdateSummary assets={[
    { ...base, agent_update: "failed", agent_update_error: "self-update failed: new agent 0.3.0 failed its self-test" },
    { ...base, id: "a2", hostname: "web-2", agent_update: "reinstall", agent_version: "0.1.3" },
    { ...base, id: "a3", hostname: "web-3", agent_update: "reinstall", agent_version: "0.1.3" },
  ] as Asset[]} />);
  expect(screen.getByText(/failed its self-test/)).toBeInTheDocument();
  // the same reason is said once, naming every machine it applies to
  expect(screen.getAllByText(/can't update itself. Rerun the install command/)).toHaveLength(1);
  expect(screen.getByText("2 machines:")).toBeInTheDocument();
  expect(screen.getByText("web-2,")).toHaveClass("whitespace-nowrap");  // names wrap whole, never mid-name
  summary.unmount();
  row({ agent_update: "current" });
  expect(screen.queryByText(/Agent (outdated|update)/)).not.toBeInTheDocument();
  vi.unstubAllGlobals();
});

it("settings say when a platform update is available and when one failed", () => {
  const base = { version: "0.3.0", latest: "0.3.1", latest_url: "https://github.com/Nimstead/assure/releases/tag/v0.3.1", update_available: true,
    checked: "2026-10-28T12:00:00", last_update: null, channel: "beta" as const, running_channel: "preview" as const, latest_channel: "beta" };
  const r = render(<PlatformSection p={base} />);
  expect(screen.getByRole("link", { name: "0.3.1 (beta) is available" })).toHaveAttribute("href", base.latest_url);
  expect(screen.getByText(/beta and stable releases/)).toBeInTheDocument();
  r.unmount();
  render(<PlatformSection p={{ ...base, update_available: false, latest: "0.3.0", last_update: { outcome: "rolled_back", from: "0.3.0", to: "0.3.1", error: "health check failed" } }} />);
  // past news, so plain text rather than an alert announced on every visit
  expect(screen.getByText(/Update failed and was rolled back \(0\.3\.0 → 0\.3\.1\): health check failed/)).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a forward-only fix says it can't be undone before approval (plan T22)", () => {
  render(<ApproveDialog job={{ summary: "Update 7-zip:7-zip to 24.09 on pc-1 (forward-only: can't be undone)", hostname: "pc-1", forward_only: true }} onOpenChange={() => {}} onConfirm={() => {}} />);
  expect(screen.getByRole("alertdialog", { name: "Approve a fix that can't be undone?" })).toBeTruthy();
  expect(screen.getByText(/no automatic rollback/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Approve: it can't be undone" })).toBeTruthy();
});

it("the drawer's owner field saves the tidied name on Enter, and an owner-only save re-ranks nothing", async () => {
  const qc = signedIn(true);
  const a = { id: "a1", hostname: "web-1", kind: "host", os_name: "Debian 13", criticality: "medium", internet_facing: false, sandbox: false, ring: 1,
    health_units: [], open_by_priority: {}, last_seen: "2026-01-01T00:00:00", owner: null } as unknown as Asset;
  const onPatch = vi.fn();
  const { rerender } = render(<QueryClientProvider client={qc}><ul><AssetRow a={a} owners={["Payments"]} onPatch={onPatch} onDelete={() => {}} inDrawer /></ul></QueryClientProvider>);
  const field = screen.getByRole("combobox", { name: "Owner" });
  await userEvent.type(field, "  Payments   team {Enter}");
  expect(onPatch).toHaveBeenCalledWith({ owner: "Payments team" });
  rerender(<QueryClientProvider client={qc}><ul><AssetRow a={{ ...a, owner: "Payments team" }} owners={["Payments"]} onPatch={onPatch} onDelete={() => {}} inDrawer saved reranked={false} /></ul></QueryClientProvider>);
  expect(screen.getByText("Saved.")).toBeInTheDocument();
  expect(screen.queryByText(/re-ranked/)).toBeNull();
});
