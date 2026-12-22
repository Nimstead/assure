import { useEffect } from "react";
import { queryOptions, useQuery, type QueryClient } from "@tanstack/react-query";

// ---- types (mirror api/src/nimstead/app.py) ---------------------------------
export const PRIORITIES = ["fix-now", "next", "planned", "low"] as const;
export type Priority = (typeof PRIORITIES)[number];
export type Status = "open" | "resolved" | "accepted";
export type Criticality = "low" | "medium" | "high" | "critical";

export interface HostFacts {
  edition_id?: string; esu?: boolean | null; os_unmatched?: string;
  wsus?: string | null; wufb_quality_deferral_days?: number | null; pending_reboot?: boolean; last_update_success?: string | null;
  [k: string]: unknown;
}

/** Where a Windows host gets its updates from, in one line, or "" when the agent hasn't said (plan T12). */
export function updateSource(f?: HostFacts): string {
  if (!f || (f.wsus === undefined && !f.last_update_success)) return "";
  const from = f.wsus ? `Updates from WSUS (${f.wsus})` : "Updates from Windows Update";
  const defer = f.wufb_quality_deferral_days ? `, deferred ${f.wufb_quality_deferral_days} days by policy` : "";
  // Windows reports 1601-01-01 (its zero date) when nothing has ever been installed: seen on real VMs as "426 years ago"
  const never = f.last_update_success?.startsWith("1601-");
  const last = f.last_update_success ? (never ? " · nothing installed through it yet" : ` · last installed ${relativeTime(f.last_update_success)}`) : "";
  return from + defer + last;
}

/** Whether a Linux host or a Mac installs updates by itself, in one line, or "" where that isn't read (DECISIONS 203). */
export function autoUpdates(a: Pick<Asset, "auto_updates">): string {
  const u = a.auto_updates;
  return !u ? "" : u.state === "on" ? `Installs updates by itself (${u.how})` : `Automatic updates ${u.state === "off" ? "are off" : "not known"}: ${u.how}`;
}

/** Where one container runs, or what one host runs (DECISIONS 139): an image lists its hosts, a host its images. */
export interface ContainerRun { name: string; runtime: string; ref: string; since: string; host_id?: string; hostname?: string; image_id?: string }
export interface Asset {
  id: string; hostname: string; os_name: string; ecosystem: string; kind: "host" | "application" | "external" | "device" | "image";
  criticality: Criticality; internet_facing: boolean; directory_source?: boolean; sandbox: boolean; ring: 0 | 1; health_units: string[];
  owner?: string | null; // the team accountable for it (DECISIONS 145)
  first_seen: string; last_seen: string; open_by_priority: Partial<Record<Priority, number>>;
  apps?: { assessed: number; inventory_only: number }; // Windows hosts: installed apps checked against those only listed
  auto_updates?: { state: "on" | "off" | "unknown"; how: string } | null; // Linux hosts and Macs only
  agent_version?: string; agent_outdated?: boolean; agent_update?: AgentUpdate; agent_update_error?: string | null; not_reporting?: boolean; // hosts only
  tls_group?: string | null; tls_group_problem?: string | null; // hosts only: the TLS key exchange of the agent's link to this server
  facts?: HostFacts; // hosts only: what the agent reports about the host itself
  verified?: boolean; verified_at?: string | null; txt_name?: string; txt_value?: string; proof_path?: string; // external targets only
  // container images only: where it runs, and whether its packages could be read (an unread image is never clean)
  image_id?: string | null; running_on?: ContainerRun[]; hosts_total?: number; packages_read?: boolean; not_read_why?: string | null;
  read?: ReadLine[]; // images: what was read, source by source (its OS packages, then its applications: DECISIONS 155)
  containers?: ContainerRun[]; containers_total?: number; // hosts: the containers running on it; images: how many run it
}
/** One source of what was read in an image: its package list, or one ecosystem of what its build added. */
export interface ReadLine { source: string; state: "ok" | "partial" | "failed" | "off"; count?: number; error?: string }
/** The application sources an agent reads inside an image (agent 0.9.0+), by their collection line names. */
export const APP_SOURCES: Record<string, string> = { python_packages: "Python", npm_packages: "npm", java_archives: "Java", go_modules: "Go" };
/** A short label for a language ecosystem a package belongs to ("" for a distribution's own packages). */
export const APP_ECOSYSTEMS: Record<string, string> = { PyPI: "Python", npm: "npm", Maven: "Java", Go: "Go" };
// What happens to a host's agent next (app.py agent_update_status)
export type AgentUpdate = "current" | "updating" | "failed" | "paused" | "off" | "reinstall";
export const AGENT_UPDATE: Record<Exclude<AgentUpdate, "current">, { label: string; why: (a: Asset) => string }> = {
  updating: { label: "Agent updating", why: (a) => `Agent ${a.agent_version} will replace itself with this server's signed release at its next run.` },
  failed: { label: "Agent update failed", why: (a) => `${a.agent_update_error ?? "The last self-update failed."} The agent kept running ${a.agent_version} and will try again at its next run.` },
  paused: { label: "Agent update paused", why: () => "Agent updates are paused for your organisation (Settings)." },
  off: { label: "Agent outdated", why: () => "Automatic agent updates are switched off. Rerun the install command to update it; the enrolment is kept." },
  reinstall: { label: "Agent outdated", why: (a) => `${a.agent_version ? `Agent ${a.agent_version}` : "This agent"} can't update itself. Rerun the install command on this host once; the enrolment is kept, and later versions update automatically.` },
};
export type LinkState = "safe" | "classical" | "unknown";
/** Whether host a's link to this server is quantum-safe, judged by its TLS key-exchange group (hybrid ML-KEM or not), in words. */
export function linkState(a: Pick<Asset, "tls_group" | "tls_group_problem">): { state: LinkState; label: string } {
  const g = a.tls_group;
  if (g && /mlkem/i.test(g)) return { state: "safe", label: `Quantum-safe link (${g})` };
  if (g === "classical") return { state: "classical", label: `Not quantum-safe: ${a.tls_group_problem ?? "this machine's OpenSSL has no ML-KEM"}. Update its OpenSSL` };
  if (g) return { state: "classical", label: `Not quantum-safe (${g}): update the reverse proxy or this machine's OpenSSL` };
  return { state: "unknown", label: `Can't tell: ${a.tls_group_problem ?? "this agent doesn't report it (0.13.0 or later does)"}` };
}
export interface Coverage { assessed: number; inventory_only: number; not_assessed: { name: string; publisher: string | null; hosts: number }[] }
export const coverageQ = { queryKey: ["coverage"], queryFn: () => api<Coverage>("/api/coverage") };
export interface SbomResult { components: number; mapped: number; unique_packages: number; skipped: Record<string, number>; open: number; resolved: number }
/** Return a display summary of mapped, unique, skipped, open, and resolved counts in r. */
export const sbomSummary = (r: SbomResult) =>
  `${r.mapped} of ${r.components} components recognised (${r.unique_packages} unique packages), ${r.components - r.mapped} skipped. ${r.open} open finding${r.open === 1 ? "" : "s"}, ${r.resolved} resolved.`;
export interface Finding {
  id: string; asset_id: string; hostname: string; ecosystem: string; package: string;
  /** The asset's kind: an "image" finding is fixed by a rebuild, never planned. Drawer only for an image: how, and where it runs. */
  asset_kind?: Asset["kind"]; rebuild?: string | null; runs_on?: string[] | null;
  /** Drawer only: where an application package sits (a jar inside a jar, a venv, a binary); empty for a distribution's packages. */
  locations?: string[];
  installed_version: string; fixed_version: string | null; setting_fix: boolean; plannable?: boolean;
  /** Why its fix is never planned, in the server's words (a Mac's), or null. */
  refusal?: string | null;
  /** Drawer only: the upgrade that clears every open finding for this package on this host. */
  package_fix?: { version: string; open: number } | null; vuln_id: string; advisory_ids: string[];
  rule_evidence?: "proven" | "real name" | "pattern" | null;
  summary: string | null; cvss: number | null; epss: number | null; kev: boolean; score: number;
  priority: Priority; reasons: string[]; status: Status; first_seen: string; last_seen: string;
  resolved_at: string | null;
  /** The vendor's release date of the fix ("2026-11-10") and its rating, where held; Cyber Essentials' view by the evidence
   * pack's rules: why it is in scope, which date its 14 days run from, and their last day (null: out of scope, no fix, or not open). */
  released?: string | null; vendor_severity?: string | null;
  ce_scope?: "vendor" | "cvss" | "kev" | "unrated" | null; ce_clock?: "release" | "fix_seen" | "detection" | null; ce_due?: string | null; ce_late?: boolean | null;
  /** Deadline from the SLA in force when it was first detected (ISO date); null once resolved or accepted. */
  due: string | null;
  /** Drawer only: the tracker ticket its fix is in (DECISIONS 150). */
  ticket?: TicketLink | null;
  /** What runs (DECISIONS 161): listening, loaded, not loaded, or fixed on disk but still running the old copy; null = unknown. */
  runtime?: RuntimeState | null;
  /** Drawer only: the programs behind runtime and the read it rests on; null when the host has never sent a read. */
  running?: FindingRunning | null;
}
export type RuntimeState = "listening" | "loaded" | "not_loaded" | "restart";
export const RUNTIME_STATES: readonly RuntimeState[] = ["listening", "loaded", "not_loaded", "restart"];
export const RUNTIME_LABEL: Record<RuntimeState, string> = { listening: "Listening", loaded: "Loaded", not_loaded: "Not loaded", restart: "Restart to finish" };
export interface RunningProgram { name: string; users: string[]; listen: string[]; loads: string[]; replaced: string[] }
export interface FindingRunning {
  state: RuntimeState | null; binary: string | null; binaries: string[]; reason: string | null; programs: RunningProgram[];
  read_at: string; read_state: "ok" | "partial" | "failed"; read_problem: string | null; since: string | null; covered: boolean;
}
/** What runs on a machine, as its agent last read it (GET /api/assets/{id}/runtime). */
export interface MachineRuntime {
  read_at: string; state: "ok" | "partial" | "failed"; problem: string | null; since: string | null; covered: boolean;
  programs: { name: string; unit: boolean; users: string[]; count: number; listen: string[]; replaced: string[]; loads: number }[];
  replaced: Record<string, { source: string; programs: string[] }>;
}
/** Whether a listening address ("0.0.0.0:443/tcp", "[::1]:53/udp") is reachable from other machines: anything but loopback. */
export const networkAddress = (a: string) => !/^(127\.|\[::1\]:|\[::ffff:127\.)/.test(a);
/** A ticket in the org's Jira or GitLab; the link is built by the server from the site URL. */
export interface TicketLink { key: string; url: string; state: "open" | "closed"; project: string }
export interface Action {
  /** One ticket per team behind this fix, where they reached the tracker. */
  tickets?: TicketLink[];
  /** fixed_version is null for a setting, which `summary` then describes. */
  ecosystem: string; package: string; fixed_version: string | null; hosts: string[]; asset_ids: string[]; vulns: string[];
  kev: boolean; max_score: number; summary: string | null;
  /** How it gets fixed: the same rules plan and approve apply. person_only is never approved by the trust ladder. */
  fix: string | null; plannable: boolean; person_only: boolean; forward_only: boolean;
  /** A fix already in flight for this package, if any: link to it rather than planning another. */
  job: { id: string; status: JobStatus } | null;
  /** Machines with that fix in flight; the rest can still be planned. */
  busy_asset_ids: string[];
  /** The newest failed attempt for this package, so Home doesn't offer the same plan blind. */
  last_attempt: { id: string; status: JobStatus; error: string | null; asset_id?: string } | null;
  /** Machines where a running program has loaded it, and where one listening on the network has (DECISIONS 161). */
  runtime?: { listening: number; loaded: number; not_loaded: number };
}
/** A fix on disk that a running program keeps from counting: restart it to finish (DECISIONS 161). */
export interface RestartToFinish { package: string; findings: number; kev: boolean; max_score: number; hosts: string[]; asset_ids: string[]; programs: string[] }
/** A container image with open findings: fixed by a rebuild bringing these packages, never planned (DECISIONS 141). */
export interface ImageToRebuild {
  asset_id: string; name: string; os_name: string; ecosystem: string; kev: boolean; max_score: number | null; findings: number;
  priority: Priority; hosts: string[]; fixes: { package: string; ecosystem?: string; fixed_version: string; vulns: number }[]; unfixed: number;
  ticket?: TicketLink | null;
}
export interface Summary {
  assets: number; open_by_priority: Partial<Record<Priority, number>>; top_actions: Action[]; attention: Job[];
  hosts_not_reporting: number; agents_need_attention: number; devices_with_issues?: number; images_to_rebuild?: ImageToRebuild[];
  restarts?: RestartToFinish[];
}

// ---- remediation -----------------------------------------------------------------
export type JobStatus = "planned" | "approved" | "dispatched" | "verifying" | "succeeded" | "failed" | "rolled_back" | "rollback_failed" | "not_fixed" | "aborted" | "cancelled";
export interface JobStep { step: string; ok: boolean; output?: string }
export interface Job {
  id: string; asset_id: string; hostname: string; status: JobStatus; manager: string; action_key: string;
  packages: unknown; finding_ids: string[]; summary: string; created_by: string; approved_by: string | null;
  created: string; updated: string; steps: JobStep[] | null; error: string | null;
  forward_only?: boolean; waits_for_window?: string | null; // plan T22, T40
  /** Linux jobs not yet run: the services the fix will restart, and programs it will leave running the old copy (DECISIONS 163). */
  restarts?: { services: string[]; left: string[] };
}
const JOB_GROUPS = [
  // what broke first, as on Fix first; then what waits on you; then what's running
  { key: "attention", title: "Needs attention", statuses: ["failed", "rolled_back", "rollback_failed", "not_fixed", "aborted"] },
  { key: "approval", title: "Needs approval", statuses: ["planned"] },
  { key: "progress", title: "In progress", statuses: ["approved", "dispatched", "verifying"] },
  { key: "done", title: "Done", statuses: ["succeeded", "cancelled"] },
] as const;
export const JOB_STATUS_LABEL: Record<JobStatus, string> = {
  planned: "Awaiting approval", approved: "Approved, waiting for the machine", dispatched: "Running on the machine", verifying: "Verifying",
  succeeded: "Fixed and verified", failed: "Didn't work", rolled_back: "Rolled back", rollback_failed: "Rollback failed",
  not_fixed: "Applied, still vulnerable", aborted: "Aborted", cancelled: "Cancelled",
};
/** Return the configured job groups with matching jobs, preserving each group's input order. */
export const groupJobs = (jobs: Job[]) =>
  JOB_GROUPS.map((g) => ({ ...g, jobs: jobs.filter((j) => (g.statuses as readonly string[]).includes(j.status)) }));
/** A job no one has finished with yet (remediate.py ACTIVE): one per package per machine. */
export const ACTIVE_JOB_STATUSES: readonly JobStatus[] = ["planned", "approved", "dispatched", "verifying"];
/** Running somewhere, so worth polling. */
export const isActiveJob = (j: Pick<Job, "status">) => j.status !== "planned" && ACTIVE_JOB_STATUSES.includes(j.status);
/** One cumulative update across the fleet (remediate.kb_fleet). The hosts and the plan come from kbHostsQ. */
export interface KbRow { kb: string; product: string; title: string; released: string | null; build: string; hosts: number; fixed: number; plan_note: string | null }
export interface KbHost { asset_id: string; hostname: string; build: string; ring: number; why: string; notes: string[]; job: { id: string; status: JobStatus } | null }
export const kbFleetQ = queryOptions({ queryKey: ["kb-fleet"], queryFn: () => api<KbRow[]>("/api/windows-updates") });
/** Build query options for host details keyed by the KB and product in r; API failures reject the query. */
export const kbHostsQ = (r: Pick<KbRow, "kb" | "product">) => queryOptions({
  queryKey: ["kb-fleet", r.kb, r.product],
  queryFn: () => api<KbRow & { missing: KbHost[]; plan_asset_ids: string[] }>(`/api/windows-updates/${r.kb}?product=${encodeURIComponent(r.product)}`),
});
export const jobsQ = queryOptions({ queryKey: ["jobs"], queryFn: () => api<Job[]>("/api/remediation/jobs") });
/** Address of a job card on the Remediation page. */
export const jobAnchor = (id: string) => `job-${id}`;

export const APPROVE_COPY = "Saves a rollback copy of each package, upgrades, runs the machine's health checks if it has any, and rolls back automatically on failure. Success is confirmed by the next inventory.";

/** "remediation_not_fixed" -> "Remediation not fixed". */
export const humaniseKind = (k: string) => { const t = k.replace(/_/g, " ").trim(); return t.charAt(0).toUpperCase() + t.slice(1); };

export interface LedgerEntry { seq: number; ts: string; kind: string; subject: string; hash: string; prev_hash: string; data: Record<string, unknown> }
export interface Control { framework: string; control: string; requirement: string; status: ControlStatus; evidence: string; exceptions?: number }
/** "no_activity": a timeliness control with nothing fixed or changed in the period and nothing overdue (DECISIONS 45). */
export type ControlStatus = "met" | "not_met" | "no_activity";
export interface EvidenceReport {
  controls: Control[]; period: { from: string; to: string };
  metrics: { resolved: number; resolved_within_sla: number; overdue_open: number; mttr_days: number | null; ce_in_scope_overdue?: number;
    /** Cyber Essentials' in-scope findings for each platform present, by the date their 14 days ran from. */
    ce_by_platform?: Record<string, { in_scope: number; from_release: number; from_fix_seen: number; from_detection: number }> };
  ledger: { head_hash: string; entries: number };
}
export interface EnrollToken { id: string; created: string; expires: string; revoked: boolean; sandbox: boolean; owner?: string | null }
/** The owner filters' "No owner" value: no real owner can hold a control character (the API refuses them). */
export const NO_OWNER = "\u0000none";
/** The org's owner names, as typed once and reused (the API keeps one spelling per name). */
export const ownersOf = (assets: Pick<Asset, "owner">[]) => [...new Set(assets.map((a) => a.owner).filter((o): o is string => !!o))].sort((x, y) => x.localeCompare(y));

// ---- progress over time (GET /api/progress, DECISIONS 146) -------------------------------------------------------------
export const PROGRESS_RANGES = [30, 90, 365] as const;
export interface ProgressDay { date: string; open: Record<Priority, number>; overdue: number; accepted: number }
export interface ProgressWeek { start: string; opened: number; resolved: number; partial: boolean }
export interface ProgressOwner {
  owner: string | null; open: number; fix_now: number; overdue: number; accepted: number; open_at_start: number;
  resolved: number; resolved_on_time: number; mean_days_to_resolve: number | null;
}
export interface Progress {
  start: string; end: string; days: ProgressDay[]; weeks: ProgressWeek[]; owners: ProgressOwner[]; totals: Omit<ProgressOwner, "owner">;
  basis: { entries: number; head_seq: number; head_hash: string; findings: number; no_ledger_record: number; mismatched: number; problems: string[] };
}
/** Progress over the last `days` UTC days, rebuilt from the ledger on each read (GET /api/progress). */
export const progressQ = (days: number) => queryOptions({ queryKey: ["progress", days], queryFn: () => api<Progress>(`/api/progress?days=${days}`) });
export interface Settings {
  remediation_mode: "suggest" | "approve" | "auto"; canary_soak_hours: number; production_remediation_allowed: boolean;
  agent_updates_paused: boolean; signed_agent_release: boolean; platform: Platform; sla_days: Record<Priority, number>;
  maintenance_window: MaintenanceWindow | null; reboot_deadline_hours: number;
}
/** When fixes may run (plan T40): days 0-6 = Monday-Sunday, start "HH:MM" local to tz, length in hours. */
export interface MaintenanceWindow { days: number[]; start: string; hours: number; tz: string }
// updates.status(): last_update is what deploy/update.sh last did on the Docker host
export interface Platform {
  version: string; latest: string | null; latest_url: string | null; update_available: boolean; checked: string | null;
  channel: "preview" | "beta" | "stable"; running_channel: "preview" | "beta" | "stable" | null; latest_channel: string | null;
  last_update: { outcome: "updated" | "rolled_back" | "rollback_failed" | "refused"; from?: string; to?: string; error?: string; at?: string } | null;
}
export interface SsoSettings {
  issuer: string; client_id: string; client_secret_set: boolean; domains: string[]; required: boolean; redirect_uri: string;
  domain_checks: { domain: string; verified: boolean; txt_name: string; txt_value: string }[];
}
export interface NotifySettings {
  webhook_set: boolean; webhook_host: string | null; webhook_format: "slack" | "json"; emails: string[]; emails_confirmed: string[]; email_available: boolean;
  last_delivery_failed: boolean; weekly_summary?: boolean; recent: { ts: string; kind: string; channel: string; urgent: boolean; ok: boolean; error: string | null }[];
}
/** Settings → Ticketing (DECISIONS 150-153). The token is never returned: token_set says whether one is saved. */
export interface TicketSettings {
  kind: "jira" | "gitlab"; site: string; user: string; token_set: boolean; default_project: string;
  routes: { owner: string; project: string }[]; min_priority: Priority; enabled: boolean; public_url: boolean;
  last_sync: { at: string; opened?: number; updated?: number; closed?: number; reopened?: number; failed?: number; waiting?: number;
    errors?: { ticket: string | null; title?: string; project?: string; error: string }[]; error?: string } | null;
  open_by_project: Record<string, number>; closed: number; owners: string[];
  failing: { key: string | null; project: string; title: string; error: string }[];
}
export interface TicketPreview {
  open: { project: string; title: string; priority: Priority }[]; update: number; close: number; reopen: number;
  tickets: number; findings: number; skipped: { owner: string | null; findings: number }[];
}
export const settingsQ = queryOptions({ queryKey: ["settings"], queryFn: () => api<Settings>("/api/settings") });

// ---- api ---------------------------------------------------------------------
/** API failure with HTTP status and display message. Status 0 represents a network failure. */
export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

/** Send a same-origin JSON request using the browser's session cookie.
 * @param path API URL path.
 * @param init Optional method and body; strings are sent verbatim, other truthy bodies are JSON-encoded.
 * @returns Parsed JSON typed as T, or undefined for HTTP 204. The generic does not validate the response.
 * @throws ApiError for network failure (status 0) or a non-success HTTP response; JSON parse errors propagate.
 */
export async function api<T>(path: string, init?: { method?: string; body?: unknown }): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method: init?.method,
      headers: init?.body ? { "Content-Type": "application/json" } : undefined,
      body: init?.body ? (typeof init.body === "string" ? init.body : JSON.stringify(init.body)) : undefined,
    });
  } catch {
    throw new ApiError(0, "Can't reach the server. Check your connection and try again.");
  }
  if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
  return res.status === 204 ? (undefined as T) : res.json();
}

/** FastAPI `detail` is a string, or a list of validation errors. */
async function errorMessage(res: Response): Promise<string> {
  try {
    const { detail } = await res.json();
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail[0]?.msg) {
      const field = detail[0].loc?.at(-1);
      return `${field ? `${field}: ` : ""}${detail[0].msg}`;
    }
  } catch { /* not JSON */ }
  return `Something went wrong (${res.status}).`;
}

// ---- priority ----------------------------------------------------------------
// "planned" stays the stored value; it reads as "Routine" so it can't be mistaken for a planned fix (DECISIONS 50).
export const PRIORITY_LABEL: Record<Priority, string> = { "fix-now": "Fix now", next: "Next", planned: "Routine", low: "Low" };
export const PRIORITY_CLASS: Record<Priority, string> = {
  // one weight ramp, strongest first: Fix now solid red, Next a grey fill, Routine lighter, Low none
  "fix-now": "bg-now-fg text-accent-ink", next: "bg-next-bg text-next-fg",
  planned: "bg-planned-bg text-planned-fg", low: "bg-low-bg text-low-fg",
};

/** Same thresholds as api/src/nimstead/risk.py. */
export function priorityOf(score: number, kev: boolean): Priority {
  return kev || score >= 75 ? "fix-now" : score >= 50 ? "next" : score >= 25 ? "planned" : "low";
}

// ---- formatting ----------------------------------------------------------------
/** API timestamps are naive UTC (no zone suffix); treat them as UTC. */
export function parseUtc(s: string): Date {
  return new Date(/(Z|[+-]\d\d:?\d\d)$/i.test(s) ? s : s + "Z");
}

const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
/** Format UTC timestamp s relative to now (Unix milliseconds), using English calendar units. Invalid dates can raise RangeError. */
export function relativeTime(s: string, now = Date.now()): string {
  const sec = Math.round((parseUtc(s).getTime() - now) / 1000);
  if (Math.abs(sec) < 45) return "just now";
  for (const [unit, size, limit] of [["minute", 60, 3600], ["hour", 3600, 86400], ["day", 86400, 2592000], ["month", 2592000, 31536000]] as const) {
    if (Math.abs(sec) < limit) return rtf.format(Math.round(sec / size), unit);
  }
  return rtf.format(Math.round(sec / 31536000), "year");
}

/** Format count n and choose one only for 1; many defaults to the singular text plus s. */
export const plural = (n: number, one: string, many = one + "s") => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
/** Format ratio x as a rounded percentage, using <1% below 0.01. The input is not range-checked. */
export const pct = (x: number) => (x < 0.01 ? "<1%" : `${Math.round(x * 100)}%`);

/** What to move to. Settings, end of support and exposures never have a fixed version, and "no fix yet" would be untrue. */
export function fixLabel(f: Pick<Finding, "fixed_version" | "ecosystem">): string {
  return f.fixed_version ?? ({ WinConfig: "change the setting", LinuxConfig: "change the setting", UpdateConfig: "change the setting", Lifecycle: "move to a supported version", External: "close or restrict it", Network: "close or restrict it", WinDriver: "update or remove the driver" } as Record<string, string>)[f.ecosystem] ?? "no fix yet";
}

/** "Installed A < fixed B per DSA-1" sentence parts. */
export function whyMatched(f: Pick<Finding, "installed_version" | "fixed_version" | "advisory_ids" | "vuln_id"> & { ecosystem?: string }): string {
  if (f.ecosystem === "UpdateConfig") return `Found on this host: ${f.installed_version}.`;
  if (f.ecosystem === "WinConfig" || f.ecosystem === "LinuxConfig") return `Found ${f.installed_version} on this host.`;
  if (f.ecosystem === "Lifecycle") return `Installed ${f.installed_version}, which is past its end of support.`;
  if (f.ecosystem === "External") return "Seen from outside by an external scan.";
  if (f.ecosystem === "Network") return "Seen on your network by one of your machines' network checks.";
  if (f.ecosystem === "WinDriver") return `This exact file (SHA-256 ${f.installed_version}) is listed by LOLDrivers.`;
  if (!f.fixed_version) return `Installed ${f.installed_version}. No fixed version has been published yet.`;
  const src = f.advisory_ids.length ? f.advisory_ids.slice(0, 3).join(", ") : f.vuln_id;
  return `Installed ${f.installed_version} < fixed ${f.fixed_version} per ${src}`;
}

const MAC_ECOSYSTEMS = ["Apple", "MacApp"];
/** Whether a fix is one only a Mac's own updates make (Software Update or an MDM): Nimstead never plans it. */
export const isMac = (ecosystem: string) => MAC_ECOSYSTEMS.includes(ecosystem);

/** Return Linux, direct-Python, and PowerShell enrolment commands for origin and token.
 * Inputs must be the trusted server origin and generated token; this helper does not escape arbitrary shell input. */
export function installCommands(origin: string, token: string) {
  return {
    // the token goes in the environment (export is a shell builtin), never argv: ps and sudo logs show every argument
    curl: `export NIMSTEAD_TOKEN=${token}; curl -fsSL ${origin.startsWith("https://") ? "--proto '=https' " : ""}${origin}/install.sh | sudo --preserve-env=NIMSTEAD_TOKEN sh; unset NIMSTEAD_TOKEN`,
    python: `export NIMSTEAD_TOKEN=${token}; python3 nimstead_agent.py enroll --server ${origin} && python3 nimstead_agent.py report; unset NIMSTEAD_TOKEN`,
    windows: `$env:NIMSTEAD_TOKEN = "${token}"; irm ${origin}/install.ps1 | iex`,
  };
}

// ---- findings filters <-> URL ----------------------------------------------------
export interface FindingsFilters {
  q: string; priority: Priority[]; fixable: boolean; kev: boolean; status: Status; asset: string; open: string;
  /** One distribution or ecosystem ("Debian:13"), as a package's fix is: "" for all. */
  ecosystem: string;
  /** One package, or one vulnerability, by its whole name ("" for all); the search box (q) finds part of one. */
  pkg: string; vuln: string;
  /** Open and past its deadline (as evidence packs count it). */
  overdue: boolean;
  /** Open and past Cyber Essentials' 14 days, as evidence packs count them (ce_in_scope_overdue). */
  ceLate: boolean;
  /** Inside the last week of Cyber Essentials' 14 days: late within 7 days if nothing is done. Never with ceLate. */
  ceSoon: boolean;
  /** The asset's owner ("" for any); noOwner: only assets with none. */
  owner: string; noOwner: boolean;
  /** What runs (DECISIONS 161): "" for any. */
  running: RuntimeState | "";
  sort: FindingSort; group: FindingGroup;
}
export type FindingSort = "score" | "package" | "host" | "vuln" | "newest";
export type FindingGroup = "" | "vuln" | "package";
/** One vulnerability or package across the fleet (GET /api/findings/groups). */
export interface FindingGroupRow { key: string; findings: number; hosts: number; score: number; kev: boolean; priority: Priority; fixed_version: string | null; packages: number; package: string; vuln_id: string; vulns: number; ecosystem: string | null }
export type RawSearch = Record<string, string | undefined>;

/** Defaults: every open finding, by risk; "Has a fix" (fixable=1) narrows to those with something to apply. Unknown
 * values fall back to defaults. An old link's fixable=0 still means every finding. */
export function parseFilters(raw: RawSearch): FindingsFilters {
  const status = (["open", "resolved", "accepted"] as const).find((s) => s === raw.status) ?? "open";
  const priority = (raw.priority ?? "").split(",").filter((p): p is Priority => (PRIORITIES as readonly string[]).includes(p));
  const sort = (["score", "package", "host", "vuln", "newest"] as const).find((s) => s === raw.sort) ?? "score";
  const group = (["vuln", "package"] as const).find((g) => g === raw.group) ?? "";
  const running = RUNTIME_STATES.find((r) => r === raw.running) ?? "";
  return { q: raw.q ?? "", priority, fixable: raw.fixable === "1", kev: raw.kev === "1", status, asset: raw.asset ?? "", ecosystem: raw.eco ?? "", pkg: raw.package ?? "", vuln: raw.vuln ?? "", open: raw.f ?? "", overdue: raw.overdue === "1", ceLate: raw.ce === "1", ceSoon: raw.ce === "soon", owner: raw.owner ?? "", noOwner: raw.noowner === "1", running, sort, group };
}

/** Inverse of parseFilters: only non-default values reach the URL. */
export function filtersToSearch(f: FindingsFilters): RawSearch {
  return {
    q: f.q || undefined,
    priority: f.priority.length ? PRIORITIES.filter((p) => f.priority.includes(p)).join(",") : undefined,
    fixable: f.fixable ? "1" : undefined,
    kev: f.kev ? "1" : undefined,
    status: f.status === "open" ? undefined : f.status,
    asset: f.asset || undefined,
    eco: f.ecosystem || undefined,
    package: f.pkg || undefined,
    vuln: f.vuln || undefined,
    f: f.open || undefined,
    overdue: f.overdue ? "1" : undefined,
    ce: f.ceLate ? "1" : f.ceSoon ? "soon" : undefined,
    owner: f.noOwner ? undefined : f.owner || undefined,
    noowner: f.noOwner ? "1" : undefined,
    running: f.running || undefined,
    sort: f.sort === "score" ? undefined : f.sort,
    group: f.group || undefined,
  };
}

/** Query string sent to /api/findings. */
/** Rows per page of the findings list; more load as it scrolls. */
export const FINDINGS_CAP = 500;
/** The filters only (no paging, sort or view): what /api/findings/count and /groups take too. */
export function filtersToApi(f: FindingsFilters, list = true): string {
  const p = new URLSearchParams({ status: f.status });
  if (list) { p.set("limit", String(FINDINGS_CAP)); p.set("view", "list"); if (f.sort !== "score") p.set("sort", f.sort); }
  if (f.q) p.set("q", f.q);
  if (f.priority.length) p.set("priority", f.priority.join(","));
  if (f.asset) p.set("asset_id", f.asset);
  if (f.ecosystem) p.set("ecosystem", f.ecosystem);
  if (f.pkg) p.set("package", f.pkg);
  if (f.vuln) p.set("vuln_id", f.vuln);
  if (f.fixable) p.set("fixable", "true");
  if (f.kev) p.set("kev", "true");
  if (f.overdue) p.set("overdue", "true");
  if (f.ceLate) p.set("ce_late", "true");
  else if (f.ceSoon) p.set("ce_soon", "true");
  if (f.noOwner) p.set("owner", "");
  else if (f.owner) p.set("owner", f.owner);
  if (f.running) p.set("runtime", f.running);
  return p.toString();
}

// ---- AI (optional) -------------------------------------------------------------
export interface AiFilter { q?: string | null; priority?: string[] | null; status?: string | null; fixable?: boolean | null; kev?: boolean | null }
export const aiStatusQ = queryOptions({ queryKey: ["ai-status"], queryFn: () => api<{ enabled: boolean }>("/api/ai/status"), staleTime: 5 * 60_000, retry: false });

/** Looks like a question rather than a package/CVE search. */
export const looksLikeQuestion = (t: string) => t.trim().endsWith("?") || t.trim().split(/\s+/).length >= 4;

/** Turn an AI filter into the patch applied to the URL filters. Unknown values are ignored. */
export function aiFilterToPatch(a: AiFilter): Partial<FindingsFilters> {
  const priority = (a.priority ?? []).filter((p): p is Priority => (PRIORITIES as readonly string[]).includes(p));
  const status = (["open", "resolved", "accepted"] as const).find((s) => s === a.status);
  return { q: a.q ?? "", priority, kev: !!a.kev, fixable: !!a.fixable, ...(status ? { status } : {}) };
}

// ---- misc ----------------------------------------------------------------------
/** Everything derived from these changes together; one place decides what a change makes stale. */
const STALE = {
  jobs: ["jobs", "summary", "ledger", "kb-fleet"],
  findings: ["findings", "finding", "summary", "ledger", "progress"],
  assets: ["assets", "findings", "finding", "summary", "ledger", "jobs", "kb-fleet", "progress", "attack-paths"],
  people: ["users", "api-tokens", "enroll-tokens", "ledger"],
} as const;
/** Invalidate query groups affected by what and return a Promise for all invalidations on qc. */
export const refresh = (qc: QueryClient, what: keyof typeof STALE) =>
  Promise.all(STALE[what].map((k) => qc.invalidateQueries({ queryKey: [k] })));

/** Says something through the shell's live regions (DECISIONS 49). Cleared first so the same words are read again. */
export function announce(text: string, assertive = false) {
  const el = typeof document === "undefined" ? null : document.getElementById(assertive ? "live-alert" : "live");
  if (!el) return;
  el.textContent = "";
  setTimeout(() => { el.textContent = text; }, 30);
}

/** Set the browser document title to the page title plus the product name whenever title changes. */
export function useTitle(title: string) {
  useEffect(() => { document.title = `${title} · Nimstead Assure`; }, [title]);
}

/** Lazy pages render their anchors only after their data loads, so the browser's own #hash jump finds nothing: do it then. */
export function useHashScroll(ready: boolean) {
  useEffect(() => {
    if (!ready || !location.hash) return;
    const el = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!el) return;
    el.scrollIntoView({ block: "start" });
    el.focus({ preventScroll: true });  // targets carry tabIndex=-1, so keyboard and screen-reader users land there too
  }, [ready]);
}

export type ThemeChoice = "system" | "light" | "dark";
/** "system" follows prefers-color-scheme; index.html's inline script applies a stored choice before first paint. */
export const themeChoice = (): ThemeChoice => {
  const t = document.documentElement.dataset.theme;
  return t === "light" || t === "dark" ? t : "system";
};
/** Apply theme t to the document and persist it when storage is available; system removes the override. */
export function setTheme(t: ThemeChoice) {
  if (t === "system") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t;
  try { if (t === "system") localStorage.removeItem("theme"); else localStorage.setItem("theme", t); } catch { /* storage blocked */ }
}
export const NEXT_THEME: Record<ThemeChoice, ThemeChoice> = { system: "light", light: "dark", dark: "system" };
export const THEME_LABEL: Record<ThemeChoice, string> = { system: "System", light: "Light", dark: "Dark" };

// ---- shared queries ----------------------------------------------------------------
export interface Me { email: string; org: string; admin: boolean; origin: "password" | "sso"; mfa: boolean; recovery_codes_left: number }
export const meQ = queryOptions({ queryKey: ["me"], queryFn: () => api<Me>("/api/me"), retry: false, staleTime: 5 * 60_000 });
export interface OrgUser { id: string; email: string; admin: boolean; origin: "password" | "sso"; mfa: boolean; created: string }
export interface ApiTokenRow { id: string; name: string; created_by: string; created: string; expires: string | null; last_used: string | null }
export interface MfaSetup { setup: string; secret: string; uri: string }
/** Admin-only actions are disabled until /api/me says otherwise (loading counts as non-admin). */
export const useIsAdmin = () => useQuery(meQ).data?.admin === true;
export const ADMIN_ONLY = "Only organisation admins can do this";
export const ADMIN_ONLY_ID = "admin-only-note";
/** Spread onto a button after its own props: no-op for admins. For everyone else the button stays focusable (so the reason
 *  can be reached by keyboard and screen reader) but does nothing; the shell renders the visible note it points to. */
export const adminGate = (admin: boolean) => (admin ? {} : {
  "aria-disabled": true, "aria-describedby": ADMIN_ONLY_ID, title: ADMIN_ONLY,
  onClick: (e: { preventDefault: () => void; stopPropagation: () => void }) => { e.preventDefault(); e.stopPropagation(); },
});
export const summaryQ = queryOptions({ queryKey: ["summary"], queryFn: () => api<Summary>("/api/summary") });
export const assetsQ = queryOptions({ queryKey: ["assets"], queryFn: () => api<Asset[]>("/api/assets") });

/** Packages a refused dry run said the fix also needs ("would also change: musl, libcrypto3"). */
export function dependenciesNeeded(error: string | null | undefined): string[] {
  const m = /would also change: ([^\n;]+)/.exec(error ?? "");
  return m?.[1] ? m[1].split(",").map((s) => s.trim()).filter(Boolean) : [];
}

// ---- saved views ------------------------------------------------------------------
// shortcut: saved in this browser only (localStorage); store them per user on the server if teams need to share them
export interface SavedView { name: string; search: RawSearch }
const VIEWS_KEY = "nimstead:findings-views";
/** Read named findings views from localStorage; return [] when storage or JSON is unavailable. Only names are validated. */
export function savedViews(): SavedView[] {
  try { const v = JSON.parse(localStorage.getItem(VIEWS_KEY) ?? "[]"); return Array.isArray(v) ? v.filter((x) => x && typeof x.name === "string") : []; } catch { return []; }
}
/** Persist views and dispatch nimstead-views so listeners refresh; storage failures are ignored. */
export function saveViews(views: SavedView[]) {
  try { localStorage.setItem(VIEWS_KEY, JSON.stringify(views)); window.dispatchEvent(new Event("nimstead-views")); } catch { /* private mode: views just don't persist */ }
}
