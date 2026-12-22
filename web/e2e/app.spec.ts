import { expect, request as pwRequest, test, type Browser, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const STATE = "e2e-data/state.json";
const SHOTS = "e2e-screenshots";
const LONG_HOST = "a-very-long-hostname-for-overflow-checks-0123456789-abcdefghijk";
// the collection document a current agent sends (sandbox/agentdoc.py): without one, an inventory opens no findings
type Inv = { ecosystem: string; packages: { ecosystem: string; [k: string]: unknown }[]; [k: string]: unknown };
const current = (data: Inv) => {
  const n = (eco: string) => ({ state: "ok", count: data.packages.filter((p) => p.ecosystem === eco).length });
  const apps = { python_packages: n("PyPI"), npm_packages: n("npm"), java_archives: n("Maven") };
  const sources = data.ecosystem === "Windows"
    ? { windows_build: n("Windows"), uninstall: n("WinApp"), user_hives: { state: "ok", count: 0 }, microsoft_products: n("Microsoft"),
        host_facts: { state: "ok", count: 1 }, drivers: n("WinDriver") }
    : { os_release: { state: "ok", count: 1 }, package_db: n(data.ecosystem) };
  return { ...data, collection: { v: 1, sources: { ...sources, ...apps } } };
};
const inv = (version: string) => current({
  ecosystem: "Debian:12",
  packages: ["libssl3", "openssl"].map((name) => ({ ecosystem: "Debian:12", name, version, source: "openssl" })),
});

test.describe.configure({ mode: "serial" });

function totp(secret: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret.replace(/=+$/, "")].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(msg).digest();
  const off = mac[mac.length - 1]! & 0x0f;
  return String((mac.readUInt32BE(off) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

// A code for a 30 s step not used yet (each works once), waiting for the next step if need be, as a person would.
let secret = "", lastStep = 0;
async function freshCode(page: Page): Promise<string> {
  while (Math.floor(Date.now() / 30_000) <= lastStep) await page.waitForTimeout(1000);
  lastStep = Math.floor(Date.now() / 30_000);
  return totp(secret);
}


test("sign up, enrol a sandbox host, plan and approve a fix, see evidence", async ({ page }) => {
  await page.goto("/signup");
  await page.getByLabel("Organisation").fill("Acme E2E");
  await page.getByLabel("Email").fill("e2e@example.com");
  await page.getByLabel("Password").fill("correct horse battery staple");
  await page.getByRole("button", { name: "Create account" }).click();

  // An admin's first session comes from signing in, which sets up two-step sign-in
  // the visible note, not its copy in the screen-reader live region
  await expect(page.locator("main p").filter({ hasText: /Account created\. Sign in to set up two-step sign-in/ })).toBeVisible();
  await page.getByLabel("Email", { exact: true }).fill("e2e@example.com");
  await page.getByLabel("Password").fill("correct horse battery staple");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Set up two-step sign-in" })).toBeVisible();
  secret = (await page.locator("pre code").first().textContent())!.trim();
  await page.getByLabel("Code from the app").fill(await freshCode(page));
  await page.getByRole("button", { name: "Turn on" }).click();
  await expect(page.getByText(/Save these recovery codes now/)).toBeVisible();
  await page.getByRole("button", { name: /saved them, continue/ }).click();

  // Onboarding: test or production is a required choice, nothing preselected
  const create = page.getByRole("button", { name: "Create install command" });
  await expect(create).toBeDisabled();
  await page.getByRole("radio", { name: /Test machines/ }).click();
  await create.click();
  await expect(page.getByText(/install\.sh \| sudo --preserve-env=NIMSTEAD_TOKEN sh/)).toBeVisible();

  // Enrol a fake sandbox asset through the agent API
  const tok = await (await page.request.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  const agent = await (await page.request.post("/api/agent/enroll", { data: { token: tok.token, hostname: "sbx-1", ecosystem: "Debian:12" } })).json();
  const r = await page.request.post("/api/agent/inventory", { data: inv("3.0.11-1~deb12u1"), headers: { Authorization: `Bearer ${agent.agent_key}` } });
  expect(r.ok()).toBe(true);
  // A host with the longest name DNS allows, so every page is checked for overflow with it.
  const long = await (await page.request.post("/api/agent/enroll", { data: { token: tok.token, hostname: LONG_HOST, ecosystem: "Debian:12" } })).json();
  expect((await page.request.post("/api/agent/inventory", { data: inv("3.0.11-1~deb12u1"), headers: { Authorization: `Bearer ${long.agent_key}` } })).ok()).toBe(true);

  // Home: top action for openssl (onboarding polls, then offers the way home)
  await page.getByRole("link", { name: "Go to Fix first" }).click({ timeout: 20_000 });
  await expect(page.getByRole("heading", { name: "Fix first" })).toBeVisible();
  await expect(page.getByText(/Upgrade\s+openssl/)).toBeVisible();

  // Findings + drawer
  await page.getByRole("link", { name: "Findings", exact: true }).first().click();
  // opened plainly it lists each vulnerability once; Show > Each finding lists them per machine, and stays (?group=each)
  await expect(page.getByRole("list", { name: "Vulnerabilities" })).toBeVisible();
  await page.getByRole("combobox", { name: "Show" }).selectOption("");
  await expect(page).toHaveURL(/group=each/);
  const rows = page.getByRole("row").filter({ hasText: "openssl" }).filter({ hasText: "sbx-1" });
  await expect(rows.first()).toBeVisible();
  await rows.first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("heading", { name: "Why it matched" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Explain in plain English" })).toHaveCount(0); // AI is off here

  // Plan fix stays in the drawer and says what it planned; its link goes to the new fix
  await drawer.getByRole("button", { name: /Plan fix/ }).click();
  // once the jobs list refreshes, the drawer shows the fix in progress in place of the button
  await expect(drawer.getByText("Fix in progress:")).toBeVisible();
  await drawer.getByRole("link", { name: "View this fix" }).click();
  await expect(page).toHaveURL(/\/remediation#job-/);
  await expect(page.getByRole("heading", { name: "Needs approval" })).toBeVisible();

  // Approve
  await page.getByRole("button", { name: /^Review and approve/ }).click();
  const dlg = page.getByRole("alertdialog");
  await expect(dlg.getByText("Approve this fix?")).toBeVisible();
  await dlg.getByRole("button", { name: "Approve and run" }).click();
  await expect(page.getByRole("heading", { name: "In progress" })).toBeVisible();
  await expect(page.getByText("Approved, waiting for the machine")).toBeVisible();

  // Home links to the fix in flight; the other host with openssl can still be planned from there
  await page.getByRole("link", { name: "Fix first", exact: true }).first().click();
  await expect(page.locator("h1")).toBeFocused();  // focus follows navigation to the new page's heading
  const action = page.getByRole("listitem").filter({ hasText: /Upgrade\s+openssl/ });
  await expect(action.getByRole("button", { name: /Plan fix on 1 more machine/ })).toBeVisible();
  await action.getByRole("link", { name: /View fix/ }).click();
  await expect(page).toHaveURL(/\/remediation#job-/);
  const card = page.locator(`li#${new URL(page.url()).hash.slice(1)}`);
  await expect(card).toBeFocused();  // lands on that fix, not the top of the list
  await expect(card).toBeInViewport();

  // The finding drawer says a fix is in progress instead of offering another
  await page.goto("/findings?q=openssl");
  await page.getByRole("row").filter({ hasText: "sbx-1" }).first().click();
  await expect(page.getByRole("dialog").getByText("Fix in progress:")).toBeVisible();
  await expect(page.getByRole("dialog").getByRole("button", { name: /Plan fix/ })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // A job's host opens that machine (DESIGN.md: a name opens its detail)
  await page.getByRole("link", { name: "Remediation", exact: true }).first().click();
  await page.getByRole("link", { name: "sbx-1", exact: true }).click();
  await expect(page).toHaveURL(/\/assets\?machine=/);
  await expect(page.getByRole("dialog")).toContainText("sbx-1");
  // the link's post-quantum state in words, whichever it is (axe checks this drawer below)
  await expect(page.getByRole("dialog")).toContainText(/Quantum-safe link|Not quantum-safe|Can't tell: /);

  // Cancel a fix no machine has picked up: "Keep it" returns focus to the button; cancelling files it under Done
  await page.goto("/remediation");
  const cancel = page.getByRole("button", { name: /^Cancel fix on sbx-1/ });
  await cancel.click();
  await page.getByRole("alertdialog", { name: "Cancel this fix?" }).getByRole("button", { name: "Keep it" }).click();
  await expect(cancel).toBeFocused();
  await cancel.click();
  await page.getByRole("alertdialog", { name: "Cancel this fix?" }).getByRole("button", { name: "Cancel fix" }).click();
  await expect(page.getByRole("heading", { name: "Done" })).toBeVisible();
  await expect(page.getByText("Cancelled", { exact: true })).toBeVisible();

  // Evidence
  await page.getByRole("link", { name: "Evidence", exact: true }).first().click();
  await expect(page.getByText(/Chain verified/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Control status" })).toBeVisible();
  await expect(page.getByText(/Give auditors these separately from the pack/)).toBeVisible();
  await expect(page.getByText("Verifier script SHA-256")).toBeVisible();
  await expect(page.getByText(/^(Quantum-safe signing \(Ed25519 \+ SLH-DSA\)|Ed25519 only)/)).toBeVisible();
  // the period lives in the URL; with nothing fixed yet, timeliness controls say so instead of "Met"
  await page.goto("/evidence?period=30");
  await expect(page.getByLabel("Period")).toHaveValue("30");
  await page.reload();
  await expect(page.getByLabel("Period")).toHaveValue("30");
  await expect(page.getByText("No activity in period").first()).toBeVisible();
  // where Cyber Essentials' 14 days ran from, for each platform, and the findings past them one filter away
  await expect(page.getByRole("table", { name: /the date each platform's 14 days ran from/ })).toBeVisible();
  await page.goto("/findings");
  await page.getByRole("button", { name: /More filters/ }).click();
  await page.getByRole("button", { name: "Past Cyber Essentials' 14 days" }).click();
  await expect(page).toHaveURL(/ce=1/);
  await expect(page.getByRole("button", { name: "Past Cyber Essentials' 14 days" })).toHaveAttribute("aria-pressed", "true");
  // the week before that deadline is the other value of the same filter: choosing it lets go of "past"
  await page.getByRole("button", { name: "Cyber Essentials' 14 days end this week" }).click();
  await expect(page).toHaveURL(/ce=soon/);
  await expect(page.getByRole("button", { name: "Past Cyber Essentials' 14 days" })).toHaveAttribute("aria-pressed", "false");

  // Settings lists the tokens
  await page.goto("/settings");
  await expect(page.getByRole("heading", { name: "Enrolment tokens" })).toBeVisible();
  await expect(page.getByText(/^Agents' links to this server: \d+ quantum-safe, \d+ not quantum-safe, \d+ can't tell\./)).toBeVisible();

  await page.context().storageState({ path: STATE });
});

test("a plain form on a page this server sent is taken as its own (SSO sign-in, invitations, password reset)", async ({ page }) => {
  // on the API's own port: Vite serves the pages here without the server's headers, and Referrer-Policy decides a form's Origin
  await page.goto(`http://127.0.0.1:${process.env.NIMSTEAD_API_PORT ?? "8000"}/api/health`);
  const answer = page.waitForResponse((r) => r.url().endsWith("/api/auth/sso/start"));
  await page.evaluate(() => {
    document.body.innerHTML = '<form method="post" action="/api/auth/sso/start"><input name="email" value="a@example.com"></form>';
    document.querySelector("form")!.submit();
  });
  expect((await answer).status()).toBe(303);
});

test("admins sign in with their code, manage people and API tokens", async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill("e2e@example.com");
  await page.getByLabel("Password").fill("correct horse battery staple");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Enter your code" })).toBeVisible();  // enrolled in the first test
  await page.getByLabel(/Code from your authenticator app/).fill(await freshCode(page));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Fix first" })).toBeVisible();

  // a second member of the org, as an invitation or SSO would add (no SMTP or IdP in this test)
  const db = join(process.cwd(), "e2e-data", "e2e.db").replaceAll("\\", "/");
  const py = "from sqlalchemy import select; from sqlalchemy.orm import sessionmaker; from nimstead.db import User, make_engine; "
    + "s = sessionmaker(make_engine())(); o = s.scalar(select(User.org_id).where(User.email == 'e2e@example.com')); "
    + "s.add(User(org_id=o, email='member@example.com', password_hash='!')); s.commit()";
  expect(spawnSync("uv", ["run", "python", "-c", py], { cwd: join(process.cwd(), "..", "api"), env: { ...process.env, NIMSTEAD_DB: `sqlite:///${db}` } }).status).toBe(0);

  await page.goto("/settings");
  const people = page.locator("section[aria-labelledby=people]");
  const member = people.getByRole("listitem").filter({ hasText: "member@example.com" });
  await expect(member).toContainText("Member · password");
  await expect(people.getByRole("listitem").filter({ hasText: "(you)" })).toContainText("Admin · password + code");
  await expect(people.getByRole("listitem").filter({ hasText: "(you)" }).getByRole("button")).toHaveCount(0);  // no self-demotion
  await people.getByRole("button", { name: "Make admin member@example.com" }).click();
  await page.getByRole("alertdialog", { name: "Make member@example.com an admin?" }).getByRole("button", { name: "Make admin" }).click();
  await expect(people.getByRole("button", { name: "Make member member@example.com" })).toBeVisible();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await people.getByRole("button", { name: "Remove member@example.com" }).click();
  await page.getByRole("alertdialog", { name: "Remove member@example.com?" }).getByRole("button", { name: "Remove" }).click();
  await expect(member).toHaveCount(0);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);  // the page is inert until the dialog has closed

  const tokens = page.locator("section[aria-labelledby=api-tokens]");
  await tokens.getByLabel("Name").fill("ci export");
  await tokens.getByLabel("Authenticator code").fill(await freshCode(page));  // a session alone can't mint a token
  await tokens.getByRole("button", { name: "Create token" }).click();
  const token = (await tokens.locator("pre code").textContent())!.trim();
  const anon = await pwRequest.newContext({ baseURL: `http://localhost:${process.env.NIMSTEAD_WEB_PORT ?? "5173"}` });
  const csv = await anon.get("/api/findings.csv", { headers: { Authorization: `Bearer ${token}` } });
  expect(csv.ok()).toBe(true);
  expect(await csv.text()).toMatch(/^hostname,package/);
  expect((await anon.post("/api/enroll-tokens", { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(403);
  await expect(tokens.getByRole("listitem").filter({ hasText: "ci export" })).toContainText("by e2e@example.com");
  await context.close();
});

const PAGES = [
  { name: "home", path: "/", ready: /Fix first/ },
  { name: "findings", path: "/findings", ready: /Findings/, drawer: true },
  { name: "assets", path: "/assets", ready: /Assets/ },
  { name: "remediation", path: "/remediation", ready: /Remediation/ },
  { name: "evidence", path: "/evidence", ready: /Evidence/ },
  { name: "settings", path: "/settings", ready: /Settings/ },
  { name: "add", path: "/add", ready: /Add a machine/ },
  { name: "progress", path: "/progress", ready: /Progress/ },
] as const;
const SETTINGS = PAGES[5];

/** Controls under 44px tall (or icon-only ones under 44px wide) on a phone, anywhere on the page including dialogs. */
async function smallTargets(page: Page) {
  return page.evaluate(() => [...document.querySelectorAll("button, a, select, input, [role=option], [role=menuitem]")]
    .filter((e) => {
      const r = e.getBoundingClientRect(), cs = getComputedStyle(e);
      // inline text links inside sentences are exempt (WCAG 2.5.8); so are hidden and sr-only elements
      if (!r.width || !r.height || cs.display === "inline" || cs.visibility === "hidden" || e.closest(".sr-only, [aria-hidden=true], [inert]") || (e as HTMLInputElement).type === "file") return false;
      if (e.closest("aside") && getComputedStyle(e.closest("aside")!).display === "none") return false;
      // a findings row is one tappable card (≥104px on phones); the ID button inside it is the keyboard handle
      if (e.closest("[role=row]") && e.closest("[role=row]")!.getBoundingClientRect().height >= 44) return false;
      // switches and checkboxes are tapped through their whole label, which is the 44px target
      if ((e.getAttribute("role") === "switch" || (e as HTMLInputElement).type === "checkbox") && (e.closest("label")?.getBoundingClientRect().height ?? 0) >= 44) return false;
      const iconOnly = !(e.textContent ?? "").replace(/\s/g, "") && e.tagName !== "INPUT" && e.tagName !== "SELECT";
      return r.height < 44 || (iconOnly && r.width < 44);
    }).map((e) => `${e.tagName.toLowerCase()} "${(e.textContent || e.getAttribute("aria-label") || "").trim().slice(0, 40)}" ${Math.round(e.getBoundingClientRect().width)}x${Math.round(e.getBoundingClientRect().height)}`));
}

async function load(page: Page, p: (typeof PAGES)[number]) {
  let path: string = p.path;
  if ("drawer" in p) {
    const rows = await (await page.request.get("/api/findings?status=open&limit=5")).json();
    path += `?f=${rows[0].id}`;
  }
  await page.goto(path);
  await expect(page.locator("h1")).toContainText(p.ready);
  if ("drawer" in p) await expect(page.getByRole("dialog").getByRole("heading", { name: "Why it matched" })).toBeVisible();
  await page.waitForLoadState("networkidle");
}

async function ctx(browser: Browser, width: number, colorScheme: "light" | "dark") {
  const context = await browser.newContext({ storageState: STATE, viewport: { width, height: width > 600 ? 900 : 812 }, colorScheme });
  return { context, page: await context.newPage() };
}

async function axe(page: Page, label: string) {
  // a theme or viewport switch starts colour transitions, and a drawer fades in (an animation): contrast read mid-fade is
  // neither theme's. Infinite animations (the loading pulse) never finish, so only finite ones are waited for.
  await page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a instanceof CSSTransition || a.effect?.getTiming().iterations !== Infinity)
    .map((a) => a.finished.catch(() => {}))));
  const { violations } = await new AxeBuilder({ page }).analyze();
  const bad = violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(bad.map((v) => `${label}: ${v.id} (${v.impact}) ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`), label).toEqual([]);
}

for (const width of [1440, 375] as const) {
  for (const scheme of ["light", "dark"] as const) {
    test(`axe: no serious or critical violations (${width}, ${scheme})`, async ({ browser }) => {
      const { context, page } = await ctx(browser, width, scheme);
      for (const p of PAGES) {
        await load(page, p);
        await axe(page, `${p.name} @${width} ${scheme}`);
      }
      // open dialogs: the Auto confirmation, a ConfirmDialog, the command palette
      await load(page, SETTINGS);
      await page.getByRole("radio", { name: /^Auto/ }).click();
      await page.locator("section[aria-labelledby=ladder]").getByRole("button", { name: "Save trust level" }).click();
      await expect(page.getByRole("alertdialog", { name: /without asking/ })).toBeVisible();
      await axe(page, `auto confirm @${width} ${scheme}`);
      await page.keyboard.press("Escape");
      const revoke = page.locator("section[aria-labelledby=tokens]").getByRole("button", { name: /^Revoke/ }).first();
      await revoke.click();
      await expect(page.getByRole("alertdialog", { name: "Revoke this token?" })).toBeVisible();
      await axe(page, `confirm dialog @${width} ${scheme}`);
      await page.keyboard.press("Escape");
      await expect(revoke).toBeFocused();  // a dialog hands focus back to what opened it
      await page.keyboard.press("Control+k");
      await page.getByRole("combobox").fill("openssl");
      await expect(page.getByRole("option").first()).toBeVisible();
      await axe(page, `palette @${width} ${scheme}`);
      await page.getByRole("combobox").fill("zzzz");
      await expect(page.getByRole("option", { name: /Search findings for "zzzz"/ })).toBeVisible();
      await axe(page, `palette, no matches @${width} ${scheme}`);
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await context.close();
      // signed-out pages
      const anon = await browser.newContext({ viewport: { width, height: 812 }, colorScheme: scheme });
      const ap = await anon.newPage();
      for (const path of ["/signin", "/signup"]) {
        await ap.goto(path);
        await expect(ap.locator("h1")).toBeVisible();
        await axe(ap, `${path} @${width} ${scheme}`);
      }
      await anon.close();
    });
  }
}

test("owners: set on a machine, counted on Progress, and an owner's name opens their findings", async ({ browser }) => {
  const { context, page } = await ctx(browser, 1440, "light");
  const host = (await (await page.request.get("/api/assets")).json()).find((a: { hostname: string }) => a.hostname === "sbx-1");
  const r = await page.request.patch(`/api/assets/${host.id}`, { data: { owner: "e2e team" } });
  expect(r.ok()).toBe(true);
  await page.goto("/progress");
  await expect(page.locator("h1")).toHaveText("Progress");
  // a fresh fleet counts from its first day with findings (never "rose from 0")
  await expect(page.getByText(/^(Open findings (fell|rose|held)|Since findings first appeared on|[\d,]+ open findings?, all found on)/)).toBeVisible();
  const owners = page.locator("section[aria-labelledby=owners]");
  const open = Number((await owners.getByRole("row", { name: /e2e team/ }).getByRole("cell").nth(2).textContent())!.replace(/,/g, ""));
  await owners.getByRole("link", { name: "e2e team" }).click();
  await expect(page.locator("h1")).toHaveText("Findings");
  await expect(page).toHaveURL(/owner=e2e\+team|owner=e2e%20team/);
  await expect(page.getByText(new RegExp(`^${open} of `))).toBeVisible();  // the same count, narrowed to that owner
  // the day-by-day panels step with the keyboard, and every number is in a table too
  await page.goto("/progress");
  const panels = page.getByRole("group", { name: /Open findings by day/ });
  await panels.focus();
  await page.keyboard.press("ArrowLeft");
  await expect(page.locator("section[aria-labelledby=over-time] [aria-live=polite]")).not.toHaveText(/^Today/);
  await page.getByText("Show these numbers as a table").first().click();
  await expect(page.getByRole("table", { name: /Open findings by day/ })).toBeVisible();
  await context.close();
});

test("ticketing: saved without showing the token, previewed before anything is sent, a failed test said plainly, and it passes axe", async ({ browser }) => {
  const { context, page } = await ctx(browser, 1440, "light");
  // .invalid never resolves (RFC 2606): nothing can leave this test
  const saved = await page.request.put("/api/settings/tickets", { data: {
    kind: "jira", site: "https://jira.invalid", user: "bot@example.com", token: "e2e-secret-value", default_project: "ops",
    routes: [{ owner: "e2e team", project: "pay" }], min_priority: "low", enabled: false } });
  expect(saved.ok()).toBe(true);
  expect(await saved.text()).not.toContain("e2e-secret-value");
  await page.goto("/settings#tickets");
  const section = page.locator("section[aria-labelledby=tickets-h3]");
  await expect(section.getByRole("heading", { name: "Jira or GitLab" })).toBeVisible();
  await expect(section.getByLabel("API token")).toHaveAttribute("placeholder", "Unchanged");
  await expect(section.getByLabel("API token")).toHaveValue("");
  await section.getByRole("button", { name: "Preview" }).click();
  await expect(page.getByText(/^A sync now would open \d+ tickets?/)).toBeVisible();
  await expect(page.getByText(/^PAY \(\d+\)$|^OPS \(\d+\)$/).first()).toBeVisible();
  await section.getByRole("button", { name: "Test connection" }).click();
  await expect(section.getByText(/^Connection failed: /)).toBeVisible();
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const v = await ctx(browser, width, scheme);
      await v.page.goto("/settings#tickets");
      await expect(v.page.getByRole("heading", { name: "Jira or GitLab" })).toBeVisible();
      await v.page.getByRole("button", { name: "Add a route" }).click();
      await axe(v.page, `ticketing @${width} ${scheme}`);
      if (width === 375) expect(await smallTargets(v.page)).toEqual([]);
      await v.context.close();
    }
  }
  await page.request.put("/api/settings/tickets", { data: { kind: "jira", site: "https://jira.invalid", user: "", default_project: "", routes: [], enabled: false } });
  await context.close();
});

test("Windows updates: who has a KB, why the others don't, and planning the rest", async ({ browser }) => {
  const context = await browser.newContext({ storageState: STATE });
  const page = await context.newPage();
  const W11 = "Windows 11 Version 25H2 for x64-based Systems";
  const tok = await (await page.request.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  for (const [hostname, build] of [["win-patched", "10.0.26200.9711"], ["win-old", "10.0.26200.6899"]] as const) {
    const a = await (await page.request.post("/api/agent/enroll", { data: { token: tok.token, hostname, ecosystem: "Windows" } })).json();
    const r = await page.request.post("/api/agent/inventory", { data: current({ ecosystem: "Windows", packages: [{ ecosystem: "Windows", name: W11, version: build, source: null }] }), headers: { Authorization: `Bearer ${a.agent_key}` } });
    expect(r.ok()).toBe(true);
  }
  await page.goto("/remediation");
  const row = page.getByRole("listitem").filter({ hasText: "October 2026 cumulative KB5127648" });
  await expect(row.getByText("1 of 2 machines")).toBeVisible();
  await row.getByText("Show 1 machine without it").click();
  await expect(row.getByText("win-old")).toBeVisible();
  await expect(row.getByText("No job yet")).toBeVisible();
  await expect(row.getByText(/No canary machine has proven this update/)).toBeVisible();
  await axe(page, "Windows updates open");
  await row.getByRole("button", { name: /Plan the rest \(1\)/ }).click();
  // Plan fix stays where you are (the row updates to say it is planned)
  await expect(row.getByText("Planned, waiting for approval")).toBeVisible();
  await expect(row.getByRole("button", { name: /Plan the rest/ })).toHaveCount(0);  // it's in flight now
  await context.close();
});

test("an external target's last scan report: dropped ports read as not checked, and it passes axe", async ({ browser }) => {
  const report = {
    host: "www.example.com", headline: { status: "vulnerable", text: "VULNERABLE: 1 issue across 1 endpoint. 1 checks couldn't be determined." },
    vulnerable: [{ product: "tcp/6379 Redis", grade: "reasonable", action: "Redis has no authentication by default: bind it to localhost or firewall it.",
                   raise_confidence: "A credentialed or agent check reads the host directly; a remote probe can't be surer than this.", vulnerabilities: [{ id: "NIM-EXPOSED-REDIS" }] }],
    undetermined: [{ reason: "port-filtered", why: "the port didn't answer in time, so whether this service is exposed couldn't be determined; a drop is not a closed port",
                     what_to_do: "Check whether a firewall drops it", count: 1, examples: ["NIM-EXPOSED-RDP"] }],
    coverage: { sources: [{ label: "tcp/3389 Remote Desktop", state: "filtered", error: "did not answer (dropped)" }, { label: "tcp/6379 Redis", state: "open", error: null },
                          { label: "tcp/23 Telnet", state: "closed", error: null }],
                statements: ["Some ports were dropped rather than refused: those checks are not clean results, only undetermined."] },
  };
  const target = { id: "ext-e2e", hostname: "www.example.com", kind: "external", verified: true, verified_at: "2026-11-01T00:00:00", txt_name: "_nimstead-verify.www.example.com",
                   txt_value: "nimstead-verify=x", proof_path: "/.well-known/nimstead-verify.txt", open_by_priority: { "fix-now": 1 },
                   first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-11T00:00:00", criticality: "medium", internet_facing: true };
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const { context, page } = await ctx(browser, width, scheme);
      await page.route("**/api/assets", async (route) => {  // the e2e server can't prove a public host, so the target is added to its real list
        const real = await route.fetch();
        await route.fulfill({ response: real, json: [...(await real.json()), target] });
      });
      await page.route("**/api/assets/ext-e2e/scan-report", (route) => route.fulfill({ json: report }));
      await page.goto("/assets?view=internet");  // internet targets have their own view
      await page.getByText("What the last scan checked").click();
      await expect(page.getByRole("row", { name: /3389.*no answer: not checked/ })).toBeVisible();
      await expect(page.getByText(/^reasonable: /)).toBeVisible();
      await axe(page, `target report @${width} ${scheme}`);
      await context.close();
    }
  }
});

test("devices with no agent: listed on Assets from agents' neighbour tables, and it passes axe", async ({ browser }) => {
  const rows = [{ mac: "bc:ba:c2:11:22:33", vendor: "Hangzhou Hikvision Digital Technology Co.,Ltd.", addresses: ["192.168.1.64", "fe80::beba:c2ff:fe11:2233"], seen_by: ["web-1"],
                  first_seen: "2026-11-01T00:00:00", last_seen: "2026-11-11T00:00:00",
                  checked: { asset_id: "dev-e2e", at: "2026-11-11T00:00:00", from: "web-1", open: ["NIM-EXPOSED-TELNET"] } }];
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const { context, page } = await ctx(browser, width, scheme);
      await page.route("**/api/network/unmanaged", (route) => route.fulfill({ json: rows }));
      await page.goto("/assets?view=devices");  // devices have their own view, as a table
      const section = page.getByRole("region", { name: "1 device on your networks has no agent" });
      await expect(section.getByText(/Hangzhou Hikvision/).first()).toBeVisible();
      await expect(section.getByRole("link", { name: /^1 finding/ })).toBeVisible();
      await axe(page, `unmanaged devices @${width} ${scheme}`);
      await context.close();
    }
  }
});

test("attack paths: its own page leads with what to cut, shows the flow and every machine reached, and it passes axe", async ({ browser }) => {
  const fp = "SHA256:" + "R".repeat(43), other = `SSH:SHA256:${"O".repeat(43)}`;
  const way = { via: `SSH:${fp}`, how: "the key /root/.ssh/id_ed25519 on A is trusted for deploy on B", grade: "confirmed", gives: "deploy", account: "deploy",
                because: "app-1's sshd ssh.service listens on 10.0.0.2:22; A had a connection open to B" };
  const body = {
    hosts: { w: { hostname: "web-1", judged: true, entry: true, paths: [{ kind: "network", start: "from the network", grade: "reasonable",
                  steps: ["Getting in", "Becoming root", "Taking credentials"], break_at: { label: "Getting in", fixes: 1, refs: ["CVE-2026-0101"] },
                  reaches: { root: true, users: [] } }] },
             a: { hostname: "app-1", judged: true, paths: [] }, d: { hostname: "db-1", judged: true, paths: [] } },
    edges: [{ from: "w", to: "a", grade: "confirmed", kind: "ssh", ways: [way] }], truncated: false,
    chains: [{ start: "w", why_start: "a path from the network", reach: [] }],
    choke_points: [{ kind: "retire-key", action: `Retire the SSH key ${fp.slice(0, 19)}…: delete it (/root/.ssh/id_ed25519 on web-1) and remove it from the authorized_keys of the 1 machine that trust it`,
                     cuts: 2, hosts: ["a", "d"], ways_removed: 1, lower_bound: false, ref: fp, grade: "confirmed" }],
    flow: { machines: { w: { as: "root", grade: "reasonable" },
                        a: { as: ["deploy"], grade: "confirmed", route: ["w", "a"], via: way.via, account: "deploy", cut_by: [0] },
                        d: { as: "root", grade: "reasonable", route: ["w", "a", "d"], via: other, account: "root", cut_by: [0] } },
            starts: { w: { reaches: 2, through: { [way.via]: 1, [other]: 1 } } } } };
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const { context, page } = await ctx(browser, width, scheme);
      await page.route("**/api/attack-paths", (route) => route.fulfill({ json: body }));
      await page.goto("/attack-paths");
      await expect(page.getByRole("heading", { name: "Cut these first" })).toBeVisible();
      await expect(page.getByRole("button", { name: /Retire the SSH key SHA256:RRRRRRRRRRRR…/ })).toHaveAttribute("aria-pressed", "true");
      await expect(page.getByText("2 machines cut off", { exact: true })).toBeVisible();
      await expect(page.getByRole("list", { name: "Through" }).getByText("Key for deploy")).toBeVisible();
      await expect(page.getByRole("table").getByText("web-1 → app-1 → db-1")).toBeVisible();
      await page.getByText("SSH key links (1)").click();
      await expect(page.getByText(/trusted for deploy on app-1, which gives deploy/)).toBeVisible();
      await axe(page, `attack paths page @${width} ${scheme}`);
      await context.close();
    }
  }
});

test("container images: one row wherever an image runs, rebuilt not planned, unread never clean, and it passes axe", async ({ browser }) => {
  const setup = await browser.newContext({ storageState: STATE });
  const api = (await setup.newPage()).request;
  const tok = await (await api.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  const doc = (n: number, db: object = { state: "ok", count: n }) => ({ v: 1, sources: { os_release: { state: "ok", count: 1 }, package_db: db } });
  const pkgs = [{ name: "libssl3", version: "3.0.11-1~deb12u1", source: "openssl" }, { name: "openssl", version: "3.0.11-1~deb12u1", source: "openssl" }];
  // what its build added, as agent 0.9.0 reads it (DECISIONS 155): a line per ecosystem, one of them partly read
  const apps = { python_packages: { state: "ok", count: 0 }, npm_packages: { state: "ok", count: 1 }, go_modules: { state: "ok", count: 0 },
    java_archives: { state: "partial", count: 0, error: "1 installs' metadata couldn't be read" } };
  const image = (n: number, name: string, runtime = "docker") => ({ image_id: "sha256:" + "e2".repeat(32), ref: "registry.example/billing-api:4.2", os_name: "Debian GNU/Linux 12 (bookworm)",
    ecosystem: "Debian:12", facts: { os_id: "debian", os_version_id: "12" }, collection: { v: 1, sources: { ...doc(2).sources, ...apps } }, packages: pkgs,
    apps: [{ ecosystem: "npm", name: "lodash", version: "4.17.20", source: "/srv/node_modules/lodash" }],
    containers: [{ id: n.toString(16).padStart(64, "0"), name, runtime }] });
  const unread = { image_id: "sha256:" + "bb".repeat(32), ref: "busybox:1.36", os_name: "", ecosystem: "", facts: { os_unmatched: "no advisory feed maps this platform: ID=? VERSION_ID=?" },
    collection: doc(0, { state: "failed", count: 0, error: "no package database found (apk, dpkg or rpm SQLite)" }), packages: [], containers: [{ id: "f".repeat(64), name: "tools", runtime: "podman" }] };
  for (const [hostname, n, extra] of [["ctr-web-1", 1, [unread]], ["ctr-web-2", 2, []]] as const) {
    const a = await (await api.post("/api/agent/enroll", { data: { token: tok.token, hostname, ecosystem: "Debian:12" } })).json();
    const h = { Authorization: `Bearer ${a.agent_key}` };
    expect((await api.post("/api/agent/inventory", { data: current({ os_name: "Debian 12", ecosystem: "Debian:12", packages: [] }), headers: h })).ok()).toBe(true);
    const own = n === 1 ? image(n, "billing") : image(n, "payments/api-7d9f4-x2k/app", "containerd");  // the second runs it as a Kubernetes pod
    const r = await api.post("/api/agent/containers", { data: { v: 1, complete: true, images: [own, ...extra], runtimes: {}, error: null }, headers: h });
    expect(r.ok(), await r.text()).toBe(true);
  }
  const assets = await (await api.get("/api/assets")).json();
  const billing = assets.find((a: { hostname: string }) => a.hostname === "registry.example/billing-api:4.2");
  const finding = (await (await api.get(`/api/findings?asset_id=${billing.id}`)).json())[0];
  await setup.close();
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const { context, page } = await ctx(browser, width, scheme);
      await page.goto("/assets?view=containers");
      const section = page.getByRole("region", { name: /container images on 2 machines/ });
      await expect(section.getByRole("button", { name: /registry\.example\/billing-api:4\.2/ })).toBeVisible();  // one row for both machines
      await expect(section.getByText("Not assessed")).toBeVisible();
      await axe(page, `container images @${width} ${scheme}`);
      await section.getByRole("button", { name: /registry\.example\/billing-api:4\.2/ }).click();
      const drawer = page.getByRole("dialog", { name: "registry.example/billing-api:4.2" });
      await expect(drawer.getByText("Runs on 2 machines")).toBeVisible();
      await expect(drawer.getByRole("button", { name: /Plan/ })).toHaveCount(0);
      await expect(drawer.getByRole("list", { name: "Read in this image" })).toContainText("npm 1");
      await expect(drawer).toContainText("Java: partly read: 1 installs' metadata couldn't be read.");
      await expect(drawer).toContainText("payments/api-7d9f4-x2k/app · containerd");
      await axe(page, `image drawer @${width} ${scheme}`);
      const shot = width === 1440 && scheme === "light";
      if (shot) mkdirSync(SHOTS, { recursive: true });
      if (shot) await page.screenshot({ path: `${SHOTS}/containers-1440.png` });
      await page.goto(`/findings?f=${finding.id}`);
      await expect(page.getByRole("dialog").getByText("Rebuild this image.")).toBeVisible();
      await expect(page.getByRole("dialog").getByRole("button", { name: /Plan fix/ })).toHaveCount(0);
      await axe(page, `image finding @${width} ${scheme}`);
      await page.goto("/");
      await expect(page.getByRole("heading", { name: "Container images to rebuild" })).toBeVisible();
      await axe(page, `fix first with images @${width} ${scheme}`);
      if (shot) await page.getByRole("heading", { name: "Container images to rebuild" }).scrollIntoViewIfNeeded();
      if (shot) await page.screenshot({ path: `${SHOTS}/home-rebuild-1440.png` });
      if (width === 375) expect(await smallTargets(page), "controls under 44px on Fix first").toEqual([]);
      await context.close();
    }
  }
});

test("a Mac: on Assets with its build, its findings, Fix first's update with who does it, and it passes axe", async ({ browser }) => {
  const MAC_REFUSAL = "Nimstead doesn't update macOS yet. Update with Software Update or your MDM; the next report closes these findings.";
  const setup = await browser.newContext({ storageState: STATE });
  const api = (await setup.newPage()).request;
  const tok = await (await api.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  const a = await (await api.post("/api/agent/enroll", { data: { token: tok.token, hostname: "mac-studio-1", ecosystem: "macOS" } })).json();
  // as agent 0.16.0 sends it (collect_macos): the OS and Safari as Apple rows, curated apps by bundle identifier
  const inv = { os_name: "macOS 26.7.2 (25G300)", ecosystem: "macOS", agent_version: "0.16.0",
    facts: { os_id: "macos", os_version_id: "26.7.2", os_build: "25G300", os_version_extra: null, arch: "arm64", kernel_release: "25.6.0",
      os_updates: { tool: "macos", local: { AutomaticDownload: true, AutomaticallyInstallMacOSUpdates: false, CriticalUpdateInstall: true }, managed: {}, ddm: {} } },
    packages: [{ ecosystem: "Apple", name: "macOS 26", version: "26.7.2" }, { ecosystem: "Apple", name: "Safari", version: "27.2" },
      { ecosystem: "MacApp", name: "com.google.Chrome", version: "158.0.8127.108" }],
    collection: { v: 1, sources: { sw_vers: { state: "ok", count: 1 }, safari: { state: "ok", count: 1 }, mac_apps: { state: "ok", count: 1 } } } };
  const r = await api.post("/api/agent/inventory", { data: inv, headers: { Authorization: `Bearer ${a.agent_key}` } });
  expect(r.ok(), await r.text()).toBe(true);
  const findings = await (await api.get(`/api/findings?asset_id=${a.asset_id}`)).json();
  const os = findings.find((f: { package: string }) => f.package === "macOS 26");
  const chrome = findings.find((f: { package: string }) => f.package === "google:chrome");
  const auto = findings.find((f: { package: string }) => f.package === "automatic-updates-off");
  expect(os && chrome && auto, JSON.stringify(findings.map((f: { package: string }) => f.package))).toBeTruthy();
  await setup.close();
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const { context, page } = await ctx(browser, width, scheme);
      await page.goto("/assets");
      await page.getByRole("button", { name: /mac-studio-1/ }).first().click();
      const drawer = page.getByRole("dialog", { name: "mac-studio-1" });
      await expect(drawer).toContainText("macOS 26.7.2 (25G300)");
      await expect(drawer).toContainText('Automatic updates are off: macOS has "Install macOS updates" turned off');
      if (width === 1440 && scheme === "light") {
        mkdirSync(SHOTS, { recursive: true });
        await page.screenshot({ path: `${SHOTS}/mac-drawer-1440.png` });
      }
      await axe(page, `mac drawer @${width} ${scheme}`);
      await page.goto(`/findings?f=${os.id}`);
      await expect(page.getByRole("dialog").getByText(MAC_REFUSAL)).toBeVisible();
      await expect(page.getByRole("dialog").getByRole("button", { name: /Plan fix/ })).toHaveCount(0);
      await axe(page, `mac finding @${width} ${scheme}`);
      await page.goto(`/findings?f=${chrome.id}`);
      await expect(page.getByRole("dialog").getByText(/seen on a real Mac/)).toBeVisible();
      await page.goto(`/findings?f=${auto.id}`);
      await expect(page.getByRole("dialog").getByText(/Turn on every automatic update option in System Settings/).first()).toBeVisible();
      await expect(page.getByRole("dialog").getByText("The advisory has the full text")).toHaveCount(0);
      await expect(page.getByRole("dialog").getByRole("button", { name: /Plan fix/ })).toHaveCount(0);
      await axe(page, `mac automatic updates @${width} ${scheme}`);
      if (width === 1440 && scheme === "light") await page.screenshot({ path: `${SHOTS}/mac-auto-updates-1440.png` });
      await page.goto("/");
      // a Mac's update is never a card (nothing to plan): it is named with the others, and the line says who updates Macs
      const line = page.getByRole("link", { name: "macOS 26" }).locator("xpath=ancestor::p[1]");
      await expect(line).toContainText("Nimstead doesn't update Macs yet: Software Update, an app's own updater or your MDM does");
      await expect(page.getByRole("listitem").filter({ hasText: /macOS 26 to/ })).toHaveCount(0);
      await axe(page, `fix first with a Mac @${width} ${scheme}`);
      if (width === 1440 && scheme === "light") {
        mkdirSync(SHOTS, { recursive: true });
        await line.scrollIntoViewIfNeeded();
        await page.screenshot({ path: `${SHOTS}/home-mac-1440.png` });
      }
      await context.close();
    }
  }
});

test("what runs: a listening service ranks its library, a fix still running says restart, and it passes axe", async ({ browser }) => {
  test.setTimeout(180_000);  // the server takes one inventory per host every 30 s, and this host reports twice
  const setup = await browser.newContext({ storageState: STATE });
  const api = (await setup.newPage()).request;
  const tok = await (await api.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  const a = await (await api.post("/api/agent/enroll", { data: { token: tok.token, hostname: "rt-web-1", ecosystem: "Debian:12" } })).json();
  const h = { Authorization: `Bearer ${a.agent_key}` };
  const pkgs = (v: string) => [{ ecosystem: "Debian:12", name: "libssl3", version: v, source: "openssl" }, { ecosystem: "Debian:12", name: "openssl", version: v, source: "openssl" }];
  // as agent 0.10.0 reads it (DECISIONS 161): nginx on 0.0.0.0:443 loads libssl3; after the upgrade it still runs the old copy
  const read = (replaced: string[]) => ({ v: 1, state: "ok", native: ["libssl3", "openssl", "nginx"], other_roots: 0, programs: [
    { name: "nginx.service", unit: true, users: ["root", "www-data"], count: 3, listen: ["0.0.0.0:443/tcp", "[::]:443/tcp"], loads: ["libssl3", "nginx"], replaced },
    { name: "postgresql@17-main.service", unit: true, users: ["postgres"], count: 6, listen: ["127.0.0.1:5432/tcp"], loads: ["libssl3"], replaced: [] }] });
  for (const [v, replaced] of [["3.0.11-1~deb12u1", []], ["3.0.99-1~deb12u1", ["libssl3"]]] as const) {
    if (replaced.length) await new Promise((r) => setTimeout(r, 31_000));
    const r = await api.post("/api/agent/inventory", { data: { ...current({ os_name: "Debian 12", ecosystem: "Debian:12", packages: pkgs(v) }), runtime: read([...replaced]) }, headers: h });
    expect(r.ok(), await r.text()).toBe(true);
  }
  const held = await (await api.get(`/api/findings?asset_id=${a.asset_id}&runtime=restart`)).json();
  expect(held.length).toBeGreaterThan(0);
  await setup.close();
  for (const width of [1440, 375] as const) {
    for (const scheme of ["light", "dark"] as const) {
      const { context, page } = await ctx(browser, width, scheme);
      const shot = width === 1440 && scheme === "light";
      if (shot) mkdirSync(SHOTS, { recursive: true });
      await page.goto("/");
      const card = page.getByRole("region", { name: "Restart to finish" });
      await expect(card).toContainText("restart nginx.service");
      await axe(page, `fix first with restarts @${width} ${scheme}`);
      if (shot) { await card.scrollIntoViewIfNeeded(); await page.screenshot({ path: `${SHOTS}/home-restart-1440.png` }); }
      if (width === 375) expect(await smallTargets(page), "controls under 44px on Fix first").toEqual([]);
      await page.goto(`/findings?running=restart&f=${held[0].id}`);
      const drawer = page.getByRole("dialog");
      await expect(drawer.getByRole("heading", { name: "What runs it" })).toBeVisible();
      await expect(drawer).toContainText("Fixed on disk, still running.");
      await expect(drawer).toContainText("nginx.service as root, www-data · listening on 0.0.0.0:443/tcp, [::]:443/tcp");
      await axe(page, `finding still running @${width} ${scheme}`);
      if (shot) await page.screenshot({ path: `${SHOTS}/finding-runtime-1440.png` });
      await page.keyboard.press("Escape");
      await page.goto(`/assets?machine=${a.asset_id}`);
      const machine = page.getByRole("dialog", { name: "rt-web-1" });
      await expect(machine).toContainText("nginx.service runs a replaced copy of libssl3: restart it to finish the fix");
      await expect(machine).toContainText("2 programs read, 1 listening on this machine only");
      await axe(page, `machine drawer runtime @${width} ${scheme}`);
      await context.close();
    }
  }
});

test("Baseline view: per host counts, wording that claims no conformance, rules on demand, CSV", async ({ browser }) => {
  const context = await browser.newContext({ storageState: STATE });
  const page = await context.newPage();
  const tok = await (await page.request.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  const a = await (await page.request.post("/api/agent/enroll", { data: { token: tok.token, hostname: "stig-srv", ecosystem: "Windows" } })).json();
  const r = await page.request.post("/api/agent/inventory", { data: current({ os_name: "Windows Server 2025 Standard 24H2 (AMD64) build 10.0.26100.1", ecosystem: "Windows", packages: [], facts: { domain_role: 3, installation_type: "Server", baseline: { audit: { "{0CCE9215-69AE-11D9-BED3-505054503030}": 1 } } } }), headers: { Authorization: `Bearer ${a.agent_key}` } });
  expect(r.ok()).toBe(true);
  await page.goto("/assets");
  const section = page.getByRole("region", { name: "Windows settings compared with published baselines" });
  await expect(section.getByText(/not a conformance result/)).toBeVisible();
  await expect(section.getByText(/manual checks not assessed/)).toBeVisible();
  await section.getByText(/stig-srv/).click();
  await expect(section.getByText(/WN25-AU-000200/)).toBeVisible();
  await axe(page, "baseline rules open");
  const csv = await page.request.get("/api/baselines.csv");
  expect(csv.headers()["content-type"]).toContain("text/csv");
  expect(await csv.text()).toContain("stig-srv,DISA STIG for Windows Server 2025,V1R4");
  await context.close();
});

test("a member (read-only) sees no controls the API would refuse, and every page passes axe", async ({ browser }) => {
  // a member with a password, as an invitation would add (no SMTP in this test)
  const db = join(process.cwd(), "e2e-data", "e2e.db").replaceAll("\\", "/");
  const py = "from sqlalchemy import select; from sqlalchemy.orm import sessionmaker; from nimstead.app import ph; from nimstead.db import User, make_engine; "
    + "s = sessionmaker(make_engine())(); o = s.scalar(select(User.org_id).where(User.email == 'e2e@example.com')); "
    + "s.add(User(org_id=o, email='reader@example.com', password_hash=ph.hash('reader password 123'), admin=False)); s.commit()";
  expect(spawnSync("uv", ["run", "python", "-c", py], { cwd: join(process.cwd(), "..", "api"), env: { ...process.env, NIMSTEAD_DB: `sqlite:///${db}` } }).status).toBe(0);
  for (const width of [1440, 375] as const) {
    const context = await browser.newContext({ viewport: { width, height: width > 600 ? 900 : 812 } });
    const page = await context.newPage();
    expect((await page.request.post("/api/auth/login", { data: { email: "reader@example.com", password: "reader password 123" } })).ok()).toBe(true);
    for (const p of PAGES) {
      await load(page, p);
      await axe(page, `member ${p.name} @${width}`);
    }
    await load(page, PAGES[2]);
    await expect(page.getByText(/Read-only\./)).toBeVisible();
    // the list's only selects are its own filters; no bulk selection, and the machine drawer shows criticality and ring as text
    await expect(page.locator("main").getByRole("checkbox")).toHaveCount(0);
    await page.locator("main ul li button").first().click();
    await expect(page.getByRole("dialog").getByRole("combobox")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(page.locator("main").getByRole("switch")).toHaveCount(0);
    await context.close();
  }
});

test("navigating to a page that loads on demand moves focus to its heading and names it, on the first visit too", async ({ browser }) => {
  const { context, page } = await ctx(browser, 1440, "light");
  await page.goto("/findings");
  await expect(page.locator("h1")).toHaveText("Findings");
  for (const name of ["Assets", "Settings", "Evidence", "Remediation"]) {
    await page.locator("aside nav").getByRole("link", { name, exact: true }).focus();
    await page.keyboard.press("Enter");
    await expect(page.locator("h1")).toBeFocused();
    await expect(page.locator("h1")).toHaveText(name);
    await expect(page.locator("#live")).toHaveText(name);  // the new page, not the one being left
  }
  await context.close();
});

test("leaving the assets page before its list loads doesn't pull you back to it", async ({ browser }) => {
  // CI once caught this by chance: the list arrived while Settings was still loading, and its URL sync navigated back to /assets
  const { context, page } = await ctx(browser, 1440, "light");
  const hold = () => { let open!: () => void; const gate = new Promise<void>((r) => { open = r; }); return { gate, open }; };
  const list = hold(), settings = hold();
  await page.route("**/api/assets", async (route) => { await list.gate; await route.continue(); });
  await page.route("**/src/settings.tsx", async (route) => { await settings.gate; await route.continue(); });
  await page.goto("/assets");
  await expect(page.locator("h1")).toHaveText("Assets");
  await page.locator("aside nav").getByRole("link", { name: "Settings", exact: true }).click();  // Settings is still loading...
  list.open();
  await expect(page.getByText("Search assets")).toBeAttached();  // ...when the list arrives on the page being left
  settings.open();
  await expect(page.locator("h1")).toHaveText("Settings");
  await expect(page).toHaveURL(/\/settings$/);
  await context.close();
});

test("keyboard: choosing on the trust ladder saves nothing; findings open with Enter and close with Escape", async ({ browser }) => {
  const { context, page } = await ctx(browser, 1440, "light");
  await load(page, SETTINGS);
  const patches: string[] = [];
  page.on("request", (r) => { if (r.method() === "PATCH" && r.url().includes("/api/settings")) patches.push(r.url()); });
  await page.getByRole("radio", { name: /^Approve/ }).focus();
  await page.keyboard.press("ArrowRight");  // Approve → Auto
  await expect(page.getByRole("radio", { name: /^Auto/ })).toBeFocused();
  await page.keyboard.press("Space");  // selecting by keyboard saves nothing
  await expect(page.getByRole("radio", { name: /^Auto/ })).toBeChecked();
  await page.waitForTimeout(300);
  expect(patches).toEqual([]);
  await page.reload();
  await expect(page.getByRole("radio", { name: /^Approve/ })).toBeChecked();

  await page.goto("/findings?group=each");
  const first = page.getByRole("row").nth(1).getByRole("button");
  await first.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog").getByRole("heading", { name: "Why it matched" })).toBeVisible();
  await expect(page.getByRole("dialog").getByRole("heading", { level: 2 }).first()).toBeFocused();  // the title, not the close button
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("row").nth(1).getByRole("button")).toBeFocused();  // focus comes back to the row

  // at 1440 every findings cell that's cut off carries its full text
  const untitled = await page.evaluate(() => [...document.querySelectorAll("[data-c=pkg],[data-c=ver],[data-c=host],[data-c=reason]")]
    .filter((e) => e.scrollWidth > e.clientWidth + 1 && !e.getAttribute("title")).length);
  expect(untitled).toBe(0);

  // /settings#access on a cold load lands on that section, once the lazy page and its data have arrived
  await page.goto("/settings#access");
  await expect(page.locator("section#access")).toBeFocused();
  await expect(page.locator("section#access")).toBeInViewport();

  // the theme cycles System → Light → Dark → System, and System stops pinning one
  await page.goto("/");
  const theme = page.locator("aside").getByRole("button", { name: /^Theme:/ });
  const pinned = () => page.evaluate(() => document.documentElement.dataset.theme ?? "system");
  await expect(theme).toHaveAccessibleName(/^Theme: System/);
  await theme.click();
  expect(await pinned()).toBe("light");
  await theme.click();
  expect(await pinned()).toBe("dark");
  await theme.click();
  expect(await pinned()).toBe("system");
  expect(await page.evaluate(() => localStorage.getItem("theme"))).toBeNull();
  await context.close();
});

test("phones: Evidence is one tap away and controls are at least 44px, dialogs and sign-in included", async ({ browser }) => {
  const { context, page } = await ctx(browser, 375, "light");
  await load(page, PAGES[0]);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Evidence" }).click();
  await expect(page.locator("h1")).toContainText("Evidence");
  for (const p of PAGES) {
    await load(page, p);  // findings opens its drawer, so the drawer is checked too
    expect(await smallTargets(page), `${p.name}: touch targets under 44px`).toEqual([]);
  }
  await load(page, SETTINGS);
  await page.locator("section[aria-labelledby=tokens]").getByRole("button", { name: /^Revoke/ }).first().click();
  await expect(page.getByRole("alertdialog")).toBeVisible();
  expect(await smallTargets(page), "confirm dialog: touch targets under 44px").toEqual([]);
  await context.close();
  const anon = await browser.newContext({ viewport: { width: 375, height: 812 } });
  const ap = await anon.newPage();
  for (const path of ["/signin", "/signup"]) {
    await ap.goto(path);
    await expect(ap.locator("h1")).toBeVisible();
    expect(await smallTargets(ap), `${path}: touch targets under 44px`).toEqual([]);
  }
  await anon.close();
});

test("apps the curated rules don't cover are said, on Assets, and pass axe (W1)", async ({ browser }) => {
  const context = await browser.newContext({ storageState: STATE });
  const page = await context.newPage();
  const tok = await (await page.request.post("/api/enroll-tokens", { data: { sandbox: true } })).json();
  const a = await (await page.request.post("/api/agent/enroll", { data: { token: tok.token, hostname: "win-apps", ecosystem: "Windows" } })).json();
  const app = (name: string, source: string, version: string) => ({ ecosystem: "WinApp", name, source, version });
  const r = await page.request.post("/api/agent/inventory", { data: current({ ecosystem: "Windows", packages: [
    app("7-Zip 24.08 (x64)", "Igor Pavlov", "24.08"), app("Acme Widget", "Acme", "1.0"), app("Contoso Helper", "Contoso", "2.3")] }),
    headers: { Authorization: `Bearer ${a.agent_key}` } });
  expect(r.ok()).toBe(true);
  await page.goto("/assets");
  const section = page.getByRole("region", { name: "2 installed apps aren't checked for vulnerabilities" });
  await expect(section.getByText("1 install of known apps is checked.", { exact: false })).toBeVisible();
  await section.getByText("Show them, most common first").click();
  await expect(section.getByText("Acme Widget")).toBeVisible();
  for (const [width, scheme] of [[1440, "light"], [375, "dark"]] as const) {
    await page.setViewportSize({ width, height: width === 375 ? 812 : 900 });
    await page.emulateMedia({ colorScheme: scheme });
    await axe(page, `coverage section @${width} ${scheme}`);
  }
  // the screenshot W1 asks for: a real Windows 11 VM's report with 63 apps installed (sandbox/wincoverage.py)
  const real = await (await page.request.post("/api/agent/enroll", { data: { token: tok.token, hostname: "win11-63-apps", ecosystem: "Windows" } })).json();
  const inv = JSON.parse(readFileSync(new URL("../../sandbox/last_run_wincoverage_inventory.json", import.meta.url), "utf-8"));
  expect((await page.request.post("/api/agent/inventory", { data: inv, headers: { Authorization: `Bearer ${real.agent_key}` } })).ok()).toBe(true);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/assets");
  await expect(page.getByText("win11-63-apps").first()).toBeVisible();
  mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: `${SHOTS}/assets-coverage-real-vm.png`, fullPage: true });
  await context.close();
});

test("screenshots at 1440 and 375", async ({ browser }) => {
  mkdirSync(SHOTS, { recursive: true });
  for (const [width, scheme] of [[1440, "light"], [375, "light"], [375, "dark"]] as const) {
    const { context, page } = await ctx(browser, width, scheme);
    for (const p of PAGES) {
      await load(page, p);
      await page.screenshot({ path: `${SHOTS}/${p.name}-${width}${scheme === "dark" ? "-dark" : ""}.png`, fullPage: false });
      // Nothing should force horizontal scroll
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `${p.name} @${width} horizontal overflow`).toBeLessThanOrEqual(0);
    }
    await context.close();
  }
});

test("findings: act on a selection, save a view, use the drawer's keys, and land somewhere useful from a bad link", async ({ browser }) => {
  const { context, page } = await ctx(browser, 1440, "light");
  await page.goto("/findings?q=sbx-1&fixable=0");
  const rows = page.getByRole("row").filter({ hasText: "sbx-1" });
  await expect(rows.first()).toBeVisible();
  // select two, accept them with one reason: the bar says what happened and the list moves on
  await rows.nth(0).getByRole("checkbox").check();
  await rows.nth(1).getByRole("checkbox").check();
  const bar = page.getByRole("region", { name: "Act on selected findings" });
  await expect(bar.getByText("2 findings selected")).toBeVisible();
  await bar.getByRole("button", { name: "Accept risk…" }).click();
  const dlg = page.getByRole("alertdialog");
  await dlg.getByLabel("Reason").fill("Isolated test host, no inbound access");
  await dlg.getByRole("button", { name: "Accept risk" }).click();
  await expect(page.locator("main").getByText("2 findings accepted for 90 days.")).toBeVisible();  // not the sr-only live region, which says it too
  // a saved view comes back from the palette
  await page.getByRole("button", { name: "Save view" }).click();
  await page.getByLabel("Name for this view").fill("Test host");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.goto("/");
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox").fill("test host");
  await page.getByRole("option", { name: /View: Test host/ }).click();
  await expect(page).toHaveURL(/q=sbx-1/);
  // drawer: "a" opens Accept risk
  await page.getByRole("row").filter({ hasText: "sbx-1" }).first().getByRole("button").last().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("heading", { name: "Why it matched" })).toBeVisible();
  await page.keyboard.press("a");
  await expect(drawer.getByLabel("Reason")).toBeVisible();
  // a link to a finding that's gone, and an address that matches nothing
  await page.goto("/findings?f=does-not-exist");
  await expect(page.getByRole("dialog").getByRole("heading", { name: "This finding no longer exists" })).toBeVisible();
  await page.goto("/no-such-page");
  await expect(page.getByRole("heading", { name: "There's no page here" })).toBeVisible();
  await context.close();
});
