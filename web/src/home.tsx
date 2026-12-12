import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, CheckCircle2, RotateCw, TriangleAlert } from "lucide-react";
import { api, APP_ECOSYSTEMS, assetsQ, dependenciesNeeded, filtersToApi, coverageQ, settingsQ, filtersToSearch, isMac, jobAnchor, JOB_STATUS_LABEL, parseFilters, plural, PRIORITIES, PRIORITY_LABEL, priorityOf, summaryQ, useTitle, type Action, type ImageToRebuild, type RestartToFinish } from "./lib";
import { PlanFixButton } from "./planfix";
import { TicketLinks } from "./tickets";
import { ActionRow, btnQuiet, ErrorState, KevBadge, Loading, PriorityPill, StatusPill } from "./ui";
import clsx from "clsx";
import { Fragment, lazy, Suspense, useState } from "react";

const Onboarding = lazy(() => import("./onboarding").then((m) => ({ default: m.Onboarding })));

// Only a non-zero "fix now" carries colour; the rest are ink so a count never reads as disabled.
const tile = (p: string, n: number) => (p === "fix-now" && n > 0 ? "text-now-fg" : "text-ink");

/** Render fleet priorities and recommended actions, with onboarding when no assets exist. */
export function Home() {
  const q = useQuery(summaryQ);
  const coverage = useQuery(coverageQ);
  const settings = useQuery(settingsQ);
  const assets = useQuery(assetsQ);
  // overdue work is what broke too (DESIGN.md: lead with failed fixes and overdue work); the same count as Findings' Overdue filter
  const overdueQs = filtersToApi({ ...parseFilters({}), overdue: true, fixable: false }, false);
  const overdue = useQuery({ queryKey: ["findings", "count", overdueQs], queryFn: () => api<{ total: number }>(`/api/findings/count?${overdueQs}`),
    // shortcut: the overdue count works out each open finding's deadline in Python (with_due); move it into /api/summary if Home gets slow on big fleets
    staleTime: 5 * 60_000 }).data?.total ?? 0;
  useTitle(q.data?.assets === 0 ? "Add a machine" : "Fix first");

  if (q.isPending) return <HomeSkeleton />;
  if (q.error) return <ErrorState error={q.error} retry={() => q.refetch()} />;
  const s = q.data;
  if (s.assets === 0) return <Suspense fallback={<Loading className="h-64" />}><Onboarding /></Suspense>;

  const total = PRIORITIES.reduce((n, p) => n + (s.open_by_priority[p] ?? 0), 0);
  const unchecked = coverage.data?.inventory_only ?? 0;
  const prodLocked = settings.data?.production_remediation_allowed === false;
  // what can be planned from here comes first; the rest keeps its risk order below
  const tests = new Set((assets.data ?? []).filter((x) => x.sandbox).map((x) => x.id));
  const plannable = (a: Action) => a.plannable && (!prodLocked || a.asset_ids.some((id) => tests.has(id)));
  const now = s.top_actions.filter(plannable), later = s.top_actions.filter((a) => !plannable(a));
  // one that can't be planned here but outranks a card is named above the cards, not after them (critique: a KEV came last)
  const rank = (a: Action) => PRIORITIES.indexOf(priorityOf(a.max_score, a.kev)), lowest = Math.max(-1, ...now.map(rank));
  // with no card at all there's nothing to come before: the one line under the empty list names them, in risk order
  const ahead = now.length ? later.filter((a) => rank(a) < lowest) : [], behind = later.filter((a) => !ahead.includes(a));
  const why = "Their own updater, a policy, Software Update or an MDM on a Mac, or production machines while production remediation is off";
  const named = (xs: Action[]) => xs.map((a, i) => <Fragment key={a.ecosystem + a.package}>
    {/* nowrap, not flex: a flex item stops being an inline link in a sentence (WCAG 2.5.8's exemption for small targets) */}
    <span className="whitespace-nowrap"><span className="align-middle"><PriorityPill priority={priorityOf(a.max_score, a.kev)} /></span>{a.kev && <span className="ml-1.5 align-middle"><KevBadge /></span>}{" "}
    <Link to="/findings" search={filtersToSearch({ ...parseFilters({}), q: a.package, ecosystem: a.ecosystem })} className="font-medium text-ink underline">{a.package.split(":").at(-1)}</Link></span>{i < xs.length - 1 ? ", " : "."}{" "}
  </Fragment>);
  const devices = s.devices_with_issues ?? 0;
  // fleet health is one line of links under the title, each to the list that names them (no second box below)
  const look = [
    overdue > 0 && <Link key="overdue" to="/findings" search={filtersToSearch({ ...parseFilters({}), overdue: true, fixable: false })} className="inline-flex tap items-center font-medium text-now-fg underline">{plural(overdue, "finding")} overdue</Link>,
    s.hosts_not_reporting > 0 && <Link key="quiet" to="/assets" search={{ show: "quiet" }} className="inline-flex tap items-center font-medium text-ink underline">{plural(s.hosts_not_reporting, "machine")} not reporting</Link>,
    s.agents_need_attention > 0 && <Link key="agent" to="/assets" search={{ show: "agent" }} className="inline-flex tap items-center font-medium text-ink underline">{plural(s.agents_need_attention, "agent")} can't update</Link>,
    devices > 0 && <Link key="dev" to="/assets" search={{ view: "devices" }} className="inline-flex tap items-center font-medium text-ink underline">{plural(devices, "device")} with no agent {devices === 1 ? "has" : "have"} findings</Link>,
  ].filter(Boolean);
  return (
    <div className="flex flex-col gap-8">
      <header>
        <h1 className="text-3xl font-semibold">Fix first</h1>
        <p className="mt-1 text-muted">
          {total === 0
            ? `No open findings across ${plural(s.assets, "asset")}.${unchecked ? ` Installed apps not checked: ${unchecked}, listed on Assets.` : ""}`
            : `${plural(total, "open finding")} across ${plural(s.assets, "asset")}. These fixes clear the most risk.`}
        </p>
        {look.length > 0 && <p className="mt-2 flex flex-col text-sm sm:flex-row sm:flex-wrap sm:gap-x-4 sm:gap-y-1">{look}</p>}
      </header>

      {s.attention.length > 0 && (
        <section aria-labelledby="attention" className="border border-line-strong bg-surface p-4">
          <h2 id="attention" className="flex items-center gap-2 font-semibold"><TriangleAlert className="size-4" aria-hidden />{plural(s.attention.length, "fix", "fixes")} didn't work</h2>
          <ul className="mt-2 flex flex-col gap-1.5 text-sm">
            {s.attention.slice(0, 5).map((j) => (
              <li key={j.id} className="flex flex-wrap items-center gap-x-2 gap-y-1"><StatusPill status={j.status} />
                <Link to="/remediation" hash={jobAnchor(j.id)} className="inline-flex tap min-w-0 items-center break-words text-ink underline decoration-line-strong hover:decoration-ink">{j.summary}</Link></li>
            ))}
          </ul>
          {s.attention.length > 5 && <Link to="/remediation" className="mt-1 inline-flex tap items-center gap-1.5 text-sm font-medium text-accent underline">All {s.attention.length} in Remediation <ArrowRight className="size-4" aria-hidden /></Link>}
        </section>
      )}

      {!!s.restarts?.length && <RestartsToFinish rows={s.restarts} />}

      {/* one row on phones too, so the first recommended fix starts on the first screen */}
      <p aria-hidden className="-mb-6 text-xs text-muted sm:hidden">Open findings by priority</p>
      <ul className="grid grid-cols-4 gap-1.5 sm:gap-2" aria-label="Open findings by priority">
        {PRIORITIES.map((p) => (
          <li key={p}>
            <Link
              to="/findings"
              search={filtersToSearch({ ...parseFilters({}), priority: [p], fixable: false })}
              className="group relative flex flex-col border border-line bg-surface px-2 py-1.5 no-underline hover:border-ink sm:px-3.5 sm:py-2.5"
            >
              <ArrowRight aria-hidden className="absolute right-3 top-3 hidden size-4 text-muted group-hover:text-ink sm:block" />
              <span className={clsx("num text-lg font-semibold sm:text-2xl", tile(p, s.open_by_priority[p] ?? 0))}>{(s.open_by_priority[p] ?? 0).toLocaleString()}</span>
              <span className="truncate text-xs text-muted sm:text-sm">{PRIORITY_LABEL[p]}<span className="sr-only sm:not-sr-only"> findings</span></span>
            </Link>
          </li>
        ))}
      </ul>

      <section aria-labelledby="actions">
        <h2 id="actions" className="mb-3 text-lg font-semibold">Recommended fixes</h2>
        {prodLocked && <p className="-mt-1 mb-3 max-w-prose text-sm text-muted">Production remediation is off on this server, so these can only be planned for test machines. <Link to="/settings" hash="remediation" className="font-medium text-ink underline">How to turn it on</Link></p>}
        {s.top_actions.length === 0 ? (
          <div className="flex items-start gap-3 border border-dashed border-line-strong p-5">
            <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-accent" aria-hidden />
            <p className="text-sm text-muted">
              {total === 0 ? "Everything reported so far is clean. New findings will show up here." : "Nothing here can be fixed by an upgrade or a setting change yet. Review the findings with no fix to mitigate or accept them."}
            </p>
          </div>
        ) : (
          <>
            {ahead.length > 0 && <p className="mb-3 max-w-prose text-sm">
              <span className="font-medium" title={why}>{ahead.length === 1 ? "Also urgent, and it can't be planned here:" : `Also urgent, and these ${ahead.length} can't be planned here:`}</span>{" "}{named(ahead)}</p>}
            {now.length > 0 && <ol className="flex flex-col gap-2">
              {now.map((a) => <ActionCard key={a.ecosystem + a.package} a={a} />)}
            </ol>}
            {/* only what can be planned here (the owner's call); the rest is one line away, in Findings */}
            {/* these are the top fixes by risk, not all of them: say so, and where the rest are */}
            <p className="mt-3 max-w-prose text-sm text-muted">
              These are the top fixes by risk, not every one.{behind.length > 0 && <>
                {" "}<span title={why}>{behind.length === 1 ? "One more" : `${behind.length} more`} can't be planned here:</span>{" "}
                {/* named, each a link: a fix that can't be planned here is still the work to do */}
                {named(behind)}
              </>}{" "}
              {later.some((a) => isMac(a.ecosystem)) && <>Nimstead doesn't update Macs yet: Software Update, an app's own updater or your MDM does, and the next report closes their findings.{" "}</>}
              <Link to="/findings" search={filtersToSearch({ ...parseFilters({}), fixable: true, group: "package" })} className="font-medium text-ink underline">Every fix, by package</Link></p>
          </>
        )}
      </section>
      {!!s.images_to_rebuild?.length && <RebuildImages images={s.images_to_rebuild} />}
    </div>
  );
}

/** Fixes installed while a program still runs the copy they replaced (DECISIONS 161): applied, not yet in effect. */
export function RestartsToFinish({ rows }: { rows: RestartToFinish[] }) {
  const findings = rows.reduce((n, r) => n + r.findings, 0);
  return (
    <section aria-labelledby="restarts" className="border border-line-strong bg-surface p-4">
      <h2 id="restarts" className="flex items-center gap-2 font-semibold"><RotateCw className="size-4" aria-hidden />Restart to finish</h2>
      <p className="mt-1 max-w-prose text-sm text-muted">{plural(findings, "finding")} {findings === 1 ? "is" : "are"} fixed on disk, but a running program still uses the copy the fix replaced, so the vulnerable code is still in memory. Each closes on the report after the restart.</p>
      <ul className="mt-2 flex flex-col gap-1.5 text-sm">
        {rows.map((r) => (
          <li key={r.package} className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <PriorityPill priority={priorityOf(r.max_score, r.kev)} />{r.kev && <KevBadge />}
            <span className="min-w-0 break-words"><strong className="font-semibold">{r.package}</strong> on {r.hosts.length <= 2 ? r.hosts.join(" and ") : `${r.hosts.slice(0, 2).join(", ")} and ${plural(r.hosts.length - 2, "more machine")}`}
              {r.programs.length > 0 && <>: restart <span className="font-mono">{r.programs.slice(0, 3).join(", ")}</span>{r.programs.length > 3 && ` and ${r.programs.length - 3} more`}</>}</span>
            <Link to="/findings" search={filtersToSearch({ ...parseFilters({}), q: r.package, running: "restart" })} className="inline-flex tap items-center text-ink underline decoration-line-strong hover:decoration-ink">
              {plural(r.findings, "finding")}<span className="sr-only"> waiting for a restart for {r.package}</span></Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Container images with findings: fixed by a rebuild and redeploy, never a plan here (DECISIONS 141), so apart from the fixes above. */
export function RebuildImages({ images }: { images: ImageToRebuild[] }) {
  return (
    <section aria-labelledby="rebuild">
      <h2 id="rebuild" className="text-lg font-semibold">Container images to rebuild</h2>
      <p className="mb-3 mt-1 max-w-prose text-sm text-muted">Rebuild each with the fixed packages (or a newer base image) and redeploy it. Its findings close once every machine that runs it reports the rebuilt one.</p>
      <ol className="flex flex-col gap-2">
        {images.map((i) => (
          <li key={i.asset_id} className="flex flex-col gap-3 border border-line bg-surface p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="text-base"><strong className="break-all font-semibold">{i.name}</strong>{" "}<span className="text-sm text-muted">{i.os_name || i.ecosystem}</span></p>
              <p className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1.5 text-sm"><PriorityPill priority={i.priority} />{i.kev && <KevBadge />}</p>
              <p className="mt-1 text-sm text-muted">{plural(i.findings, "finding")}{i.hosts.length ? <> on {plural(i.hosts.length, "machine")}<span className="hidden md:inline">: {i.hosts.slice(0, 3).join(", ")}{i.hosts.length > 3 && ` and ${i.hosts.length - 3} more`}</span></> : null}</p>
              {i.fixes.length > 0 && <p className="mt-1 max-w-prose break-words text-sm">Bring {i.fixes.slice(0, 3).map((f, n) => <Fragment key={`${f.ecosystem ?? ""}:${f.package}`}>{n > 0 && (n === Math.min(3, i.fixes.length) - 1 ? " and " : ", ")}<strong className="font-semibold">{f.package}</strong>{f.ecosystem && APP_ECOSYSTEMS[f.ecosystem] && <span className="text-muted"> ({APP_ECOSYSTEMS[f.ecosystem]})</span>} to <code className="text-mono whitespace-nowrap bg-sunken px-1 font-mono">{f.fixed_version}</code></Fragment>)}{i.fixes.length > 3 && `, plus ${plural(i.fixes.length - 3, "more package")}`}.</p>}
              {i.unfixed > 0 && <p className="mt-1 text-sm text-muted">{plural(i.unfixed, "finding")} with no fix published yet.</p>}
              <TicketLinks tickets={i.ticket ? [i.ticket] : null} />
            </div>
            <ActionRow links={[
              <Link key="image" to="/assets" search={{ view: "containers", image: i.asset_id }} className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-medium text-accent underline md:min-h-9">
                <span>View image<span className="sr-only"> {i.name}</span></span> <ArrowRight className="size-4" aria-hidden /></Link>,
              <Link key="findings" to="/findings" search={filtersToSearch({ ...parseFilters({}), asset: i.asset_id, group: "package" })} className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-medium text-accent underline md:min-h-9">
                <span>View findings<span className="sr-only"> for {i.name}</span></span> <ArrowRight className="size-4" aria-hidden /></Link>,
            ]} />
          </li>
        ))}
      </ol>
    </section>
  );
}

/** Render upgrade recommendation a with its scope and fix-planning action. */
export function ActionCard({ a }: { a: Action }) {
  const prodOk = useQuery(settingsQ).data?.production_remediation_allowed ?? true;  // unknown: let the API say no
  const assets = useQuery(assetsQ).data ?? [];
  const sandbox = new Set(assets.filter((x) => x.sandbox).map((x) => x.id));
  const [allHosts, setAllHosts] = useState(false);
  const idle = a.asset_ids.filter((id) => !a.busy_asset_ids.includes(id));
  const free = prodOk ? idle : idle.filter((id) => sandbox.has(id));
  const held = idle.length - free.length;
  const tests = a.asset_ids.filter((id) => sandbox.has(id)).length;  // busy or not: what this server may ever change here  // production machines this server won't change yet
  const failed = a.last_attempt && !a.job ? a.last_attempt : null;
  // A failure that named extra packages is re-planned from its job card ("Plan again including …"), never blind from here.
  const needsMore = failed ? dependenciesNeeded(failed.error).length > 0 : false;
  const nameOf = new Map(assets.map((x) => [x.id, x.hostname]));
  const freeNames = free.map((id) => nameOf.get(id)).filter((n): n is string => !!n);
  return (
    <li className="flex flex-col gap-3 border border-line bg-surface p-4 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        <p className="text-base">
          {a.fixed_version ? <>
            Upgrade <strong className="break-all font-semibold">{a.package}</strong> to{" "}
            <code className="text-mono whitespace-nowrap bg-sunken px-1.5 py-0.5 font-mono">{a.fixed_version}</code>
          </> : <>Change setting <strong className="break-all font-semibold">{a.package}</strong></>}
          {" "}<span className="text-sm text-muted">{a.ecosystem}</span>
        </p>
        {a.summary && <p className="mt-1 max-w-prose break-words text-sm text-muted">{a.summary}</p>}
        {/* the same two lines on every card: labels, then what it fixes and where (DESIGN.md copy budget) */}
        <p className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1.5 text-sm">
          <PriorityPill priority={priorityOf(a.max_score, a.kev)} />
          {a.kev && <KevBadge />}
          {(a.job || failed) && <StatusPill status={(a.job ?? failed)!.status} />}
          {a.plannable && !prodOk && tests < a.asset_ids.length && (
            <span className="border border-line px-1.5 text-xs text-muted" title="Production remediation is off: only test machines can be fixed from here">
              {tests ? `${tests} of ${a.asset_ids.length} fixable here` : "none fixable here"}</span>)}
        </p>
        <p className="mt-1 text-sm text-muted">
          Fixes {a.fixed_version ? plural(a.vulns.length, "vulnerability", "vulnerabilities") : plural(a.vulns.length, "finding")} on {plural(a.hosts.length, "machine")}
          <span className="hidden md:inline">: {(allHosts ? a.hosts : a.hosts.slice(0, 3)).join(", ")}{a.hosts.length > 3 && !allHosts && <>{" "}
            <button className="cursor-pointer text-ink underline decoration-line-strong hover:decoration-ink" onClick={() => setAllHosts(true)}>and {a.hosts.length - 3} more<span className="sr-only"> hosts for {a.package}</span></button></>}</span>
        </p>
        {a.runtime && a.runtime.loaded > 0 && (
          <p className="mt-1 text-sm">
            <Link to="/findings" search={filtersToSearch({ ...parseFilters({}), q: a.package, ecosystem: a.ecosystem, running: a.runtime.listening ? "listening" : "loaded" })}
              className="text-ink underline decoration-line-strong hover:decoration-ink">
              {a.runtime.listening > 0 ? `Loaded by a program listening on the network on ${plural(a.runtime.listening, "machine")}` : `Loaded by a running program on ${plural(a.runtime.loaded, "machine")}`}</Link>
            {a.runtime.listening > 0 && a.runtime.loaded > a.runtime.listening && <span className="text-muted">, by one not listening on {plural(a.runtime.loaded - a.runtime.listening, "more")}</span>}
          </p>)}
        {a.runtime && !a.runtime.loaded && a.runtime.not_loaded === a.hosts.length && (
          <p className="mt-1 text-sm text-muted">Not loaded by any long-running program on these machines in a week of reads.</p>)}
        {a.plannable
          ? (a.person_only || a.forward_only) && <p className="mt-1 text-sm text-muted">{a.person_only && "A person approves this one, never the trust ladder."}{a.forward_only && " It can't be undone."}</p>
          : <p className="mt-1 text-sm text-muted">Nimstead can't plan this one: update it with its own updater or by policy.</p>}
        <TicketLinks tickets={a.tickets} />
      </div>
      <ActionRow
        primary={a.plannable && free.length > 0 && !needsMore ? (
          <PlanFixButton ecosystem={a.ecosystem} pkg={a.package} assetIds={free} names={freeNames} kind={prodOk ? "machine" : "test machine"}
            label={a.job ? `Plan fix on ${plural(free.length, "more machine")} (${prodOk ? a.busy_asset_ids.length : a.busy_asset_ids.filter((id) => sandbox.has(id)).length} already planned)` : failed ? "Plan fix again" : held ? (freeNames.length === 1 ? `Plan fix on ${freeNames[0]}` : `Plan fix on ${plural(free.length, "test machine")}`) : "Plan fix"} />
        ) : needsMore ? (
          // the replan needs packages the plan left out: it lives on the job, so the card's main action goes there (a quiet button, as on Remediation)
          <div className="flex flex-col items-start gap-1.5">
            <Link to="/remediation" hash={jobAnchor(failed!.id)} className={clsx(btnQuiet, "no-underline")}>
              Plan again including {dependenciesNeeded(failed!.error).join(", ")}<span className="sr-only"> for {a.package}</span>
            </Link>
            {/* what one click is for, as on every plan button */}
            {(() => { const h = assets.find((x) => x.id === failed!.asset_id)?.hostname; return h && <p className="text-xs text-muted">On {h}</p>; })()}
          </div>
        ) : undefined}
        links={[
          (a.job || (failed && !needsMore)) && (
            <Link key="job" to="/remediation" hash={jobAnchor((a.job ?? failed)!.id)} className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-medium text-accent underline md:min-h-9">
              <span>{a.job ? "View fix" : `Last attempt ${JOB_STATUS_LABEL[failed!.status].toLowerCase()}: review`}<span className="sr-only"> for {a.package}</span></span> <ArrowRight className="size-4" aria-hidden />
            </Link>
          ),
          <Link key="findings" to="/findings" search={filtersToSearch({ ...parseFilters({}), q: a.package, ecosystem: a.ecosystem })}
            className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-medium text-accent underline md:min-h-9">
            <span>View findings<span className="sr-only"> for {a.package}</span></span> <ArrowRight className="size-4" aria-hidden />
          </Link>,
        ]} />
    </li>
  );
}

function HomeSkeleton() {
  return (
    <div className="flex flex-col gap-8">
      <Loading className="h-20" rows={4} label="Loading Fix first…" />
    </div>
  );
}
