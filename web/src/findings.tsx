import { Fragment, memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useWindowVirtualizer } from "@tanstack/react-virtual";
import { Dialog } from "radix-ui";
import { ArrowDown, ArrowRight, ArrowUpDown, Bookmark, ChevronDown, ChevronUp, ExternalLink, Search, SlidersHorizontal, Sparkles, Wrench, X } from "lucide-react";
import clsx from "clsx";
import {
  ACTIVE_JOB_STATUSES, adminGate, announce, ApiError, savedViews, saveViews, settingsQ, type SavedView, aiFilterToPatch, aiStatusQ, api, assetsQ, FINDINGS_CAP, filtersToApi, filtersToSearch, jobAnchor, looksLikeQuestion, NO_OWNER, ownersOf, parseFilters, pct, plural,
  networkAddress, PRIORITIES, PRIORITY_LABEL, refresh, RUNTIME_LABEL, RUNTIME_STATES, type FindingRunning, relativeTime, parseUtc, useIsAdmin, useTitle, whyMatched, fixLabel, type AiFilter, type Finding, type FindingGroup, type FindingGroupRow, type FindingSort, type FindingsFilters, type Job, type RawSearch, type Status,
} from "./lib";
import { PlanFixButton } from "./planfix";
import { TicketLinks } from "./tickets";
import { Alert, btnPrimary, btnQuiet, chip, ConfirmDialog, Done, EmptyState, ErrorState, Field, input, KevBadge, Loading, PriorityPill, StatusPill, useReturnFocus } from "./ui";

/** "org.apache.logging.log4j:log4j-core" → "log4j-core" then the group, muted: the part that tells packages apart comes
 *  first, so it survives truncation; the cell's title has the full name. */
function PackageName({ name }: { name: string }) {
  const i = Math.max(name.lastIndexOf(":"), name.lastIndexOf("/"));
  return i > 0 && i < name.length - 1
    ? <>{name.slice(i + 1)} <span className="font-normal text-muted">{name.slice(0, i)}</span></>
    : <>{name}</>;
}

const STATUSES: Status[] = ["open", "resolved", "accepted"];
// phones have no "/" key to speak of
const COARSE = typeof matchMedia !== "undefined" && matchMedia("(pointer: coarse), (max-width: 47.99em)").matches;

/** Render paginated, sortable findings using URL search filters, grouping, selection, and the finding drawer. */
export function FindingsPage({ search }: { search: RawSearch }) {
  useTitle("Findings");
  // Findings opened plainly shows each vulnerability once (the owner's call, from the critique: one CVE on 35 machines read
  // as 35 crimson rows); a link that narrows it, or ?group=each, lists each finding. Link builders' parseFilters({}) is unchanged.
  const bare = Object.values(search).every((v) => v === undefined || v === "");
  const f: FindingsFilters = { ...parseFilters(search), ...(bare ? { group: "vuln" as const } : {}) };
  const navigate = useNavigate();
  const set = (patch: Partial<FindingsFilters>, push = false) => {
    const next = filtersToSearch({ ...f, ...patch });
    if (!next.group && Object.values(next).every((v) => v === undefined)) next.group = "each";  // or it would open grouped again
    return navigate({ to: "/findings", search: next, replace: !push });
  };

  // The search box is local state, debounced into the URL.
  const [text, setText] = useState(f.q);
  useEffect(() => { setText((t) => (t.trim() === f.q ? t : f.q)); }, [f.q]);  // our own debounced, trimmed text coming back keeps "open " as typed
  const ai = useQuery(aiStatusQ).data?.enabled === true;
  const question = ai && looksLikeQuestion(text);
  const [asked, setAsked] = useState(false);
  const path = useRouterState({ select: (r) => r.location.pathname });
  const here = useRef(path);
  here.current = path;
  const ask = useMutation({
    mutationFn: () => api<AiFilter>("/api/ai/search", { method: "POST", body: { text: text.trim() } }),
    // only if the user is still on Findings when the answer arrives
    onSuccess: (a) => { if (here.current !== "/findings") return; const p = aiFilterToPatch(a); setText(p.q ?? ""); setAsked(true); set(p); },
  });
  const [showFilters, setShowFilters] = useState(false);
  const moreOn = f.priority.length + Number(f.kev) + Number(f.overdue) + Number(f.ceLate || f.ceSoon) + Number(f.fixable) + Number(!!f.owner || f.noOwner) + Number(!!f.running);
  const [moreOpen, setMoreOpen] = useState(moreOn > 0);
  const active = moreOn + Number(!!f.asset) + Number(!!f.ecosystem) + Number(!!f.pkg) + Number(!!f.vuln);
  useEffect(() => {
    if (text === f.q || question) return; // a question is sent on Ask, not searched literally
    const t = setTimeout(() => set({ q: text.trim() }), 250);
    return () => clearTimeout(t);
  });

  const apiQs = filtersToApi(f);
  const filterQs = filtersToApi(f, false);
  const list = useInfiniteQuery({
    queryKey: ["findings", apiQs], initialPageParam: 0, placeholderData: (p) => p, enabled: !f.group,
    queryFn: ({ pageParam }) => api<Finding[]>(`/api/findings?${apiQs}&offset=${pageParam}`),
    getNextPageParam: (last: Finding[], all: Finding[][]) => (last.length < FINDINGS_CAP ? undefined : all.length * FINDINGS_CAP),
  });
  // offset pages shift when findings change between fetches: keep each finding once
  const rows = useMemo(() => list.data && [...new Map(list.data.pages.flat().map((f) => [f.id, f])).values()], [list.data]);
  const admin = useIsAdmin();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  useEffect(() => setPicked(new Set()), [apiQs]);
  // what the last bulk action did; it outlives the bar, which closes with the selection
  const [bulkNote, setBulkNote] = useState<{ text: string; planned: boolean } | null>(null);
  useEffect(() => {
    if (!picked.size) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector("[role=dialog],[role=alertdialog]")) setPicked(new Set()); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [picked.size]);
  const pick = useCallback((id: string, v: boolean) => setPicked((s) => { const n = new Set(s); if (v) n.add(id); else n.delete(id); return n; }), []);
  // j/k from anywhere on the page start at the first finding: no need to tab into the table first
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.key !== "j" && e.key !== "k") || e.altKey || e.ctrlKey || e.metaKey) return;
      const t = e.target as HTMLElement;
      if (t.closest("input, textarea, select, [contenteditable], [role=dialog], [role=alertdialog], [role=rowgroup]")) return;
      const first = document.querySelector<HTMLElement>('[role=rowgroup] [data-index="0"] [data-c=vuln] button');
      if (first) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  // the total, asked for alongside the first page
  const count = useQuery({ queryKey: ["findings", "count", filterQs], queryFn: () => api<{ total: number }>(`/api/findings/count?${filterQs}`), enabled: !f.group, placeholderData: (p) => p });
  // "16,872 with a fix, of 43,970": the same filters without "Has a fix", so the number matches Fix first's
  const allQs = filtersToApi({ ...f, fixable: false }, false);
  const all = useQuery({ queryKey: ["findings", "count", allQs], queryFn: () => api<{ total: number }>(`/api/findings/count?${allQs}`), enabled: !f.group && f.fixable, placeholderData: (p) => p });
  // a narrowed list says of how many (DESIGN.md: a filter that hides something says how much)
  const narrowed = f.priority.length > 0 || f.kev || f.overdue || f.ceLate || f.ceSoon || !!f.asset || !!f.ecosystem || !!f.pkg || !!f.vuln || !!f.q || !!f.owner || f.noOwner || !!f.running;
  const baseQs = filtersToApi({ ...parseFilters({}), status: f.status, fixable: false }, false);
  const base = useQuery({ queryKey: ["findings", "count", baseQs], queryFn: () => api<{ total: number }>(`/api/findings/count?${baseQs}`), enabled: !f.group && narrowed && !f.fixable, placeholderData: (p) => p });
  const groups = useQuery({ queryKey: ["findings", "groups", f.group, filterQs], queryFn: () => api<FindingGroupRow[]>(`/api/findings/groups?by=${f.group}&${filterQs}`),
    enabled: !!f.group, placeholderData: (p) => p });
  const typing = text.trim() !== f.q && !question;
  const assets = useQuery(assetsQ);
  const host = assets.data?.find((a) => a.id === f.asset)?.hostname;
  const owners = useMemo(() => ownersOf(assets.data ?? []), [assets.data]);
  const updating = f.group ? groups.isPlaceholderData : list.isPlaceholderData;
  // back to the default view: every open finding, by risk
  const clearAll = () => { setAsked(false); setText(""); set({ fixable: false, kev: false, overdue: false, ceLate: false, ceSoon: false, q: "", priority: [], asset: "", ecosystem: "", pkg: "", vuln: "", owner: "", noOwner: false, running: "" }); };

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-2">
        <h1 className="text-3xl font-semibold">Findings</h1>
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-2">
          <p className="num text-sm text-muted" aria-live="polite">
            {typing || updating ? "Updating…"
              : f.group ? groups.data && `${plural(groups.data.length, f.group === "vuln" ? "vulnerability" : "package", f.group === "vuln" ? "vulnerabilities" : undefined)}${groups.data.length === 500 ? " (worst 500)" : ""}`
              : rows && (f.fixable && all.data && count.data ? `${count.data.total.toLocaleString("en")} with a fix, of ${plural(all.data.total, "finding")}` : narrowed && base.data && count.data ? `${count.data.total.toLocaleString("en")} of ${plural(base.data.total, "finding")}` : plural(count.data?.total ?? rows.length, "finding"))}
            {f.fixable && !typing && !updating && (all.data?.total ?? 1) > 0 && <> (<button className="inline-flex tap cursor-pointer items-center underline" onClick={() => set({ fixable: false })}>include those with no fix</button>)</>}
          </p>
          <a className={clsx(btnQuiet, "max-md:border-0 max-md:bg-transparent max-md:px-0 max-md:text-sm max-md:underline")} href={`/api/findings.csv?${apiQs}`} download>Download as CSV</a>
        </div>
      </header>

      <div className="flex flex-col gap-3">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" aria-hidden />
          <input
            type="search" aria-label="Search findings by package, vulnerability ID or host" placeholder={COARSE ? "Search package, CVE or host" : "Search package, CVE or host (press /)"}
            className={clsx(input, "pl-9", (typing || updating) && "pr-24 [&::-webkit-search-cancel-button]:hidden")} value={text} onChange={(e) => { setText(e.target.value); setAsked(false); }}
            onKeyDown={(e) => {
              if (e.key === "Enter" && question && !ask.isPending) ask.mutate();
              if (e.key === "Escape" && text) { e.preventDefault(); setText(""); set({ q: "" }); }
            }}
          />
          {(typing || updating) && <span aria-hidden className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-xs text-muted">Searching…</span>}
        </div>
        {question && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
            <button className={btnPrimary} disabled={ask.isPending} onClick={() => ask.mutate()}>
              <Sparkles className="size-4" aria-hidden />{ask.isPending ? "Asking…" : "Ask"}
            </button>
            <span className="text-sm text-muted">Press Enter to turn this question into filters (uses AI).</span>
          </div>
        )}
        <Alert error={ask.error} />
        {asked && !question && <AppliedChips f={f} set={set} clearText={() => setText("")} />}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
          <div role="group" aria-label="Status" className="flex flex-wrap border border-line-strong bg-surface p-0.5">
            {STATUSES.map((s) => (
              <button key={s} aria-pressed={f.status === s} onClick={() => set({ status: s })}
                className={clsx("min-h-[44px] cursor-pointer px-3 text-sm capitalize md:min-h-8", f.status === s ? "bg-ink font-medium text-accent-ink" : "text-muted hover:text-ink")}>
                {s.charAt(0).toUpperCase() + s.slice(1)}
              </button>
            ))}
          </div>
          {/* On phones the rarer filters fold away so results start on the first screen. */}
          <button className={clsx(chip(active > 0), "md:hidden")} aria-expanded={showFilters} aria-controls="more-filters" onClick={() => setShowFilters((x) => !x)}>
            <SlidersHorizontal className="size-4" aria-hidden />More filters{active > 0 && <span className="num">{active}</span>}
          </button>
          <div id="more-filters" className={clsx("w-full flex-wrap items-center gap-x-4 gap-y-2.5 md:contents", showFilters ? "flex" : "hidden")}>
          <ViewControls f={f} set={set} />
          <SavedViews search={filtersToSearch({ ...f, open: "" })} />
          {/* the rarer filters behind one control that says how many are on (DESIGN.md: six controls before the first row) */}
          <button className={chip(moreOn > 0)} aria-expanded={moreOpen} aria-controls="findings-more" onClick={() => setMoreOpen((o) => !o)}>
            <SlidersHorizontal className="size-4" aria-hidden />More filters{moreOn > 0 && <span className="num">{moreOn}</span>}
          </button>
          {moreOpen && <div id="findings-more" role="group" aria-label="More filters" className="flex w-full basis-full flex-wrap items-center gap-2">
            <div role="group" aria-label="Priority" className="flex flex-wrap gap-1.5 border-r border-line pr-2">
              {PRIORITIES.map((p) => {
                const on = f.priority.includes(p);
                return (
                  <button key={p} aria-pressed={on} onClick={() => set({ priority: on ? f.priority.filter((x) => x !== p) : [...f.priority, p] })} className={chip(on)}>
                    {PRIORITY_LABEL[p]}
                  </button>
                );
              })}
            </div>
            <button aria-pressed={f.kev} onClick={() => set({ kev: !f.kev })} className={chip(f.kev)}>
              Exploited (KEV)
            </button>
            <button aria-pressed={f.overdue} onClick={() => set({ overdue: !f.overdue })} className={chip(f.overdue)}>
              Overdue
            </button>
            <button aria-pressed={f.ceSoon} onClick={() => set({ ceSoon: !f.ceSoon, ceLate: false })} className={chip(f.ceSoon)}
              title="Open, in Cyber Essentials' scope, with a fix, and inside the last 7 of its 14 days. What becomes late this week if nothing is done">
              Cyber Essentials' 14 days end this week
            </button>
            <button aria-pressed={f.ceLate} onClick={() => set({ ceLate: !f.ceLate, ceSoon: false })} className={chip(f.ceLate)}
              title="Open, in Cyber Essentials' scope, with a fix, and more than 14 days past the date its count runs from. The findings an evidence pack counts as late">
              Past Cyber Essentials' 14 days
            </button>
            <button aria-pressed={f.fixable} onClick={() => set({ fixable: !f.fixable })} className={chip(f.fixable)}
              title="A fix exists: a fixed version to upgrade to, a setting to change, or a service to close. Not only fixes Nimstead can apply for you">
              Has a fix{f.fixable && all.data && count.data && all.data.total > count.data.total && <span className="num text-muted">hides {(all.data.total - count.data.total).toLocaleString("en")}</span>}
            </button>
            {(owners.length > 0 || f.owner || f.noOwner) && <label className="flex items-center gap-2 text-sm">
              <span className="text-muted">Owner</span>
              <select className={clsx(input, "w-auto max-w-48 md:min-h-8")} value={f.noOwner ? NO_OWNER : f.owner}
                onChange={(e) => set({ owner: e.target.value === NO_OWNER ? "" : e.target.value, noOwner: e.target.value === NO_OWNER })}>
                <option value="">Any</option>{[...new Set([...owners, ...(f.owner ? [f.owner] : [])])].map((o) => <option key={o} value={o}>{o}</option>)}<option value={NO_OWNER}>No owner</option>
              </select>
            </label>}
            <label className="flex items-center gap-2 text-sm" title="What the machine's agent saw running: a program that loaded the package, one listening on the network, or a fix still waiting for a restart">
              <span className="text-muted">Running</span>
              <select className={clsx(input, "w-auto max-w-48 md:min-h-8")} value={f.running} onChange={(e) => set({ running: e.target.value as FindingsFilters["running"] })}>
                <option value="">Any</option>{RUNTIME_STATES.map((r) => <option key={r} value={r}>{RUNTIME_LABEL[r]}</option>)}
              </select>
            </label>
          </div>}
          {narrowed && (
            <button className="tap cursor-pointer text-sm underline" onClick={clearAll}>Clear filters</button>
          )}
          {f.ecosystem && (
            <button className={clsx(chip(true), "max-w-full")} onClick={() => set({ ecosystem: "" })}>
              <span className="min-w-0 truncate">Distribution: {f.ecosystem}</span> <X className="size-3.5 shrink-0" aria-hidden /><span className="sr-only">(clear distribution filter)</span>
            </button>
          )}
          {f.pkg && (
            <button className={clsx(chip(true), "max-w-full")} onClick={() => set({ pkg: "" })}>
              <span className="min-w-0 truncate">Package: {f.pkg}</span> <X className="size-3.5 shrink-0" aria-hidden /><span className="sr-only">(clear package filter)</span>
            </button>
          )}
          {f.vuln && (
            <button className={clsx(chip(true), "max-w-full")} onClick={() => set({ vuln: "" })}>
              <span className="min-w-0 truncate">Vulnerability: {f.vuln}</span> <X className="size-3.5 shrink-0" aria-hidden /><span className="sr-only">(clear vulnerability filter)</span>
            </button>
          )}
          {f.asset && (
            <button className={clsx(chip(true), "max-w-full")} onClick={() => set({ asset: "" })}>
              <span className="min-w-0 truncate">Host: {host ?? "…"}</span> <X className="size-3.5 shrink-0" aria-hidden /><span className="sr-only">(clear host filter)</span>
            </button>
          )}
          </div>
        </div>
      </div>

      {bulkNote && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border border-line-strong bg-surface px-3 py-2 text-sm">
          <Done>{bulkNote.text}</Done>
          {bulkNote.planned && <Link to="/remediation" className="font-medium underline">Review them in Remediation</Link>}
          <button className="ml-auto cursor-pointer text-muted underline" onClick={() => setBulkNote(null)}>Dismiss</button>
        </div>
      )}
      {f.group ? (
        groups.isPending ? <TableSkeleton /> : groups.error ? <ErrorState error={groups.error} retry={() => groups.refetch()} /> : (
          <div aria-busy={updating} className={clsx("transition-opacity", updating && "opacity-60")}>
            {groups.data.length ? <Groups rows={groups.data} by={f.group} onPick={(g) => set(f.group === "vuln" ? { vuln: g.key, group: "" } : { pkg: g.key, ecosystem: g.ecosystem ?? "", group: "" }, true)} />
              : <Results rows={[]} f={f} noAssets={assets.data?.length === 0} onClear={clearAll} onClearText={() => { setText(""); set({ q: "" }); }} onShowUnfixable={() => set({ fixable: false })} onPick={() => {}} />}
          </div>
        )
      ) : list.isPending || !rows ? <TableSkeleton /> : list.error ? <ErrorState error={list.error} retry={() => list.refetch()} /> : (
        <div aria-busy={updating} className={clsx("transition-opacity", updating && "opacity-60")}>
          <Results rows={rows} total={count.data?.total} picked={admin && f.status === "open" ? picked : undefined} onPickRow={pick}
            onPickAll={(v) => setPicked(v ? new Set(rows.map((r) => r.id)) : new Set())} more={list.hasNextPage && !list.isFetchingNextPage ? () => void list.fetchNextPage() : undefined} f={f} noAssets={assets.data?.length === 0} onClear={clearAll} onClearText={() => { setText(""); set({ q: "" }); }}
            onShowUnfixable={() => set({ fixable: false })} onPick={(open) => set({ open }, true)} onSort={(sort) => set({ sort })} />
        </div>
      )}

      {admin && picked.size > 0 && <div aria-hidden className="h-24" />}
      {admin && picked.size > 0 && rows && <BulkBar rows={rows.filter((r) => picked.has(r.id))} onClear={() => setPicked(new Set())} onKeep={(ids) => setPicked(new Set(ids))} onDone={(note) => { setPicked(new Set()); setBulkNote(note); }} />}
      <FindingDrawer id={f.open} ids={rows?.map((r) => r.id)} total={count.data?.total} more={list.hasNextPage ? () => list.fetchNextPage() : undefined}
        onMove={(open) => set({ open })} onClose={() => set({ open: "" }, true)} />
    </div>
  );
}

/** Each finding, or one row per vulnerability or package; and the order. Kept in the URL like the filters. */
function ViewControls({ f, set }: { f: FindingsFilters; set: (p: Partial<FindingsFilters>) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
      <label className="flex items-center gap-2 text-sm">
        <span className="text-muted">Show</span>
        <select className={clsx(input, "w-auto md:min-h-8")} value={f.group} onChange={(e) => set({ group: e.target.value as FindingGroup, open: "" })}>
          <option value="">Each finding</option><option value="vuln">By vulnerability</option><option value="package">By package</option>
        </select>
      </label>
      {!f.group && (
        <label className="flex items-center gap-2 text-sm md:hidden">
          <span className="text-muted">Sort</span>
          <select className={clsx(input, "w-auto")} value={f.sort} onChange={(e) => set({ sort: e.target.value as FindingSort })}>
            {SORT_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
      )}
    </div>
  );
}
const SORT_OPTIONS: [FindingSort, string][] = [["score", "Highest score"], ["vuln", "Vulnerability"], ["package", "Package"], ["host", "Asset"], ["newest", "Newest"]];

/** One row per vulnerability or package: how far it reaches, and the worst of it. Opening one lists its findings. */
function Groups({ rows, by, onPick }: { rows: FindingGroupRow[]; by: "vuln" | "package"; onPick: (g: FindingGroupRow) => void }) {
  return (
    <ul className="flex flex-col divide-y divide-line border border-line bg-surface" aria-label={by === "vuln" ? "Vulnerabilities" : "Packages"}>
      {rows.map((g) => (
        <li key={g.key + (g.ecosystem ?? "")} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2 text-sm md:flex-nowrap">
          <span className="w-[6.75rem] shrink-0"><PriorityPill priority={g.priority} /></span>
          <div className="min-w-0 flex-1 basis-60">
            <button className={clsx("min-h-[44px] cursor-pointer break-all text-left font-medium underline decoration-line-strong underline-offset-4 hover:decoration-ink md:min-h-0", by === "vuln" && "text-mono font-mono", "min-w-[44px]")} onClick={() => onPick(g)}>
              {by === "vuln" ? g.key : <PackageName name={g.key} />}<span className="sr-only">: list its findings</span>
            </button>
            {by === "package" && g.ecosystem && <span className="ml-2 text-muted">{g.ecosystem}</span>}
            {g.kev && <span className="ml-2 align-middle"><KevBadge /></span>}
            <p className="truncate text-muted">{by === "vuln" ? (g.packages > 1 ? `${g.packages} packages` : g.key === `CFG:${g.package}` ? "Setting" : g.package) : plural(g.vulns, "vulnerability", "vulnerabilities")}{g.fixed_version && (g.ecosystem ? <> · fixed in <span className="font-mono">{g.fixed_version}</span></> : " · fixed versions differ by distro")}</p>
          </div>
          <span className="num shrink-0 text-muted">{plural(g.hosts, "machine")}</span>
          <span className="num w-16 shrink-0 text-right text-muted">score {g.score}</span>
        </li>
      ))}
    </ul>
  );
}

function Results({ rows, total, more, f, noAssets, onClear, onClearText, onShowUnfixable, onPick, onSort, picked, onPickRow, onPickAll }: {
  rows: Finding[]; total?: number; more?: () => void; f: FindingsFilters; picked?: Set<string>; onPickRow?: (id: string, v: boolean) => void; onPickAll?: (v: boolean) => void; noAssets: boolean; onClear: () => void; onClearText: () => void; onShowUnfixable: () => void; onPick: (id: string) => void; onSort?: (s: FindingSort) => void;
}) {
  if (rows.length > 0) return <Table rows={rows} total={total ?? rows.length} more={more} sort={f.sort} onPick={onPick} onSort={onSort ?? (() => {})} picked={picked} onPickRow={onPickRow} onPickAll={onPickAll} />;
  if (noAssets) {
    return <EmptyState title="No machines yet" action={<Link to="/add" className={clsx(btnQuiet, "no-underline")}>Add a machine <ArrowRight className="size-4" aria-hidden /></Link>}>Findings appear once a machine reports its installed software.</EmptyState>;
  }
  const narrowed = !!(f.kev || f.overdue || f.ceLate || f.ceSoon || f.priority.length || f.asset || f.pkg || f.vuln);
  const filtered = f.q || narrowed || f.fixable || f.status !== "open";
  const why = [f.q && `the search “${f.q}”`, narrowed && "the filters", f.fixable && "Has a fix (it hides findings with no fix yet)"].filter(Boolean);
  return (
    <EmptyState title={f.status === "open" && !filtered ? "No open findings" : "Nothing matches"}
      action={filtered ? (
        <div className="flex flex-wrap gap-2">
          {f.q && <button className={btnQuiet} onClick={onClearText}>Clear search</button>}
          {f.fixable && <button className={btnQuiet} onClick={onShowUnfixable}>Show findings with no fix too</button>}
          {(narrowed || (f.q && f.fixable)) && <button className={btnQuiet} onClick={() => { onClear(); onShowUnfixable(); }}>Clear everything</button>}
        </div>
      ) : undefined}>
      {f.status === "open" && !filtered ? "Everything reported is clean." : why.length ? `Narrowed by ${why.join(", ")}.` : "Try another status."}
    </EmptyState>
  );
}

/** How far the curated rule behind a Windows app finding was proven (W13): said, so a match from a name pattern isn't read as proven. */
const RULE_EVIDENCE = {
  proven: "This app's rule was proven on a real install: an old version found by its registry entry, then the upgrade seen.",
  "real name": "This app's rule was checked against a real install's registry entry, but no upgrade was seen yet.",
  pattern: "This app's rule matches by its installer's name only; it hasn't been seen on a real install yet.",
} as const;
const MAC_RULE_EVIDENCE = {
  proven: "This app's rule was proven on a real Mac: an old version found by its bundle identifier, then the upgrade seen.",
  "real name": "This app was seen on a real Mac by its bundle identifier, with its version; no upgrade was seen yet.",
  pattern: "This app is matched by its published bundle identifier only; it hasn't been seen on a real Mac yet.",
} as const;

const COLS = ["prio", "vuln", "pkg", "ver", "host", "score", "reason"] as const;
const HEADS = ["Priority", "Vulnerability", "Package", "Installed → fixed", "Asset", "Score", "Why"];
// the column each header sorts by; priority follows score
const SORT_BY: (FindingSort | null)[] = ["score", "vuln", "package", null, "host", "score", null];
// Phones hide the header row, so each cell names its column for screen readers there.
// on phones a row is a card with no header row: shown labels for the bare values (score, host), sr-only for the rest
const CellLabel = ({ i, shown }: { i: number; shown?: boolean }) => <span className={shown ? "text-xs md:hidden" : "sr-only md:hidden"}>{HEADS[i]}{shown ? " " : ": "}</span>;

function Table({ rows, total, more, sort, onPick, onSort, picked, onPickRow, onPickAll }: {
  rows: Finding[]; total: number; more?: () => void; sort: FindingSort; onPick: (id: string) => void; onSort: (s: FindingSort) => void;
  picked?: Set<string>; onPickRow?: (id: string, v: boolean) => void; onPickAll?: (v: boolean) => void;
}) {
  const allPicked = !!picked && rows.length > 0 && rows.every((r) => picked.has(r.id));
  const ref = useRef<HTMLDivElement>(null);
  const [margin, setMargin] = useState(0);
  useLayoutEffect(() => { setMargin(ref.current?.offsetTop ?? 0); });  // measured after layout, not read during render
  const v = useWindowVirtualizer({
    count: rows.length, overscan: 12, scrollMargin: margin,
    estimateSize: () => (window.innerWidth < 768 ? 104 : 36),
  });
  const last = v.getVirtualItems().at(-1)?.index ?? 0;
  useEffect(() => { if (more && last >= rows.length - 40) more(); }, [more, last, rows.length]);
  return (
    <div role="table" aria-label="Findings" aria-rowcount={total + 1} className="@container border border-line bg-surface">
      {/* stays in view while the list scrolls */}
      <div role="row" aria-rowindex={1} className="frow sticky top-0 z-[5] hidden border-b border-line bg-sunken px-3 py-1 text-xs font-medium text-muted @min-[48em]:grid">
        {HEADS.map((h, i) => {
          const by = SORT_BY[i];
          const on = !!by && sort === by && (i !== 0 || sort !== "score");  // score sorts once, shown on the Score column
          return (
            <div key={h} role="columnheader" data-c={COLS[i]} aria-sort={on ? (by === "score" ? "descending" : "ascending") : undefined} className={i === 5 ? "text-right" : ""}
              title={i === 5 ? "0 to 100: severity, exploit likelihood (EPSS), known exploitation (KEV), and the machine's criticality and exposure" : undefined}>
              {i === 0 && picked && onPickAll && (
                <input type="checkbox" className="mr-2 size-4 align-middle accent-[var(--ink)]" checked={allPicked} onChange={(e) => onPickAll(e.target.checked)}
                  aria-label={`Select all ${rows.length.toLocaleString()} loaded findings`} title="Select all loaded" />
              )}
              {by && i !== 0 ? (
                <button className={clsx("inline-flex min-h-8 cursor-pointer items-center gap-1 hover:text-ink", on && "text-ink")} onClick={() => onSort(by)}>
                  {h}{on ? <ArrowDown className={clsx("size-3", by !== "score" && "rotate-180")} aria-hidden /> : <ArrowUpDown className="size-3 opacity-50" aria-hidden />}
                </button>
              ) : <span className="inline-flex min-h-8 items-center">{h}</span>}
            </div>
          );
        })}
      </div>
      {/* j/k or the arrow keys move between rows, as they do between findings in the drawer */}
      <div role="rowgroup" ref={ref} className="relative" style={{ height: v.getTotalSize() }} onKeyDown={(e) => {
        const step = { j: 1, ArrowDown: 1, k: -1, ArrowUp: -1 }[e.key];
        const row = (e.target as HTMLElement).closest<HTMLElement>("[data-c=vuln]")?.closest<HTMLElement>("[data-index]");
        if (!step || !row || e.altKey || e.ctrlKey || e.metaKey) return;
        const to = Number(row.dataset.index) + step;
        if (to < 0 || to >= rows.length) return;
        e.preventDefault();
        const target = () => ref.current?.querySelector<HTMLElement>(`[data-index="${to}"] [data-c=vuln] button`);
        v.scrollToIndex(to, { align: "auto" });
        const now = target();  // usually already rendered (overscan): move at once, so fast presses each count
        if (now) now.focus(); else requestAnimationFrame(() => target()?.focus());
      }}>
        {v.getVirtualItems().map((vi) => <FindingRow key={rows[vi.index]!.id} r={rows[vi.index]!} index={vi.index} y={vi.start - v.options.scrollMargin} measure={v.measureElement} onPick={onPick}
          picked={picked ? picked.has(rows[vi.index]!.id) : undefined} onPickRow={onPickRow} />)}
      </div>
    </div>
  );
}

const FindingRow = memo(function FindingRow({ r, index, y, measure, onPick, picked, onPickRow }: {
  r: Finding; index: number; y: number; measure: (el: Element | null) => void; onPick: (id: string) => void; picked?: boolean; onPickRow?: (id: string, v: boolean) => void;
}) {
  return (
            <div role="row" aria-rowindex={index + 2} data-index={index} data-id={r.id} ref={measure}
              onClick={(e) => { e.currentTarget.querySelector<HTMLElement>("[data-c=vuln] button")?.focus(); onPick(r.id); }}
              className="frow absolute inset-x-0 top-0 cursor-pointer border-b border-line px-3 py-2.5 text-sm last:border-0 hover:bg-sunken @min-[48em]:py-0"
              style={{ transform: `translateY(${y}px)`, minHeight: window.innerWidth < 768 ? 44 : 36 }}>
              {/* on phones the checkbox sits at the row's edge, not between the ID and its priority */}
              <div role="cell" data-c="prio" className="flex flex-row-reverse items-center gap-2 @min-[48em]:flex-row"><CellLabel i={0} />
                {picked !== undefined && onPickRow && (
                  // the label is the 44px target on phones; clicking it doesn't open the drawer
                  <label className="-m-2 flex min-h-[44px] min-w-[44px] cursor-pointer items-center justify-center p-2 md:min-h-0 md:min-w-0" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" className="size-4 accent-[var(--ink)]" checked={picked} onChange={(e) => onPickRow(r.id, e.target.checked)} aria-label={`Select ${r.vuln_id} on ${r.hostname}`} />
                  </label>
                )}
                <PriorityPill priority={r.priority} /></div>
              <div role="cell" data-c="vuln" className="flex min-w-0 flex-wrap items-center gap-x-2 @min-[48em]:flex-nowrap">
                <button title={r.vuln_id} className="text-mono cursor-pointer break-all text-left font-mono font-medium underline-offset-2 hover:underline @min-[48em]:truncate"
                  onClick={(e) => { e.stopPropagation(); onPick(r.id); }}>{r.vuln_id}<span className="sr-only"> in {r.package} on {r.hostname}</span></button>
                {r.kev && <KevBadge />}
              </div>
              {/* every cell that can be cut off carries its full text as a title */}
              <div role="cell" data-c="pkg" className="break-all font-medium @min-[48em]:truncate" title={r.package}><CellLabel i={2} /><PackageName name={r.package} /></div>
              {/* the installed version gives way first: the fixed one is what you act on */}
              {/* installed above fixed: each version gets the whole width, so neither is cut */}
              <div role="cell" data-c="ver" className="text-mono-sm flex min-w-0 flex-col font-mono leading-tight text-muted @min-[48em]:flex-row @min-[48em]:gap-1" title={`${r.installed_version} → ${fixLabel(r)}`}>
                <CellLabel i={3} /><span className="break-all @min-[48em]:min-w-0 @min-[48em]:truncate">{r.installed_version}</span>
                {/* one line from md up, so a row keeps the 36px density (the title has both whole) */}
                <span className="break-all @min-[48em]:min-w-0 @min-[48em]:shrink-0 @min-[48em]:max-w-[60%] @min-[48em]:truncate">→ {r.fixed_version ? <span className="text-ink">{r.fixed_version}</span> : fixLabel(r)}</span>
              </div>
              <div role="cell" data-c="host" className="min-w-0 break-all text-muted @min-[48em]:truncate" title={r.hostname}><CellLabel i={4} shown />{r.hostname}</div>
              <div role="cell" data-c="score" className="num text-right text-muted"><span className="text-xs md:sr-only">Score </span>{r.score}</div>
              <div role="cell" data-c="reason" className="truncate text-muted" title={r.reasons[0]}>{r.reasons[0]}</div>
            </div>
  );
});

function TableSkeleton() {
  return <Loading className="h-11" rows={8} label="Loading findings…" />;
}

function FindingDrawer({ id, ids = [], total, more, onMove, onClose }: {
  id: string; ids?: string[]; total?: number; more?: () => Promise<unknown>; onMove: (id: string) => void; onClose: () => void;
}) {
  const at = ids.indexOf(id);
  const prev = at > 0 ? ids[at - 1] : undefined, next = at >= 0 && at < ids.length - 1 ? ids[at + 1] : undefined;
  // at the last loaded finding, j loads the next page and moves on: the list is the whole result, not its first 500
  // the finding that asked for the next page: an empty or failed page, or stepping back, never moves on later
  const [waiting, setWaiting] = useState<string | null>(null);
  useEffect(() => { if (waiting === id && next) { setWaiting(null); moved.current = true; onMove(next); } }, [waiting, id, next, onMove]);
  const forward = () => { if (next) { moved.current = true; onMove(next); } else if (more && at === ids.length - 1) { setWaiting(id); void more(); } };
  // j / k step through the list without closing the drawer
  const onKey = (e: React.KeyboardEvent) => {
    if (e.target instanceof HTMLElement && e.target.closest("input, textarea, select")) return;
    if (e.key === "a" || e.key === "p") {
      // a only opens the accept form (its own button, a direct child): never the open form's submit
      const b = (e.currentTarget as HTMLElement).querySelector<HTMLButtonElement>(`${e.key === "a" ? "[data-act=accept] > button" : "[data-act=plan] button"}:not(:disabled):not([aria-disabled=true])`);
      if (b) { e.preventDefault(); if (e.key === "p") b.focus(); else b.click(); }  // p only moves to Plan fix: Enter plans, so a stray key changes nothing
    }
    if (e.key === "j" && (next || more)) { e.preventDefault(); forward(); }
    if (e.key === "k" && prev) { e.preventDefault(); moved.current = true; onMove(prev); }
  };
  // stepping keeps the last finding on screen until the next arrives, instead of blanking the drawer
  const q = useQuery({ queryKey: ["finding", id], queryFn: () => api<Finding>(`/api/findings/${id}`), enabled: !!id, placeholderData: (p) => p });
  const title = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);
  useEffect(() => {
    if (moved.current && q.data) { moved.current = false; announce(`${q.data.vuln_id} on ${q.data.hostname}, ${at + 1} of ${(total ?? ids.length).toLocaleString("en")}`); }
  }, [q.data, at, ids.length]);
  // Focus starts on the title (no ring: the user didn't move it there) and goes back to the row that opened the drawer.
  // after stepping with j/k, Esc goes back to the finding you were on, not the one you opened
  const shown = useRef(id);  // closing clears id before focus returns, so keep the last one shown
  if (id) shown.current = id;
  const focus = useReturnFocus(title, () => document.querySelector<HTMLElement>(`[data-id="${shown.current}"] [data-c=vuln] button`));
  return (
    <Dialog.Root open={!!id} onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="drawer p-5 md:p-6" aria-describedby={undefined} onKeyDown={onKey} {...focus}>
          <div className="mb-4 flex items-start justify-between gap-3">
            {/* stepping with j/k changes the host as often as the ID: both sit in the title, with where you are in the list */}
            <div className="min-w-0">
              <Dialog.Title ref={title} tabIndex={-1} className={clsx("break-all font-mono text-lg font-semibold", q.isPlaceholderData && "opacity-40")}>{q.data?.vuln_id ?? "Finding"}</Dialog.Title>
              {/* dimmed with the title while the next finding loads, so the counter never pairs with the last finding's host */}
              {q.data && <p className={clsx("break-all text-sm", q.isPlaceholderData && "opacity-40")}>{/* a name opens its detail (DESIGN.md): the machine's drawer on Assets */}
                <Link to="/assets" search={{ machine: q.data.asset_id }} className="font-medium text-ink underline decoration-line-strong hover:decoration-ink">{q.data.hostname}</Link>{ids.length > 1 && at >= 0 && <span className="num text-muted"> · {at + 1} of {(total ?? ids.length).toLocaleString("en")}</span>}</p>}
            </div>
            {ids.length > 1 && at >= 0 && (
              <span className="ml-auto flex shrink-0 gap-1">
                <button className={clsx(btnQuiet, "size-[44px] !px-0 md:size-9")} disabled={!prev} onClick={() => { if (prev) { moved.current = true; onMove(prev); } }} aria-label="Previous finding (k)" title="Previous finding (k)"><ChevronUp className="size-4" aria-hidden /></button>
                <button className={clsx(btnQuiet, "size-[44px] !px-0 md:size-9")} disabled={!next && !more} onClick={forward} aria-label="Next finding (j)" title="Next finding (j)"><ChevronDown className="size-4" aria-hidden /></button>
              </span>
            )}
            <Dialog.Close className={clsx(btnQuiet, "size-[44px] shrink-0 !px-0 md:size-9")} aria-label="Close"><X className="size-4" aria-hidden /></Dialog.Close>
          </div>
          {q.isPending ? <Loading className="h-20" rows={3} label="Loading finding…" />
            : q.error instanceof ApiError && q.error.status === 404 ? (
              <EmptyState title="This finding no longer exists" action={<Dialog.Close className={btnQuiet}>Back to the list</Dialog.Close>}>
                It was probably resolved by a later inventory, or its machine was removed. The evidence ledger keeps its history.
              </EmptyState>
            ) : q.error ? <ErrorState error={q.error} retry={() => q.refetch()} />
            // stepping: the last finding stays, dimmed and marked busy, until the next arrives
            : <div aria-busy={q.isPlaceholderData} className={clsx("transition-opacity", q.isPlaceholderData && "opacity-40")}><FindingDetail f={q.data} /></div>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** A container image's finding is fixed by a rebuild, never a plan (DECISIONS 141): what to bring, and where it runs. */
function RebuildImage({ f }: { f: Finding }) {
  const to = f.package_fix?.version ?? f.fixed_version;
  const where = f.runs_on?.length ? <> on {f.runs_on.slice(0, 3).join(", ")}{f.runs_on.length > 3 && ` and ${f.runs_on.length - 3} more`}</> : null;
  const at = f.locations ?? [];  // an application package: the image's build added it, so that's what changes (DECISIONS 155)
  const from = at.length ? "in the image's build (its lock file, pom.xml or go.mod)" : "from a fixed base image or the package itself";
  return (
    <div className="mb-3 flex max-w-prose flex-col gap-1 text-sm">
      <p><strong className="font-semibold">Rebuild this image.</strong>{" "}
        {to ? <>Bring {f.package} to <code className="text-mono whitespace-nowrap bg-sunken px-1 font-mono">{to}</code> or later, {from}, and redeploy it{where}.</>
          : <>No fixed version of {f.package} is published yet for {f.ecosystem}; when one is, rebuild with it and redeploy{where}.</>}</p>
      {at.length > 0 && <p>{at.length === 1 ? "Where it is in the image:" : `Where it is in the image (${at.length} places):`}{" "}
        {at.slice(0, 3).map((l, n) => <Fragment key={l}>{n > 0 && ", "}<code className="text-mono break-all bg-sunken px-1 font-mono">{l}</code></Fragment>)}{at.length > 3 && `, and ${at.length - 3} more`}</p>}
      <p className="text-muted">Nimstead never changes a running container. This closes once every machine that runs the image reports the rebuilt one instead.{" "}
        <Link to="/assets" search={{ view: "containers", image: f.asset_id }} className="font-medium text-ink underline">The image</Link></p>
    </div>
  );
}

/** One finding in the drawer: what to do first (plan, rebuild or accept), then why it matched and why it ranks there. */
export function FindingDetail({ f }: { f: Finding }) {
  const ai = useQuery(aiStatusQ).data?.enabled === true;
  const prodOk = useQuery(settingsQ).data?.production_remediation_allowed ?? true;
  const testMachine = useQuery(assetsQ).data?.find((a) => a.id === f.asset_id)?.sandbox;
  const refused = !prodOk && testMachine === false;  // the server would refuse a plan for this machine
  const job = useJobFor(f);
  const ids = [...new Set([f.vuln_id, ...f.advisory_ids])].filter((i) => !/^(CFG:|EOL:|NIM-)/.test(i)); // our own ids: OSV has no page for them
  const when = (s: string) => <time dateTime={parseUtc(s).toISOString()} title={parseUtc(s).toLocaleString()}>{relativeTime(s)}</time>;
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2"><PriorityPill priority={f.priority} />{f.kev && <KevBadge />}<span className="num text-sm text-muted">Score {f.score}/100</span></div>
      <details className="mt-1 text-sm text-muted"><summary className="flex tap w-fit cursor-pointer items-center">How this is judged</summary>
        <p className="mt-1 max-w-prose">0 to 100, from the advisory's severity, how likely it is to be exploited in the next 30 days (EPSS), whether it is being exploited now (KEV), and this machine's criticality and exposure. Fix now is 75 or more, or any KEV.</p></details>
      {f.due && <Due due={f.due} />}
      <VendorDates f={f} />
      {/* what to do comes right after what it is (DESIGN.md: what broke, then what to do); the evidence follows */}
      {f.status === "open" && (
        <>
          {/* only the keys that do something here */}
          <H>Act on it <span className="ml-2 hidden text-xs font-normal text-muted md:inline">keys: {[(f.fixed_version || f.setting_fix) && !job && f.plannable !== false && !refused && "p then Enter plan", "a accept", "j k next/previous"].filter(Boolean).join(" · ")}</span></H>
          {job && <FixInProgress job={job} />}
          {f.asset_kind === "image" ? <RebuildImage f={f} />
            : f.runtime === "restart" ? <p className="mb-3 max-w-prose text-sm">The fix is installed. Restart the programs that still run the old copy (or the machine), below, and this closes on the next report.</p>
            : f.fixed_version && f.plannable === false && <p className="mb-3 text-sm text-muted">{f.refusal ?? "Nimstead can't plan this one: update it with its own updater or by policy."}</p>}
          {refused && f.plannable !== false && <p className="mb-3 text-sm text-muted">This is a production machine, and production remediation is off on this server, so a fix can't be planned here yet. <Link to="/settings" hash="remediation" className="font-medium text-ink underline">How to turn it on</Link></p>}
          <div className="flex flex-wrap items-start gap-2">
            {(f.fixed_version || f.setting_fix) && !job && f.plannable !== false && !refused && <span data-act="plan"><PlanFixButton key={f.id} ecosystem={f.ecosystem} pkg={f.package} assetIds={[f.asset_id]} /></span>}
            <span data-act="accept" className="contents"><AcceptRisk key={f.id} f={f} /></span>
          </div>
        </>
      )}
      {f.status === "accepted" && (
        <>
          <H>Accepted risk</H>
          <RevokeAcceptance key={f.id} id={f.id} />
        </>
      )}

      {f.summary && <p className="mt-3 max-w-prose text-sm">{f.summary}{f.summary.length >= 200 && !/[.!?…]$/.test(f.summary) && <>… <span className="text-muted">The advisory has the full text.</span></>}</p>}
      {ai && <Explain key={f.id} id={f.id} />}

      <H>Why it matched</H>
      <p className="break-words text-sm"><strong className="break-all font-semibold">{f.package}</strong> {f.asset_kind === "image" ? "in container image" : "on"} <strong className="break-all font-semibold">{f.hostname}</strong></p>
      <p className="text-mono mt-1 overflow-x-auto whitespace-pre bg-sunken p-3 font-mono">{whyMatched(f)}</p>
      {f.fixed_version && (f.package_fix && f.package_fix.open > 1
        ? <p className="mt-2 text-sm text-muted">Fix: upgrade {f.package} to {f.package_fix.version} or later. That clears all {f.package_fix.open} open findings for {f.package} on this host; {f.fixed_version} fixes only this one.</p>
        : <p className="mt-2 text-sm text-muted">Fix: upgrade {f.package} to {f.fixed_version} or later.</p>)}
      <TicketLinks tickets={f.ticket ? [f.ticket] : null} className="mt-2 flex flex-wrap items-center gap-2 text-sm text-muted" />
      {f.rule_evidence && <p className="mt-2 text-sm text-muted">{(f.ecosystem === "MacApp" ? MAC_RULE_EVIDENCE : RULE_EVIDENCE)[f.rule_evidence]}</p>}

      {f.running && <Running r={f.running} pkg={f.package} />}

      <H>Why it's ranked here</H>
      <ul className="list-disc space-y-1 pl-5 text-sm">{f.reasons.map((r) => <li key={r}>{r}</li>)}</ul>

      {/* only the signals the reasons above don't already state; KEV is the badge (DESIGN.md: never show the same thing twice) */}
      {(() => {
        const said = (w: string) => f.reasons.some((r) => r.includes(w));
        const rows = [!said("CVSS") && ["CVSS", f.cvss ?? "n/a"], !said("EPSS") && ["EPSS (30 days)", f.epss === null ? "n/a" : pct(f.epss)]].filter((x): x is [string, string | number] => !!x);
        return rows.length > 0 && <><H>Risk signals</H>
          <dl className="num grid grid-cols-3 gap-3 text-sm">{rows.map(([k, v]) => <div key={k}><dt className="text-muted">{k}</dt><dd className="font-medium">{v}</dd></div>)}</dl></>;
      })()}

      {ids.length > 0 && <H>Advisories</H>}
      <ul className="flex flex-wrap gap-2">
        {ids.map((i) => (
          <li key={i}>
            <a href={`https://osv.dev/vulnerability/${encodeURIComponent(i)}`} target="_blank" rel="noopener noreferrer" className="inline-flex tap items-center gap-1 border border-line-strong px-2.5 py-1 font-mono text-xs hover:bg-sunken">
              {i} <ExternalLink className="size-3" aria-label="(opens in a new tab)" />
            </a>
          </li>
        ))}
      </ul>

      <p className="mt-6 text-sm text-muted">
        First seen {when(f.first_seen)}, last seen {when(f.last_seen)}{f.resolved_at && <>, resolved {when(f.resolved_at)}</>}.
      </p>
    </div>
  );
}

const H = ({ children }: { children: ReactNode }) => <h3 className="mb-1.5 mt-6 text-sm font-semibold">{children}</h3>;

/** What runs it (DECISIONS 161): the programs the agent saw load this package, where they listen, and what a sample can't see. */
export function Running({ r, pkg }: { r: FindingRunning; pkg: string }) {
  const read = <>Read {relativeTime(r.read_at)}{r.read_state !== "ok" && <> (in part: {r.read_problem})</>}.</>;
  const lib = r.binary && r.binary !== pkg ? <><strong className="font-semibold">{r.binary}</strong> (from {pkg})</> : <strong className="font-semibold">{pkg}</strong>;
  const said = r.state === "restart"
    ? <p><strong className="font-semibold">Fixed on disk, still running.</strong> {r.programs.filter((p) => p.replaced.length).map((p) => p.name).join(", ") || "A program"} still runs the copy the fix replaced, so the vulnerable code is still in memory. Restart it (or the machine) and this closes on the next report.</p>
    : r.state === "listening" ? <p>{lib} is loaded by a program listening on the network. A flaw reached over the network ranks higher for it (the host firewall isn't read).</p>
    : r.state === "loaded" ? <p>{lib} is loaded by a running program that isn't listening on the network.</p>
    : r.state === "not_loaded" ? <p>No long-running program has loaded {pkg} in seven days of reads. Programs that run for a moment, like cron jobs and commands, aren't seen, so this lowers only flaws reached over the network, never known-exploited ones or local ones.</p>
    : r.covered ? <p>Nothing says either way: {pkg} ships no native code the agent can see loaded (a Python or Perl module is read, not mapped), or the latest reads were partial.</p>
    : <p>No program was seen loading {pkg}. Nimstead says "not loaded" only after seven days of complete reads{r.since && <>; it has been watching since {parseUtc(r.since).toLocaleDateString(undefined, { day: "numeric", month: "short" })}</>}.</p>;
  return (
    <>
      <H>What runs it</H>
      <div className="flex max-w-prose flex-col gap-2 text-sm">
        {said}
        {r.programs.length > 0 && <ul className="flex flex-col gap-1">
          {r.programs.map((p) => (
            <li key={p.name} className="break-words">
              <strong className="break-all font-mono font-medium">{p.name}</strong>
              <span className="text-muted"> as {p.users.join(", ") || "?"}{p.loads.length > 1 || (r.binary && p.loads[0] !== r.binary) ? ` · loads ${p.loads.join(", ")}` : ""}</span>
              {p.listen.filter(networkAddress).length > 0 ? <span> · listening on <span className="font-mono">{p.listen.filter(networkAddress).join(", ")}</span></span>
                : p.listen.length > 0 ? <span className="text-muted"> · listening on this machine only ({p.listen.join(", ")})</span> : null}
              {p.replaced.length > 0 && <span className="font-medium text-now-fg"> · runs a replaced copy</span>}
            </li>
          ))}
        </ul>}
        <p className="text-muted">{read}</p>
      </div>
    </>
  );
}

/** "Due 3 Nov (in 6 days)" or "12 days overdue", from the deadline in force when it was first detected. */
export function Due({ due }: { due: string }) {
  // overdue is the moment passing; the day count is calendar days, so it agrees with the date shown
  const d = parseUtc(due), now = new Date(), late = d < now;
  const days = Math.abs(Math.round((new Date(d).setHours(0, 0, 0, 0) - new Date(now).setHours(0, 0, 0, 0)) / 86_400_000));
  const date = d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
  return late
    ? <p className="mt-2 text-sm font-medium text-now-fg">{days ? `${plural(days, "day")} overdue` : "Overdue"} (was due {date})</p>
    : <p className="mt-2 text-sm text-muted">Due {date} ({days === 0 ? "today" : `in ${plural(days, "day")}`})</p>;
}

const CE_FROM = { release: "the vendor's release", fix_seen: "the day Nimstead first held the fix", detection: "detection" };
const NOT_AN_UPDATE = new Set(["Lifecycle", "WinConfig", "LinuxConfig", "UpdateConfig", "WinDriver", "External", "Network"]);  // evidence.NOT_UPDATES

/** The vendor's release date of the fix, and the last of Cyber Essentials' 14 days, by the evidence pack's own rules. */
export function VendorDates({ f }: { f: Finding }) {
  const day = (s: string) => new Date(s + "T00:00:00Z").toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  const ended = !!f.ce_late;  // the server's own test, the filter's: counted from a moment, the days end partway through the last one
  if (!f.released && !f.ce_scope) return null;
  return (
    <div className="mt-2 text-sm text-muted">
      {f.released ? <p>Released by the vendor on {day(f.released)}{f.vendor_severity && `, rated ${f.vendor_severity}`}.</p>
        : !NOT_AN_UPDATE.has(f.ecosystem) && <p>No vendor release date is held for this fix.</p>}
      {f.ce_due && f.ce_clock && <p className={ended ? "font-medium text-now-fg" : undefined}>
        Cyber Essentials' 14 days {ended ? "ended" : "end"} on {day(f.ce_due)}, counted from {CE_FROM[f.ce_clock]}.</p>}
    </div>
  );
}

/** A fix already planned or running for this package on this machine, from the jobs list Remediation keeps. */
function useJobFor(f: Finding) {
  // the active ones only: the full list is the newest 500, and an older planned job would be missed
  const jobs = useQuery({ queryKey: ["jobs", "active"], queryFn: () => api<Job[]>(`/api/remediation/jobs?status=${ACTIVE_JOB_STATUSES.join(",")}`) });
  return jobs.data?.find((j) => j.asset_id === f.asset_id && j.action_key === `${f.ecosystem}|${f.package}` && ACTIVE_JOB_STATUSES.includes(j.status));
}

function FixInProgress({ job }: { job: Job }) {
  return (
    <p className="mb-3 flex flex-wrap items-center gap-2 border border-line-strong p-3 text-sm">
      <span className="font-medium">Fix in progress:</span><StatusPill status={job.status} />
      <Link to="/remediation" hash={jobAnchor(job.id)} className="inline-flex tap items-center font-medium text-accent underline">View this fix</Link>
    </p>
  );
}

const refreshFindings = (qc: ReturnType<typeof useQueryClient>) => refresh(qc, "findings");

function RevokeAcceptance({ id }: { id: string }) {
  const admin = useIsAdmin();
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const revoke = useMutation({
    mutationFn: () => api(`/api/findings/${id}/revoke-acceptance`, { method: "POST", body: { reason: reason.trim() } }),
    onSuccess: () => refreshFindings(qc),
  });
  return (
    <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); revoke.mutate(); }}>
      <Field label="Why it needs fixing after all" className="min-w-60 flex-1">
        <input className={input} value={reason} onChange={(e) => setReason(e.target.value)} minLength={3} required />
      </Field>
      <button className={btnQuiet} disabled={revoke.isPending || reason.trim().length < 3} {...adminGate(admin)}>Revoke acceptance</button>
      <Alert error={revoke.error} className="w-full" />
    </form>
  );
}

/** Render risk-acceptance controls for finding f; successful changes invalidate related queries. */
export function AcceptRisk({ f }: { f: Finding }) {
  const admin = useIsAdmin();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(90);
  const [everywhere, setEverywhere] = useState(false);
  const accept = useMutation({
    mutationFn: () => everywhere
      ? api("/api/findings/accept", { method: "POST", body: { vuln_id: f.vuln_id, reason: reason.trim(), days } })
      : api(`/api/findings/${f.id}/accept`, { method: "POST", body: { reason: reason.trim(), days } }),
    onSuccess: () => refreshFindings(qc),
  });
  const [tried, setTried] = useState(false);  // say what's wrong once they've tried, not while they type
  if (!open) return <button className={btnQuiet} onClick={() => setOpen(true)} {...adminGate(admin)}>Accept risk</button>;
  const ok = reason.trim().length >= 10;
  return (
    <form className="w-full border border-line-strong p-3" onSubmit={(e) => { e.preventDefault(); setTried(true); if (ok) accept.mutate(); }}>
      <p className="text-sm text-muted">Accepting hides this finding for a limited time, then it comes back for review. Your reason, your name and the expiry are recorded in the tamper-evident evidence ledger and shown to auditors.</p>
      <Field label="Reason" hint="At least 10 characters. Auditors will read it." error={tried && !ok ? "Say why in at least 10 characters." : null} className="mt-3">
        <textarea autoFocus rows={3} className={clsx(input, "py-2")} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
      <label className="mt-3 flex items-center gap-2 text-sm">
        <span className="font-medium">Accept for</span>
        <select className={clsx(input, "w-auto md:min-h-9")} value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[30, 90, 180].map((d) => <option key={d} value={d}>{d} days</option>)}
        </select>
      </label>
      <label className="mt-3 flex tap items-center gap-2 text-sm">
        <input type="checkbox" checked={everywhere} onChange={(e) => setEverywhere(e.target.checked)} />
        On every host where {f.vuln_id} is open now, not just {f.hostname}
      </label>
      <Alert error={accept.error} className="mt-2" />
      <div className="mt-3 flex gap-2">
        <button className={btnPrimary} disabled={accept.isPending}>{accept.isPending ? "Saving…" : "Accept risk"}</button>
        <button type="button" className={btnQuiet} onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </form>
  );
}

/** Shows exactly what an AI question was turned into; each chip removes that part. */
function AppliedChips({ f, set, clearText }: { f: FindingsFilters; set: (p: Partial<FindingsFilters>) => void; clearText: () => void }) {
  const chips: [string, () => void][] = [];
  if (f.q) chips.push([`Text: ${f.q}`, () => { clearText(); set({ q: "" }); }]);
  f.priority.forEach((p) => chips.push([PRIORITY_LABEL[p], () => set({ priority: f.priority.filter((x) => x !== p) })]));
  if (f.kev) chips.push(["Exploited (KEV)", () => set({ kev: false })]);
  if (f.status !== "open") chips.push([`Status: ${f.status}`, () => set({ status: "open" })]);
  chips.push([f.fixable ? "Has a fix" : "Fix or no fix", () => set({ fixable: !f.fixable })]);
  return (
    <div role="group" aria-label="Filters applied from your question" className="flex flex-wrap items-center gap-1.5">
      <span className="text-sm text-muted">Interpreted as:</span>
      {chips.map(([label, remove]) => (
        <button key={label} className={chip(true)} onClick={remove}>
          {label}<X className="size-3.5" aria-hidden /><span className="sr-only">(remove filter)</span>
        </button>
      ))}
    </div>
  );
}

/** Rendered only when AI is enabled on the server. */
function Explain({ id }: { id: string }) {
  const ex = useMutation({ mutationFn: () => api<{ text: string; model: string }>(`/api/ai/explain/${id}`, { method: "POST" }) });
  return (
    <div className="mt-6">
      {!ex.data && (
        <button className={btnQuiet} disabled={ex.isPending} onClick={() => ex.mutate()}>
          <Sparkles className="size-4" aria-hidden />{ex.isPending ? "Explaining…" : "Explain in plain English"}
        </button>
      )}
      <Alert error={ex.error} className="mt-2" />
      {ex.data && (
        <section aria-label="Plain-English explanation" className="border border-line-strong bg-surface p-4">
          <p className="whitespace-pre-line text-sm">{ex.data.text}</p>
          <p className="mt-2 text-xs text-muted">AI-generated, check before acting.</p>
        </section>
      )}
    </div>
  );
}

/** What to do with a selection: plan the fix (one plan per package, on every selected machine) or accept the risk with one reason. */
function BulkBar({ rows, onClear, onKeep, onDone }: { rows: Finding[]; onClear: () => void; onKeep: (ids: string[]) => void; onDone: (note: { text: string; planned: boolean }) => void }) {
  const qc = useQueryClient();
  const [accepting, setAccepting] = useState(false);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(90);
  const [result, setResult] = useState("");
  // only what this server may change: with production remediation off, test machines only (the drawer says the same)
  const prodOk = useQuery(settingsQ).data?.production_remediation_allowed ?? true;
  const sandbox = new Set((useQuery(assetsQ).data ?? []).filter((a) => a.sandbox).map((a) => a.id));
  // only a machine with an agent is ever planned on: an image is rebuilt, an SBOM fixed in its build (DECISIONS 141)
  const withFix = rows.filter((r) => r.fixed_version && (r.asset_kind ?? "host") === "host");
  const inImages = rows.filter((r) => r.asset_kind === "image").length;
  const fixable = prodOk ? withFix : withFix.filter((r) => sandbox.has(r.asset_id));
  const machines = new Set(fixable.map((r) => r.asset_id)).size;
  const groups = [...fixable.reduce((m, r) => m.set(`${r.ecosystem}|${r.package}`, [...(m.get(`${r.ecosystem}|${r.package}`) ?? []), r.asset_id]), new Map<string, string[]>())];
  const plan = useMutation({
    mutationFn: async () => {
      let planned = 0; const refused = new Set<string>();
      for (const [key, ids] of groups) {
        const [ecosystem, pkg] = key.split("|");
        const r = await api<{ jobs: Job[]; errors: { error: string }[] }>("/api/remediation/jobs/batch", { method: "POST", body: { asset_ids: [...new Set(ids)], ecosystem, package: pkg } });
        planned += r.jobs.length; r.errors.forEach((e) => refused.add(e.error));
      }
      return { planned, refused: [...refused] };
    },
    onSettled: () => refresh(qc, "jobs"),
    onSuccess: ({ planned, refused }) => {
      const text = `${plural(planned, "fix", "fixes")} planned.${refused.length ? ` Refused: ${refused.join(" ")}` : ""}`;
      if (planned) onDone({ text, planned: true }); else setResult(text);  // nothing planned: keep the selection to try something else
    },
  });
  const accept = useMutation({
    mutationFn: async () => {
      const ids = rows.map((r) => r.id);
      let accepted = 0;
      for (let i = 0; i < ids.length; i += 1000) {  // the most the API takes at once
        try { accepted += (await api<{ accepted: number }>("/api/findings/accept-many", { method: "POST", body: { ids: ids.slice(i, i + 1000), reason: reason.trim(), days } })).accepted; }
        catch (e) {
          if (!i) throw e;
          onKeep(ids.slice(i));  // so trying again sends only what's left
          throw new Error(`${plural(accepted, "finding")} accepted. The other ${(ids.length - i).toLocaleString("en")} are still selected: ${(e as Error).message}`);
        }
      }
      return accepted;
    },
    onSettled: () => void refresh(qc, "findings"),
    onSuccess: (accepted) => { setAccepting(false); setReason(""); onDone({ text: `${plural(accepted, "finding")} accepted for ${days} days.`, planned: false }); },
  });
  return (
    <div role="region" aria-label="Act on selected findings" className="fixed inset-x-2 bottom-[calc(var(--tabbar-h,3.5rem)+0.5rem)] z-10 flex max-h-[40dvh] flex-wrap items-center gap-x-4 gap-y-2 overflow-y-auto border border-ink bg-surface px-3 py-2 text-sm shadow-[0_6px_16px_var(--shadow)] md:bottom-4 md:left-[calc(var(--sidebar-w)+2rem)] md:right-8">
      <strong className="num font-semibold">{plural(rows.length, "finding")} selected</strong>
      <span className="text-muted">{groups.length ? `${plural(groups.length, "package")} to upgrade on ${plural(machines, prodOk ? "machine" : "test machine")}${withFix.length > fixable.length ? `; production machines wait until production remediation is on` : ""}`
        : withFix.length ? "None is on a test machine, and production remediation is off" : inImages ? "None is on a machine" : "None has a fix yet"}
        {inImages > 0 && `; ${plural(inImages, "is", "are")} in container images, fixed by rebuilding them`}</span>
      <div className="ml-auto flex flex-wrap gap-2">
        <button className={btnQuiet} onClick={onClear}>Clear selection</button>
        <button className={btnQuiet} onClick={() => { accept.reset(); setAccepting(true); }}>Accept risk…</button>
        <button className={btnPrimary} disabled={!groups.length || plan.isPending} onClick={() => plan.mutate()}><Wrench className="size-4" aria-hidden />{plan.isPending ? "Planning…" : (groups.length ? `Plan ${plural(groups.length, "fix", "fixes")}${prodOk ? "" : ` on ${plural(machines, "test machine")}`}` : "Plan fix")}</button>
      </div>
      {result && <p role="status" className="w-full text-muted">{result}</p>}
      <Alert error={plan.error ?? null} className="w-full" />
      <ConfirmDialog open={accepting} onOpenChange={setAccepting} title={`Accept the risk of ${plural(rows.length, "finding")}?`}
        description="Each is hidden for the period you choose, then comes back for review. Your reason, your name and the expiry are recorded for each in the evidence ledger."
        confirmLabel="Accept risk" pendingLabel="Saving…" pending={accept.isPending} error={accept.error} onConfirm={() => { if (reason.trim().length >= 10) accept.mutate(); }}>
        <Field label="Reason" hint="At least 10 characters. Auditors will read it." className="mt-3">
          <textarea rows={3} className={clsx(input, "py-2")} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <label className="mt-3 flex items-center gap-2 text-sm"><span className="font-medium">Accept for</span>
          <select className={clsx(input, "w-auto md:min-h-9")} value={days} onChange={(e) => setDays(Number(e.target.value))}>{[30, 90, 180].map((d) => <option key={d} value={d}>{d} days</option>)}</select>
        </label>
      </ConfirmDialog>
    </div>
  );
}

/** Name the current filters and come back to them from here or the palette. */
function SavedViews({ search }: { search: RawSearch }) {
  const navigate = useNavigate();
  const [views, setViews] = useState<SavedView[]>(savedViews);
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");
  useEffect(() => { const on = () => setViews(savedViews()); window.addEventListener("nimstead-views", on); return () => window.removeEventListener("nimstead-views", on); }, []);
  const clean = Object.fromEntries(Object.entries(search).filter(([k, v]) => v !== undefined && k !== "f"));
  const same = (v: SavedView) => JSON.stringify(Object.entries(v.search).sort()) === JSON.stringify(Object.entries(clean).sort());
  const current = views.find(same);
  const save = () => { const n = name.trim(); if (!n) return; saveViews([...views.filter((v) => v.name !== n), { name: n, search: clean }]); setNaming(false); setName(""); announce(`Saved view ${n}`); };
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      {views.length > 0 && (
        <label className="flex items-center gap-2"><span className="text-muted">View</span>
          <select className={clsx(input, "w-auto md:min-h-8")} value={current?.name ?? ""} onChange={(e) => { const v = views.find((x) => x.name === e.target.value); if (v) void navigate({ to: "/findings", search: v.search }); }}>
            <option value="">{current ? "" : "Unsaved"}</option>{views.map((v) => <option key={v.name} value={v.name}>{v.name}</option>)}
          </select>
        </label>
      )}
      {current ? (
        <button className="tap cursor-pointer underline" onClick={() => saveViews(views.filter((v) => v !== current))}>Remove “{current.name}”</button>
      ) : naming ? (
        <form className="flex items-center gap-2" onSubmit={(e) => { e.preventDefault(); save(); }}>
          <input autoFocus aria-label="Name for this view" className={clsx(input, "w-44 md:min-h-8")} value={name} maxLength={60} onChange={(e) => setName(e.target.value)} placeholder="e.g. Internet-facing KEV"
            onKeyDown={(e) => e.key === "Escape" && setNaming(false)} />
          <button className={btnQuiet} disabled={!name.trim()}>Save</button>
        </form>
      ) : (
        <button className={clsx(btnQuiet, "md:min-h-8")} onClick={() => setNaming(true)}><Bookmark className="size-4" aria-hidden />Save view</button>
      )}
    </div>
  );
}
