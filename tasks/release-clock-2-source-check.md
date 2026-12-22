# Round 2, T2: each date source beside its vendor's own record (rule 8)

Run on 2026-12-17 by `sandbox/release_clock_proof.py check` (from `api/`, after `build` and `measure`). "Stored" is what
Assure holds after a sync; "Vendor's own" is fetched from the vendor at the time of the check:

| Source | Vendor's own record read |
|---|---|
| USN | `ubuntu.com/security/notices/<id>.json`, `published`; where that page is missing, Canonical's `ubuntu-security-notices` repository |
| DSA, DLA | Debian's security tracker lists (`data/DSA/list`, `data/DLA/list` on salsa.debian.org) |
| ALSA | `errata.almalinux.org/9/<id>.html`, "Release date" |
| RLSA | `apollo.build.resf.org/api/v3/advisories/<id>`, `published_at` (its `rocky_published_at` is shown beside it) |
| SUSE-SU | `suse.com/support/update/announcement/<year>/<id>/`, "Release Date" |
| Apple | `support.apple.com/en-us/100100`, the release's date |
| Microsoft | the update guide's own API (`api.msrc.microsoft.com/sug/v2.0`), `releaseDate`, beside the earliest date in the CVRF revision history |

## Result

| Source | Same | Read? |
|---|---|---|
| USN | 20 of 20 | Yes |
| DSA | 17 of 17 (every one the proof host's findings name) | Yes |
| DLA | 20 of 20 (OSV's own records: no Debian LTS host in the proof) | Yes |
| RLSA | 20 of 20 | Yes, with the note below |
| SUSE-SU | 20 of 20 (OSV's own records: no SUSE host in the proof) | Yes |
| Apple | 20 of 20 | Yes |
| Microsoft | 7 of 7, four of them fixes published on another day than their month's document; 20 of 20 on an earlier run of fixes published on the document's day | Yes |
| **ALSA** | **3 of 20** | **No** |

**AlmaLinux fails.** The public feed's `published` for an ALSA record is the day Red Hat issued the advisory it was rebuilt
from. AlmaLinux's own release date is one or two days later in 16 of 20 records, and 37 days later in one
(ALSA-2026:20612). The record holds no other date (`modified` is the feed's edit time, which rule 9 forbids). So AlmaLinux
findings stay counted from detection, and the pack says so. Its own errata feed
(`errata.almalinux.org/9/errata.full.json`, 36 MB) has the right date: a new outbound feed, so the owner's call (T26).

**Rocky's second date.** Rocky's record gives two: `published_at`, which is what Assure stores and what the errata site
shows, and `rocky_published_at`, which is the same day or one to two days earlier in every record read. Which of the two
is the day the packages reached the mirrors isn't stated anywhere I could read. The stored date is the vendor's published
one, so the source is read; if `rocky_published_at` is the true release, a Rocky finding is counted up to two days late.
Said in the docs' limits.

**One Ubuntu notice has no page.** USN-8899-1 is in Canonical's own notices repository with the stored date, and
ubuntu.com answers 404 for it. Counted as the same: the repository is Canonical's record.

**Red Hat** stays unread (spec: its `published` in the public feed was wrong on the record read on 2026-12-17).

**IASME's guidance on vendor severity words: not found.** Tried on 2026-12-17: a web search for IASME's wording on
Microsoft's "Important", and the knowledge-base page the search returned (it needs a browser session). IASME's April 2021
note says the 14 days apply to what the vendor "describes as critical or high risk" and points to CVSS where the vendor
uses other words. No source says "Important" is or isn't "high". The stricter reading stands (Microsoft's own scale puts
Important second of four, where others put High), and the pack says which words it counted.

## The records

| Source | Record | Stored | Vendor's own | Same |
|---|---|---|---|---|
| USN | USN-7919-1 | 2025-12-10 | 2025-12-10 | yes |
| USN | USN-8684-1 | 2026-08-27 | 2026-08-27 | yes |
| USN | USN-8762-1 | 2026-09-15 | 2026-09-15 | yes |
| USN | USN-8790-1 | 2026-09-21 | 2026-09-21 | yes |
| USN | USN-8820-1 | 2026-09-24 | 2026-09-24 | yes |
| USN | USN-8881-1 | 2026-10-06 | 2026-10-06 | yes |
| USN | USN-8899-1 | 2026-10-07 | 2026-10-07 (Canonical's notices repository; no page on ubuntu.com) | yes |
| USN | USN-8926-1 | 2026-10-14 | 2026-10-14 | yes |
| USN | USN-8939-1 | 2026-10-19 | 2026-10-19 | yes |
| USN | USN-9000-1 | 2026-11-04 | 2026-11-04 | yes |
| USN | USN-9065-1 | 2026-11-12 | 2026-11-12 | yes |
| USN | USN-9188-1 | 2026-11-23 | 2026-11-23 | yes |
| USN | USN-9202-1 | 2026-11-25 | 2026-11-25 | yes |
| USN | USN-9213-1 | 2026-11-26 | 2026-11-26 | yes |
| USN | USN-9222-1 | 2026-11-30 | 2026-11-30 | yes |
| USN | USN-9275-1 | 2026-12-01 | 2026-12-01 | yes |
| USN | USN-9444-1 | 2026-12-02 | 2026-12-02 | yes |
| USN | USN-9584-1 | 2026-12-07 | 2026-12-07 | yes |
| USN | USN-9724-1 | 2026-12-09 | 2026-12-09 | yes |
| USN | USN-9753-2 | 2026-12-10 | 2026-12-10 | yes |
| DSA | DSA-6404-1 | 2026-07-30 | 2026-07-30 | yes |
| DSA | DSA-6442-1 | 2026-08-14 | 2026-08-14 | yes |
| DSA | DSA-6446-1 | 2026-08-18 | 2026-08-18 | yes |
| DSA | DSA-6549-1 | 2026-10-07 | 2026-10-07 | yes |
| DSA | DSA-6566-1 | 2026-10-16 | 2026-10-16 | yes |
| DSA | DSA-6572-1 | 2026-10-20 | 2026-10-20 | yes |
| DSA | DSA-6600-1 | 2026-11-01 | 2026-11-01 | yes |
| DSA | DSA-6600-2 | 2026-11-08 | 2026-11-08 | yes |
| DSA | DSA-6607-1 | 2026-11-04 | 2026-11-04 | yes |
| DSA | DSA-6613-1 | 2026-11-07 | 2026-11-07 | yes |
| DSA | DSA-6650-1 | 2026-11-22 | 2026-11-22 | yes |
| DSA | DSA-6657-1 | 2026-11-24 | 2026-11-24 | yes |
| DSA | DSA-6661-1 | 2026-11-25 | 2026-11-25 | yes |
| DSA | DSA-6682-1 | 2026-12-04 | 2026-12-04 | yes |
| DSA | DSA-6692-1 | 2026-12-08 | 2026-12-08 | yes |
| DSA | DSA-6693-1 | 2026-12-08 | 2026-12-08 | yes |
| DSA | DSA-6714-1 | 2026-12-15 | 2026-12-15 | yes |
| DLA | DLA-999-1 | 2017-06-22 | 2017-06-22 | yes |
| DLA | DLA-998-1 | 2017-06-22 | 2017-06-22 | yes |
| DLA | DLA-997-1 | 2017-06-20 | 2017-06-20 | yes |
| DLA | DLA-996-1 | 2017-06-20 | 2017-06-20 | yes |
| DLA | DLA-995-1 | 2017-06-20 | 2017-06-20 | yes |
| DLA | DLA-994-1 | 2017-06-20 | 2017-06-20 | yes |
| DLA | DLA-993-1 | 2017-06-20 | 2017-06-20 | yes |
| DLA | DLA-992-1 | 2017-06-19 | 2017-06-19 | yes |
| DLA | DLA-991-1 | 2017-06-18 | 2017-06-18 | yes |
| DLA | DLA-990-1 | 2017-06-18 | 2017-06-18 | yes |
| DLA | DLA-99-1 | 2014-12-05 | 2014-12-05 | yes |
| DLA | DLA-989-1 | 2017-06-17 | 2017-06-17 | yes |
| DLA | DLA-988-1 | 2017-06-15 | 2017-06-15 | yes |
| DLA | DLA-987-1 | 2017-06-15 | 2017-06-15 | yes |
| DLA | DLA-986-1 | 2017-06-15 | 2017-06-15 | yes |
| DLA | DLA-985-1 | 2017-06-15 | 2017-06-15 | yes |
| DLA | DLA-984-1 | 2017-06-13 | 2017-06-13 | yes |
| DLA | DLA-983-1 | 2017-06-13 | 2017-06-13 | yes |
| DLA | DLA-982-1 | 2017-06-10 | 2017-06-10 | yes |
| DLA | DLA-981-1 | 2017-06-07 | 2017-06-07 | yes |
| ALSA | ALSA-2026:100679 | 2026-11-19 | 2026-11-21 | NO |
| ALSA | ALSA-2026:104830 | 2026-11-30 | 2026-12-01 | NO |
| ALSA | ALSA-2026:109517 | 2026-12-07 | 2026-12-09 | NO |
| ALSA | ALSA-2026:111466 | 2026-12-09 | 2026-12-10 | NO |
| ALSA | ALSA-2026:115016 | 2026-12-15 | 2026-12-16 | NO |
| ALSA | ALSA-2026:20612 | 2026-05-26 | 2026-07-02 | NO |
| ALSA | ALSA-2026:28254 | 2026-06-23 | 2026-06-25 | NO |
| ALSA | ALSA-2026:39317 | 2026-07-14 | 2026-07-15 | NO |
| ALSA | ALSA-2026:47756 | 2026-07-29 | 2026-07-31 | NO |
| ALSA | ALSA-2026:52674 | 2026-08-10 | 2026-08-10 | yes |
| ALSA | ALSA-2026:55440 | 2026-08-17 | 2026-08-18 | NO |
| ALSA | ALSA-2026:61247 | 2026-08-31 | 2026-08-31 | yes |
| ALSA | ALSA-2026:61623 | 2026-08-31 | 2026-09-01 | NO |
| ALSA | ALSA-2026:64800 | 2026-09-08 | 2026-09-09 | NO |
| ALSA | ALSA-2026:67910 | 2026-09-16 | 2026-09-17 | NO |
| ALSA | ALSA-2026:69130 | 2026-09-21 | 2026-09-22 | NO |
| ALSA | ALSA-2026:73512 | 2026-09-29 | 2026-09-30 | NO |
| ALSA | ALSA-2026:80511 | 2026-10-12 | 2026-10-12 | yes |
| ALSA | ALSA-2026:88459 | 2026-10-22 | 2026-10-23 | NO |
| ALSA | ALSA-2026:92907 | 2026-10-29 | 2026-10-30 | NO |
| RLSA | RLSA-2026:100679 | 2026-11-21 | 2026-11-21 (rocky_published_at 2026-11-20) | yes |
| RLSA | RLSA-2026:106120 | 2026-12-02 | 2026-12-02 (rocky_published_at 2026-12-01) | yes |
| RLSA | RLSA-2026:111400 | 2026-12-10 | 2026-12-10 (rocky_published_at 2026-12-09) | yes |
| RLSA | RLSA-2026:115016 | 2026-12-16 | 2026-12-16 (rocky_published_at 2026-12-15) | yes |
| RLSA | RLSA-2026:19213 | 2026-06-02 | 2026-06-02 (rocky_published_at 2026-06-01) | yes |
| RLSA | RLSA-2026:22717 | 2026-06-05 | 2026-06-05 (rocky_published_at 2026-06-04) | yes |
| RLSA | RLSA-2026:28254 | 2026-06-24 | 2026-06-24 (rocky_published_at 2026-06-23) | yes |
| RLSA | RLSA-2026:39317 | 2026-07-15 | 2026-07-15 (rocky_published_at 2026-07-15) | yes |
| RLSA | RLSA-2026:47756 | 2026-07-30 | 2026-07-30 (rocky_published_at 2026-07-30) | yes |
| RLSA | RLSA-2026:52674 | 2026-08-11 | 2026-08-11 (rocky_published_at 2026-08-10) | yes |
| RLSA | RLSA-2026:55440 | 2026-08-17 | 2026-08-17 (rocky_published_at 2026-08-17) | yes |
| RLSA | RLSA-2026:61355 | 2026-09-01 | 2026-09-01 (rocky_published_at 2026-08-31) | yes |
| RLSA | RLSA-2026:62217 | 2026-09-02 | 2026-09-02 (rocky_published_at 2026-09-01) | yes |
| RLSA | RLSA-2026:66403 | 2026-09-11 | 2026-09-11 (rocky_published_at 2026-09-10) | yes |
| RLSA | RLSA-2026:69130 | 2026-09-22 | 2026-09-22 (rocky_published_at 2026-09-21) | yes |
| RLSA | RLSA-2026:73955 | 2026-10-01 | 2026-10-01 (rocky_published_at 2026-09-30) | yes |
| RLSA | RLSA-2026:85958 | 2026-10-22 | 2026-10-22 (rocky_published_at 2026-10-21) | yes |
| RLSA | RLSA-2026:90495 | 2026-10-29 | 2026-10-29 (rocky_published_at 2026-10-27) | yes |
| RLSA | RLSA-2026:97866 | 2026-11-13 | 2026-11-13 (rocky_published_at 2026-11-11) | yes |
| RLSA | RLSA-2026:98484 | 2026-11-13 | 2026-11-13 (rocky_published_at 2026-11-11) | yes |
| SUSE-SU | SUSE-SU-2026:6020-1 | 2026-12-15 | 2026-12-15 | yes |
| SUSE-SU | SUSE-SU-2026:5983-1 | 2026-12-14 | 2026-12-14 | yes |
| SUSE-SU | SUSE-SU-2026:5961-1 | 2026-12-14 | 2026-12-14 | yes |
| SUSE-SU | SUSE-SU-2026:5936-1 | 2026-12-14 | 2026-12-14 | yes |
| SUSE-SU | SUSE-SU-2026:5913-1 | 2026-12-14 | 2026-12-14 | yes |
| SUSE-SU | SUSE-SU-2026:5871-1 | 2026-12-14 | 2026-12-14 | yes |
| SUSE-SU | SUSE-SU-2026:5826-1 | 2026-12-11 | 2026-12-11 | yes |
| SUSE-SU | SUSE-SU-2026:5806-1 | 2026-12-11 | 2026-12-11 | yes |
| SUSE-SU | SUSE-SU-2026:5785-1 | 2026-12-11 | 2026-12-11 | yes |
| SUSE-SU | SUSE-SU-2026:5752-1 | 2026-12-10 | 2026-12-10 | yes |
| SUSE-SU | SUSE-SU-2026:5730-1 | 2026-12-10 | 2026-12-10 | yes |
| SUSE-SU | SUSE-SU-2026:5706-1 | 2026-12-10 | 2026-12-10 | yes |
| SUSE-SU | SUSE-SU-2026:5680-1 | 2026-12-09 | 2026-12-09 | yes |
| SUSE-SU | SUSE-SU-2026:5648-1 | 2026-12-08 | 2026-12-08 | yes |
| SUSE-SU | SUSE-SU-2026:5622-1 | 2026-12-02 | 2026-12-02 | yes |
| SUSE-SU | SUSE-SU-2026:5568-1 | 2026-11-30 | 2026-11-30 | yes |
| SUSE-SU | SUSE-SU-2026:5516-1 | 2026-11-28 | 2026-11-28 | yes |
| SUSE-SU | SUSE-SU-2026:5481-1 | 2026-11-26 | 2026-11-26 | yes |
| SUSE-SU | SUSE-SU-2026:5460-1 | 2026-11-25 | 2026-11-25 | yes |
| SUSE-SU | SUSE-SU-2026:5427-1 | 2026-11-23 | 2026-11-23 | yes |
| Apple | macOS 27.3 | 2026-12-14 | 2026-12-14 | yes |
| Apple | macOS 27.2.1 | 2026-11-09 | 2026-11-09 | yes |
| Apple | macOS 27.2 | 2026-10-26 | 2026-10-26 | yes |
| Apple | macOS 26.7.4 | 2026-12-14 | 2026-12-14 | yes |
| Apple | macOS 26.7.3 | 2026-11-09 | 2026-11-09 | yes |
| Apple | macOS 26.7.2 | 2026-10-26 | 2026-10-26 | yes |
| Apple | macOS 26.7.1 | 2026-09-28 | 2026-09-28 | yes |
| Apple | macOS 26.7 | 2026-09-14 | 2026-09-14 | yes |
| Apple | macOS 26.6.2 | 2026-08-17 | 2026-08-17 | yes |
| Apple | macOS 26.6.1 | 2026-08-06 | 2026-08-06 | yes |
| Apple | macOS 26.6 | 2026-07-27 | 2026-07-27 | yes |
| Apple | macOS 26.5.2 | 2026-06-29 | 2026-06-29 | yes |
| Apple | macOS 26.5 | 2026-05-11 | 2026-05-11 | yes |
| Apple | macOS 26.4 | 2026-03-24 | 2026-03-24 | yes |
| Apple | macOS 26.3 | 2026-02-11 | 2026-02-11 | yes |
| Apple | macOS 26.2 | 2025-12-12 | 2025-12-12 | yes |
| Apple | macOS 26.1 | 2025-11-03 | 2025-11-03 | yes |
| Apple | macOS 26.0.1 | 2025-09-29 | 2025-09-29 | yes |
| Apple | macOS 15.8.4 | 2026-12-14 | 2026-12-14 | yes |
| Apple | macOS 15.8.3 | 2026-11-09 | 2026-11-09 | yes |
| Microsoft | CVE-2026-45585 | 2026-05-19 | 2026-05-19 | yes |
| Microsoft | CVE-2026-32170 | 2026-05-12 | 2026-05-12 | yes |
| Microsoft | CVE-2026-102868 | 2026-11-10 | 2026-11-10 | yes |
| Microsoft | CVE-2026-111497 | 2026-10-25 | 2026-10-25 | yes |
| Microsoft | CVE-2026-100202 | 2026-10-13 | 2026-10-13 | yes |
| Microsoft | CVE-2026-85921 | 2026-09-14 | 2026-09-14 | yes |
| Microsoft | CVE-2026-56198 | 2026-09-08 | 2026-09-08 | yes |
