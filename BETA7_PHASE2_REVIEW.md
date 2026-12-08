# Beta.7 Phase 2 — historical publication pilot

This review branch does not start historical collection. The server only reads the optional historical_archive.db file; it never creates it. The collector is a separate CLI with a default-deny environment flag and explicit confirmation, restricted to staging and UID 10001 on the mounted /data volume. No startup thread or public write endpoint is installed.

## Scope
- Federal Reserve: discover the requested completed year using the official press-release index, then parse official dated release links. The annual page is an atomic checkpoint.
- ONS: published release calendar API, completed years, monthly date windows, 100 records per page. Classify economically relevant titles, exclude cancelled/postponed/unpublished releases. Preserve source URL, title, publication date, region and topic tags; no article body downloads.
- Fixed official HTTPS endpoints, no redirects or proxies, bounded response size, 20-second socket timeout, pacing between requests, persistent Retry-After cooldown on 429/503.
- Canonicalise supported publisher URLs and deduplicate within historical records and against the recent archive. Existing recent records win, and remain unmodified.
- ONS offset checkpoints and inserted records are committed together. A changed total stops the import for review. Changes in ordering with an unchanged total remain possible; do not describe this as exhaustive coverage.
- Federal Reserve archive availability and URL-derived dates, and ONS response shape/date filter semantics, require a controlled publisher pilot before scale-up. Automated tests use fixtures, not live requests.

## Capacity
A 64 MiB SQLite page limit, 10,000-row cap, single writer lock, and pre-batch free space check (200 MiB reserve plus 64 MiB journal allowance). The historical file shares the physical volume with the account database; this is logical separation, not a separate volume or a guaranteed storage reservation. Existing account backup rotation remains unchanged. The new historical file is not part of the account backup; plan a separately verified backup/export and monitor actual disk usage before authorising larger collections.

## Approval sequence
1. Review complete regression and container results for the final commit.
2. Check /data free space and create a fresh verified encrypted account snapshot; open completed standalone snapshots with mode=ro&immutable=1 only.
3. Stage and separately approve deployment with collection disabled.
4. Verify existing archive, accounts and forums, then separately approve a limited source/year pilot and its storage allowance. Do not enable an automatic schedule.
5. Compare imported publication metadata against publisher pages, verify checkpoint/resume, duplicates, disk growth and account integrity. Disable opt-in after the pilot.

Reference documentation:
- https://www.federalreserve.gov/newsevents/pressreleases.htm
- https://www.federalreserve.gov/newsevents/pressreleases/2008all.htm
- https://developer.ons.gov.uk/search/search-releases/
- https://developer.ons.gov.uk/bots/
