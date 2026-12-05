MACROSCOPE / v0.3
Independent economic intelligence — local prototype

QUICK START (Windows)
1. Extract the entire ZIP into a folder.
2. Install Python 3.10 or newer from https://www.python.org/downloads/ if necessary.
3. Open the extracted folder in File Explorer, type cmd into its address bar and press Enter.
4. Enter: python server.py  (or: py server.py)
5. Open http://127.0.0.1:8000 in Edge or Chrome.
6. Create an account, choose interests, publish discussions and submit forecasts.
To stop the server, press Ctrl+C. No third-party Python packages required.
Alternatively, open index.html directly for a browser-only preview. It stores data locally in the browser and does not provide shared accounts or live feeds.

FEATURES
Stage 1 — accounts (server mode), persistent SQLite discussions, replies, votes and interests.
Stage 2 — 20 selected economies/regions, four IMF WEO annual indicators, four official central-bank feed connections, topic and regional filters, search, charts, explicit source and date labels. News refreshes every 15 minutes while the page is open; server caches provider responses. OECD 4 December 2026 GDP outlook figures are bundled as a dated fallback.
Stage 3 — three initial binary economic questions, probabilities and reasoning, close date, official resolution rules and source links. Forecasts can be revised before closure.
Stage 4 — mean community forecast and mean Brier score across resolved predictions. No fictional members or scores are inserted. A server operator can resolve an eligible question after checking official data: python server.py --resolve uk-cpi 1 https://www.ons.gov.uk/... (use 0 for No; replace the example with the actual official evidence URL). This is manual, not automated. Questions: uk-cpi, world-gdp, us-gdp.
Stage 5 — roadmap for subscriptions, research and institutional analytics; no payment or subscription functionality.

DATA SOURCES
OECD December 2026 outlook: https://www.oecd.org/en/about/news/press-releases/2026/12/oecd-economic-outlook-growth-holds-but-buffers-are-wearing-thin.html
IMF DataMapper: https://www.imf.org/external/datamapper/api/
IMF WEO: https://www.imf.org/external/datamapper/datasets/WEO
Federal Reserve RSS: https://www.federalreserve.gov/feeds/feeds.htm
ECB RSS: https://www.ecb.europa.eu/home/html/rss.en.html
Bank of England and RBA official RSS endpoints configured in server.py.

LIMITATIONS AND TESTING
Local API smoke tests passed for signup, login, logout, preferences, discussion, voting, replies, forecast and persistence. Python and JavaScript syntax checked. Browser rendering could not be automated because the browser binary was unavailable. Live external API calls could not be tested in the development environment because outbound DNS/network access was unavailable. Official data is not tick-by-tick; annual data may be estimates or forecasts. External feeds may be delayed, change endpoints or have incomplete coverage. Missing figures are not fabricated. News coverage is initially limited to selected central banks and dated OECD/IMF research links; add further publishers for global coverage.
This is a local-development prototype, not a public production deployment. The HTTP server binds only to localhost. Before public hosting, add HTTPS, production-grade authentication, rate limiting, CSRF protection, robust moderation and abuse reporting, privacy/data-retention controls, accessibility and security testing, monitoring, backups, automated data ingestion and publication rights review. Do not expose the development server directly to the public internet. SQLite DB is created on first run.

VERSION 0.2 — ECONOMIC ATLAS AND ARCHIVE
========================================
- Scroll-responsive sections, reading progress, parallax hero and reduced-motion support.
- News archive: search from the top bar, filter by economy/topic/publisher/date; original publisher links. The archive stores official feed items in SQLite when feeds refresh. The initial curated archive is not exhaustive.
- Explore economies > Production & markets: choose a year, view sector real value added, annual percentage changes, and fastest-growing broad sectors. Offline UN snapshot includes UK, US, China and India, 2020–2024. National currency amounts are not directly comparable. Market indicators are available through the World Bank API when data are returned.
- Explore economies > Compare economies: choose up to six economies and a single source/indicator. UN output can be compared using annual growth or the same base year = 100. World Bank real output uses constant 2015 US dollars; market shares and IMF macro indicators use their respective published percentages. OECD GDP outlook uses dated projections. Missing data remain blank; no interpolated figures. Hover/focus a year to view values. Export selected data to CSV.
- World Bank integration covers 20 selected economies/regions, with historical availability varying by indicator. External feeds and API requests require internet access and were not verified end-to-end in the test environment. Offline historical snapshots are dated, not live updates. Real value added measures the value of production net of intermediate inputs, not physical quantities of commodities or market revenues.
- To upgrade an existing local installation, stop the server, back up the old directory and copy the new files over it, preserving macroscope.db. Start the server again; it creates the archive table automatically. Do not overwrite or delete your database.
- Tests: JavaScript syntax, Chromium in-memory rendering of home/production/compare/archive, switching comparison country and measure, SQLite archive initialization and deduplication.

VERSION 0.3 — RESEARCH WORKSPACE
========================================
- World heatmap: simplified Natural Earth public-domain country boundaries, clickable and keyboard accessible. Choose World Bank historical GDP growth, inflation, unemployment, manufacturing share or exports share; year 2000–2025. Country availability varies; no data is grey. Separate offline UN real value added growth (four economies, 2021–2024) and OECD 2026–2028 GDP projections. These measures are not conflated. The map is not an assertion about political boundaries.
- My workspace: choose and reorder feed, charts, saved release dates and notifications. Save charts using Explore economies > Compare economies > Save chart. Click Load / refresh to reconstruct from the same official source. Workspace configuration, pinned chart specifications, event bookmarks and alert history are stored in browser localStorage, not synced across devices or isolated per login. Do not use shared browsers for private research.
- Forum chart attachments: use Discuss chart from a completed comparison; server mode stores the validated chart specification alongside the forum post. Readers load or refresh the underlying series, not an immutable snapshot, so revisions are possible. Offline mode supports UN and OECD only. Existing posts and databases are preserved via a schema migration.
- Research reports: from Compare economies > Research report, see the chart, observed first/last values, differences, latest shared-year comparison, sources and observations; download standalone HTML or CSV. These are descriptive reports, not causal explanations or investment advice.
- Release calendar: selected dated official releases (December 2026–January 2027) verified on 5 December 2026, with publisher links, filters, bookmarks and date-only .ics downloads. This is a curated calendar, not a live global scheduling feed. Check source dates for revisions.
- Market alerts: choose a region, World Bank annual indicator and absolute percentage-point threshold. Checks the most recent consecutive annual observations, deduplicates alerts by observation values, and records in-app notifications; first check can flag an existing historical change. While the website is open checks run every 15 minutes, and on demand. The World Bank source is annual, not tick-by-tick or intraday; no external push, email or closed-browser monitoring.
- Live World Bank API endpoints: /api/heatmap and /api/watch. API docs: https://datahelpdesk.worldbank.org/knowledgebase/articles/898599-indicator-api-queries . Official calendar sources linked in the application.
- Upgrade: stop the previous server, back up your folder and macroscope.db, copy the new files into the existing folder without replacing macroscope.db, then run python server.py. Existing browser local storage is retained when using the same origin/browser.
- Tests: Python/JS syntax; Chromium in-memory page rendering and comparison/report, pinning and forum chart attachment workflow; SQLite schema migration and chart specification validation; mocked World Bank parsing. Live external APIs were not verified in this environment. Browser file navigation was restricted, so UI tests used in-memory HTML.
