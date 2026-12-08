const GROUP_WINDOW_MS = 5 * 60 * 1000; // collapse identical alerts within 5 minutes
const EXPLAIN_COOLDOWN_MS = 12000; // client-side cooldown after clicking Explain
const LOG_PAGE_SIZE = 200; // rows per /api/logs page (first page and each "Load older")
const LOG_ROWS_MAX = 2000; // loaded rows kept in the list; live tail trims the oldest beyond this
const SCROLLED_AWAY_PX = 40; // list scrolled further than this holds new tail rows back
const COUNT_FORMATTER = new Intl.NumberFormat();
const HOUR_MS = 60 * 60 * 1000;
const CONTEXT_LINE_CHOICES = [10, 25, 50];
const PIPELINE_REFRESH_MS = 30000; // while the Pipeline tab is open
const BACKGROUND_STATUS_REFRESH_MS = 5 * 60 * 1000; // header / badge otherwise
const STATUS_STALE_MS = 90000; // status older than this is labelled as stale
const LOG_PANELS_DEBOUNCE_MS = 300; // field sidebar + histogram refresh after filter changes
const FIELD_EXCLUDE_MAX = 50; // values excluded per field (the server's limit)
// Filter fields with their exclusion parameter (API and URL): values listed
// there are left out, e.g. xns=kube-system,monitoring.
const FILTER_EXCLUDES = [
  ['scope', 'xscope'],
  ['namespace', 'xns'],
  ['pod', 'xpod'],
  ['container', 'xctr'],
  ['severity_bucket', 'xsev'],
];

const state = {
  facets: {},
  // Values left out per filter field (Alt/Shift-click in the field sidebar).
  exclude: { scope: [], namespace: [], pod: [], container: [], severity_bucket: [] },
  // Field sidebar + histogram above the log list.
  logPanels: {
    timer: null,
    abort: null, // AbortController of the in-flight refresh
    stale: false, // filters changed while the Logs tab was hidden
    histogram: null, // last /api/histogram response
    prevRange: null, // range before the first histogram zoom (for "Reset range")
    rangeTotal: null, // entries in the applied range (histogram sum), null until loaded
    rangeTruncated: false, // the histogram left out its oldest buckets
  },
  resultCounts: null, // { lines, rows } in the list, for the result summary
  dashboard: {
    data: null,
    loading: false,
    error: '',
    loaded: false,
    requestId: 0,
  },
  items: [], // loaded rows, newest first: the first page plus every older page
  nextCursor: null, // cursor of the next older page; null at the end
  hasMore: false,
  olderLoading: false,
  olderRequestId: 0,
  olderTrimmed: false, // live tail dropped the oldest rows; older pages need a reload
  scrolledSincePage: false, // the reader scrolled since the last page (gates infinite scroll)
  pendingTail: [], // live tail rows held back behind the "N new rows" banner
  pendingTruncated: false, // a tail poll hit its limit, so more rows may be waiting
  // Row id (ingest order) the live tail continues from; set by every reload.
  liveCursor: null,
  liveTimer: null,
  // True while the range ends "now" (Today, Last N, All time). Such a range
  // is sent without an end, so new rows keep matching; editing the End field
  // or picking a fixed day makes the end explicit.
  endIsLive: true,
  lastUpdatedAt: null,
  lastStatus: null,
  // Open rows by row id; a merged row is open when any of its lines is.
  expandedRows: new Set(),
  rowGroups: new Map(), // row id of each rendered row -> its group (for one-row re-renders)
  collapseDuplicates: true,
  filtersCollapsed: false, // wide screens: filter sidebar hidden (remembered in localStorage)
  filtersDrawerOpen: false, // narrow screens: filter drawer open
  aiConfigured: false,
  // Feature flags from /api/status (ai_features); a feature turned off in
  // Settings hides its buttons.
  aiFeatures: {},
  // Server capability from /api/status; the server enforces it (403) regardless.
  actionsEnabled: false,
  explainCooldownUntil: 0,
  anomalies: [],
  insightsLoaded: false,
  insightsLoading: false,
  insightsRequestId: 0,
  logsRequestId: 0,
  tailRequestId: 0,
  expandedAnomalies: new Set(),
  activeTab: 'logs',
  lineExplainState: new Map(), // rowId -> { status: 'idle'|'loading'|'done'|'error', summary, action, error }
  actionable: {
    sourceType: 'logs', // 'logs' | 'anomaly' | 'line'
    anomalyId: null,
    plan: null,
    // Keys are "plan:<i>" (suggested steps) or "check:<i>" (evidence checks):
    // { status, stdout, stderr, exit_code, duration_ms, error, output_truncated, ran_at }
    stepStates: new Map(),
    runningIndex: null, // key of the step being validated or executed; one at a time
    pendingMutation: null, // { key, structured, command, confirm_token } awaiting confirmation
    checks: [], // registered read-only evidence checks for the investigation's target
    validation: new Map(), // JSON(structured action) -> { status, command, error }
  },
  // Exact [start, before) bounds (ISO, UTC) set by a shared link or a
  // dashboard drilldown; the minute-precision inputs only display them.
  // Cleared as soon as the range is edited.
  rangeExact: null,
  context: { recordId: null, lines: 10, limitToRange: true, data: null, loading: false, error: '', requestId: 0, scrolled: false },
  pipeline: { fetchedAt: null, error: '', loading: false, requestId: 0, timer: null, backgroundTimer: null },
  focusAnomalyId: null,
  // Saved views (/api/views). currentId: the open view (URL view=<id>).
  views: {
    list: [],
    loaded: false,
    error: '',
    currentId: null,
    search: '',
    busy: false,
    dialog: null, // { mode: 'save' | 'edit', viewId }
    counts: new Map(), // id -> { total, errors } | { error } (dashboard strip, last hour)
    countsAt: 0,
    countsRequestId: 0,
  },
  urlApplying: false,
  insightsPromise: null,
};

const el = (id) => document.getElementById(id);

function formatCount(value) {
  const number = Number(value ?? 0);
  return COUNT_FORMATTER.format(Number.isFinite(number) ? number : 0);
}

function dashboardLabel(value) {
  return value ? String(value) : '—';
}

function dashboardContextText() {
  const parts = [];
  const filters = queryFromFilters();
  if (filters.scope) parts.push(`scope=${filters.scope}`);
  if (filters.namespace) parts.push(`namespace=${filters.namespace}`);
  if (filters.pod) parts.push(`pod=${filters.pod}`);
  if (filters.container) parts.push(`container=${filters.container}`);
  if (filters.severity_bucket) parts.push(`severity=${filters.severity_bucket}`);
  if (filters.q) parts.push(`search=${filters.q}`);
  if (FILTER_EXCLUDES.some(([, param]) => filters[param])) parts.push('exclusions applied');
  const range = rangeLabel();
  return parts.length ? `${range} · ${parts.join(', ')}` : `${range} · all logs`;
}

// ─── Tab switching ───────────────────────────────────────────────────────────

const TABS = ['dashboard', 'logs', 'insights', 'vulnscan', 'actionable', 'alerts', 'pipeline', 'settings'];
const TAB_IDS = {
  dashboard: ['tabDashboard', 'panelDashboard'],
  logs: ['tabLogs', 'panelLogs'],
  insights: ['tabInsights', 'panelInsights'],
  vulnscan: ['tabVulnscan', 'panelVulnscan'],
  actionable: ['tabActionable', 'panelActionable'],
  alerts: ['tabAlerts', 'panelAlerts'],
  pipeline: ['tabPipeline', 'panelPipeline'],
  settings: ['tabSettings', 'panelSettings'],
};

// history: 'push' for a user navigation, 'replace' to update the current
// entry, null when the URL is being applied (initial load, back/forward).
function switchTab(name, { history = 'push' } = {}) {
  if (!TABS.includes(name)) name = 'logs';
  state.activeTab = name;
  for (const tab of TABS) {
    const [tabId, panelId] = TAB_IDS[tab];
    const active = tab === name;
    el(tabId).classList.toggle('active', active);
    el(tabId).setAttribute('aria-selected', active ? 'true' : 'false');
    el(tabId).tabIndex = active ? 0 : -1; // the tab list is one Tab stop
    el(panelId).hidden = !active;
  }
  // The filter panel and active-filter bar only belong to tabs the filters apply to.
  const filtered = FILTER_TABS.includes(name);
  el('layout').classList.toggle('no-filters', !filtered);
  el('filterBar').hidden = !filtered;
  if (!filtered) closeFiltersDrawer({ refocus: false });

  // The dashboard only loads when it is shown and its data is out of date
  // (filters changed since the last load); switching tabs alone never reloads it.
  if (name === 'dashboard' && !state.dashboard.loaded && !state.dashboard.loading) {
    loadDashboard().catch(() => {});
  }
  if (name === 'dashboard') loadPinnedCounts();
  if (name === 'insights' && !state.insightsLoaded && !state.insightsLoading) {
    loadInsights().catch(() => {});
  }
  if (name === 'vulnscan' && !vulnsState.loaded && !vulnsState.loading) {
    loadVulnerabilities().catch(() => {});
  }
  if (name === 'logs' && state.logPanels.stale) scheduleLogPanels();
  if (name === 'actionable') {
    updateActionableSourceOptions();
    renderActionableWorkspace();
  }
  if (name === 'settings') openSettings();
  if (name === 'alerts') loadAlerts();
  if (name === 'pipeline') {
    startPipelinePolling();
  } else {
    stopPipelinePolling();
  }
  updateUrl(history);
}

for (const tab of TABS) {
  el(TAB_IDS[tab][0]).addEventListener('click', () => switchTab(tab));
}

// ARIA tabs with manual activation: arrow keys, Home and End move focus
// between tabs; Enter or Space (a button click) opens the focused tab, since
// opening one can start a load.
document.querySelector('[role="tablist"]').addEventListener('keydown', (event) => {
  const tabs = TABS.map((tab) => el(TAB_IDS[tab][0]));
  const index = tabs.indexOf(document.activeElement);
  if (index === -1) return;
  let next = null;
  if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
  else if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = tabs.length - 1;
  if (next === null) return;
  event.preventDefault();
  tabs[next].focus();
  tabs[next].scrollIntoView({ block: 'nearest', inline: 'nearest' });
});

// Edge fades on the tab strip show that it scrolls sideways when it does.
function updateTabFades() {
  const scroller = el('tabScroller');
  const max = scroller.scrollWidth - scroller.clientWidth;
  scroller.classList.toggle('fade-left', scroller.scrollLeft > 2);
  scroller.classList.toggle('fade-right', max - scroller.scrollLeft > 2);
}
el('tabScroller').addEventListener('scroll', updateTabFades, { passive: true });
window.addEventListener('resize', updateTabFades);

// ─── Filter panel: collapse, drawer, active-filter chips ─────────────────────
// Wide screens: a sidebar that can be hidden (remembered per browser). At
// 1024px and below: a slide-in drawer opened from "Filters (n)" that keeps
// focus inside it until it closes.

const FILTER_TABS = ['logs', 'insights', 'dashboard'];
const DRAWER_QUERY = window.matchMedia('(max-width: 1024px)');
const FILTERS_COLLAPSED_KEY = 'logscope.filters.collapsed';
const FIELDS_COLLAPSED_KEY = 'logscope.fields.collapsed';
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

// localStorage can be missing or throw (private windows, blocked site data);
// `fallback` applies then and when nothing was stored yet.
function readFlag(key, fallback = false) {
  try {
    const value = window.localStorage.getItem(key);
    return value === null ? fallback : value === '1';
  } catch (_) {
    return fallback;
  }
}

function writeFlag(key, on) {
  try { window.localStorage.setItem(key, on ? '1' : '0'); } catch (_) { /* not remembered */ }
}

function isDrawerMode() {
  return Boolean(DRAWER_QUERY && DRAWER_QUERY.matches);
}

function applyFiltersLayout() {
  const drawer = isDrawerMode();
  el('layout').classList.toggle('filters-collapsed', !drawer && state.filtersCollapsed);
  el('filtersToggle').setAttribute('aria-expanded', String(drawer ? state.filtersDrawerOpen : !state.filtersCollapsed));
  el('filtersCollapse').title = drawer ? 'Close filters' : 'Hide filters';
  el('filtersCollapse').setAttribute('aria-label', el('filtersCollapse').title);
  el('filtersCollapse').textContent = drawer ? '✕' : '‹';
}

function setFiltersInert(on) {
  for (const node of [el('skipToResults'), document.querySelector('.topbar'), el('tabScroller'), document.querySelector('.main-content')]) {
    if (node) node.inert = on;
  }
}

function openFiltersDrawer() {
  const panel = el('filtersPanel');
  state.filtersDrawerOpen = true;
  panel.classList.add('drawer-open');
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-modal', 'true');
  el('filtersBackdrop').hidden = false;
  setFiltersInert(true);
  applyFiltersLayout();
  const first = panel.querySelector(FOCUSABLE);
  if (first) first.focus();
}

function closeFiltersDrawer({ refocus = true } = {}) {
  if (!state.filtersDrawerOpen) return;
  const panel = el('filtersPanel');
  state.filtersDrawerOpen = false;
  panel.classList.remove('drawer-open');
  panel.removeAttribute('role');
  panel.removeAttribute('aria-modal');
  el('filtersBackdrop').hidden = true;
  setFiltersInert(false);
  applyFiltersLayout();
  if (refocus) el('filtersToggle').focus();
}

el('filtersToggle').addEventListener('click', () => {
  if (isDrawerMode()) {
    openFiltersDrawer();
    return;
  }
  state.filtersCollapsed = !state.filtersCollapsed;
  writeFlag(FILTERS_COLLAPSED_KEY, state.filtersCollapsed);
  applyFiltersLayout();
});
el('filtersCollapse').addEventListener('click', () => {
  if (isDrawerMode()) {
    closeFiltersDrawer();
    return;
  }
  state.filtersCollapsed = true;
  writeFlag(FILTERS_COLLAPSED_KEY, true);
  applyFiltersLayout();
  el('filtersToggle').focus();
});
el('filtersBackdrop').addEventListener('click', () => closeFiltersDrawer());
// Esc closes the drawer (after an open combobox or menu inside it has used
// it); Tab wraps around inside it as well as the rest of the page being inert.
el('filtersPanel').addEventListener('keydown', (event) => {
  if (!state.filtersDrawerOpen) return;
  if (event.key === 'Escape' && !event.defaultPrevented) {
    event.preventDefault();
    closeFiltersDrawer();
  } else if (event.key === 'Tab') {
    const items = Array.from(el('filtersPanel').querySelectorAll(FOCUSABLE)).filter((node) => node.offsetParent !== null);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
});
if (DRAWER_QUERY && DRAWER_QUERY.addEventListener) {
  DRAWER_QUERY.addEventListener('change', () => {
    if (!isDrawerMode()) closeFiltersDrawer({ refocus: false });
    applyFiltersLayout();
  });
}

// Active filters as removable chips above the results; "Filters (n)" counts them.
function activeFilterChips() {
  const chips = [];
  for (const [field, label] of FIELD_SIDEBAR) {
    const value = el(field).value.trim();
    if (value) chips.push({ text: `${label}: ${value}`, remove: () => { el(field).value = ''; } });
    for (const excluded of state.exclude[field]) {
      chips.push({
        text: `not ${label}: ${excluded}`,
        remove: () => { state.exclude[field] = state.exclude[field].filter((v) => v !== excluded); },
      });
    }
  }
  const q = el('q').value.trim();
  if (q) chips.push({ text: `${currentQmode() ? 'Raw query' : 'Search'}: ${q}`, remove: () => { el('q').value = ''; } });
  return chips;
}

function renderFilterChips() {
  const chips = activeFilterChips();
  el('filtersCount').textContent = chips.length ? ` (${chips.length})` : '';
  el('filterBar').classList.toggle('is-empty', !chips.length);
  const box = el('filterChips');
  box.replaceChildren(...chips.map((chip, index) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'filter-chip';
    button.setAttribute('role', 'listitem');
    button.dataset.index = String(index);
    button.setAttribute('aria-label', `Remove filter ${chip.text}`);
    button.innerHTML = `<span>${escapeHtml(chip.text)}</span><span class="filter-chip-x" aria-hidden="true">✕</span>`;
    button.addEventListener('click', () => {
      chip.remove();
      reloadLogs();
      // Keep keyboard focus in the chip bar: the chip now at this place, else
      // the toggle, else (the bar hides when empty) the first filter.
      const next = el('filterChips').children[Math.min(index, el('filterChips').children.length - 1)];
      (next || (el('filtersToggle').offsetParent ? el('filtersToggle') : el('scope'))).focus();
    });
    return button;
  }));
}

// "Skip to results": the first log row (on the Logs tab), past the top bar,
// tabs and filters.
el('skipToResults').addEventListener('click', (event) => {
  event.preventDefault();
  if (state.activeTab !== 'logs') switchTab('logs');
  if (state.context.recordId !== null) closeContext();
  const first = el('rows').querySelector('.message-button');
  const target = first || el('logListHost');
  target.scrollIntoView({ block: 'nearest' });
  target.focus();
});

// ─── Date helpers ────────────────────────────────────────────────────────────

function localDateParts(date = new Date()) {
  const pad = (value) => String(value).padStart(2, '0');
  return {
    year: date.getFullYear(),
    month: pad(date.getMonth() + 1),
    day: pad(date.getDate()),
    hour: pad(date.getHours()),
    minute: pad(date.getMinutes()),
  };
}

function setDefaultDateRange() {
  const now = new Date();
  const start = new Date(now);
  start.setHours(0, 0, 0, 0);
  const startParts = localDateParts(start);
  const endParts = localDateParts(now);
  el('start').value = `${startParts.year}-${startParts.month}-${startParts.day}T00:00`;
  el('end').value = `${endParts.year}-${endParts.month}-${endParts.day}T${endParts.hour}:${endParts.minute}`;
  state.endIsLive = true;
  state.rangeExact = null;
}

// An explicit [startIso, beforeIso) range, kept exactly (the inputs show it
// to the minute). Either bound may be empty; no end keeps the range open.
function setExactRange(startIso, beforeIso) {
  state.rangeExact = { start: startIso || '', before: beforeIso || '' };
  el('start').value = startIso ? toDatetimeLocal(new Date(startIso)) : '';
  el('end').value = toDatetimeLocal(beforeIso ? new Date(beforeIso) : new Date());
  state.endIsLive = !beforeIso;
  el('rangePreset').value = 'custom';
}

// The time bounds sent to the API: entries with start <= timestamp < before.
function currentRange() {
  if (state.rangeExact) return { start: state.rangeExact.start, before: state.rangeExact.before };
  return {
    start: localValueToIso(el('start').value),
    before: state.endIsLive ? '' : localValueToIso(el('end').value),
  };
}

// The applied range in words: "Today · 2 Nov 2026", "Last 7 days", or the
// exact bounds.
function rangeLabel() {
  const preset = el('rangePreset').value;
  const { start, before } = currentRange();
  const fmt = (iso) => formatDateTime(iso, { seconds: false });
  let label;
  if (preset === 'today') {
    label = `Today · ${formatDateTime(new Date(), { time: false })}`;
  } else if (RANGE_PRESETS[preset]) {
    label = RANGE_PRESETS[preset].label;
  } else if (!start && !before) {
    label = 'All time';
  } else {
    label = start ? `${fmt(start)} – ${before ? fmt(before) : 'now'}` : `Until ${fmt(before)}`;
  }
  return label;
}

// The top-bar chip names the applied range and, once for the whole page, the
// browser time zone that every displayed time is in (the zone part is hidden
// on narrow screens; it stays in the tooltip).
function updateRangeChip() {
  const zone = timeZoneLabel();
  const chip = el('defaultWindowChip');
  chip.innerHTML = `<span class="range-label">${escapeHtml(rangeLabel())}</span><span class="range-zone"> · ${escapeHtml(zone)}</span>`;
  chip.title = `Applied range: ${rangeLabel()} · all times on this page are in ${zone}`;
  el('filtersZone').textContent = `Times are in ${zone}.`;
}

function timeZoneLabel() {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Local time';
  const offset = -new Date().getTimezoneOffset();
  const abs = Math.abs(offset);
  const pad = (value) => String(value).padStart(2, '0');
  return `${zone} (UTC${offset < 0 ? '−' : '+'}${pad(Math.floor(abs / 60))}:${pad(abs % 60)})`;
}

// For an open-ended range the End field shows the current time; refresh it
// so the form matches what is being queried.
function refreshLiveEnd() {
  if (state.endIsLive && el('end').value) el('end').value = toDatetimeLocal(new Date());
}

function localValueToIso(value) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : '';
}

// One date/time format for the whole page, in the browser's time zone
// (named once, in the range chip): "2 Nov 2026, 15:22:45". `seconds: false`
// drops the seconds, `time: false` gives the date alone, `date: false` the
// time alone.
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function formatDateTime(value, { seconds = true, time = true, date = true } = {}) {
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) return '—';
  const pad = (n) => String(n).padStart(2, '0');
  const day = `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  const clock = `${pad(d.getHours())}:${pad(d.getMinutes())}${seconds ? `:${pad(d.getSeconds())}` : ''}`;
  if (!time) return day;
  if (!date) return clock;
  return `${day}, ${clock}`;
}

// A span such as a histogram bar: "2 Nov 2026, 15:00–16:00" (both ends
// dated when it crosses midnight).
function formatSpan(from, to) {
  const a = new Date(from);
  const b = new Date(to);
  const sameDay = formatDateTime(a, { time: false }) === formatDateTime(new Date(b.getTime() - 1), { time: false });
  return sameDay
    ? `${formatDateTime(a, { seconds: false })}–${formatDateTime(b, { seconds: false, date: false })}`
    : `${formatDateTime(a, { seconds: false })} – ${formatDateTime(b, { seconds: false })}`;
}

function fmtFreshness(value) {
  if (!value) return 'Waiting for ingestion';
  const seconds = Math.max(0, Math.round((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

// Top bar: "Updated 12s ago" with a dot: live (green), stale (amber: older
// than the ingest stale threshold) or paused (grey: Live tail off).
function renderFreshness() {
  const value = state.lastUpdatedAt || state.lastStatus?.last_successful_ingest_at || null;
  const live = el('live').checked;
  const staleSecs = Number(state.lastStatus?.ingest?.stale_after_secs) || 300;
  const age = value ? (Date.now() - Date.parse(value)) / 1000 : Infinity;
  const tone = !live ? 'paused' : age > staleSecs ? 'stale' : 'live';
  const text = value ? `Updated ${fmtFreshness(value)}` : 'Waiting for data';
  el('freshness').textContent = text;
  const box = el('liveStatus');
  box.dataset.tone = tone;
  box.title = `${text}${value ? ` (${formatDateTime(value)})` : ''} · Live tail ${live ? 'on' : 'off'}${tone === 'stale' ? ' · data is stale' : ''}`;
}

// Top bar ingest health: a dot and a few words; the full text is in the
// tooltip and accessible name, and the Pipeline tab has the details.
function setHealth(tone, short, full) {
  const pill = el('healthStatus');
  if (pill.dataset.announced && pill.dataset.announced !== `${tone}|${short}`) announce(`Ingest health: ${short}`);
  pill.dataset.announced = `${tone}|${short}`;
  el('health').textContent = short;
  pill.dataset.tone = tone;
  pill.title = `${full} · open the Pipeline tab for details`;
  pill.setAttribute('aria-label', `Ingest health: ${full}. Open the Pipeline tab.`);
}

// Exclusions as API parameters, comma-separated (Kubernetes names, scopes
// and severities never contain commas).
function excludeParams() {
  const out = {};
  for (const [field, param] of FILTER_EXCLUDES) {
    if (state.exclude[field].length) out[param] = state.exclude[field].join(',');
  }
  return out;
}

// "raw" (FTS syntax) only while there is a search; phrase is the default
// and is left out of the API and the URL.
function currentQmode() {
  return el('qmodeRaw').checked && el('q').value.trim() ? 'raw' : '';
}

function queryFromFilters(extra = {}) {
  const range = currentRange();
  const current = {
    scope: el('scope').value,
    namespace: el('namespace').value,
    pod: el('pod').value,
    container: el('container').value,
    severity_bucket: el('severity_bucket').value,
    q: el('q').value.trim(),
    qmode: currentQmode(),
    start: range.start,
    // Exclusive end: the API's "before" (entries strictly earlier).
    before: range.before,
    ...excludeParams(),
    ...extra,
  };
  return Object.fromEntries(Object.entries(current).filter(([, v]) => v));
}

async function fetchJson(url, options = {}) {
  let res;
  try {
    res = await fetch(url, options);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Network error: ${msg}`);
  }

  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const data = await res.json();
      if (data && typeof data.error === 'string' && data.error) {
        msg = data.error;
      } else if (data && typeof data.message === 'string' && data.message) {
        msg = data.message;
      }
    } catch (_) {}
    throw new Error(msg);
  }

  return res.json();
}

function optionList(items) {
  return ['<option value="">All</option>'].concat(items.map((item) => {
    const value = escapeHtml(item.value ?? '');
    const count = Number(item.count ?? 0);
    const safeCount = Number.isFinite(count) ? count : 0;
    return `<option value="${value}">${value} (${safeCount})</option>`;
  })).join('');
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

// Error toast for actions that have no panel of their own to show it in.
// A toast with the same key is updated in place instead of stacking (e.g.
// live tail failing on every poll); dismissToast(key) clears it on recovery.
const TOAST_MS = 10000;
function showToast(message, { key = message } = {}) {
  const region = el('toastRegion');
  let toast = Array.from(region.children).find((node) => node.dataset.key === key);
  if (!toast) {
    toast = document.createElement('div');
    toast.className = 'toast';
    toast.setAttribute('role', 'alert');
    toast.dataset.key = key;
    const text = document.createElement('span');
    text.className = 'toast-text';
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'ghost toast-close';
    close.textContent = '✕';
    close.setAttribute('aria-label', 'Dismiss');
    close.addEventListener('click', () => toast.remove());
    toast.append(text, close);
    region.appendChild(toast);
  }
  toast.querySelector('.toast-text').textContent = message;
  window.clearTimeout(Number(toast.dataset.timer));
  toast.dataset.timer = String(window.setTimeout(() => toast.remove(), TOAST_MS));
}

function dismissToast(key) {
  const toast = Array.from(el('toastRegion').children).find((node) => node.dataset.key === key);
  if (toast) toast.remove();
}

// ─── Panel states ────────────────────────────────────────────────────────────
// One pattern for every panel: Loading (a skeleton of the content),
// Empty (icon + one line + an optional action) and Error (message + Retry).
// An action is { label, onClick } or { label, id } for a delegated handler.
const PANEL_STATE_ICONS = {
  empty: '<svg class="panel-state-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5M8.5 11h5"/></svg>',
  error: '<svg class="panel-state-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17v.5"/></svg>',
};

function panelStateNode(kind, { message = '', action = null, layout = 'rows', lines = 6 } = {}) {
  const node = document.createElement('div');
  if (kind === 'loading') {
    node.className = `skeleton skeleton-${layout}`;
    node.setAttribute('role', 'status');
    node.setAttribute('aria-label', 'Loading');
    node.innerHTML = Array.from({ length: lines }, () => '<span class="skeleton-block"></span>').join('');
    return node;
  }
  node.className = `panel-state panel-state-${kind}`;
  if (kind === 'error') node.setAttribute('role', 'alert');
  node.innerHTML = `${PANEL_STATE_ICONS[kind] || ''}<p class="panel-state-text"></p>`;
  node.querySelector('.panel-state-text').textContent = message;
  if (action) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'ghost panel-state-action';
    button.textContent = action.label;
    if (action.id) button.id = action.id;
    if (action.onClick) button.addEventListener('click', () => action.onClick());
    node.appendChild(button);
  }
  return node;
}

function setPanelState(container, kind, options = {}) {
  container.replaceChildren(panelStateNode(kind, options));
  container.hidden = false;
}

// Screen-reader announcements for changes that happen without user action
// (polite; the callers only announce real changes, never every poll).
function announce(message) {
  const region = el('liveAnnouncer');
  region.textContent = '';
  window.setTimeout(() => { region.textContent = message; }, 50);
}

function dashboardStateEls() {
  return {
    loading: el('dashboardLoading'),
    error: el('dashboardError'),
    empty: el('dashboardEmpty'),
    content: el('dashboardContent'),
  };
}

// tone: 'severity' colours each bar by its severity, 'error' uses the error
// colour, anything else is neutral (totals).
function dashboardChartRow(item, kind, maxCount, tone = 'neutral') {
  const value = item.value ?? '';
  const count = Number(item.count ?? 0);
  const width = maxCount > 0 && count > 0 ? Math.max(4, Math.round((count / maxCount) * 100)) : 0; // no bar for 0
  const clickable = value !== '' || kind === 'severity' || kind === 'security';
  const action = kind === 'severity' ? 'severity' : kind === 'namespace' ? 'namespace' : kind === 'search' ? 'search' : kind;
  const actionValue = kind === 'security' ? 'security' : value;
  const cls = clickable ? 'dashboard-bar-row dashboard-action' : 'dashboard-bar-row';
  return `
    <button type="button" class="${cls}" data-dashboard-action="${escapeHtml(action)}" data-dashboard-value="${escapeHtml(actionValue)}" ${clickable ? '' : 'disabled'}>
      <span class="dashboard-bar-label">${escapeHtml(dashboardLabel(value))}</span>
      <span class="dashboard-bar-track"><span class="dashboard-bar-fill bar-${escapeHtml(tone === 'severity' ? value || 'neutral' : tone)}" style="width:${width}%"></span></span>
      <span class="dashboard-bar-count">${formatCount(count)}</span>
    </button>
  `;
}

function renderDashboardList(container, items, kind, tone = 'neutral') {
  if (!container) return;
  if (!items.length) {
    container.innerHTML = '<div class="empty-state dashboard-empty-inline">No data for the selected filters.</div>';
    return;
  }
  const maxCount = Math.max(...items.map((item) => Number(item.count ?? 0)), 1);
  container.innerHTML = items.map((item) => dashboardChartRow(item, kind, maxCount, tone)).join('');
}

function renderDashboardSummary(summary) {
  const cards = [
    { label: 'Total Logs', value: summary.total_logs, action: 'logs' },
    { label: 'Errors', value: summary.error_count, action: 'severity', actionValue: 'error', tone: 'error' },
    { label: 'Warnings', value: summary.warning_count, action: 'severity', actionValue: 'warning' },
    { label: 'Info', value: summary.info_count, action: 'severity', actionValue: 'info' },
    { label: 'Security', value: summary.security_count, action: 'security', actionValue: 'security', tone: 'security' },
    { label: 'Namespaces', value: summary.unique_namespaces },
    { label: 'Pods', value: summary.unique_pods },
  ];
  const container = el('dashboardSummaryCards');
  if (!container) return;
  container.innerHTML = cards.map((card) => {
    const clickable = Boolean(card.action);
    const tag = clickable ? 'button' : 'div';
    const attrs = clickable
      ? `type="button" class="dashboard-summary-card dashboard-action" data-dashboard-action="${escapeHtml(card.action)}" data-dashboard-value="${escapeHtml(card.actionValue || '')}"`
      : 'class="dashboard-summary-card"';
    // Zeros are dimmed; non-zero errors and security counts take their colour.
    const value = Number(card.value || 0);
    const tone = value === 0 ? ' is-zero' : card.tone ? ` tone-${card.tone}` : '';
    return `<${tag} ${attrs.replace('class="dashboard-summary-card', `class="dashboard-summary-card${tone}`)}><span class="dashboard-summary-label">${escapeHtml(card.label)}</span><span class="dashboard-summary-value">${formatCount(card.value)}</span></${tag}>`;
  }).join('');
}

const dashboardCharts = { volume: null, errors: null };

// A bar of a Dashboard volume chart opens Logs for exactly that time slice
// (and errors only, from the error chart).
function openDashboardBucket(chart, index, severity) {
  const bucket = chart.buckets[index];
  if (!bucket) return;
  const end = new Date(Math.min(Date.parse(bucket.t) + chart.bucketMs, Date.now())).toISOString();
  drillDownFromDashboard('range', bucket.t, severity, end).catch((err) => {
    showToast(`Could not open these logs: ${err.message}`, { key: 'drilldown' });
  });
}

function renderDashboardContent(data) {
  const summary = data.summary || {};
  renderDashboardSummary(summary);
  renderDashboardList(el('dashboardSeverityChart'), data.severity || [], 'severity', 'severity');
  renderDashboardList(el('dashboardNamespaceChart'), data.namespaces || [], 'namespace');
  renderDashboardList(el('dashboardTopErrors'), data.top_errors || [], 'search', 'error');
  renderDashboardList(el('dashboardErrorNamespaces'), data.error_namespaces || [], 'namespace', 'error');
  renderDashboardList(el('dashboardErrorPods'), data.error_pods || [], 'pod', 'error');

  dashboardCharts.volume ||= createHistogramChart(el('dashboardVolumeChart'), {
    onSelect: (index) => openDashboardBucket(dashboardCharts.volume, index, ''),
  });
  dashboardCharts.errors ||= createHistogramChart(el('dashboardErrorChart'), {
    severities: ['error'],
    onSelect: (index) => openDashboardBucket(dashboardCharts.errors, index, 'error'),
  });
  const histogram = state.dashboard.histogram;
  const volume = dashboardCharts.volume.render(histogram);
  const errors = dashboardCharts.errors.render(histogram);
  const buckets = dashboardCharts.volume.buckets.length;
  const size = buckets ? ` · ${formatBucketSize(dashboardCharts.volume.bucketMs)} bars` : '';
  el('dashboardVolumeSummary').textContent = buckets ? `${formatCount(volume)} entries${size}` : 'No entries';
  el('dashboardErrorSummary').textContent = buckets ? `${formatCount(errors)} errors${size}` : 'No entries';
}

function renderDashboard() {
  const { loading, error, empty, content } = dashboardStateEls();
  const hasData = Boolean(state.dashboard.data);
  const totalLogs = Number(state.dashboard.data?.summary?.total_logs ?? 0);
  loading.hidden = !state.dashboard.loading;
  if (state.dashboard.loading && !loading.firstChild) {
    loading.replaceChildren(panelStateNode('loading', { layout: 'dashboard', lines: 9 }));
  }
  if (state.dashboard.error) {
    setPanelState(error, 'error', { message: state.dashboard.error, action: { label: 'Retry', onClick: () => loadDashboard().catch(() => {}) } });
  } else {
    error.hidden = true;
  }
  const isEmpty = hasData && !state.dashboard.loading && !state.dashboard.error && totalLogs === 0;
  if (isEmpty) {
    setPanelState(empty, 'empty', {
      message: 'No log lines match these filters in this range.',
      action: activeFilterChips().length ? { label: 'Clear filters', onClick: () => el('clearFilters').click() } : null,
    });
  } else {
    empty.hidden = true;
  }
  if (content) content.hidden = !hasData || state.dashboard.loading || totalLogs === 0;
  if (hasData) renderDashboardContent(state.dashboard.data);
  const ctx = el('dashboardContext');
  if (ctx) ctx.textContent = dashboardContextText();
}

async function drillDownFromDashboard(action, value, severity = '', endValue = '') {
  if (action === 'logs') {
    closeContext({ history: null });
    switchTab('logs');
    return;
  }
  if (action === 'range') {
    const start = new Date(value);
    const end = new Date(endValue);
    if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime())) return;
    forgetHistogramZoom();
    setExactRange(start.toISOString(), end.toISOString());
    if (severity) setSelectValue(el('severity_bucket'), severity);
  } else if (action === 'severity') {
    el('severity_bucket').value = value;
  } else if (action === 'namespace') {
    el('namespace').value = value;
  } else if (action === 'pod') {
    el('pod').value = value;
  } else if (action === 'security') {
    el('scope').value = 'security';
  } else if (action === 'search') {
    el('q').value = value;
    el('qmodeRaw').checked = false;
  }
  resetOlderLogsState();
  closeContext({ history: null });
  // One history entry for the whole drilldown (tab + filters + range).
  switchTab('logs', { history: null });
  updateUrl('push');
  await loadLogs();
}

async function loadDashboard() {
  const requestKey = JSON.stringify(queryFromFilters());
  if (state.dashboard.loading && state.dashboard.requestKey === requestKey) return;
  state.dashboard.requestKey = requestKey;
  const requestId = ++state.dashboard.requestId;
  state.dashboard.loading = true;
  state.dashboard.error = '';
  renderDashboard();
  try {
    const params = new URLSearchParams(queryFromFilters());
    // The volume charts use the same buckets as the Logs histogram.
    const [data, histogram] = await Promise.all([
      fetchJson(`/api/dashboard?${params.toString()}`),
      fetchJson(`/api/histogram?${histogramQuery()}`),
    ]);
    if (requestId !== state.dashboard.requestId) return;
    state.dashboard.histogram = histogram;
    state.dashboard.data = data;
    state.dashboard.loaded = true;
  } catch (err) {
    if (requestId !== state.dashboard.requestId) return;
    state.dashboard.error = `Failed to load dashboard: ${err.message}`;
  } finally {
    if (requestId === state.dashboard.requestId) {
      state.dashboard.loading = false;
      renderDashboard();
    }
  }
}

function renderFacets(facets) {
  state.facets = facets;
  el('scope').innerHTML = optionList(facets.scope || []);
  el('namespace').innerHTML = optionList(facets.namespace || []);
  el('severity_bucket').innerHTML = optionList(facets.severity_bucket || []);
  // pod / container use searchable comboboxes; their option lists refresh
  // the next time a combobox opens.
}

const RANGE_PRESETS = {
  today: { label: 'Today', apply: setDefaultDateRange },
  '1h': { label: 'Last hour', apply: () => applyRelativeWindow(60 * 60 * 1000) },
  '6h': { label: 'Last 6 hours', apply: () => applyRelativeWindow(6 * 60 * 60 * 1000) },
  '24h': { label: 'Last 24 hours', apply: () => applyRelativeWindow(24 * 60 * 60 * 1000) },
  '7d': { label: 'Last 7 days', apply: () => applyRelativeWindow(7 * 24 * 60 * 60 * 1000) },
  all: { label: 'All time', apply: () => { el('start').value = ''; el('end').value = ''; state.endIsLive = true; state.rangeExact = null; } },
};

function applyRelativeWindow(spanMs) {
  const now = new Date();
  const start = new Date(now.getTime() - spanMs);
  el('start').value = toDatetimeLocal(start);
  el('end').value = toDatetimeLocal(now);
  state.endIsLive = true;
  state.rangeExact = null;
}

function toDatetimeLocal(date) {
  const pad = (value) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

// Pod / container picker: an ARIA 1.2 editable combobox with a listbox popup.
// Focus stays in the input; arrow keys move the active option
// (aria-activedescendant), Enter picks it, or the typed text when none is
// active, and applies; Esc closes the list. Options are not Tab stops.
function buildCombobox(inputId, facetKey) {
  const input = el(inputId);
  const wrapper = document.createElement('div');
  wrapper.className = 'combobox';
  input.parentNode.insertBefore(wrapper, input);
  wrapper.appendChild(input);
  const list = document.createElement('div');
  list.className = 'combobox-list';
  list.id = `${inputId}-list`;
  list.setAttribute('role', 'listbox');
  list.setAttribute('aria-label', `${facetKey} values`);
  wrapper.appendChild(list);
  input.setAttribute('role', 'combobox');
  input.setAttribute('aria-autocomplete', 'list');
  input.setAttribute('aria-controls', list.id);
  input.setAttribute('aria-expanded', 'false');

  let options = [];
  let active = -1;

  const setActive = (index) => {
    if (options[active]) options[active].classList.remove('active');
    active = index;
    const option = options[active];
    if (option) {
      option.classList.add('active');
      input.setAttribute('aria-activedescendant', option.id);
      option.scrollIntoView({ block: 'nearest' });
    } else {
      input.removeAttribute('aria-activedescendant');
    }
  };

  const isOpen = () => list.classList.contains('open');

  const close = () => {
    setActive(-1);
    list.classList.remove('open');
    input.setAttribute('aria-expanded', 'false');
  };

  const renderList = () => {
    const needle = input.value.trim().toLowerCase();
    const values = (state.facets[facetKey] || [])
      .filter((item) => !needle || String(item.value).toLowerCase().includes(needle))
      .slice(0, 200);
    const parts = [{ value: '', label: 'All', count: null }]
      .concat(values.map((item) => ({ value: String(item.value ?? ''), label: String(item.value ?? ''), count: Number(item.count ?? 0) })))
      .map((item, index) => {
        const selected = item.value === input.value;
        const count = item.count === null ? '' : ` <span class="combobox-count">${Number.isFinite(item.count) ? item.count : 0}</span>`;
        return `<div role="option" id="${inputId}-opt-${index}" tabindex="-1" class="combobox-option${selected ? ' selected' : ''}" aria-selected="${selected}" data-value="${escapeHtml(item.value)}">${escapeHtml(item.label)}${count}</div>`;
      });
    if (!values.length) parts.push('<div class="combobox-empty" role="presentation">No matches</div>');
    list.innerHTML = parts.join('');
    options = Array.from(list.querySelectorAll('[role="option"]'));
    active = -1;
    input.removeAttribute('aria-activedescendant');
  };

  const open = () => {
    renderList();
    list.classList.add('open');
    input.setAttribute('aria-expanded', 'true');
  };

  const choose = (value) => {
    input.value = value;
    close();
    reloadLogs();
  };

  input.addEventListener('focus', open);
  input.addEventListener('input', open);
  input.addEventListener('blur', () => window.setTimeout(close, 150));
  list.addEventListener('mousedown', (event) => {
    const option = event.target.closest('[role="option"]');
    if (!option) return;
    event.preventDefault(); // keep focus in the input
    choose(option.dataset.value || '');
  });
  input.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (!isOpen()) open();
      if (!options.length) return;
      const step = event.key === 'ArrowDown' ? 1 : -1;
      const start = active === -1 ? (step === 1 ? -1 : options.length) : active;
      setActive((start + step + options.length) % options.length);
    } else if (event.key === 'Enter') {
      event.preventDefault(); // the filters form would apply a second time
      choose(isOpen() && options[active] ? options[active].dataset.value || '' : input.value.trim());
    } else if (event.key === 'Escape' && isOpen()) {
      event.preventDefault();
      close();
    }
  });
}

// ─── Logs row rendering ──────────────────────────────────────────────────────

// Normalize a Falco message to its rule-level text: the embedded per-event
// timestamp ("15:50:11.473402755: ") and the trailing field dump (" | k=v …")
// are stripped so repeated hits of the same rule collapse together.
function ruleKeyOf(item) {
  let message = String(item.message || '');
  message = message.replace(/\b\d{2}:\d{2}:\d{2}\.\d+:\s*/g, '');
  const detailIndex = message.indexOf(' | ');
  if (detailIndex > 0 && message.slice(detailIndex).includes('=')) {
    message = message.slice(0, detailIndex);
  }
  return message;
}

function groupKeyOf(item) {
  const message = ruleKeyOf(item);
  return [item.severity_bucket, item.namespace, item.pod, item.container, message].join('|');
}

// Rows of the list: with "Collapse duplicates" on, identical lines (same
// source and normalised message) less than 5 minutes apart share one row;
// off, every line is its own row.
function buildGroups(items) {
  if (!state.collapseDuplicates) return items.map((item) => ({ items: [item] }));
  const groups = [];
  const byKey = new Map();
  for (const item of items) {
    const key = groupKeyOf(item);
    const ts = Date.parse(item.timestamp) || 0;
    let group = byKey.get(key);
    if (group && Math.abs(ts - group.lastTs) > GROUP_WINDOW_MS) group = null;
    if (!group) {
      group = { items: [], lastTs: ts };
      byKey.set(key, group);
      groups.push(group);
    }
    group.items.push(item);
    group.lastTs = ts;
  }
  return groups;
}

function rowMarkup(item) {
  const tpl = el('rowTemplate');
  const node = tpl.content.firstElementChild.cloneNode(true);
  node.querySelector('.time').textContent = formatDateTime(item.timestamp);
  const sev = node.querySelector('.severity');
  sev.classList.add(item.severity_bucket);
  node.classList.add(`row-sev-${item.severity_bucket}`);
  const badge = node.querySelector('.badge');
  badge.textContent = item.severity_bucket;
  badge.dataset.scope = item.scope;
  const scope = node.querySelector('.scope');
  scope.textContent = item.scope;
  scope.title = item.scope;
  const source = node.querySelector('.source');
  source.textContent = `${item.namespace} · ${item.pod}/${item.container}`;
  source.title = source.textContent;
  const messageButton = node.querySelector('.message-button');
  messageButton.textContent = item.message;
  messageButton.title = 'Show the full message and details';
  return node;
}

function addDetailBlock(wrap, label, text) {
  const block = document.createElement('div');
  block.className = 'detail-block';
  const labelNode = document.createElement('div');
  labelNode.className = 'detail-label';
  labelNode.textContent = label;
  const pre = document.createElement('pre');
  pre.className = 'detail-pre';
  pre.textContent = text;
  block.appendChild(labelNode);
  block.appendChild(pre);
  wrap.appendChild(block);
}

// ─── Explanation source, age, feedback ──────────────────────────────────────

function formatAge(seconds) {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

function ageFrom(meta) {
  if (Number.isFinite(Number(meta.age_secs)) && meta.source === 'cache') return Number(meta.age_secs);
  const t = Date.parse(meta.generated_at || '');
  return Number.isFinite(t) ? Math.max(0, (Date.now() - t) / 1000) : null;
}

function sourceLabel(meta) {
  if (meta.source === 'signature') return 'Signature';
  if (meta.source === 'cache') return meta.tier === 'deep' ? 'Cache · deep' : 'Cache';
  if (meta.source === 'ai') return meta.tier === 'deep' ? 'AI deep' : 'AI fast';
  return '';
}

// Badge (signature | cache | AI fast | AI deep) with its age, plus the
// follow-up actions: Ask AI anyway / Regenerate / Deep analysis / 👍 👎.
// rerun(options) repeats the request with {tier, regenerate, skip_signature}.
function explainMetaNode(meta, rerun) {
  const bar = document.createElement('div');
  bar.className = 'explain-meta';
  const label = sourceLabel(meta || {});
  if (!label) return bar;
  const badge = document.createElement('span');
  badge.className = `source-badge source-${meta.source}${meta.tier === 'deep' ? ' source-deep' : ''}`;
  const age = ageFrom(meta);
  badge.textContent = age === null ? label : `${label} · ${formatAge(age)}`;
  if (meta.signature && meta.signature.title) badge.title = `Known pattern: ${meta.signature.title} (no AI call)`;
  else if (meta.source === 'cache') badge.title = 'Answer reused for the same log pattern (no AI call)';
  bar.appendChild(badge);
  const button = (text, title, onClick) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ghost explain-meta-btn';
    b.textContent = text;
    b.title = title;
    b.addEventListener('click', (ev) => { ev.stopPropagation(); onClick(b); });
    bar.appendChild(b);
    return b;
  };
  if (meta.source === 'signature') {
    button('✦ Ask AI anyway', 'Send it to the AI provider instead of the known-pattern answer',
      () => rerun({ skip_signature: true }));
  } else {
    button('✦ Regenerate', 'Ask the AI again, bypassing the cache', () => rerun({ regenerate: true, skip_signature: true, tier: meta.tier || 'fast' }));
  }
  if (meta.tier !== 'deep') {
    button('✦ Deep analysis', 'Ask the deep model (separate cache and daily budget)',
      () => rerun({ tier: 'deep', skip_signature: true }));
  }
  if (meta.cache_key && meta.source !== 'signature') {
    const note = document.createElement('span');
    note.className = 'subtle explain-feedback-note';
    // One vote per answer and browser session; voting again changes it.
    const vote = async (value, btns) => {
      btns.forEach((b, i) => b.setAttribute('aria-pressed', String((i === 0) === (value === 'up'))));
      try {
        await fetchJson('/api/ai/feedback', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Logscope-Client': feedbackClientId() },
          body: JSON.stringify({ key: meta.cache_key, vote: value }),
        });
        note.textContent = value === 'down' ? 'Thanks — answers with 2 or more net 👎 are replaced.' : 'Thanks.';
      } catch (err) {
        note.textContent = `Feedback not saved: ${err.message}`;
      }
    };
    const up = button('👍', 'Helpful', () => vote('up', [up, down]));
    const down = button('👎', 'Not helpful: drop this cached answer', () => vote('down', [up, down]));
    up.setAttribute('aria-label', 'Helpful');
    down.setAttribute('aria-label', 'Not helpful');
    bar.appendChild(note);
  }
  return bar;
}

// Random id for this browser session (sessionStorage): the server keeps one
// 👍/👎 per cached answer and client id.
function feedbackClientId() {
  const key = 'logscope.feedback.clientId';
  try {
    let id = window.sessionStorage.getItem(key);
    if (!id) {
      const bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      id = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      window.sessionStorage.setItem(key, id);
    }
    return id;
  } catch (_) {
    if (!state.feedbackClientId) {
      const bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      state.feedbackClientId = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    }
    return state.feedbackClientId;
  }
}

function explainOptionsQuery(options = {}) {
  const out = {};
  if (options.tier === 'deep') out.tier = 'deep';
  if (options.regenerate) out.regenerate = '1';
  if (options.skip_signature) out.skip_signature = '1';
  return out;
}

// ─── Per-line "Explain this log" ─────────────────────────────────────────────

function lineExplainMarkup(rowId, item) {
  const box = document.createElement('div');
  box.className = 'line-explain-row';

  const lineState = state.lineExplainState.get(rowId) || { status: 'idle' };

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'ghost line-explain-btn ai-action';
  btn.textContent = lineState.status === 'loading' ? '✦ Explaining…' : '✦ Explain this line';
  btn.title = 'AI action: sends this line to the configured AI provider';
  // aria-disabled, not disabled: the re-render while loading can keep focus here.
  btn.setAttribute('aria-disabled', String(lineState.status === 'loading'));
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    if (lineState.status === 'loading') return;
    explainLine(rowId, item);
  });
  box.appendChild(btn);

  if (lineState.status === 'done') {
    const result = document.createElement('div');
    result.className = 'line-explain-result';
    result.appendChild(explainMetaNode(lineState.rawResult || {}, (options) => explainLine(rowId, item, options)));
    const summary = document.createElement('div');
    summary.className = 'line-explain-summary';
    summary.textContent = lineState.summary;
    result.appendChild(summary);
    if (lineState.action) {
      const action = document.createElement('div');
      action.className = 'line-explain-action';
      action.textContent = `→ ${lineState.action}`;
      result.appendChild(action);
    }
    if (lineState.steps && lineState.steps.length) {
      const tBtn = document.createElement('button');
      tBtn.type = 'button';
      tBtn.className = 'ghost line-explain-btn';
      tBtn.style.marginTop = 'var(--sp-2)';
      tBtn.textContent = 'Investigate';
      tBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        setPlanFromExplainResult(lineState.rawResult, 'line', null, item);
        switchTab('actionable');
      });
      result.appendChild(tBtn);
    }
    box.appendChild(result);
  } else if (lineState.status === 'error') {
    const errNode = document.createElement('div');
    errNode.className = 'line-explain-result line-explain-error-text';
    errNode.textContent = lineState.error;
    box.appendChild(errNode);
  }

  return box;
}

async function explainLine(rowId, item, options = {}) {
  if (!aiFeatureOn('explain_line')) return;
  state.lineExplainState.set(rowId, { status: 'loading' });
  rerenderRow(rowId);
  try {
    const result = await fetchJson('/api/explain-line', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: item.id, ...explainOptionsQuery(options) }),
    });
    if (result.error) {
      state.lineExplainState.set(rowId, { status: 'error', error: result.error });
    } else {
      state.lineExplainState.set(rowId, {
        status: 'done',
        summary: result.summary || 'No explanation returned.',
        action: result.suggested_action || '',
        steps: result.steps || [],
        rawResult: result,
      });
    }
  } catch (err) {
    state.lineExplainState.set(rowId, { status: 'error', error: err.message });
  }
  rerenderRow(rowId);
  if (state.context.recordId !== null) renderContext();
}

// Expandable detail: full (untruncated) message, raw_line, source_key,
// line_number, output_fields when present, and a per-line Explain action.
function detailMarkup(item, rowId, { inContext = false } = {}) {
  const wrap = document.createElement('div');
  wrap.className = 'row-detail';
  const tools = document.createElement('div');
  tools.className = 'row-detail-tools';
  if (!inContext || Number(item.id) !== state.context.recordId) {
    const contextBtn = document.createElement('button');
    contextBtn.type = 'button';
    contextBtn.className = 'ghost row-detail-btn';
    contextBtn.textContent = 'Show context';
    contextBtn.title = 'Entries just before and after this one from the same pod and container';
    contextBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openContext(Number(item.id));
    });
    tools.appendChild(contextBtn);
  }
  const investigateBtn = document.createElement('button');
  investigateBtn.type = 'button';
  investigateBtn.className = 'ghost row-detail-btn';
  investigateBtn.textContent = 'Investigate';
  investigateBtn.title = 'Open this pod in the Investigate tab (logs, describe, events)';
  investigateBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    openLineInActionable(item);
  });
  tools.appendChild(investigateBtn);
  wrap.appendChild(tools);
  addDetailBlock(wrap, 'Full message', item.message);
  if (item.raw_line) addDetailBlock(wrap, 'raw_line', item.raw_line);
  addDetailBlock(wrap, 'source_key', item.source_key);
  addDetailBlock(wrap, 'line_number', String(item.line_number));
  if (item.output_fields && Object.keys(item.output_fields).length) {
    addDetailBlock(wrap, 'output_fields', JSON.stringify(item.output_fields, null, 2));
  }
  if (aiFeatureOn('explain_line')) wrap.appendChild(lineExplainMarkup(rowId, item));
  return wrap;
}

// The lines a merged row stands for; each time opens that line's context.
function timestampsMarkup(group) {
  const wrap = document.createElement('div');
  wrap.className = 'group-timestamps';
  const label = document.createElement('div');
  label.className = 'detail-label';
  label.textContent = `${group.items.length} occurrences · open one to see its context`;
  wrap.appendChild(label);
  const list = document.createElement('div');
  list.className = 'timestamp-list';
  for (const item of group.items) {
    const line = document.createElement('button');
    line.type = 'button';
    line.className = 'timestamp-line';
    line.textContent = formatDateTime(item.timestamp);
    line.title = 'Show the lines around this one';
    line.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openContext(Number(item.id));
    });
    list.appendChild(line);
  }
  wrap.appendChild(list);
  return wrap;
}

// Which control inside which row has focus (by its position among the row's
// buttons), so a re-render can put focus back on the same control.
const ROW_FOCUSABLE = 'button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])';
function focusedRowControl() {
  const active = document.activeElement;
  const row = active instanceof Element ? active.closest('#rows .row') : null;
  if (!row) return null;
  return { rowId: row.dataset.rowId, index: Array.from(row.querySelectorAll(ROW_FOCUSABLE)).indexOf(active) };
}

function restoreRowFocus(saved) {
  if (!saved) return;
  const row = Array.from(el('rows').children).find((node) => node.dataset.rowId === saved.rowId);
  if (!row) return;
  const target = row.querySelectorAll(ROW_FOCUSABLE)[saved.index] || row.querySelector('.message-button');
  if (target) target.focus({ preventScroll: true });
}

function renderRows(items) {
  const rows = el('rows');
  const focus = focusedRowControl();
  rows.innerHTML = '';
  if (!items.length) {
    const latestCached = state.lastStatus?.latest_record_timestamp;
    const latestHint = latestCached
      ? ` Newest cached line: ${formatDateTime(latestCached)}.`
      : '';
    rows.replaceChildren(panelStateNode('empty', {
      message: `No log lines match these filters.${latestHint}`,
      action: { label: 'Load latest cached day', id: 'loadLatestCached' },
    }));
    state.resultCounts = null;
    el('resultSummary').textContent = 'No rows match';
    return;
  }
  const groups = buildGroups(items);
  state.rowGroups = new Map(groups.map((group) => [String(group.items[0].id), group]));
  const fragment = document.createDocumentFragment();
  for (const group of groups) fragment.appendChild(rowNode(group));
  rows.appendChild(fragment);
  state.resultCounts = { lines: items.length, rows: groups.length };
  updateResultSummary();
  restoreRowFocus(focus);
}

// One row of the list: a line, or a merged group shown by its newest line.
function rowNode(group) {
  const representative = group.items[0];
  const node = rowMarkup(representative);
  const rowId = String(representative.id);
  node.dataset.rowId = rowId;
  const merged = group.items.length > 1;
  if (merged) {
    const badge = node.querySelector('.badge');
    const count = document.createElement('span');
    count.className = 'count-badge';
    count.textContent = `×${group.items.length}`;
    count.title = `${group.items.length} identical lines within 5 minutes — open the row to list them`;
    badge.after(count);
    node.classList.add('grouped');
  }
  const expanded = group.items.some((item) => state.expandedRows.has(String(item.id)));
  node.querySelector('.message-button').setAttribute('aria-expanded', String(expanded));
  if (expanded) {
    node.classList.add('expanded');
    const detail = detailMarkup(representative, rowId);
    if (merged) detail.appendChild(timestampsMarkup(group));
    node.appendChild(detail);
  }
  node.addEventListener('click', (ev) => {
    // Clicks on the detail (text selection, its own buttons) keep the row open.
    if (ev.target instanceof Element && ev.target.closest('.row-detail')) return;
    if (expanded) {
      for (const item of group.items) state.expandedRows.delete(String(item.id));
    } else {
      state.expandedRows.add(rowId);
    }
    rerenderRow(rowId);
  });
  return node;
}

// Re-renders one row in place (open / close, explain state), keeping focus
// on the same control; a full render of a long list is far slower.
function rerenderRow(rowId) {
  const group = state.rowGroups.get(rowId);
  const current = Array.from(el('rows').children).find((node) => node.dataset.rowId === rowId);
  if (!group || !current) {
    renderAll();
    return;
  }
  const focus = focusedRowControl();
  current.replaceWith(rowNode(group));
  restoreRowFocus(focus);
}

// "200 of 374 lines · 38 groups": lines loaded into the list, the range total
// once the histogram for the same filters has loaded, and how many rows
// ("groups") they collapse into.
function updateResultSummary() {
  const counts = state.resultCounts;
  if (!counts) return;
  const panels = state.logPanels;
  const total = panels.rangeTotal !== null
    ? ` of ${formatCount(panels.rangeTotal)}${panels.rangeTruncated ? '+' : ''}`
    : '';
  let text = `${formatCount(counts.lines)}${total} line${counts.lines === 1 && !total ? '' : 's'}`;
  if (counts.rows !== counts.lines) text += ` · ${formatCount(counts.rows)} group${counts.rows === 1 ? '' : 's'}`;
  el('resultSummary').textContent = text;
}

function renderAll() {
  renderRows(state.items);
}

// Whether the list has been scrolled away from its newest rows, either inside
// the list itself or by scrolling the page past its top.
function listScrolledAway() {
  const host = el('logListHost');
  return host.scrollTop > SCROLLED_AWAY_PX || el('rows').getBoundingClientRect().top < -SCROLLED_AWAY_PX;
}

// ─── Log context (entries around one selected entry) ─────────────────────────

async function openContext(recordId, { history = 'push' } = {}) {
  if (!Number.isSafeInteger(recordId) || recordId < 0) return;
  const ctx = state.context;
  ctx.recordId = recordId;
  ctx.data = null;
  ctx.error = '';
  ctx.loading = true;
  ctx.scrolled = false;
  const requestId = ++ctx.requestId;
  renderContext();
  updateUrl(history);
  const params = new URLSearchParams({
    id: String(recordId), lines_before: String(ctx.lines), lines_after: String(ctx.lines),
  });
  if (ctx.limitToRange) {
    const range = currentRange();
    if (range.start) params.set('start', range.start);
    if (range.before) params.set('before', range.before);
  }
  try {
    const data = await fetchJson(`/api/logs/context?${params.toString()}`);
    if (requestId !== ctx.requestId) return;
    ctx.data = data;
  } catch (err) {
    if (requestId !== ctx.requestId) return;
    ctx.error = err.message;
  } finally {
    if (requestId === ctx.requestId) {
      ctx.loading = false;
      renderContext();
    }
  }
}

function closeContext({ history = 'push' } = {}) {
  const ctx = state.context;
  const wasOpen = ctx.recordId !== null;
  ctx.recordId = null;
  ctx.data = null;
  ctx.error = '';
  ctx.loading = false;
  ctx.requestId += 1;
  renderContext();
  if (wasOpen) updateUrl(history);
}

function contextBoundText(side, bounds, anchor) {
  if (!bounds) return '';
  const value = side === 'before' ? bounds.from : bounds.to;
  const fromRange = side === 'before' ? bounds.from_is_range : bounds.to_is_range;
  if (!value) return '';
  if (fromRange) {
    return side === 'before'
      ? `the active time range starts at ${formatDateTime(value)}`
      : `the active time range ends at ${formatDateTime(value)}`;
  }
  if (bounds.window_secs) {
    const hours = Math.round(bounds.window_secs / 3600);
    return `only ${hours}h ${side === 'before' ? 'before' : 'after'} the selected entry were searched`;
  }
  return '';
}

function contextMarker(text, { action = null, tone = '' } = {}) {
  const box = document.createElement('div');
  box.className = `context-marker${tone ? ` context-marker-${tone}` : ''}`;
  const span = document.createElement('span');
  span.textContent = text;
  box.appendChild(span);
  if (action) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ghost context-more-btn';
    btn.textContent = action.label;
    btn.addEventListener('click', action.run);
    box.appendChild(btn);
  }
  return box;
}

function contextRow(item, position) {
  const rowId = String(item.id);
  const node = rowMarkup(item);
  node.classList.add('context-row', `context-${position}`);
  node.dataset.rowId = rowId;
  const label = document.createElement('span');
  label.className = 'context-position';
  label.textContent = position === 'selected' ? 'Selected' : position === 'before' ? 'Before' : 'After';
  node.querySelector('.time').prepend(label);
  const expanded = position === 'selected' || state.expandedRows.has(rowId);
  if (expanded) {
    node.classList.add('expanded');
    node.appendChild(detailMarkup(item, rowId, { inContext: true }));
  }
  if (position !== 'selected') {
    node.addEventListener('click', () => {
      if (state.expandedRows.has(rowId)) state.expandedRows.delete(rowId);
      else state.expandedRows.add(rowId);
      renderContext();
    });
  }
  return node;
}

function nextContextLines(current) {
  return CONTEXT_LINE_CHOICES.find((n) => n > current) || null;
}

function renderContext() {
  const ctx = state.context;
  const open = ctx.recordId !== null;
  el('contextView').hidden = !open;
  el('resultsView').hidden = open;
  if (!open) return;
  el('contextLines').value = String(ctx.lines);
  el('contextLimitRange').checked = ctx.limitToRange;
  const list = el('contextList');
  list.innerHTML = '';
  const data = ctx.data;
  el('contextTitle').textContent = data
    ? `Context · ${data.group.namespace} · ${data.group.pod}/${data.group.container}`
    : `Context for log entry #${ctx.recordId}`;
  if (ctx.loading) {
    list.appendChild(contextMarker('Loading context…'));
    return;
  }
  if (ctx.error) {
    list.appendChild(contextMarker(`Context unavailable: ${ctx.error}`, { tone: 'error' }));
    return;
  }
  if (!data) return;

  const more = nextContextLines(ctx.lines);
  const showMore = more ? { label: `Show ${more} per side`, run: () => { ctx.lines = more; openContext(ctx.recordId, { history: 'replace' }); } } : null;

  // Earlier side
  if (data.more_before) {
    list.appendChild(contextMarker(`More earlier entries exist than the ${data.lines_before} shown.`, { action: showMore }));
  } else {
    const bound = contextBoundText('before', data.bounds, data.anchor);
    const what = data.before.length ? 'No further earlier entries' : 'No earlier entries from this pod/container';
    list.appendChild(contextMarker(`${what}${bound ? ` — ${bound}` : ''}.`, { tone: 'muted' }));
  }
  for (const item of data.before) list.appendChild(contextRow(item, 'before'));
  const selected = contextRow(data.anchor, 'selected');
  list.appendChild(selected);
  for (const item of data.after) list.appendChild(contextRow(item, 'after'));
  if (data.more_after) {
    list.appendChild(contextMarker(`More later entries exist than the ${data.lines_after} shown.`, { action: showMore }));
  } else {
    const bound = contextBoundText('after', data.bounds, data.anchor);
    const what = data.after.length ? 'No further later entries' : 'No later entries from this pod/container';
    list.appendChild(contextMarker(`${what}${bound ? ` — ${bound}` : ''}.`, { tone: 'muted' }));
  }

  const range = currentRange();
  const ts = String(data.anchor.timestamp || '');
  const outside = ctx.limitToRange && ((range.start && ts < range.start) || (range.before && ts >= range.before));
  el('contextNote').textContent = outside
    ? 'The selected entry is outside the active time range; untick "Within time range" to see its neighbours.'
    : 'Same namespace, pod and container · severity and search filters are not applied · ordered by event time, then ingest order';

  if (!ctx.scrolled) {
    ctx.scrolled = true;
    selected.scrollIntoView({ block: 'center' });
  }
}

el('contextBack').addEventListener('click', () => closeContext());
el('contextLines').addEventListener('change', () => {
  const lines = Number(el('contextLines').value);
  if (!CONTEXT_LINE_CHOICES.includes(lines) || state.context.recordId === null) return;
  state.context.lines = lines;
  openContext(state.context.recordId, { history: 'replace' });
});
el('contextLimitRange').addEventListener('change', () => {
  if (state.context.recordId === null) return;
  state.context.limitToRange = el('contextLimitRange').checked;
  openContext(state.context.recordId, { history: 'replace' });
});

// ─── VulnScan tab (Trivy Operator + CISA KEV, risk at read time) ──────────
// Text from Trivy and CISA is external and untrusted: every value goes
// through escapeHtml, and only plain https links are rendered. The default
// view is the critical and high tiers only (a cluster can have >10k open
// low/medium findings); the API takes one tier per request, so "Critical +
// high" is two requests merged. Each request returns at most VULN_PAGE rows.

const VULN_PAGE = 200;
const VULN_DEFAULT_TIER = 'critical,high';
const VULN_TIER_CHOICES = ['critical,high', 'critical', 'high', 'medium', 'low', 'all'];
const VULN_TIER_LABELS = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const VULN_NAMESPACE_RE = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;
const vulnsState = { requestId: 0, loaded: false, loading: false };

function safeHttpsUrl(value) {
  const text = String(value || '');
  return /^https:\/\/[^\s"'<>]+$/.test(text) ? text : '';
}

function vulnAttackLinks(attacks) {
  const links = [];
  for (const inc of attacks?.incidents || []) {
    const id = Number(inc.id);
    if (Number.isFinite(id)) links.push(`<a href="?${escapeHtml(new URLSearchParams({ tab: 'insights', incident: String(id) }).toString())}">incident #${id}</a>`);
  }
  for (const an of attacks?.anomalies || []) {
    const id = Number(an.id);
    if (Number.isFinite(id)) links.push(`<a href="?${escapeHtml(new URLSearchParams({ tab: 'insights', anomaly: String(id) }).toString())}">${escapeHtml(an.attack_type || an.type || 'anomaly')} #${id}</a>`);
  }
  return links.join(', ');
}

function vulnRowMarkup(v) {
  const tier = VULN_TIER_LABELS[v.risk?.tier] ? v.risk.tier : 'low';
  const link = safeHttpsUrl(v.primary_link);
  const cve = link ? `<a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(v.cve_id)}</a>`
    : escapeHtml(v.cve_id);
  const fix = v.fixed_version ? `fix <code>${escapeHtml(v.fixed_version)}</code>` : '<span class="subtle">no fix yet</span>';
  const kev = v.is_kev
    ? `<span class="badge vuln-kev" title="${escapeHtml(`CISA KEV since ${v.kev?.date_added || '?'}: ${v.kev?.short_description || ''}`)}">KEV</span>` : '';
  const attacks = vulnAttackLinks(v.attacks);
  return `<article class="vuln-row vuln-${tier}">
      <header class="incident-title">
        <span class="badge vuln-tier">${escapeHtml(VULN_TIER_LABELS[tier])}</span>
        <strong>${cve}</strong>
        <span class="badge">${escapeHtml(v.severity)}</span>
        ${kev}
        <span class="subtle">${escapeHtml(`${v.namespace}/${v.workload}`)}${v.container ? ` · ${escapeHtml(v.container)}` : ''}</span>
      </header>
      <p class="vuln-title">${escapeHtml(v.title || '')}</p>
      <p class="subtle"><code>${escapeHtml(v.package || '?')}</code> ${escapeHtml(v.installed_version || '')} · ${fix}
        · image <code>${escapeHtml(v.image || '?')}</code></p>
      <p class="subtle">${escapeHtml((v.risk?.reasons || []).join(' · ') || 'no risk signals')}${v.exposure ? ` · exposed via ${escapeHtml(v.exposure)}` : (v.exposure_state === 'unknown' ? ' · exposure unknown (Ingress/Service/EndpointSlice data not readable)' : '')}${attacks ? ` · attacks: ${attacks}` : ''}</p>
    </article>`;
}

function vulnFilters() {
  const tier = VULN_TIER_CHOICES.includes(el('vulnsTier').value) ? el('vulnsTier').value : VULN_DEFAULT_TIER;
  return {
    tier,
    namespace: el('vulnsNamespace').value.trim(),
    kev: el('vulnsKev').checked,
    resolved: el('vulnsResolved').checked,
  };
}

async function loadVulnerabilities() {
  const requestId = ++vulnsState.requestId;
  const f = vulnFilters();
  if (f.namespace && (f.namespace.length > 253 || !VULN_NAMESPACE_RE.test(f.namespace))) {
    el('vulnsError').textContent = 'Namespace must be a Kubernetes namespace name (lowercase letters, digits, -).';
    el('vulnsError').hidden = false;
    return;
  }
  vulnsState.loading = true;
  if (!vulnsState.loaded) el('vulnRows').replaceChildren(panelStateNode('loading', { layout: 'list', lines: 4 }));
  const tiers = f.tier === 'all' ? [null] : f.tier.split(',');
  try {
    const responses = await Promise.all(tiers.map((tier) => {
      const params = new URLSearchParams({ limit: String(VULN_PAGE) });
      if (tier) params.set('tier', tier);
      if (f.namespace) params.set('namespace', f.namespace);
      if (f.kev) params.set('kev', 'true');
      if (f.resolved) params.set('include_resolved', 'true');
      return fetchJson(`/api/security/vulnerabilities?${params.toString()}`);
    }));
    if (requestId !== vulnsState.requestId) return;
    vulnsState.loaded = true;
    const first = responses[0] || {};
    if (!first.enabled) {
      el('vulnsCount').textContent = '';
      el('vulnsState').textContent = 'The vulnerability view is off. Enable webapp.security.vulnscan (Helm: '
        + 'security.vulnerabilityScanning.enabled) and install Trivy Operator; see the README.';
      el('vulnsError').hidden = true;
      el('vulnRows').innerHTML = '';
      return;
    }
    const counts = first.counts || {};
    const items = responses.flatMap((r) => (Array.isArray(r.items) ? r.items : []));
    const total = responses.reduce((sum, r) => sum + (Number(r.total) || 0), 0);
    const tierCounts = ['critical', 'high', 'medium', 'low'].map((t) => `${formatCount(Number(counts[t]) || 0)} ${t}`).join(' · ');
    el('vulnsCount').textContent = `${f.resolved ? 'Open and resolved' : 'Open'} findings: ${tierCounts}.`
      + (items.length < total ? ` Showing the first ${formatCount(items.length)} of ${formatCount(total)} matching; narrow the filters to see others.` : '');
    const kev = first.kev || {};
    const notes = [];
    if (first.state && first.state !== 'ok') notes.push(`Reports not readable (${first.state}); showing the last data read.`);
    notes.push(kev.last_success_at ? `KEV catalog: ${Number(kev.entries) || 0} entries, updated ${formatDateTime(kev.last_success_at)}${kev.stale ? ' (stale)' : ''}.`
      : 'KEV catalog not downloaded yet: nothing is flagged as known-exploited.');
    el('vulnsState').textContent = notes.join(' ');
    el('vulnsError').hidden = true;
    el('vulnRows').innerHTML = items.length ? items.map(vulnRowMarkup).join('')
      : '<p class="subtle">No findings match these filters.</p>';
  } catch (err) {
    if (requestId !== vulnsState.requestId) return;
    el('vulnRows').innerHTML = '';
    el('vulnsError').textContent = `Failed to load vulnerabilities: ${err.message}`;
    el('vulnsError').hidden = false;
  } finally {
    if (requestId === vulnsState.requestId) vulnsState.loading = false;
  }
}

function onVulnFilterChange() {
  updateUrl('replace');
  loadVulnerabilities().catch(() => {});
}

el('vulnsTier').addEventListener('change', onVulnFilterChange);
el('vulnsKev').addEventListener('change', onVulnFilterChange);
el('vulnsResolved').addEventListener('change', onVulnFilterChange);
el('vulnsNamespace').addEventListener('change', onVulnFilterChange);
el('refreshVulns').addEventListener('click', () => { loadVulnerabilities().catch(() => {}); });

// ─── Insights tab ────────────────────────────────────────────────────────────

const STATUS_LABELS = { new: 'New', reviewed: 'Reviewed', dismissed: 'Dismissed' };

function anomalyTypeLabel(type) {
  const map = {
    error_rate_spike: 'Error spike',
    message_frequency: 'Frequency spike',
    new_falco_rule: 'New Falco rule',
    severity_shift: 'Severity shift',
    web_behavioral: 'Web behavior',
  };
  return map[type] || type;
}

// web_behavioral (per source IP): subtype, client IP, paths and statuses.
const BEHAVIOR_LABELS = { brute_force: 'Brute force', scanning: 'Scanning', flood: 'Flood' };

function behaviorLabel(anomaly) {
  const subtype = anomaly.evidence?.subtype || anomaly.attack_type || '';
  return BEHAVIOR_LABELS[subtype] || String(subtype || 'Web behavior');
}

function behaviorStatusText(evidence) {
  const counts = evidence?.status_counts;
  if (!counts || typeof counts !== 'object') return '';
  return ['401', '403', '404', '5xx'].filter((k) => Number(counts[k]) > 0)
    .map((k) => `${k}: ${formatCount(Number(counts[k]))}`).join(' · ');
}

// One line for the card (set with textContent; the HTML variant escapes
// every value, including the IP, which is never trusted to be well-formed).
function behaviorSummaryParts(anomaly) {
  const ev = anomaly.evidence || {};
  const paths = Number(ev.distinct_paths);
  const total = Number(ev.total_requests);
  return [
    `${behaviorLabel(anomaly)} from ${String(ev.client_ip || '?')}`,
    Number.isFinite(total) ? `${formatCount(total)} requests` : '',
    Number.isFinite(paths) ? `${formatCount(paths)} path${paths === 1 ? '' : 's'}` : '',
    behaviorStatusText(ev),
  ].filter(Boolean);
}

function behaviorSummaryHtml(anomaly) {
  return behaviorSummaryParts(anomaly).map((part) => escapeHtml(part)).join(' · ');
}

// Pod and rule key of an anomaly (either may be empty).
function anomalySourceText(anomaly) {
  return [anomaly.pod, anomaly.rule_key].filter(Boolean).join(' / ');
}

// "⋯" menu button (ARIA menu button pattern): click, Enter, Space or
// ArrowDown opens it on the first item (ArrowUp on the last); arrow keys,
// Home and End move; Esc closes it and returns focus to the button; Tab or a
// click outside closes it; choosing an item closes it.
function attachMenu(trigger, menu) {
  const items = () => Array.from(menu.querySelectorAll('[role="menuitem"]')).filter((item) => !item.hidden && !item.disabled);
  const outside = (ev) => {
    if (!menu.contains(ev.target) && !trigger.contains(ev.target)) close(false);
  };
  function close(refocus) {
    if (menu.hidden) return;
    menu.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    if (refocus) trigger.focus();
  }
  const open = (last = false) => {
    menu.hidden = false;
    trigger.setAttribute('aria-expanded', 'true');
    document.addEventListener('pointerdown', outside, true);
    const list = items();
    (last ? list[list.length - 1] : list[0])?.focus();
  };
  trigger.addEventListener('click', (ev) => {
    ev.stopPropagation();
    if (menu.hidden) open();
    else close(true);
  });
  trigger.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      open(ev.key === 'ArrowUp');
    }
  });
  menu.addEventListener('keydown', (ev) => {
    const list = items();
    const index = list.indexOf(document.activeElement);
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      const step = ev.key === 'ArrowDown' ? 1 : -1;
      list[(index + step + list.length) % list.length]?.focus();
    } else if (ev.key === 'Home' || ev.key === 'End') {
      ev.preventDefault();
      (ev.key === 'Home' ? list[0] : list[list.length - 1])?.focus();
    } else if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      close(true);
    } else if (ev.key === 'Tab') {
      close(false);
    }
  });
  // Capture: close before the item's own handler runs (it stops propagation).
  menu.addEventListener('click', (ev) => {
    if (ev.target instanceof Element && ev.target.closest('[role="menuitem"]')) close(true);
  }, true);
}

function renderAnomalies() {
  const container = el('anomalyRows');
  container.innerHTML = '';
  const { anomalies } = state;
  const emptyEl = el('insightsEmpty');
  emptyEl.hidden = anomalies.length > 0;
  if (!anomalies.length) {
    const filtered = el('insightsStatusFilter').value !== '';
    setPanelState(emptyEl, 'empty', {
      message: filtered ? 'No anomalies with this status.' : 'No anomalies detected yet.',
      action: filtered ? { label: 'Show all statuses', onClick: () => {
        el('insightsStatusFilter').value = '';
        loadInsights().catch(() => {});
      } } : null,
    });
    return;
  }

  for (const anomaly of anomalies) {
    const tpl = el('anomalyRowTemplate');
    const node = tpl.content.firstElementChild.cloneNode(true);

    node.dataset.anomalyId = String(anomaly.id);

    const typeBadge = node.querySelector('.anomaly-type-badge');
    typeBadge.textContent = anomaly.type === 'web_behavioral'
      ? `Web ${behaviorLabel(anomaly).toLowerCase()}` : anomalyTypeLabel(anomaly.type);
    typeBadge.classList.add(`atype-${anomaly.type}`);

    // Where it happened; empty pod / severity are left out, not shown as "—".
    node.querySelector('.anomaly-title').textContent = anomaly.namespace || 'Cluster-wide';
    const templateSummary = anomaly.template_summary || {};
    const meta = anomaly.ai_meta || null;
    const sourceText = anomaly.type === 'web_behavioral'
      ? behaviorSummaryParts(anomaly).join(' · ') : anomalySourceText(anomaly);
    const snippet = node.querySelector('.anomaly-snippet');
    snippet.textContent = anomaly.ai_summary || sourceText || templateSummary.headline || '';
    snippet.title = snippet.textContent;
    snippet.classList.toggle('anomaly-snippet-source', !anomaly.ai_summary && Boolean(sourceText));
    snippet.hidden = !snippet.textContent;

    const sourceEl = node.querySelector('.anomaly-source');
    if (anomaly.ai_summary) {
      const label = meta ? sourceLabel(meta) : 'AI';
      const age = meta ? ageFrom(meta) : null;
      sourceEl.textContent = age === null ? label || 'AI' : `${label} · ${formatAge(age)}`;
      sourceEl.className = `anomaly-source source-badge source-${(meta && meta.source) || 'ai'}`;
    } else {
      sourceEl.textContent = 'Rule-based';
      sourceEl.className = 'anomaly-source source-badge source-template';
      sourceEl.title = 'Computed from the detection counts and log templates (no AI call)';
    }

    const sev = node.querySelector('.anomaly-sev');
    const sevInline = node.querySelector('.anomaly-sev-inline'); // phones: in the title line
    if (anomaly.severity) {
      sev.classList.add(anomaly.severity);
      sev.querySelector('.badge').textContent = anomaly.severity;
      sevInline.classList.add('has-sev', anomaly.severity);
      sevInline.textContent = anomaly.severity;
    } else {
      sev.classList.add('is-empty');
    }

    const counts = templateSummary.counts || {};
    const current = counts.current ?? anomaly.evidence?.current_count;
    const countEl = node.querySelector('.anomaly-count');
    countEl.textContent = current === null || current === undefined ? '' : `${formatCount(current)} lines`;
    if (counts.ratio) {
      const ratio = document.createElement('span');
      ratio.className = 'anomaly-ratio'; // hidden on phones
      ratio.textContent = ` · ${counts.ratio}×`;
      countEl.appendChild(ratio);
    }
    countEl.title = templateSummary.headline || '';
    const seenAt = anomaly.updated_at || anomaly.detected_at;
    const timeEl = node.querySelector('.anomaly-time');
    const statusNote = anomaly.status && anomaly.status !== 'new' ? ` · ${STATUS_LABELS[anomaly.status] || anomaly.status}` : '';
    if (seenAt) {
      const word = document.createElement('span');
      word.className = 'anomaly-seen-word'; // hidden on phones
      word.textContent = 'seen ';
      timeEl.replaceChildren(word, `${formatAge((Date.now() - Date.parse(seenAt)) / 1000)}${statusNote}`);
    } else {
      timeEl.textContent = statusNote.slice(3);
    }
    timeEl.title = [anomaly.detected_at && `Detected ${formatDateTime(anomaly.detected_at)}`,
      anomaly.updated_at && `last updated ${formatDateTime(anomaly.updated_at)}`].filter(Boolean).join(' · ');

    const btnSummarize = node.querySelector('.anomaly-btn-summarize');
    const btnDeep = node.querySelector('.anomaly-btn-deep');
    if (aiFeatureOn('anomaly_manual_summary')) {
      const fromSignature = meta && meta.source === 'signature';
      btnSummarize.hidden = false;
      btnDeep.hidden = false;
      if (fromSignature) btnSummarize.textContent = '✦ Ask AI anyway';
      else if (anomaly.ai_summary) btnSummarize.textContent = '✦ Regenerate';
      btnSummarize.addEventListener('click', (ev) => {
        ev.stopPropagation();
        summarizeAnomaly(anomaly, node, fromSignature ? { skip_signature: true }
          : anomaly.ai_summary ? { regenerate: true, skip_signature: true } : {});
      });
      btnDeep.addEventListener('click', (ev) => {
        ev.stopPropagation();
        summarizeAnomaly(anomaly, node, { tier: 'deep', skip_signature: true });
      });
    }
    const btnTroubleshoot = node.querySelector('.anomaly-btn-troubleshoot');
    const btnReviewed = node.querySelector('.anomaly-btn-reviewed');
    const btnDismissed = node.querySelector('.anomaly-btn-dismissed');
    if (anomaly.status === 'reviewed') {
      btnReviewed.disabled = true;
      btnReviewed.textContent = '✓ Reviewed';
    }
    if (anomaly.status === 'dismissed') {
      btnDismissed.disabled = true;
      btnDismissed.textContent = '✕ Dismissed';
    }
    btnTroubleshoot.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openAnomalyInActionable(anomaly);
    });
    if (state.focusAnomalyId === anomaly.id) node.classList.add('anomaly-focused');
    btnReviewed.addEventListener('click', (ev) => {
      ev.stopPropagation();
      patchAnomalyStatus(anomaly.id, 'reviewed', node);
    });
    btnDismissed.addEventListener('click', (ev) => {
      ev.stopPropagation();
      patchAnomalyStatus(anomaly.id, 'dismissed', node);
    });
    attachMenu(node.querySelector('.row-menu-btn'), node.querySelector('.row-menu-list'));

    const detail = node.querySelector('.anomaly-detail');
    const expandBtn = node.querySelector('.anomaly-expand-btn');
    const anomalyId = String(anomaly.id);
    detail.id = `anomaly-detail-${anomalyId}`;
    expandBtn.setAttribute('aria-controls', detail.id);
    const showExpanded = (expanded) => {
      detail.hidden = !expanded;
      expandBtn.textContent = expanded ? '▴' : '▾';
      expandBtn.setAttribute('aria-expanded', String(expanded));
      expandBtn.setAttribute('aria-label', expanded ? 'Collapse evidence' : 'Expand evidence');
      if (expanded) fillAnomalyDetail(detail.querySelector('.anomaly-detail-inner'), anomaly);
    };
    if (state.expandedAnomalies.has(anomalyId)) showExpanded(true);
    // The chevron and a click on the row background (not its other buttons) toggle.
    const toggleDetail = () => {
      if (state.expandedAnomalies.has(anomalyId)) {
        state.expandedAnomalies.delete(anomalyId);
        showExpanded(false);
        if (state.focusAnomalyId === anomaly.id) state.focusAnomalyId = null;
      } else {
        state.expandedAnomalies.add(anomalyId);
        showExpanded(true);
        state.focusAnomalyId = anomaly.id;
      }
      updateUrl('replace');
    };
    expandBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      toggleDetail();
    });
    node.querySelector('.anomaly-main').addEventListener('click', (ev) => {
      if (ev.target.closest('button, .row-menu')) return;
      toggleDetail();
    });

    container.appendChild(node);
  }
}

function fillAnomalyDetail(container, anomaly) {
  container.innerHTML = '';
  const evidence = anomaly.evidence || {};
  const source = [anomaly.namespace && `namespace: ${anomaly.namespace}`, anomaly.pod && `pod: ${anomaly.pod}`,
    anomaly.rule_key && `rule / pattern: ${anomaly.rule_key}`].filter(Boolean).join('\n');
  if (source) addDetailBlock(container, 'Source', source);
  if (anomaly.type === 'web_behavioral') {
    const behavior = document.createElement('div');
    behavior.className = 'detail-block behavior-summary';
    const paths = (evidence.top_paths || []).slice(0, 5).map((p) => `<li><code>${escapeHtml(p.path ?? '')}</code> `
      + `<span class="subtle">× ${escapeHtml(formatCount(Number(p.count) || 0))}</span></li>`).join('');
    behavior.innerHTML = `<div class="detail-label">Source IP behavior</div>
      <p>${behaviorSummaryHtml(anomaly)}</p>
      <p class="subtle">Client IP <code>${escapeHtml(evidence.client_ip ?? '?')}</code>
        · confidence ${escapeHtml(anomaly.attack_confidence || 'n/a')}
        · first seen ${escapeHtml(formatDateTime(evidence.first_seen))}
        · last request ${escapeHtml(formatDateTime(evidence.last_seen))}</p>
      ${paths ? `<div class="subtle">Top paths</div><ul class="behavior-paths">${paths}</ul>` : ''}`;
    container.appendChild(behavior);
  }
  if (anomaly.ai_summary) {
    const action = anomaly.ai_suggested_action ? `\n\n→ ${anomaly.ai_suggested_action}` : '';
    addDetailBlock(container, 'AI summary', `${anomaly.ai_summary}${action}`);
  }
  if (anomaly.evidence_error) addDetailBlock(container, 'Evidence unavailable', anomaly.evidence_error);
  const ts = anomaly.template_summary;
  if (ts) {
    const lines = [ts.headline];
    const c = ts.counts || {};
    if (c.current !== undefined && c.current !== null) {
      lines.push(`Count ${c.current}${c.expected !== null && c.expected !== undefined ? ` · expected ${c.expected}` : ''}`
        + `${c.ratio ? ` · ${c.ratio}× baseline` : ''}${c.baseline_avg_per_hour !== null && c.baseline_avg_per_hour !== undefined ? ` · baseline ${c.baseline_avg_per_hour}/h` : ''}`);
    }
    for (const t of ts.templates || []) lines.push(`${t.count}× ${t.template}`);
    if (ts.signature) lines.push('', `Known pattern: ${ts.signature.title}`, ts.signature.explanation);
    addDetailBlock(container, 'Template summary (no AI)', lines.join('\n'));
  }

  const msgs = evidence.sample_messages;
  if (msgs && msgs.length) {
    addDetailBlock(container, `Sample log messages (${msgs.length})`, msgs.join('\n'));
  }

  const evidenceClean = { ...evidence };
  delete evidenceClean.sample_messages;
  delete evidenceClean.ai_error;
  if (Object.keys(evidenceClean).length) {
    addDetailBlock(container, 'Evidence', JSON.stringify(evidenceClean, null, 2));
  }
  if (evidence.ai_error) {
    addDetailBlock(container, 'AI error', evidence.ai_error);
  }
  const windowRange = anomalyWindow(anomaly);
  if (windowRange) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ghost row-detail-btn';
    btn.textContent = 'View logs for this window';
    btn.title = `${formatSpan(windowRange.start, windowRange.before)} (end exclusive)`;
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openAnomalyLogs(anomaly);
    });
    container.appendChild(btn);
  }
}

// The hourly window an anomaly was detected in, as [start, before).
function anomalyWindow(anomaly) {
  const ev = anomaly?.evidence || {};
  const start = new Date(ev.window_start || '');
  const end = new Date(ev.window_end || '');
  if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || end <= start) return null;
  return { start: start.toISOString(), before: end.toISOString() };
}

// Logs for an anomaly: its namespace (and pod), the detector's severity or
// security scope, and its detection window. Other filters are cleared so
// the view matches what the detector counted.
function openAnomalyLogs(anomaly) {
  const windowRange = anomalyWindow(anomaly);
  setSelectValue(el('scope'), anomaly.type === 'new_falco_rule' ? 'security' : '');
  setSelectValue(el('namespace'), anomaly.namespace || '');
  el('pod').value = anomaly.pod || '';
  el('container').value = '';
  const severity = anomaly.type === 'error_rate_spike' ? 'error'
    : anomaly.type === 'severity_shift' ? (anomaly.severity || '') : '';
  setSelectValue(el('severity_bucket'), severity);
  el('q').value = '';
  el('qmodeRaw').checked = false;
  if (windowRange) setExactRange(windowRange.start, windowRange.before);
  resetOlderLogsState();
  closeContext({ history: null });
  switchTab('logs', { history: null });
  updateUrl('push');
  loadLogs();
}

// Reviewed / Dismiss. The two buttons are disabled while the request runs; a
// failure is shown on the row itself and the buttons are enabled again.
async function patchAnomalyStatus(id, status, rowNode) {
  const buttons = rowNode.querySelectorAll('.anomaly-btn-reviewed, .anomaly-btn-dismissed');
  const errorBox = rowNode.querySelector('.anomaly-row-error');
  const wasDisabled = Array.from(buttons, (button) => button.disabled);
  buttons.forEach((button) => { button.disabled = true; });
  errorBox.hidden = true;
  try {
    await fetchJson(`/api/anomalies/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    const anomaly = state.anomalies.find((a) => a.id === id);
    if (anomaly) anomaly.status = status;
    renderAnomalies();
  } catch (err) {
    buttons.forEach((button, index) => { button.disabled = wasDisabled[index]; });
    errorBox.textContent = `Could not mark as ${status}: ${err.message}`;
    errorBox.hidden = false;
  }
}

function showInsightsError(message) {
  el('anomalyRows').innerHTML = '';
  setPanelState(el('insightsEmpty'), 'error', { message, action: { label: 'Retry', onClick: () => loadInsights().catch(() => {}) } });
}

// ─── Security incidents (web attack -> Falco runtime event) ─────────────────
// Open and acknowledged incidents above the anomaly list. Reads are open;
// acknowledge / resolve send the Settings admin token (alertsRequest).

const incidentsState = { items: [], requestId: 0, busy: new Set() };

function incidentGap(seconds) {
  const total = Math.round(Number(seconds));
  if (!Number.isFinite(total)) return '?';
  const minutes = Math.floor(Math.abs(total) / 60);
  const secs = Math.abs(total) % 60;
  if (minutes >= 60) return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
  return minutes ? `${minutes} min ${secs} s` : `${secs} s`;
}

function incidentLogsHref(incident) {
  const start = Date.parse(incident.web_started_at || '');
  const end = Date.parse(incident.falco_ts || '');
  const params = new URLSearchParams({ tab: 'logs' });
  if (Number.isFinite(start) && Number.isFinite(end)) {
    params.set('from', new Date(Math.min(start, end) - 60000).toISOString());
    params.set('to', new Date(Math.max(start, end) + 60000).toISOString());
  }
  return `?${params.toString()}`;
}

function incidentCardMarkup(incident) {
  const id = Number(incident.id);
  const where = [incident.namespace, incident.pod].filter(Boolean).join(' / ');
  const severity = incident.severity === 'critical' ? 'critical' : 'high';
  const match = incident.confidence === 'high' ? 'same or adjacent pod' : 'same namespace, another pod';
  const busy = incidentsState.busy.has(id);
  const acked = incident.state === 'acknowledged';
  const ai = incident.ai_summary
    ? `<p class="incident-ai"><span class="source-badge source-${escapeHtml(incident.ai_meta?.source || 'ai')}">${escapeHtml(incident.ai_meta?.source === 'signature' ? 'Known pattern' : 'AI')}</span> ${escapeHtml(incident.ai_summary)}</p>`
    : '';
  return `<article class="incident-card incident-${severity}${acked ? ' incident-acked' : ''}" data-incident-id="${id}">
      <header class="incident-title">
        <span class="badge incident-sev">${escapeHtml(severity)}</span>
        <strong>Security incident #${id}</strong>
        <span class="subtle">${escapeHtml(where || '—')}</span>
        ${acked ? `<span class="subtle">· acknowledged${incident.acknowledged_by ? ` by ${escapeHtml(incident.acknowledged_by)}` : ''}</span>` : ''}
      </header>
      <dl class="incident-facts">
        <dt>Web attack</dt><dd><code>${escapeHtml(incident.attack_type || '—')}</code> <span class="subtle">(signature confidence ${escapeHtml(incident.attack_confidence || 'n/a')}) · ${escapeHtml(formatDateTime(incident.web_started_at))}</span></dd>
        <dt>Falco rule</dt><dd><code>${escapeHtml(incident.falco_rule || '—')}</code> <span class="subtle">· ${escapeHtml(formatDateTime(incident.falco_ts))}</span></dd>
        <dt>Correlation</dt><dd>${escapeHtml(incidentGap(incident.gap_s))} later · ${escapeHtml(incident.confidence || '')} (${escapeHtml(match)})</dd>
      </dl>
      ${ai}
      <div class="incident-actions">
        <a class="incident-link" href="${escapeHtml(incidentLogsHref(incident))}">Logs for both events</a>
        ${acked ? '' : `<button type="button" class="ghost" data-incident-action="acknowledge"${busy ? ' disabled' : ''}>Acknowledge</button>`}
        <button type="button" class="destructive-btn" data-incident-action="resolve"${busy ? ' disabled' : ''}>Resolve</button>
      </div>
    </article>`;
}

function renderIncidents() {
  const section = el('incidentsSection');
  const active = incidentsState.items.filter((i) => i.state === 'open' || i.state === 'acknowledged');
  section.hidden = active.length === 0 && el('incidentsError').hidden;
  const open = active.filter((i) => i.state === 'open').length;
  el('incidentsCount').textContent = active.length ? `${open} open · ${active.length - open} acknowledged` : '';
  el('incidentRows').innerHTML = active.map(incidentCardMarkup).join('');
}

async function loadIncidents() {
  const requestId = ++incidentsState.requestId;
  try {
    const data = await fetchJson('/api/security/incidents?limit=100');
    if (requestId !== incidentsState.requestId) return;
    incidentsState.items = Array.isArray(data.items) ? data.items : [];
    el('incidentsError').hidden = true;
  } catch (err) {
    if (requestId !== incidentsState.requestId) return;
    el('incidentsError').textContent = `Failed to load security incidents: ${err.message}`;
    el('incidentsError').hidden = false;
  }
  renderIncidents();
}

async function incidentAction(id, action) {
  incidentsState.busy.add(id);
  renderIncidents();
  try {
    const data = await alertsRequest(`/api/security/incidents/${encodeURIComponent(id)}/${action}`,
      { method: 'POST', body: {}, admin: true });
    const updated = data.incident;
    incidentsState.items = incidentsState.items.map((item) => (item.id === id && updated ? updated : item));
  } catch (err) {
    const message = err instanceof SettingsAuthError
      ? 'Enter a valid admin token in Settings to acknowledge or resolve incidents.'
      : `Could not ${action} incident #${id}: ${err.message}`;
    showToast(message, { key: 'incident-action' });
  } finally {
    incidentsState.busy.delete(id);
    renderIncidents();
  }
}

el('incidentRows').addEventListener('click', (ev) => {
  const button = ev.target instanceof Element ? ev.target.closest('[data-incident-action]') : null;
  if (!button || button.disabled) return;
  const card = button.closest('[data-incident-id]');
  const id = Number(card?.dataset.incidentId);
  if (Number.isFinite(id)) incidentAction(id, button.dataset.incidentAction).catch(() => {});
});

// Returns the in-flight load when one is running, so callers can await it.
function loadInsights() {
  if (state.insightsLoading && state.insightsPromise) return state.insightsPromise;
  state.insightsPromise = fetchInsights();
  return state.insightsPromise;
}

async function fetchInsights() {
  const requestId = ++state.insightsRequestId;
  loadIncidents().catch(() => {});
  state.insightsLoading = true;
  state.insightsLoaded = false;
  if (!state.anomalies.length) {
    el('insightsEmpty').hidden = true;
    el('anomalyRows').replaceChildren(panelStateNode('loading', { layout: 'list', lines: 6 }));
  }
  const statusValue = el('insightsStatusFilter').value;
  const params = new URLSearchParams();
  if (statusValue) params.set('status', statusValue);
  params.set('limit', '200');

  try {
    const data = await fetchJson(`/api/anomalies?${params.toString()}`);
    if (requestId !== state.insightsRequestId) return;
    state.anomalies = data.items || [];
    state.insightsLoaded = true;
    const fresh = state.anomalies.filter((a) => a.status === 'new');
    const newCount = fresh.length;
    const badge = el('insightsBadge');
    if (newCount > 0) {
      // Neutral count; red only when a new anomaly is about errors.
      const errors = fresh.some((a) => a.severity === 'error' || a.type === 'error_rate_spike');
      badge.textContent = String(newCount);
      badge.classList.toggle('tab-badge-neutral', !errors);
      badge.title = errors ? `${newCount} new anomalies, including errors` : `${newCount} new anomalies`;
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
    renderAnomalies();
  } catch (err) {
    if (requestId !== state.insightsRequestId) return;
    state.anomalies = [];
    const badge = el('insightsBadge');
    badge.hidden = true;
    showInsightsError(`Failed to load anomalies: ${err.message}`);
  } finally {
    if (requestId === state.insightsRequestId) {
      state.insightsLoading = false;
    }
  }
}

// Open one anomaly from a link (?anomaly=<id>): widen the status filter if
// it is not in the current list, then expand, highlight and scroll to it.
async function focusAnomaly(id, { openInActionable = false } = {}) {
  state.focusAnomalyId = id;
  await loadInsights();
  let anomaly = state.anomalies.find((a) => a.id === id);
  if (!anomaly && el('insightsStatusFilter').value !== '') {
    el('insightsStatusFilter').value = '';
    await loadInsights();
    anomaly = state.anomalies.find((a) => a.id === id);
  }
  if (!anomaly) {
    // Keep the list; say why the linked anomaly is not in it.
    renderAnomalies();
    const notice = el('insightsEmpty');
    notice.textContent = `Anomaly #${id} from the link is not among the ${state.anomalies.length} most recent anomalies (it may have been removed).`;
    notice.hidden = false;
    return;
  }
  if (openInActionable) {
    // Already investigating it (e.g. back/forward): keep the collected results.
    if (state.actionable.sourceType === 'anomaly' && state.actionable.plan?.anomaly?.id === id) {
      switchTab('actionable', { history: null });
    } else {
      openAnomalyInActionable(anomaly, { history: null });
    }
    return;
  }
  state.expandedAnomalies.add(String(id));
  renderAnomalies();
  const node = el('anomalyRows').querySelector(`[data-anomaly-id="${id}"]`);
  if (node) {
    node.classList.add('anomaly-focused');
    node.scrollIntoView({ block: 'center' });
  }
}

// ─── Explain these logs (bulk, filtered view) ────────────────────────────────

function updateExplainButton() {
  const btn = el('explainBtn');
  btn.hidden = state.aiFeatures.explain_filtered === false;
  if (!state.aiConfigured) {
    btn.disabled = true;
    btn.title = 'AI provider not configured — set it in the Settings tab or config.yaml';
    return;
  }
  const coolingDown = Date.now() < state.explainCooldownUntil;
  btn.disabled = coolingDown;
  if (coolingDown) {
    const remaining = Math.ceil((state.explainCooldownUntil - Date.now()) / 1000);
    btn.title = `Please wait ${remaining}s before explaining again`;
  } else {
    btn.title = 'Summarize the currently filtered logs with AI';
  }
}

function startExplainCooldown() {
  state.explainCooldownUntil = Date.now() + EXPLAIN_COOLDOWN_MS;
  updateExplainButton();
  window.setTimeout(() => {
    updateExplainButton();
  }, EXPLAIN_COOLDOWN_MS + 50);
}

async function runExplain(options = {}) {
  if (!aiFeatureOn('explain_filtered')) return;
  if (Date.now() < state.explainCooldownUntil) return;
  startExplainCooldown();
  el('explainMeta').replaceChildren();

  const panel = el('explainPanel');
  const summaryEl = el('explainSummary');
  const actionEl = el('explainAction');
  const cachedBadge = el('explainCachedBadge');

  panel.hidden = false;
  summaryEl.textContent = 'Thinking…';
  summaryEl.classList.add('thinking');
  actionEl.hidden = true;
  cachedBadge.hidden = true;

  try {
    const params = new URLSearchParams({ ...queryFromFilters(), ...explainOptionsQuery(options) });
    const result = await fetchJson(`/api/explain?${params.toString()}`, { method: 'POST' });
    summaryEl.classList.remove('thinking');
    if (result.error) {
      summaryEl.textContent = `Error: ${result.error}`;
      summaryEl.classList.add('explain-error');
    } else {
      summaryEl.classList.remove('explain-error');
      summaryEl.textContent = result.summary || 'No summary returned.';
      if (result.suggested_action) {
        actionEl.textContent = `→ ${result.suggested_action}`;
        actionEl.hidden = false;
      }
      el('explainMeta').replaceChildren(explainMetaNode(result, (opts) => {
        state.explainCooldownUntil = 0;
        runExplain(opts).catch(() => {});
      }));
      setPlanFromExplainResult(result, 'logs');
    }
  } catch (err) {
    summaryEl.classList.remove('thinking');
    summaryEl.textContent = `Failed: ${err.message}`;
    summaryEl.classList.add('explain-error');
  }
}

el('explainBtn').addEventListener('click', () => {
  runExplain().catch((err) => showToast(`Explain failed: ${err.message}`, { key: 'explain' }));
});

el('explainDismiss').addEventListener('click', () => {
  el('explainPanel').hidden = true;
  el('explainSummary').textContent = '';
  el('explainSummary').classList.remove('explain-error', 'thinking');
  el('explainAction').hidden = true;
  el('explainCachedBadge').hidden = true;
  el('explainMeta').replaceChildren();
});

// ─── Investigate (the "actionable" tab; ids and URLs keep that name) ─────────

// Names as the server's validator accepts them; anything else (e.g. "-" for
// a missing pod) is left out instead of producing a doomed command.
const K8S_NAME_RE = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;
const K8S_NAMESPACE_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const K8S_CONTAINER_RE = /^[A-Za-z0-9_.-]+$/;
const EVIDENCE_LOG_TAIL = 200;

function k8sValue(value, re, maxLength) {
  const text = String(value || '').trim();
  return text && text !== '-' && text.length <= maxLength && re.test(text) ? text : '';
}

// Namespace / pod / container the investigation is about.
function actionableTarget(plan) {
  let source = {};
  if (plan?.anomaly) source = { namespace: plan.anomaly.namespace, pod: plan.anomaly.pod };
  else if (plan?.lineItem) source = plan.lineItem;
  else if (plan?.filters) source = plan.filters;
  return {
    namespace: k8sValue(source.namespace, K8S_NAMESPACE_RE, 63),
    pod: k8sValue(source.pod, K8S_NAME_RE, 253),
    container: k8sValue(source.container, K8S_CONTAINER_RE, 63),
  };
}

// Registered read-only actions for the target. They are offered, never run
// automatically; each still goes through /api/actions/validate and execute.
function buildEvidenceChecks(target) {
  const checks = [];
  const ns = target.namespace;
  if (ns && target.pod) {
    const where = target.container ? `${target.pod}/${target.container}` : target.pod;
    const logs = { action: 'get_pod_logs', namespace: ns, resource: target.pod, tail: EVIDENCE_LOG_TAIL };
    if (target.container) logs.container = target.container;
    checks.push({
      title: 'Recent pod logs',
      explanation: `The last ${EVIDENCE_LOG_TAIL} lines from ${where} straight from the cluster, including lines not yet in the S3 cache.`,
      action: logs,
    });
    checks.push({
      title: 'Logs before the last restart',
      explanation: `Output of the previous ${where} container; fails if it has not restarted.`,
      action: { ...logs, previous: true },
    });
    checks.push({
      title: 'Describe pod',
      explanation: `Status, conditions, restart counts and recent events of ${target.pod}.`,
      action: { action: 'describe_pod', namespace: ns, resource: target.pod },
    });
  }
  if (ns) {
    checks.push({
      title: 'Namespace events',
      explanation: `Recent Kubernetes events in ${ns}, oldest first.`,
      action: { action: 'get_events', namespace: ns },
    });
    checks.push({
      title: 'Pods in namespace',
      explanation: `Status, restarts and nodes of every pod in ${ns}.`,
      action: { action: 'get_pods', namespace: ns, output: 'wide' },
    });
  }
  return checks.map((check) => ({ ...check, command: '', risk: 'read-only', is_supported: true }));
}

function resetInvestigation(plan) {
  state.actionable.plan = plan;
  state.actionable.stepStates.clear();
  state.actionable.pendingMutation = null;
  state.actionable.checks = buildEvidenceChecks(actionableTarget(plan));
  // Results of a step still running for the previous plan are dropped.
  state.actionable.planVersion = (state.actionable.planVersion || 0) + 1;
}

function setPlanFromExplainResult(result, sourceType, anomaly = null, lineItem = null) {
  state.actionable.sourceType = sourceType;
  state.actionable.anomalyId = anomaly ? anomaly.id : null;
  state.actionable.lineItem = lineItem;
  resetInvestigation({
    summary: result.summary || '',
    steps: result.steps || [],
    suggested_action: result.suggested_action || '',
    filters: result.filters || (sourceType === 'logs' ? queryFromFilters() : null),
    sample_count: result.sample_count,
    anomaly: anomaly,
    lineItem: lineItem,
  });
  renderActionableWorkspace();
}

function openAnomalyInActionable(anomaly, { history = 'push' } = {}) {
  state.actionable.sourceType = 'anomaly';
  state.actionable.anomalyId = anomaly.id;
  state.actionable.lineItem = null;
  state.focusAnomalyId = anomaly.id;

  let steps = anomaly.ai_steps || [];
  if (!steps.length && anomaly.ai_suggested_action) {
    steps = [
      {
        title: 'Suggested Action',
        command: '',
        explanation: anomaly.ai_suggested_action,
        risk: 'read-only',
        action: null,
        is_supported: false,
      },
    ];
  }

  resetInvestigation({
    summary: anomaly.ai_summary || `Detected anomaly: ${anomalyTypeLabel(anomaly.type)} in ${anomaly.namespace || 'cluster'}. No AI summary yet; use the evidence checks below.`,
    steps: steps,
    suggested_action: anomaly.ai_suggested_action || '',
    evidence: anomaly.evidence,
    anomaly: anomaly,
  });
  switchTab('actionable', { history });
}

// A single log entry, without needing AI: the evidence checks for its pod.
function openLineInActionable(item, { history = 'push' } = {}) {
  state.actionable.sourceType = 'line';
  state.actionable.anomalyId = null;
  state.actionable.lineItem = item;
  state.focusAnomalyId = null;
  const where = `${item.namespace} · ${item.pod}/${item.container}`;
  resetInvestigation({
    summary: `Log entry from ${where} at ${formatDateTime(item.timestamp)} (${item.severity_bucket}). `
      + 'Use the evidence checks below, or "Explain this line" in Logs for AI-suggested steps.',
    steps: [],
    suggested_action: '',
    lineItem: item,
  });
  switchTab('actionable', { history });
}

function updateActionableSourceOptions() {
  const sel = el('actionableSourceSelect');
  if (!sel) return;
  const currentVal = sel.value;
  sel.innerHTML = '<option value="logs">Current Filtered Logs</option>';

  for (const anom of state.anomalies) {
    const opt = document.createElement('option');
    opt.value = `anomaly-${anom.id}`;
    const desc = anom.pod ? `${anom.namespace}/${anom.pod}` : (anom.namespace || 'cluster');
    opt.textContent = `Anomaly #${anom.id}: ${anomalyTypeLabel(anom.type)} (${desc})`;
    sel.appendChild(opt);
  }

  if (state.actionable.sourceType === 'anomaly' && state.actionable.anomalyId) {
    if (!sel.querySelector(`option[value="anomaly-${state.actionable.anomalyId}"]`)) {
      const opt = document.createElement('option');
      opt.value = `anomaly-${state.actionable.anomalyId}`;
      opt.textContent = `Anomaly #${state.actionable.anomalyId}`;
      sel.appendChild(opt);
    }
    sel.value = `anomaly-${state.actionable.anomalyId}`;
  } else if (state.actionable.sourceType === 'logs') {
    sel.value = 'logs';
  } else if (currentVal) {
    sel.value = currentVal;
  }
}

function copyToClipboard(text, btnEl) {
  if (!navigator.clipboard) return;
  navigator.clipboard.writeText(text).then(() => {
    const orig = btnEl.textContent;
    btnEl.textContent = 'Copied!';
    setTimeout(() => { btnEl.textContent = orig; }, 1500);
  }).catch(() => {});
}

// The exact command for an evidence check, resolved once by the server's
// validator (works even while running actions is disabled).
function checkValidation(step) {
  const key = JSON.stringify(step.action);
  const cache = state.actionable.validation;
  if (cache.has(key)) return cache.get(key);
  if (cache.size > 200) cache.clear();
  const entry = { status: 'pending', command: '', error: '' };
  cache.set(key, entry);
  postJson('/api/actions/validate', { action: step.action })
    .then((res) => { entry.status = 'ok'; entry.command = res.command || ''; })
    .catch((err) => { entry.status = 'error'; entry.error = err.message; })
    .finally(() => { if (state.activeTab === 'actionable') renderActionableWorkspace(); });
  return entry;
}

function getActionableStep(key) {
  const [kind, raw] = String(key).split(':');
  const index = Number(raw);
  if (kind === 'check') {
    const step = state.actionable.checks[index];
    if (!step) return null;
    const v = checkValidation(step);
    return { ...step, command: v.command, is_supported: v.status === 'ok', unsupported_reason: v.error };
  }
  return state.actionable.plan?.steps?.[index] || null;
}

function stepCardId(key) {
  return `step-card-${String(key).replace(':', '-')}`;
}

const STEP_STATUS_LABELS = {
  ready: 'Ready', validating: 'Validating…', running: 'Running…', success: 'Success', failed: 'Failed',
};

function renderStepCard(step, key, number) {
  const stepState = state.actionable.stepStates.get(key) || { status: 'ready' };
  const busy = stepState.status === 'running' || stepState.status === 'validating';
  const pendingCommand = String(key).startsWith('check:') && !step.command && step.is_supported !== false
    && !step.unsupported_reason;

  const card = document.createElement('div');
  card.className = `troubleshoot-step-card ${busy ? 'active-step' : ''}`;
  card.id = stepCardId(key);

  const head = document.createElement('div');
  head.className = 'step-card-header';
  const titleGroup = document.createElement('div');
  titleGroup.className = 'step-title-group';
  const indexBadge = document.createElement('span');
  indexBadge.className = 'step-index-badge';
  indexBadge.textContent = String(number);
  titleGroup.appendChild(indexBadge);
  const titleText = document.createElement('span');
  titleText.textContent = step.title || `Step ${number}`;
  titleGroup.appendChild(titleText);

  const badges = document.createElement('div');
  badges.className = 'step-badges';
  const risk = step.risk || 'read-only';
  const riskBadge = document.createElement('span');
  riskBadge.className = `badge-risk badge-risk-${risk}`;
  riskBadge.textContent = risk;
  const statusBadge = document.createElement('span');
  statusBadge.className = `badge-status badge-status-${busy ? 'running' : stepState.status}`;
  statusBadge.textContent = STEP_STATUS_LABELS[stepState.status] || stepState.status;
  badges.appendChild(riskBadge);
  badges.appendChild(statusBadge);
  head.appendChild(titleGroup);
  head.appendChild(badges);
  card.appendChild(head);

  const body = document.createElement('div');
  body.className = 'step-card-body';

  if (step.explanation) {
    const exp = document.createElement('div');
    exp.className = 'step-explanation';
    const prefix = document.createElement('span');
    prefix.className = 'step-explanation-prefix';
    prefix.textContent = 'Checks:';
    exp.appendChild(prefix);
    const text = document.createElement('span');
    text.textContent = ` ${step.explanation}`;
    exp.appendChild(text);
    body.appendChild(exp);
  }

  if (step.command || pendingCommand || step.unsupported_reason) {
    const cmdBox = document.createElement('div');
    cmdBox.className = 'step-command-box';
    const code = document.createElement('code');
    code.className = 'step-command-code';
    code.textContent = step.command || (pendingCommand ? 'Resolving the exact command…' : '(no runnable command)');
    const tools = document.createElement('div');
    tools.className = 'step-command-tools';

    if (step.command) {
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'ghost step-copy-btn';
      copyBtn.textContent = 'Copy';
      copyBtn.addEventListener('click', () => copyToClipboard(step.command, copyBtn));
      tools.appendChild(copyBtn);
    }

    if (!state.actionsEnabled) {
      const note = document.createElement('span');
      note.className = 'subtle';
      note.textContent = 'Running commands is disabled on this server — copy and run it yourself.';
      tools.appendChild(note);
    } else if (pendingCommand) {
      const note = document.createElement('span');
      note.className = 'subtle';
      note.textContent = 'Checking with the server…';
      tools.appendChild(note);
    } else if (!isRunnableStep(step)) {
      const note = document.createElement('span');
      note.className = 'subtle';
      note.textContent = step.unsupported_reason
        ? `Cannot be run from here: ${step.unsupported_reason}`
        : 'Not a supported diagnostic action — it cannot be run from here.';
      tools.appendChild(note);
    } else {
      const runBtn = document.createElement('button');
      runBtn.type = 'button';
      runBtn.className = `step-btn-run ${risk !== 'read-only' ? 'mutating' : ''}`;
      // One step at a time: also stops a double click from running it twice.
      runBtn.disabled = state.actionable.runningIndex !== null;
      if (busy || state.actionable.runningIndex === key) {
        runBtn.textContent = stepState.status === 'validating' ? 'Validating…' : 'Running…';
      } else if (stepState.status === 'success' || stepState.status === 'failed') {
        runBtn.textContent = 'Re-run';
      } else if (risk !== 'read-only') {
        runBtn.textContent = 'Confirm & Run';
      } else {
        runBtn.textContent = 'Run';
      }
      runBtn.addEventListener('click', () => executeActionableStep(key));
      tools.appendChild(runBtn);
    }
    cmdBox.appendChild(code);
    cmdBox.appendChild(tools);
    body.appendChild(cmdBox);

    // What the server will actually run, when it differs from the suggestion.
    if (step.exec_command && step.exec_command !== step.command) {
      const runsAs = document.createElement('div');
      runsAs.className = 'subtle';
      runsAs.textContent = `Runs as: ${step.exec_command}`;
      body.appendChild(runsAs);
    }
    if (Array.isArray(step.ignored_args) && step.ignored_args.length) {
      const ignored = document.createElement('div');
      ignored.className = 'subtle';
      ignored.textContent = `Not supported, left out: ${step.ignored_args.join(' ')}`;
      body.appendChild(ignored);
    }
  }

  if (stepState.status !== 'ready') body.appendChild(stepOutputMarkup(step, stepState));
  card.appendChild(body);
  return card;
}

function stepOutputMarkup(step, stepState) {
  const outContainer = document.createElement('div');
  outContainer.className = 'step-output-container';
  const outHead = document.createElement('div');
  outHead.className = 'step-output-head';
  const outTitle = document.createElement('span');
  outTitle.textContent = stepState.command || step.command || 'Output';
  const outMeta = document.createElement('div');
  outMeta.className = 'step-output-meta';
  if (stepState.ran_at) {
    const at = document.createElement('span');
    at.textContent = formatDateTime(stepState.ran_at, { date: false });
    outMeta.appendChild(at);
  }
  if (stepState.duration_ms !== undefined) {
    const duration = document.createElement('span');
    duration.textContent = `${stepState.duration_ms}ms`;
    outMeta.appendChild(duration);
  }
  if (stepState.exit_code !== undefined) {
    const exitCode = document.createElement('span');
    exitCode.className = stepState.exit_code === 0 ? 'step-exit-ok' : 'step-exit-error';
    exitCode.textContent = `Exit ${stepState.exit_code}`;
    outMeta.appendChild(exitCode);
  }
  if (stepState.output_truncated) {
    const cut = document.createElement('span');
    cut.className = 'step-output-truncated';
    cut.textContent = 'Output truncated';
    cut.title = 'The server keeps at most 256K characters per stream (1 MiB read); the command was stopped past that.';
    outMeta.appendChild(cut);
  }
  outHead.appendChild(outTitle);
  outHead.appendChild(outMeta);
  outContainer.appendChild(outHead);

  const outBody = document.createElement('pre');
  outBody.className = 'step-output-body';
  if (stepState.status === 'validating') {
    outBody.textContent = 'Validating the command with the server…';
    outBody.classList.add('empty-output');
  } else if (stepState.status === 'running') {
    outBody.textContent = 'Executing Kubernetes diagnostic action…';
    outBody.classList.add('empty-output');
  } else {
    const text = [stepState.stdout, stepState.stderr, stepState.error].filter(Boolean).join('\n\n');
    if (text) {
      outBody.textContent = text;
      if (stepState.status === 'failed') outBody.classList.add('step-output-error');
    } else {
      outBody.textContent = '(Command completed with no output)';
      outBody.classList.add('empty-output');
    }
  }
  outContainer.appendChild(outBody);
  return outContainer;
}

function actionableLinkButton(container, label, title, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'ghost row-detail-btn';
  btn.textContent = label;
  if (title) btn.title = title;
  btn.addEventListener('click', onClick);
  container.appendChild(btn);
}

function renderEvidenceLog(plan) {
  const log = el('actionableEvidenceLog');
  log.innerHTML = '';
  const entries = [...state.actionable.stepStates.entries()]
    .filter(([, st]) => st.ran_at)
    .sort((a, b) => a[1].ran_at - b[1].ran_at);
  if (!entries.length) {
    const empty = document.createElement('div');
    empty.className = 'subtle evidence-log-empty';
    empty.textContent = 'Nothing has been run yet. Results of suggested steps and evidence checks appear here in the order they ran.';
    log.appendChild(empty);
    return 0;
  }
  for (const [key, st] of entries) {
    const step = getActionableStep(key) || {};
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'evidence-log-row';
    row.title = 'Show this result';
    row.addEventListener('click', () => {
      const card = el(stepCardId(key));
      if (card) card.scrollIntoView({ block: 'center' });
    });
    const time = document.createElement('span');
    time.className = 'evidence-log-time';
    time.textContent = formatDateTime(st.ran_at, { date: false });
    const origin = document.createElement('span');
    origin.className = 'evidence-log-origin';
    origin.textContent = String(key).startsWith('check:') ? 'Check' : `Step ${Number(String(key).split(':')[1]) + 1}`;
    const title = document.createElement('span');
    title.className = 'evidence-log-title';
    title.textContent = `${step.title || ''} · ${st.command || ''}`;
    const outcome = document.createElement('span');
    outcome.className = `evidence-log-outcome ${st.status === 'success' ? 'ok' : 'failed'}`;
    outcome.textContent = st.status === 'success'
      ? (st.output_truncated ? 'ok · truncated' : 'ok')
      : (st.exit_code !== undefined ? `exit ${st.exit_code}` : 'error');
    row.append(time, origin, title, outcome);
    log.appendChild(row);
  }
  return entries.length;
}

function renderActionableWorkspace() {
  const emptyEl = el('actionableEmpty');
  const wsEl = el('actionableWorkspace');
  const descEl = el('actionableContextDesc');
  const plan = state.actionable.plan;

  if (!plan || !plan.summary) {
    emptyEl.hidden = false;
    wsEl.hidden = true;
    el('actionableRefreshLabel').textContent = 'Generate plan';
    descEl.textContent = 'Nothing under investigation yet';
    return;
  }

  emptyEl.hidden = true;
  wsEl.hidden = false;
  el('actionableRefreshLabel').textContent = 'Refresh plan';
  const steps = plan.steps || [];

  // Context description and the investigation's origin
  let origin = '';
  if (state.actionable.sourceType === 'anomaly' && plan.anomaly) {
    const anom = plan.anomaly;
    origin = `Anomaly #${anom.id} · ${anomalyTypeLabel(anom.type)} in ${anom.namespace || 'cluster'}${anom.pod ? `/${anom.pod}` : ''}`;
    descEl.textContent = `Investigating ${origin}`;
    el('actionableSummaryTitle').textContent = `Anomaly Investigation: ${anomalyTypeLabel(anom.type)}`;
  } else if (state.actionable.sourceType === 'line' && plan.lineItem) {
    const item = plan.lineItem;
    origin = `Log entry #${item.id} · ${item.namespace} · ${item.pod}/${item.container}`;
    descEl.textContent = 'Investigating single log record';
    el('actionableSummaryTitle').textContent = 'Log Record Investigation';
  } else {
    origin = `Filtered logs${plan.sample_count ? ` (${plan.sample_count} lines sampled)` : ''}`;
    descEl.textContent = 'Investigating Filtered Logs';
    el('actionableSummaryTitle').textContent = 'Filtered Logs Investigation';
  }

  // Tags
  const tagsEl = el('actionableTags');
  tagsEl.innerHTML = '';
  const addTag = (text) => {
    const tag = document.createElement('span');
    tag.className = 'troubleshoot-tag';
    tag.textContent = text;
    tagsEl.appendChild(tag);
  };
  const target = actionableTarget(plan);
  if (state.actionable.sourceType === 'anomaly' && plan.anomaly) {
    addTag(`type: ${plan.anomaly.type}`);
    if (plan.anomaly.severity) addTag(`sev: ${plan.anomaly.severity}`);
  } else if (plan.filters) {
    if (plan.filters.severity_bucket) addTag(`sev: ${plan.filters.severity_bucket}`);
    if (plan.sample_count) addTag(`sample: ${plan.sample_count} lines`);
  }
  if (target.namespace) addTag(`ns: ${target.namespace}`);
  if (target.pod) addTag(`pod: ${target.pod}`);
  if (target.container) addTag(`container: ${target.container}`);
  addTag(`${steps.length} steps`);

  el('actionableSummary').textContent = plan.summary;

  // Evidence Block (if anomaly)
  const evidenceEl = el('actionableEvidence');
  if (plan.anomaly?.evidence) {
    evidenceEl.hidden = false;
    const ev = { ...plan.anomaly.evidence };
    const sampleMsgs = ev.sample_messages || [];
    delete ev.sample_messages;
    delete ev.ai_error;
    let text = '';
    if (sampleMsgs.length) {
      text += `Sample messages:\n${sampleMsgs.map(m => '• ' + m).join('\n')}\n\n`;
    }
    if (Object.keys(ev).length) {
      text += `Evidence: ${JSON.stringify(ev, null, 2)}`;
    }
    evidenceEl.textContent = text.trim();
  } else {
    evidenceEl.hidden = true;
  }

  // Ways back to the data the investigation came from.
  const links = el('actionableLinks');
  links.innerHTML = '';
  if (plan.anomaly) {
    const anom = plan.anomaly;
    if (anomalyWindow(anom)) {
      actionableLinkButton(links, 'View logs for this window', 'The anomaly\'s namespace, pod and detection hour in Logs', () => openAnomalyLogs(anom));
    }
    actionableLinkButton(links, 'Show in Insights', '', () => {
      switchTab('insights', { history: null });
      updateUrl('push');
      focusAnomaly(anom.id).catch(() => {});
    });
  } else if (plan.lineItem) {
    const id = Number(plan.lineItem.id);
    actionableLinkButton(links, 'Show log context', 'Entries around this one from the same pod and container', () => {
      switchTab('logs', { history: null });
      openContext(id);
    });
  } else {
    actionableLinkButton(links, 'Back to logs', '', () => switchTab('logs'));
  }

  // Suggested steps
  const stepsList = el('actionableStepsList');
  stepsList.innerHTML = '';
  let successCount = 0;
  steps.forEach((step, index) => {
    const key = `plan:${index}`;
    if (state.actionable.stepStates.get(key)?.status === 'success') successCount++;
    stepsList.appendChild(renderStepCard(step, key, index + 1));
  });
  if (!steps.length) {
    const none = document.createElement('div');
    none.className = 'subtle';
    none.textContent = 'No suggested steps for this investigation. Use the evidence checks below.';
    stepsList.appendChild(none);
  }
  el('actionableStepsCount').textContent = `${successCount} of ${steps.length} steps completed`;
  el('actionableRunNextBtn').disabled = !steps.some((step) => isRunnableStep(step));

  // Evidence checks for the target pod / namespace
  const checksSection = el('actionableChecksSection');
  const checks = state.actionable.checks || [];
  checksSection.hidden = !checks.length;
  const checksList = el('actionableChecksList');
  checksList.innerHTML = '';
  if (checks.length) {
    const parts = [target.namespace && `namespace ${target.namespace}`, target.pod && `pod ${target.pod}`,
      target.container && `container ${target.container}`].filter(Boolean);
    el('actionableChecksTarget').textContent = `Registered read-only actions for ${parts.join(', ')}. Nothing runs until you click Run.`;
    checks.forEach((_, index) => {
      const key = `check:${index}`;
      checksList.appendChild(renderStepCard(getActionableStep(key), key, index + 1));
    });
  }

  const collected = renderEvidenceLog(plan);
  el('actionableFlow').textContent = `${origin} → ${steps.length} suggested step${steps.length === 1 ? '' : 's'}`
    + `${checks.length ? ` + ${checks.length} evidence checks` : ''} → ${collected} result${collected === 1 ? '' : 's'} collected`;
}

// A step can be run when it has a command the server's allowlist accepts.
// Plans saved before is_supported existed are left to the server to decide.
function isRunnableStep(step) {
  return Boolean(step && step.command) && step.is_supported !== false;
}

function postJson(url, payload) {
  return fetchJson(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

function askToConfirm(key, step, resolved, risk) {
  state.actionable.pendingMutation = {
    key, structured: resolved.structured, command: resolved.command, confirm_token: resolved.confirm_token,
  };
  el('confirmModalCommand').textContent = resolved.command;
  el('confirmModalText').textContent =
    `"${step.title || 'This step'}" (risk: ${risk}) may change cluster state. Exactly this command will run:`;
  el('actionConfirmModal').showModal();
}

// Validate first, then execute the exact structured action the server
// resolved; the command shown to the user is the server's, not the model's.
// `confirmed` is the pendingMutation the user approved in the dialog.
async function executeActionableStep(key, confirmed = null) {
  if (!state.actionsEnabled) return;
  if (state.actionable.runningIndex !== null) return;
  const step = getActionableStep(key);
  if (!step || !isRunnableStep(step)) return;
  const version = state.actionable.planVersion;
  const current = () => version === state.actionable.planVersion;
  const states = state.actionable.stepStates;

  state.actionable.runningIndex = key;
  let shownCommand = step.exec_command || step.command;
  try {
    let resolved = confirmed;
    if (!resolved) {
      states.set(key, { status: 'validating', command: shownCommand });
      renderActionableWorkspace();
      const check = await postJson('/api/actions/validate', { action: step.action || undefined, command: step.command });
      if (!current()) return;
      resolved = { structured: check.structured, command: check.command, confirm_token: check.confirm_token };
      shownCommand = check.command;
      const risk = [check.risk, step.risk].includes('high') ? 'high' : (check.risk !== 'read-only' ? check.risk : (step.risk || 'read-only'));
      if (check.is_mutating || risk !== 'read-only') {
        states.set(key, { status: 'ready' });
        askToConfirm(key, step, resolved, risk);
        return;
      }
    }

    shownCommand = resolved.command;
    states.set(key, { status: 'running', command: resolved.command });
    renderActionableWorkspace();
    // The server only runs a state-changing action with the single-use token
    // it issued for exactly this command.
    const res = await postJson('/api/actions/execute', {
      action: resolved.structured,
      confirmed: Boolean(confirmed),
      confirm_token: confirmed ? resolved.confirm_token : undefined,
    });
    if (!current()) return;

    if (res.requires_confirmation) {
      states.set(key, { status: 'ready' });
      askToConfirm(key, step, {
        structured: res.structured, command: res.command, confirm_token: res.confirm_token,
      }, res.risk || 'medium');
      return;
    }

    states.set(key, {
      status: res.success ? 'success' : 'failed',
      exit_code: res.exit_code,
      stdout: res.stdout || '',
      stderr: res.stderr || '',
      duration_ms: res.duration_ms || 0,
      command: res.command || resolved.command,
      output_truncated: Boolean(res.output_truncated),
      ran_at: Date.now(),
    });
  } catch (err) {
    if (!current()) return;
    states.set(key, {
      status: 'failed',
      stdout: '',
      stderr: '',
      error: `Not run: ${err.message}`,
      command: shownCommand,
      ran_at: Date.now(),
    });
  } finally {
    state.actionable.runningIndex = null;
    renderActionableWorkspace();
  }
}

// Runs the first suggested step that has not been attempted yet, on click.
// Evidence checks are never included; failed steps are not retried
// automatically (use Re-run on the step).
function runNextActionableStep() {
  const plan = state.actionable.plan;
  if (!plan || !plan.steps || state.actionable.runningIndex !== null) return;
  for (let i = 0; i < plan.steps.length; i++) {
    const key = `plan:${i}`;
    const st = state.actionable.stepStates.get(key);
    if (isRunnableStep(plan.steps[i]) && (!st || st.status === 'ready')) {
      executeActionableStep(key);
      return;
    }
  }
}

function resetActionableSteps() {
  state.actionable.stepStates.clear();
  renderActionableWorkspace();
}

// ─── Data loading ────────────────────────────────────────────────────────────

async function loadFacets() {
  renderFacets(await fetchJson('/api/facets'));
}

function updateHealthFromStatus(status) {
  if (status.database_error) {
    setHealth('error', 'Database error', `Database error: ${status.database_error}`);
    return;
  }
  const ingest = status.ingest || {};
  const cached = `Cached ${formatCount(status.total_records || 0)} rows from ${formatCount(status.total_objects || 0)} objects`;
  if (ingest.state === 'stalled') {
    setHealth('error', 'Ingest stalled', 'Ingestion stalled: the S3 poll loop has not completed recently');
  } else if (ingest.state === 'backfilling') {
    setHealth('warn', 'Backfilling', `Backfilling from S3: ${describePoll(ingest.current_poll)} · ${cached}`);
  } else if (ingest.state === 'stale') {
    const since = ingest.seconds_since_last_success;
    const age = Number.isFinite(since) ? ` for ${Math.round(since / 60)}m` : '';
    setHealth('warn', 'Ingest stale', `Ingestion stale: no successful S3 poll${age}${status.last_error ? ` (${status.last_error})` : ''}`);
  } else if (!status.total_records && status.last_error) {
    setHealth('error', 'Ingest error', `Ingestion error: ${status.last_error}`);
  } else if (!status.total_records) {
    setHealth('unknown', 'Waiting', 'Waiting for ingestion');
  } else if (ingest.failing_objects) {
    setHealth('warn', `${ingest.failing_objects} failing`, `${cached} · ${ingest.failing_objects} S3 object(s) failing, retrying`);
  } else {
    setHealth('ok', 'Ingest OK', cached);
  }
}

// "Load older" below the list: appends the next page to the same list (the
// button, or scrolling near it, loads one page at a time).
function resetOlderLogsState() {
  state.olderLoading = false;
  state.olderRequestId += 1;
  state.olderTrimmed = false;
  state.scrolledSincePage = false;
  el('loadMoreError').hidden = true;
  renderPager();
}

function renderPager() {
  const button = el('loadMore');
  button.hidden = !state.items.length;
  if (state.olderTrimmed) {
    button.disabled = false;
    button.textContent = 'Reload to see older lines';
  } else {
    button.disabled = state.olderLoading || !state.nextCursor;
    button.textContent = state.olderLoading ? 'Loading…' : state.nextCursor ? 'Load older' : 'No older lines in this range';
  }
}

async function loadOlderLogsPage() {
  if (state.olderTrimmed) {
    reloadLogs();
    return;
  }
  if (state.olderLoading || !state.nextCursor) return;
  const requestId = ++state.olderRequestId;
  state.olderLoading = true;
  el('loadMoreError').hidden = true;
  renderPager();
  try {
    const params = new URLSearchParams(queryFromFilters({ limit: String(LOG_PAGE_SIZE), cursor: state.nextCursor }));
    const data = await fetchJson(`/api/logs?${params.toString()}`);
    if (requestId !== state.olderRequestId) return;
    const known = new Set(state.items.map((item) => item.id));
    const older = (Array.isArray(data.items) ? data.items : []).filter((item) => !known.has(item.id));
    state.items = state.items.concat(older);
    state.nextCursor = data.next_cursor || null;
    state.hasMore = Boolean(data.has_more);
    state.scrolledSincePage = false;
    renderAll();
  } catch (err) {
    if (requestId !== state.olderRequestId) return;
    el('loadMoreError').textContent = `Could not load older lines: ${err.message}`;
    el('loadMoreError').hidden = false;
  } finally {
    if (requestId === state.olderRequestId) {
      state.olderLoading = false;
      renderPager();
    }
  }
}

// A failed load replaces the list with the error and a Retry.
function showLogsError(message) {
  if (!message) return;
  state.items = [];
  state.resultCounts = null;
  el('resultSummary').textContent = 'Load failed';
  setPanelState(el('rows'), 'error', { message, action: { label: 'Retry', onClick: () => reloadLogs() } });
  renderPager();
}

function setLogsLoading(loading) {
  el('rows').setAttribute('aria-busy', loading ? 'true' : 'false');
  if (!loading) return;
  el('resultSummary').textContent = '';
  el('rows').replaceChildren(panelStateNode('loading', { layout: 'rows', lines: 10 }));
}

// Loads the first page of the applied filters. Never rejects: a failed load
// is shown above the rows (the previous rows stay, labelled as such), so
// callers need no error handling of their own.
async function loadLogs() {
  const requestId = ++state.logsRequestId;
  state.tailRequestId += 1; // a tail response for the previous query must not land on this one
  refreshLiveEnd();
  state.logPanels.rangeTotal = null; // belongs to the previous query
  updateRangeChip();
  renderFilterChips();
  setLogsLoading(true);
  let data;
  try {
    const params = new URLSearchParams(queryFromFilters({ limit: String(LOG_PAGE_SIZE) }));
    data = await fetchJson(`/api/logs?${params.toString()}`);
  } catch (err) {
    if (requestId === state.logsRequestId) {
      setLogsLoading(false);
      showLogsError(`Could not load logs: ${err.message}.`);
    }
    return false;
  }
  if (requestId !== state.logsRequestId) return false;
  setLogsLoading(false);
  state.nextCursor = data.next_cursor || null;
  state.hasMore = Boolean(data.has_more);
  state.lastUpdatedAt = data.last_updated_at;
  state.items = Array.isArray(data.items) ? data.items : [];
  state.expandedRows.clear();
  clearPendingTail();
  resetOlderLogsState();
  el('logListHost').scrollTop = 0;
  renderAll();
  renderFreshness();
  // Tail from the newest row that existed when this query ran, whether or not
  // Live is on yet and whether or not the page matched anything.
  state.liveCursor = Number.isFinite(data.max_id) ? data.max_id : null;
  // Filters may have changed: refresh the dashboard now only if it is on
  // screen; otherwise mark it out of date so it reloads when opened.
  if (state.activeTab === 'dashboard') {
    loadDashboard().catch((err) => showToast(`Dashboard: ${err.message}`, { key: 'dashboard' }));
  } else {
    state.dashboard.loaded = false;
  }
  scheduleLogPanels();
  return true;
}

function compareNewestFirst(a, b) {
  if (a.timestamp !== b.timestamp) return a.timestamp < b.timestamp ? 1 : -1;
  return Number(b.id) - Number(a.id);
}

// Rows merged newest first by event time, each row once.
function mergeNewestItems(incoming, current) {
  const byId = new Map();
  for (const item of incoming.concat(current)) {
    if (!byId.has(item.id)) byId.set(item.id, item);
  }
  return Array.from(byId.values()).sort(compareNewestFirst);
}

// New tail rows wait behind the banner while the reader is busy: a row is
// open, or the list is scrolled away from its newest rows. Otherwise they
// go straight into the list.
function tailHeldBack() {
  return state.expandedRows.size > 0 || listScrolledAway();
}

function clearPendingTail() {
  state.pendingTail = [];
  state.pendingTruncated = false;
  el('newRowsBanner').classList.remove('show');
}

function showPendingBanner() {
  const count = state.pendingTail.length;
  // Announced once when rows start waiting, not on every poll after that.
  if (!el('newRowsBanner').classList.contains('show')) announce('New log lines are waiting above the list.');
  el('newRowsCount').textContent = `${formatCount(count)}${state.pendingTruncated ? '+' : ''}`;
  el('newRowsBanner').classList.add('show');
}

// Moves the held-back rows into the list. Past LOG_ROWS_MAX the oldest rows
// drop off the bottom, and "Load older" then reloads instead of paging on.
function flushPendingTail() {
  if (!state.pendingTail.length) return;
  state.items = mergeNewestItems(state.pendingTail, state.items);
  if (state.items.length > LOG_ROWS_MAX) {
    state.items = state.items.slice(0, LOG_ROWS_MAX);
    state.olderTrimmed = true;
    renderPager();
  }
  clearPendingTail();
  refreshLiveEnd();
  renderAll();
}

// Rows ingested since the last poll (by row id, so objects that arrive late
// with older timestamps are not skipped). The server returns the newest
// matches first; they are merged into the list in event-time order.
async function pollTail() {
  if (!el('live').checked) return;
  const requestId = ++state.tailRequestId;
  const extra = { limit: '200' };
  if (state.liveCursor !== null) extra.after_id = String(state.liveCursor);
  const params = new URLSearchParams(queryFromFilters(extra));
  const data = await fetchJson(`/api/tail?${params.toString()}`);
  if (requestId !== state.tailRequestId || !el('live').checked) return;
  dismissToast('tail');
  const hadCursor = state.liveCursor !== null;
  state.liveCursor = Number.isFinite(data.last_id) ? data.last_id : state.liveCursor;
  const items = Array.isArray(data.items) ? data.items : [];
  if (hadCursor && items.length) {
    state.pendingTail = mergeNewestItems(items, state.pendingTail);
    state.pendingTruncated = state.pendingTruncated || Boolean(data.truncated);
    scheduleLogPanels();
  }
  if (state.pendingTail.length) {
    if (tailHeldBack()) showPendingBanner();
    else flushPendingTail();
  }
  state.lastUpdatedAt = data.last_updated_at;
  renderFreshness();
}

function tailFailed(err) {
  showToast(`Live tail failed: ${err.message}. Retrying every 10 s.`, { key: 'tail' });
}

function startTailPolling() {
  stopTailPolling();
  state.tailRequestId += 1;
  state.liveTimer = window.setInterval(() => {
    if (document.hidden) return; // no polling in a background browser tab
    pollTail().catch(tailFailed);
    renderFreshness();
  }, 10000);
}

// Catch up at once when the tab is shown again instead of waiting up to 10s.
document.addEventListener('visibilitychange', () => {
  if (document.hidden || !state.liveTimer) return;
  pollTail().catch(tailFailed);
  renderFreshness();
});

function stopTailPolling() {
  if (state.liveTimer) window.clearInterval(state.liveTimer);
  state.liveTimer = null;
  state.tailRequestId += 1;
}

// ─── Field sidebar + histogram (Logs tab) ────────────────────────────────────
// Both follow the applied filters: every Logs reload schedules one refresh
// (debounced), and a newer refresh aborts the request still in flight.

const FIELD_SIDEBAR = [
  ['scope', 'Scope'],
  ['namespace', 'Namespace'],
  ['pod', 'Pod'],
  ['container', 'Container'],
  ['severity_bucket', 'Severity'],
];
const SEVERITY_NAMES = ['error', 'warning', 'info', 'debug', 'metrics'];
const HISTOGRAM_SEVERITIES = ['error', 'warning', 'info', 'debug'];

function scheduleLogPanels() {
  const panels = state.logPanels;
  window.clearTimeout(panels.timer);
  if (state.activeTab !== 'logs') {
    panels.stale = true; // refreshed when the Logs tab opens
    return;
  }
  panels.stale = false;
  panels.timer = window.setTimeout(() => {
    loadLogPanels();
  }, LOG_PANELS_DEBOUNCE_MS);
}

// Never rejects: each panel shows its own error.
async function loadLogPanels() {
  const panels = state.logPanels;
  if (panels.abort) panels.abort.abort();
  const controller = new AbortController();
  panels.abort = controller;
  panels.rangeTotal = null; // the total below is for the filters being loaded
  refreshLiveEnd();
  const qs = new URLSearchParams(queryFromFilters()).toString();
  const [fields, histogram] = await Promise.allSettled([
    fetchJson(`/api/fields?${qs}`, { signal: controller.signal }),
    fetchJson(`/api/histogram?${histogramQuery()}`, { signal: controller.signal }),
  ]);
  if (controller.signal.aborted) return; // superseded by a newer refresh
  panels.abort = null;
  if (fields.status === 'fulfilled') renderFieldSidebar(fields.value);
  else el('fieldList').innerHTML = `<div class="field-error">Could not load fields: ${escapeHtml(fields.reason.message)}</div>`;
  if (histogram.status === 'fulfilled') {
    renderHistogram(histogram.value);
  } else {
    panels.histogram = null;
    el('histogramBars').innerHTML = '';
    el('histogramSummary').textContent = `Could not load the histogram: ${histogram.reason.message}`;
  }
}

function currentFilterValue(field) {
  return el(field).value.trim();
}

function renderFieldSidebar(data) {
  const fields = (data && data.fields) || {};
  const html = FIELD_SIDEBAR.map(([field, label]) => {
    const info = fields[field] || { values: [] };
    const excluded = state.exclude[field];
    const active = currentFilterValue(field);
    const total = Number(info.total) || 0;
    const meta = info.partial
      ? 'timed out'
      : `${formatCount(info.distinct)} value${Number(info.distinct) === 1 ? '' : 's'} · ${formatCount(total)}`;
    const chips = excluded.map((value) => `
      <button type="button" class="field-chip" data-field-unexclude="${escapeHtml(field)}" data-value="${escapeHtml(value)}" title="Excluded — click to include again">
        ≠ ${escapeHtml(dashboardLabel(value))} <span aria-hidden="true">✕</span>
      </button>`).join('');
    const rows = (info.values || []).map((item) => {
      const value = String(item.value ?? '');
      const count = Number(item.count) || 0;
      const width = total > 0 ? Math.max(2, Math.round((count / total) * 100)) : 0;
      const isActive = active !== '' && active === value;
      const sevClass = field === 'severity_bucket' && SEVERITY_NAMES.includes(value) ? ` field-fill-${value}` : '';
      return `
        <button type="button" class="field-value${isActive ? ' active' : ''}" data-field="${escapeHtml(field)}" data-value="${escapeHtml(value)}" aria-pressed="${isActive ? 'true' : 'false'}"
          title="${escapeHtml(isActive ? 'Click to clear this filter' : 'Click to filter · Alt/Shift-click to exclude')}">
          <span class="field-value-label">${escapeHtml(dashboardLabel(value))}</span>
          <span class="field-value-count">${formatCount(count)}</span>
          <span class="field-value-track"><span class="field-value-fill${sevClass}" style="width:${width}%"></span></span>
        </button>`;
    }).join('');
    // A field without values (and nothing excluded) is left out.
    if (!rows && !chips && !info.partial) return '';
    const partial = info.partial ? '<div class="field-empty">Took too long; narrow the filters to see values.</div>' : '';
    return `
      <section class="field-group">
        <div class="field-group-head"><span class="field-name">${escapeHtml(label)}</span><span class="field-meta">${escapeHtml(meta)}</span></div>
        ${chips ? `<div class="field-chips">${chips}</div>` : ''}
        ${rows ? `<div class="field-values" role="group" aria-label="${escapeHtml(label)} values · arrow keys move">${rows}</div>` : ''}${partial}
      </section>`;
  }).join('');
  el('fieldList').innerHTML = html || '<div class="field-empty">No field values for these filters.</div>';
  // Each value list is one Tab stop (its selected value, else the first).
  for (const list of el('fieldList').querySelectorAll('.field-values')) {
    const buttons = Array.from(list.querySelectorAll('.field-value'));
    const current = buttons.find((button) => button.classList.contains('active')) || buttons[0];
    for (const button of buttons) button.tabIndex = button === current ? 0 : -1;
  }
  updateExcludedCount();
}

function updateExcludedCount() {
  const count = FILTER_EXCLUDES.reduce((sum, [field]) => sum + state.exclude[field].length, 0);
  const badge = el('fieldExcludedCount');
  badge.hidden = count === 0;
  badge.textContent = count ? `· ${count} excluded` : '';
}

function setFilterValue(field, value) {
  if (field === 'pod' || field === 'container') el(field).value = value;
  else setSelectValue(el(field), value);
}

// Click: filter on the value (again: clear that filter). Alt/Shift-click:
// exclude it (and drop the filter if it was the selected value).
function applyFieldValue(field, value, exclude) {
  const excluded = state.exclude[field];
  if (exclude) {
    if (!excluded.includes(value) && excluded.length < FIELD_EXCLUDE_MAX) excluded.push(value);
    if (currentFilterValue(field) === value) setFilterValue(field, '');
  } else {
    state.exclude[field] = excluded.filter((v) => v !== value);
    setFilterValue(field, currentFilterValue(field) === value ? '' : value);
  }
  reloadLogs();
}

// ─── Histogram chart ─────────────────────────────────────────────────────────

// Histogram query for the applied filters: about 40-60 bars for the range,
// aligned to the browser's local time (whole local hours and days).
const HISTOGRAM_TARGET_BARS = 60;
function histogramQuery() {
  return new URLSearchParams(queryFromFilters({
    target_buckets: String(HISTOGRAM_TARGET_BARS),
    tz_offset_min: String(-new Date().getTimezoneOffset()),
  })).toString();
}

// Vertical bars of /api/histogram buckets stacked by severity, with a
// local-time axis (never past now) and a hover tooltip. The Logs histogram
// selects a range by dragging (a click zooms to one bar); the Dashboard
// volume charts open a bar's logs on click. Keyboard: the bars are one Tab
// stop; arrow keys, Home and End move between them (each is labelled with
// its time span and count) and Enter opens the focused bar.
// `severities` limits the stack (the error chart shows errors only).
function createHistogramChart(root, { severities = null, drag = false, onSelect }) {
  const bars = root.querySelector('.histogram-bars');
  const tip = root.querySelector('.histogram-tooltip');
  const shown = severities || HISTOGRAM_SEVERITIES;
  const countOf = (b) => (severities
    ? severities.reduce((sum, sev) => sum + (Number(b[sev]) || 0), 0)
    : Number(b.total) || 0);
  const chart = { buckets: [], bucketMs: 60000, drag: null, active: -1 };

  const noun = severities ? `${severities.join(' + ')} lines` : 'entries';
  const bucketEnd = (bucket) => Math.min(Date.parse(bucket.t) + chart.bucketMs, Date.now());
  const hideTip = () => { tip.hidden = true; };
  const mark = (lo, hi) => {
    for (const col of bars.children) {
      const index = Number(col.dataset.i);
      col.classList.toggle('selected', index >= lo && index <= hi);
    }
  };
  const indexAt = (clientX) => {
    if (!chart.buckets.length) return null;
    const rect = bars.getBoundingClientRect();
    if (rect.width <= 0) return null;
    const index = Math.floor(((clientX - rect.left) / rect.width) * chart.buckets.length);
    return Math.min(chart.buckets.length - 1, Math.max(0, index));
  };
  const showTip = (index, clientX = null) => {
    const bucket = chart.buckets[index];
    if (!bucket) return;
    const lines = severities ? '' : shown
      .filter((sev) => Number(bucket[sev]) > 0)
      .map((sev) => `<div class="hist-tip-row"><span class="hist-tip-dot hist-${sev}"></span>${escapeHtml(sev)} <b>${formatCount(bucket[sev])}</b></div>`)
      .join('');
    tip.innerHTML = `
      <div class="hist-tip-time">${escapeHtml(formatSpan(bucket.t, bucketEnd(bucket)))}</div>
      <div class="hist-tip-row"><b>${formatCount(countOf(bucket))}</b> ${escapeHtml(noun)}</div>${lines}`;
    tip.hidden = false;
    const box = root.getBoundingClientRect();
    const col = bars.children[index];
    const x = clientX ?? (col ? col.getBoundingClientRect().left : box.left);
    tip.style.left = `${Math.min(Math.max(x - box.left + 12, 0), Math.max(0, box.width - tip.offsetWidth))}px`;
  };

  chart.render = (data) => {
    const buckets = Array.isArray(data?.buckets) ? data.buckets : [];
    chart.buckets = buckets;
    chart.bucketMs = (Number(data?.bucket_secs) || 60) * 1000;
    chart.drag = null;
    hideTip();
    // One Tab stop: the newest bar, or the one the reader moved to.
    chart.active = buckets.length ? Math.min(chart.active === -1 ? buckets.length - 1 : chart.active, buckets.length - 1) : -1;
    const max = buckets.reduce((m, b) => Math.max(m, countOf(b)), 0);
    bars.innerHTML = buckets.map((b, index) => {
      const count = countOf(b);
      const height = max > 0 && count > 0 ? Math.max(3, Math.round((count / max) * 100)) : 0;
      const parts = shown.map((sev) => [sev, Number(b[sev]) || 0]);
      if (!severities) parts.push(['other', Math.max(0, count - parts.reduce((sum, [, n]) => sum + n, 0))]);
      const segments = parts
        .filter(([, n]) => n > 0)
        .map(([sev, n]) => `<span class="hist-seg hist-${sev}" style="flex-grow:${n}"></span>`)
        .join('');
      const label = `${formatSpan(b.t, bucketEnd(b))}, ${formatCount(count)} ${noun}`;
      return `<div class="hist-col" data-i="${index}" role="button" tabindex="${index === chart.active ? 0 : -1}" aria-label="${escapeHtml(label)}"><div class="hist-stack" style="height:${height}%">${segments}</div></div>`;
    }).join('');
    root.querySelector('.histogram-from').textContent = buckets.length ? formatDateTime(buckets[0].t) : '';
    root.querySelector('.histogram-to').textContent = buckets.length
      ? formatDateTime(new Date(bucketEnd(buckets[buckets.length - 1])))
      : '';
    return buckets.reduce((sum, b) => sum + countOf(b), 0);
  };

  bars.addEventListener('pointerdown', (event) => {
    if (!drag || event.button !== 0) return;
    const index = indexAt(event.clientX);
    if (index === null) return;
    event.preventDefault();
    bars.setPointerCapture(event.pointerId);
    chart.drag = { from: index, to: index };
    mark(index, index);
  });
  bars.addEventListener('pointermove', (event) => {
    const index = indexAt(event.clientX);
    if (index === null) return;
    if (chart.drag && chart.drag.to !== index) {
      chart.drag.to = index;
      mark(Math.min(chart.drag.from, index), Math.max(chart.drag.from, index));
    }
    showTip(index, event.clientX);
  });
  bars.addEventListener('pointerup', () => {
    if (!chart.drag) return;
    const { from, to } = chart.drag;
    chart.drag = null;
    mark(-1, -1);
    onSelect(Math.min(from, to), Math.max(from, to));
  });
  bars.addEventListener('pointercancel', () => {
    chart.drag = null;
    mark(-1, -1);
  });
  bars.addEventListener('pointerleave', () => {
    if (!chart.drag && !bars.contains(document.activeElement)) hideTip();
  });
  if (!drag) {
    bars.addEventListener('click', (event) => {
      const index = indexAt(event.clientX);
      if (index !== null && countOf(chart.buckets[index]) > 0) onSelect(index, index);
    });
  }
  const focusBar = (index) => {
    const col = bars.children[index];
    if (!col) return;
    if (bars.children[chart.active]) bars.children[chart.active].tabIndex = -1;
    chart.active = index;
    col.tabIndex = 0;
    col.focus();
  };
  bars.addEventListener('keydown', (event) => {
    const n = chart.buckets.length;
    const index = Number(event.target.dataset?.i);
    if (!n || !Number.isInteger(index)) return;
    let next = null;
    if (event.key === 'ArrowRight') next = Math.min(n - 1, index + 1);
    else if (event.key === 'ArrowLeft') next = Math.max(0, index - 1);
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = n - 1;
    else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (drag || countOf(chart.buckets[index]) > 0) onSelect(index, index);
      return;
    }
    if (next === null) return;
    event.preventDefault();
    focusBar(next);
  });
  bars.addEventListener('focusin', (event) => {
    const index = Number(event.target.dataset?.i);
    if (!Number.isInteger(index)) return;
    mark(index, index);
    showTip(index);
  });
  bars.addEventListener('focusout', () => {
    if (chart.drag) return;
    mark(-1, -1);
    hideTip();
  });
  return chart;
}

let logsHistogramChart = null;

function renderHistogram(data) {
  const panels = state.logPanels;
  logsHistogramChart ||= createHistogramChart(el('histogram'), { drag: true, onSelect: applyHistogramSelection });
  const total = logsHistogramChart.render(data);
  panels.histogram = { buckets: logsHistogramChart.buckets, bucketMs: logsHistogramChart.bucketMs };
  panels.rangeTotal = total;
  panels.rangeTruncated = Boolean(data?.truncated);
  updateResultSummary();
  el('histogramSummary').textContent = panels.histogram.buckets.length
    ? `${formatCount(total)} entries · ${formatBucketSize(panels.histogram.bucketMs)} buckets${data.truncated ? ' · oldest buckets omitted' : ''}`
    : 'No entries in this range';
  updateHistogramReset();
}

function formatBucketSize(ms) {
  const minutes = Math.round(ms / 60000);
  return minutes >= 60 ? `${minutes / 60}h` : `${minutes}m`;
}

// A drag selects [first bucket, last bucket + size); a click zooms to one bucket.
function applyHistogramSelection(from, to) {
  const hist = state.logPanels.histogram;
  if (!hist) return;
  const lo = hist.buckets[Math.min(from, to)];
  const hi = hist.buckets[Math.max(from, to)];
  if (!lo || !hi) return;
  if (!state.logPanels.prevRange) state.logPanels.prevRange = snapshotRange();
  setExactRange(new Date(lo.t).toISOString(), new Date(Date.parse(hi.t) + hist.bucketMs).toISOString());
  reloadLogs();
}

function snapshotRange() {
  return {
    preset: el('rangePreset').value,
    rangeExact: state.rangeExact ? { ...state.rangeExact } : null,
    start: el('start').value,
    end: el('end').value,
    endIsLive: state.endIsLive,
  };
}

// Back to the range before the first zoom (relative presets re-anchor to
// now); without one, back to Today.
function resetHistogramRange() {
  const prev = state.logPanels.prevRange;
  state.logPanels.prevRange = null;
  if (prev && RANGE_PRESETS[prev.preset]) {
    el('rangePreset').value = prev.preset;
    RANGE_PRESETS[prev.preset].apply();
  } else if (prev) {
    el('rangePreset').value = prev.preset;
    el('start').value = prev.start;
    el('end').value = prev.end;
    state.endIsLive = prev.endIsLive;
    state.rangeExact = prev.rangeExact;
  } else {
    el('rangePreset').value = 'today';
    setDefaultDateRange();
  }
  reloadLogs();
}

function updateHistogramReset() {
  el('histogramReset').hidden = !(state.logPanels.prevRange || state.rangeExact);
}

// A range picked outside the histogram ends any zoom.
function forgetHistogramZoom() {
  state.logPanels.prevRange = null;
}

// ─── Pipeline health (from /api/status) ──────────────────────────────────────

const TONE_RANK = { ok: 0, info: 0, unknown: 1, warn: 2, error: 3 };

function worstTone(...tones) {
  return tones.reduce((a, b) => (TONE_RANK[b] > TONE_RANK[a] ? b : a), 'ok');
}

function formatDuration(totalSeconds) {
  if (!Number.isFinite(totalSeconds)) return '—';
  const s = Math.max(0, Math.round(totalSeconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

// Seconds since an ISO time (negative when it lies in the future), or null.
function secondsSince(iso) {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  return Number.isFinite(t) ? (Date.now() - t) / 1000 : null;
}

function describeAge(iso) {
  const age = secondsSince(iso);
  if (age === null) return 'never';
  if (age < -60) return `${formatDuration(-age)} ahead of this browser's clock`;
  return `${formatDuration(Math.max(0, age))} ago`;
}

function formatBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

function pipelineCard(title, tone, stateLabel) {
  const card = document.createElement('section');
  card.className = `pipeline-card tone-${tone}`;
  const head = document.createElement('div');
  head.className = 'pipeline-card-head';
  const h = document.createElement('h3');
  h.textContent = title;
  const pill = document.createElement('span');
  pill.className = `pipeline-state tone-${tone}`;
  pill.textContent = stateLabel;
  head.append(h, pill);
  const body = document.createElement('dl');
  body.className = 'pipeline-kv';
  card.append(head, body);
  return { card, body };
}

function kvRow(body, label, value, tone = '') {
  const dt = document.createElement('dt');
  dt.textContent = label;
  const dd = document.createElement('dd');
  dd.textContent = value === null || value === undefined || value === '' ? '—' : String(value);
  if (tone) dd.className = `tone-${tone}`;
  body.append(dt, dd);
}

function kvBlock(card, label, text, tone = '') {
  const wrap = document.createElement('div');
  wrap.className = 'pipeline-block';
  const l = document.createElement('div');
  l.className = 'detail-label';
  l.textContent = label;
  const pre = document.createElement('pre');
  pre.className = `pipeline-pre${tone ? ` tone-${tone}` : ''}`;
  pre.textContent = String(text).slice(0, 2000);
  wrap.append(l, pre);
  card.appendChild(wrap);
}

function kvTable(card, label, headers, rows) {
  const wrap = document.createElement('div');
  wrap.className = 'pipeline-block';
  const l = document.createElement('div');
  l.className = 'detail-label';
  l.textContent = label;
  const table = document.createElement('table');
  table.className = 'pipeline-table';
  const thead = document.createElement('tr');
  for (const h of headers) {
    const th = document.createElement('th');
    th.textContent = h;
    thead.appendChild(th);
  }
  table.appendChild(thead);
  for (const row of rows) {
    const tr = document.createElement('tr');
    for (const cell of row) {
      const td = document.createElement('td');
      td.textContent = cell === null || cell === undefined ? '—' : String(cell);
      tr.appendChild(td);
    }
    table.appendChild(tr);
  }
  wrap.append(l, table);
  card.appendChild(wrap);
}

const INGEST_STATES = {
  ok: ['ok', 'Healthy'],
  degraded: ['warn', 'Degraded'],
  stale: ['error', 'Stale'],
  stalled: ['error', 'Stalled'],
  backfilling: ['warn', 'Backfilling'],
  stopped: ['error', 'Stopped'],
  starting: ['unknown', 'Starting'],
  unknown: ['unknown', 'Unknown'],
};

// One long poll's progress: "running 3h 2m · 8,280 new objects (14,000 records)".
function describePoll(poll) {
  if (!poll) return 'poll in progress';
  return `running ${formatDuration(poll.seconds_running)} · ${formatCount(poll.objects_ingested || 0)} new objects `
    + `(${formatCount(poll.records_ingested || 0)} records) of ${formatCount(poll.objects_listed || 0)} listed`;
}

function renderIngestCard(status) {
  const ingest = status.ingest || {};
  const [tone, label] = INGEST_STATES[ingest.state] || ['unknown', ingest.state ? String(ingest.state) : 'Unknown'];
  const { card, body } = pipelineCard('Ingestion (S3 → cache)', tone, label);
  kvRow(body, 'Last successful poll', status.last_successful_ingest_at
    ? describeAge(status.last_successful_ingest_at) : 'never', status.last_successful_ingest_at ? '' : 'warn');
  kvRow(body, 'Last poll finished', Number.isFinite(ingest.seconds_since_last_poll)
    ? `${formatDuration(ingest.seconds_since_last_poll)} ago` : 'not yet');
  const poll = ingest.current_poll;
  if (poll) {
    kvRow(body, 'Current poll', describePoll(poll), ingest.state === 'backfilling' ? 'warn' : '');
    if (poll.current_key) kvRow(body, 'Reading', poll.current_key);
  }
  kvRow(body, 'S3 ingest every', ingest.poll_interval_secs
    ? `${ingest.poll_interval_secs}s · stale after ${formatDuration(ingest.stale_after_secs)}` : '—');
  // Ingestion lag: how far the newest cached data trails the clock.
  const eventAge = secondsSince(status.latest_record_timestamp);
  const lagTone = eventAge === null ? 'unknown'
    : eventAge > (ingest.stale_after_secs || 300) * 2 ? 'warn' : '';
  kvRow(body, 'Newest cached event', status.latest_record_timestamp
    ? `${describeAge(status.latest_record_timestamp)} (${formatDateTime(status.latest_record_timestamp)})` : 'no records', lagTone);
  kvRow(body, 'Newest S3 object ingested', status.last_object_last_modified
    ? describeAge(status.last_object_last_modified) : 'unknown');
  kvRow(body, 'Cached', status.total_records !== undefined
    ? `${formatCount(status.total_records)} records from ${formatCount(status.total_objects)} objects` : '—');
  const failing = Number(ingest.failing_objects || 0);
  kvRow(body, 'Objects failing (retrying)', ingest.failing_objects === undefined ? '—' : formatCount(failing), failing ? 'warn' : '');
  const latest = ingest.latest_failure;
  if (latest) {
    const next = secondsSince(latest.next_attempt_at);
    const nextText = next === null ? 'unknown' : next >= 0 ? 'due now' : `in ${formatDuration(-next)}`;
    kvRow(body, 'Latest failing object', `${latest.key} · attempt ${latest.attempts} · next retry ${nextText}`, 'warn');
  }
  const byPrefix = Array.isArray(ingest.failures_by_prefix) ? ingest.failures_by_prefix : [];
  const prefixErrors = Array.isArray(status.prefix_errors) ? status.prefix_errors : [];
  if (prefixErrors.length) {
    kvTable(card, 'Listing errors in the last poll', ['Prefix', 'Error'],
      prefixErrors.map((p) => [p.prefix === '*' ? '(whole poll)' : p.prefix, p.error]));
  }
  if (byPrefix.length) {
    kvTable(card, 'Failing objects by prefix', ['Prefix', 'Objects', 'Max attempts', 'Next retry'],
      byPrefix.map((p) => [p.prefix, p.count, p.max_attempts, p.next_attempt_at ? formatDateTime(p.next_attempt_at) : '—']));
  }
  if (status.last_error) kvBlock(card, 'Last poll error', status.last_error, tone === 'ok' ? 'warn' : tone);
  for (const warning of status.config_warnings || []) kvBlock(card, 'Configuration', warning, 'warn');
  return { card, tone };
}

function renderInsightsCard(status) {
  const ins = status.insights;
  if (!ins) {
    const { card } = pipelineCard('Insights', 'unknown', 'Unknown');
    return { card, tone: 'unknown' };
  }
  let tone = 'ok';
  let label = 'Healthy';
  const runAge = secondsSince(ins.last_run_at);
  const interval = Number(ins.detect_interval_secs) || 300;
  if (!ins.enabled) { tone = 'unknown'; label = 'Disabled'; }
  else if (!ins.running) { tone = 'error'; label = 'Not running'; }
  else if (ins.consecutive_failures > 0) { tone = 'error'; label = `Failing (${ins.consecutive_failures}×)`; }
  else if (runAge === null) { tone = 'unknown'; label = 'Not run yet'; }
  else if (runAge > interval * 3) { tone = 'warn'; label = 'Late'; }
  else if (ins.learning) { tone = 'info'; label = 'Learning'; }
  const { card, body } = pipelineCard('Insights (anomaly detection)', tone, label);
  if (ins.enabled) {
    kvRow(body, 'Last run', ins.last_run_at ? `${describeAge(ins.last_run_at)} · every ${formatDuration(interval)}` : 'not yet');
    kvRow(body, 'Duration', Number.isFinite(ins.last_duration_ms) ? `${formatCount(ins.last_duration_ms)} ms` : '—');
    const counts = ins.last_counts || {};
    const countText = Object.keys(counts).length
      ? Object.entries(counts).map(([k, v]) => `${k.replace('anomalies_', '')} ${v}`).join(' · ')
      : '—';
    kvRow(body, 'Last run results', countText);
    if (ins.learning) {
      const have = Number.isFinite(ins.history_hours) ? `${ins.history_hours}h` : 'no';
      const need = Number.isFinite(ins.min_baseline_hours) ? ` of the ${ins.min_baseline_hours}h needed` : '';
      kvRow(body, 'Baseline history', `${have} of history${need}; rate-based detectors wait until then`, 'info');
    } else if (Number.isFinite(ins.history_hours)) {
      kvRow(body, 'Baseline history', `${ins.history_hours}h available`);
    }
    kvRow(body, 'Consecutive failures', String(ins.consecutive_failures || 0), ins.consecutive_failures ? 'error' : '');
    if (Number(ins.future_dated_records) > 0) {
      kvRow(body, 'Future-dated records', `${formatCount(ins.future_dated_records)} (clock skew? never evaluated)`, 'warn');
    }
  }
  if (ins.last_error) kvBlock(card, `Last detection error${ins.last_error_at ? ` (${describeAge(ins.last_error_at)})` : ''}`, ins.last_error, 'error');
  for (const warning of status.ai_warnings || []) {
    kvBlock(card, 'AI', warning, 'warn');
    tone = worstTone(tone, 'warn');
  }
  if (ins.last_ai_error) {
    kvBlock(card, `Last AI summary error${ins.last_ai_error_at ? ` (${describeAge(ins.last_ai_error_at)})` : ''}`, ins.last_ai_error, 'warn');
    tone = worstTone(tone, 'warn');
  }
  return { card, tone };
}

function renderStorageCard(status) {
  const st = status.storage || {};
  let tone = 'ok';
  let label = 'Healthy';
  if (status.database_error) { tone = 'error'; label = 'Database error'; }
  else if (st.disk_low) { tone = 'error'; label = 'Low disk'; }
  else if (st.fts_migration?.last_error) { tone = 'warn'; label = 'Migration paused'; }
  else if (st.db_bytes === undefined) { tone = 'unknown'; label = 'Unknown'; }
  const { card, body } = pipelineCard('Storage (SQLite cache)', tone, label);
  if (status.database_error) kvBlock(card, 'Database error', status.database_error, 'error');
  kvRow(body, 'Database size', formatBytes(st.db_bytes));
  const walTone = Number(st.wal_bytes) > 64 * 1024 * 1024 && Number(st.wal_bytes) > Number(st.db_bytes) * 0.25 ? 'warn' : '';
  kvRow(body, 'WAL size', formatBytes(st.wal_bytes), walTone);
  kvRow(body, 'Reusable free space in file', formatBytes(st.free_page_bytes));
  if (st.disk_free_bytes !== undefined) {
    const pct = st.disk_total_bytes ? ` (${Math.round((st.disk_free_bytes / st.disk_total_bytes) * 100)}%)` : '';
    kvRow(body, 'Volume free', `${formatBytes(st.disk_free_bytes)} of ${formatBytes(st.disk_total_bytes)}${pct}`, st.disk_low ? 'error' : '');
  } else {
    kvRow(body, 'Volume free', 'unknown', 'unknown');
  }
  kvRow(body, 'Journal mode', st.journal_mode);
  const layouts = { external: 'Current', migrating: 'Migrating from an older layout', '': 'Unavailable (substring search)' };
  kvRow(body, 'Search index', st.fts_layout !== undefined ? (layouts[st.fts_layout] || st.fts_layout) : '—',
    st.fts_layout === 'migrating' ? 'info' : '');
  if (st.fts_migration) {
    kvRow(body, 'Index migration', `${formatCount(st.fts_migration.rows_remaining)} rows remaining`, 'info');
    if (st.fts_migration.last_error) kvBlock(card, 'Index migration error (retrying)', st.fts_migration.last_error, 'warn');
  }
  if (st.disk_low) {
    kvBlock(card, 'Low disk', 'Less than 256 MiB or 5% free on the database volume. Writes fail when it fills: ingest stops advancing (nothing is skipped) until space is freed.', 'error');
  }
  return { card, tone };
}

// Alert channels (from /api/alerts/channels) and the anomaly notices sent to
// Mattermost, in one card.
function renderNotificationsCard(status) {
  const n = status.notifications;
  const channels = state.pipeline.channels;
  if (!n && !channels) return null;
  if (!n) {
    const { card, body } = pipelineCard('Notification channels', 'ok', channelsSummary(channels).short);
    kvRow(body, 'Alert channels', channelsSummary(channels).long);
    return { card, tone: 'ok' };
  }
  let tone = 'ok';
  let label = 'Delivering';
  if (n.status_error) { tone = 'unknown'; label = 'Unknown'; }
  else if (!n.enabled) { tone = 'unknown'; label = 'Off'; }
  else if (!n.configured) { tone = 'error'; label = 'Webhook missing'; }
  else if (!n.running) { tone = 'error'; label = 'Not running'; }
  else if (n.last_problem?.status === 'failed') { tone = 'warn'; label = 'Some failed'; }
  else if (n.last_problem) { tone = 'warn'; label = 'Retrying'; }
  const { card, body } = pipelineCard('Notification channels', tone, `${channelsSummary(channels).short} · notices ${label.toLowerCase()}`);
  kvRow(body, 'Alert channels', channelsSummary(channels).long);
  if (!n.enabled) {
    kvRow(body, 'Anomaly notices', 'Off in configuration (webapp.mattermost.enabled)');
    return { card, tone: 'ok' }; // off by choice is not a fault
  }
  kvRow(body, 'Anomaly notices', `Mattermost · ${label}`, tone === 'ok' ? '' : tone);
  if (!n.configured) {
    kvRow(body, 'Status', 'Enabled, but the webhook URL environment variable is empty or not an http(s) URL; nothing is sent', 'error');
  }
  kvRow(body, 'Minimum urgency', n.min_urgency);
  kvRow(body, 'Investigation links', n.links ? 'included' : 'not included (link_base_url not set)', n.links ? '' : 'info');
  const c = n.counts || {};
  kvRow(body, 'Sent / pending / failed', `${c.sent || 0} / ${c.pending || 0} / ${c.failed || 0}`, c.failed ? 'warn' : '');
  kvRow(body, 'Suppressed recurrences', String(c.suppressed || 0));
  kvRow(body, 'Last sent', n.last_sent_at ? describeAge(n.last_sent_at) : 'never');
  kvRow(body, 'Last check', n.last_run_at ? describeAge(n.last_run_at) : 'not yet');
  if (n.last_run_error) kvBlock(card, 'Last run error', n.last_run_error, 'warn');
  if (n.last_problem) {
    const p = n.last_problem;
    kvBlock(card, `Delivery problem (anomaly #${p.anomaly_id}, ${p.status}, ${p.attempts} attempts${p.last_attempt_at ? `, ${describeAge(p.last_attempt_at)}` : ''})`,
      p.last_error || '', p.status === 'failed' ? 'warn' : 'info');
  }
  return { card, tone };
}

function pipelineOverall(status) {
  if (!status) return 'unknown';
  const ingestTone = (INGEST_STATES[status.ingest?.state] || ['unknown'])[0];
  const tones = [ingestTone];
  if (status.database_error || status.storage?.disk_low) tones.push('error');
  const ins = status.insights;
  if (ins?.enabled && (!ins.running || ins.consecutive_failures > 0)) tones.push('error');
  const n = status.notifications;
  if (n?.enabled && (!n.configured || !n.running)) tones.push('error');
  return worstTone(...tones);
}

function updatePipelineBadge() {
  const badge = el('pipelineBadge');
  const fetchAge = state.pipeline.fetchedAt ? Date.now() - state.pipeline.fetchedAt : Infinity;
  const tone = state.lastStatus ? pipelineOverall(state.lastStatus) : 'unknown';
  const show = tone === 'error' || tone === 'warn' || Boolean(state.pipeline.error) || fetchAge > BACKGROUND_STATUS_REFRESH_MS * 2;
  badge.hidden = !show;
  badge.textContent = '!';
  badge.title = state.pipeline.error ? 'Status could not be loaded' : `Pipeline ${tone}`;
}

function renderPipeline() {
  const content = el('pipelineContent');
  const banner = el('pipelineBanner');
  const status = state.lastStatus;
  const fetchedAt = state.pipeline.fetchedAt;
  const fetchAge = fetchedAt ? Date.now() - fetchedAt : null;
  const stale = fetchAge === null || fetchAge > STATUS_STALE_MS;

  el('pipelineFetched').textContent = state.pipeline.loading
    ? 'Checking…'
    : fetchedAt
      ? `Checked ${formatDuration(fetchAge / 1000)} ago · refreshes every ${PIPELINE_REFRESH_MS / 1000}s while open`
      : 'Not checked yet';

  if (!status) {
    banner.hidden = true;
    if (state.pipeline.error) {
      setPanelState(content, 'error', {
        message: `Status unavailable: ${state.pipeline.error}`,
        action: { label: 'Retry', onClick: () => refreshStatus().catch(() => {}) },
      });
    } else {
      content.replaceChildren(panelStateNode('loading', { layout: 'cards', lines: 4 }));
    }
    return;
  }

  content.innerHTML = '';
  const cards = [renderIngestCard(status), renderInsightsCard(status), renderStorageCard(status)];
  const notifications = renderNotificationsCard(status);
  if (notifications) cards.push(notifications);
  for (const c of cards) content.appendChild(c.card);

  const overall = worstTone(...cards.map((c) => c.tone));
  const problems = [];
  if (state.pipeline.error) problems.push(`the last refresh failed (${state.pipeline.error}); showing data from ${formatDuration(fetchAge / 1000)} ago`);
  else if (stale) problems.push(`this data is ${formatDuration(fetchAge / 1000)} old`);
  const tone = problems.length ? worstTone(overall, 'warn') : overall;
  const summary = {
    ok: 'All pipeline stages report healthy.',
    info: 'Pipeline healthy; see the notes below.',
    unknown: 'Some stages have not reported yet — not confirmed healthy.',
    warn: 'Pipeline running with warnings.',
    error: 'Pipeline problem: see the red items below.',
  }[overall];
  banner.hidden = false;
  banner.className = `pipeline-banner tone-${tone}`;
  banner.textContent = problems.length ? `${summary} Note: ${problems.join('; ')}.` : summary;
  if (state.pipeline.error) {
    // The last data stays on screen; the failed refresh can be retried.
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'ghost panel-state-action pipeline-retry';
    retry.textContent = 'Retry';
    retry.addEventListener('click', () => refreshStatus().catch(() => {}));
    banner.append(' ', retry);
  }
}

// "2 channels (Mattermost, Slack)" for the Notification channels card.
function channelsSummary(channels) {
  if (!Array.isArray(channels)) return { short: 'channels unknown', long: 'Could not load the alert channels' };
  if (!channels.length) return { short: 'no channels', long: 'None yet: add one under Alerts → Channels' };
  const types = [...new Set(channels.map((c) => String(c.type || 'webhook')))].join(', ');
  const word = channels.length === 1 ? 'channel' : 'channels';
  return { short: `${channels.length} ${word}`, long: `${channels.length} ${word} (${types})` };
}

async function loadPipelineChannels() {
  try {
    const data = await fetchJson('/api/alerts/channels');
    state.pipeline.channels = Array.isArray(data.channels) ? data.channels : [];
  } catch (_) {
    state.pipeline.channels = null;
  }
  if (state.activeTab === 'pipeline') renderPipeline();
}

async function refreshStatus() {
  const requestId = ++state.pipeline.requestId;
  state.pipeline.loading = true;
  if (state.activeTab === 'pipeline') renderPipeline();
  try {
    const status = await fetchJson('/api/status');
    if (requestId !== state.pipeline.requestId) return status;
    state.lastStatus = status;
    applyAiStatus(status);
    updateAlertsBadge(status);
    state.pipeline.fetchedAt = Date.now();
    state.pipeline.error = '';
    updateHealthFromStatus(status);
    return status;
  } catch (err) {
    if (requestId === state.pipeline.requestId) state.pipeline.error = err.message;
    throw err;
  } finally {
    if (requestId === state.pipeline.requestId) {
      state.pipeline.loading = false;
      if (state.activeTab === 'pipeline') renderPipeline();
      updatePipelineBadge();
    }
  }
}

function startPipelinePolling() {
  stopPipelinePolling();
  loadPipelineChannels();
  const fresh = state.pipeline.fetchedAt && Date.now() - state.pipeline.fetchedAt < 10000;
  if (fresh) renderPipeline();
  else refreshStatus().catch(() => {});
  state.pipeline.timer = window.setInterval(() => {
    if (document.hidden) return; // no polling in a background browser tab
    refreshStatus().catch(() => {});
  }, PIPELINE_REFRESH_MS);
}

function stopPipelinePolling() {
  if (state.pipeline.timer) window.clearInterval(state.pipeline.timer);
  state.pipeline.timer = null;
}

// Keeps the header and the Pipeline badge roughly current without the
// Pipeline tab open; /api/status counts rows, so this stays infrequent.
function startBackgroundStatusRefresh() {
  if (state.pipeline.backgroundTimer) return;
  state.pipeline.backgroundTimer = window.setInterval(() => {
    if (document.hidden || state.activeTab === 'pipeline') return;
    refreshStatus().catch(() => {});
  }, BACKGROUND_STATUS_REFRESH_MS);
}

el('refreshPipeline').addEventListener('click', () => {
  refreshStatus().catch(() => {});
});

// ─── Shareable URL state ─────────────────────────────────────────────────────
// The address bar holds the investigation: tab, filters, time range and the
// selected entry or anomaly, so a copied link reopens the same view. Only
// identifiers and the operator's own filter values are stored, never log
// content. The URL is the single persisted source (no local storage); it is
// applied on load and on back/forward. Navigations (tab, applied filters,
// drilldowns, opening context) add a history entry; refinements (context
// size, expanding an anomaly) replace the current one.
//
//   tab     dashboard | insights | actionable | alerts | pipeline   (logs when absent)
//   scope, ns, pod, ctr, sev, q                             filters
//   qmode   raw: q is full-text query syntax (phrase when absent)
//   xscope, xns, xpod, xctr, xsev   values left out, comma-separated
//   range   1h | 6h | 24h | 7d | all   (today when absent; relative to "now")
//   from, to   ISO-8601 UTC, [from, to) — an exact range (either may be absent)
//   rec     log entry id whose context is open (Logs)
//   ctx     10 | 25 | 50 lines each side;  ctxall=1: context ignores the range
//   anomaly anomaly id (expanded in Insights, or investigated in Actionable)
//   tier    VulnScan risk tier: critical | high | medium | low | all  (critical+high when absent)
//   vns     VulnScan namespace;  kev=1: KEV only;  resolved=1: include resolved
//   line    log entry id investigated in Actionable
//   view    open saved view id (its filters are the ones above; a difference
//           marks the view as modified)

const URL_RANGES = ['today', '1h', '6h', '24h', '7d', 'all'];
const URL_FILTERS = [
  ['scope', 'scope', 100],
  ['ns', 'namespace', 253],
  ['pod', 'pod', 253],
  ['ctr', 'container', 253],
  ['sev', 'severity_bucket', 64],
];
const URL_EXCLUDE_MAX_LENGTH = { scope: 100, namespace: 253, pod: 253, container: 253, severity_bucket: 64 };
const URL_ID_RE = /^\d{1,15}$/;

function cleanParam(value, maxLength) {
  if (typeof value !== 'string') return '';
  const text = value.trim();
  if (!text || text.length > maxLength || /[\u0000-\u001f\u007f]/.test(text)) return '';
  return text;
}

function cleanTime(value) {
  const text = cleanParam(value, 40);
  if (!text) return '';
  const date = new Date(text);
  const ms = date.getTime();
  if (!Number.isFinite(ms) || date.getUTCFullYear() < 2000 || date.getUTCFullYear() > 2100) return '';
  return date.toISOString();
}

function cleanId(value) {
  const text = cleanParam(value, 15);
  return URL_ID_RE.test(text) ? Number(text) : null;
}

function parseUrlState(search) {
  let params;
  try {
    params = new URLSearchParams(search);
  } catch (_) {
    params = new URLSearchParams();
  }
  const out = { tab: 'logs', filters: {}, exclude: {}, q: '', qmode: 'phrase', range: null, from: '', to: '', rec: null, ctx: 10, ctxAll: false, anomaly: null, line: null, view: null,
    vuln: { tier: VULN_DEFAULT_TIER, namespace: '', kev: false, resolved: false } };
  const tab = params.get('tab');
  if (TABS.includes(tab)) out.tab = tab;
  for (const [key, field, max] of URL_FILTERS) {
    const value = cleanParam(params.get(key), max);
    if (value) out.filters[field] = value;
  }
  for (const [field, param] of FILTER_EXCLUDES) {
    const raw = params.get(param);
    const values = typeof raw === 'string' && raw.length <= 20000 ? raw.split(',') : [];
    const kept = values.map((v) => cleanParam(v, URL_EXCLUDE_MAX_LENGTH[field])).filter(Boolean);
    out.exclude[field] = Array.from(new Set(kept)).slice(0, FIELD_EXCLUDE_MAX);
  }
  out.q = cleanParam(params.get('q'), 500);
  if (out.q && params.get('qmode') === 'raw') out.qmode = 'raw';
  const range = params.get('range');
  if (URL_RANGES.includes(range)) out.range = range;
  out.from = cleanTime(params.get('from'));
  out.to = cleanTime(params.get('to'));
  if (out.from && out.to && out.to <= out.from) out.to = ''; // inverted: keep the start only
  if (out.from || out.to) out.range = null; // an explicit range wins
  out.rec = cleanId(params.get('rec'));
  const ctx = Number(params.get('ctx'));
  if (CONTEXT_LINE_CHOICES.includes(ctx)) out.ctx = ctx;
  out.ctxAll = params.get('ctxall') === '1';
  out.anomaly = cleanId(params.get('anomaly'));
  out.line = cleanId(params.get('line'));
  out.view = cleanId(params.get('view'));
  const tierParam = params.get('tier');
  if (tierParam === 'critical+high' || tierParam === 'critical,high') out.vuln.tier = VULN_DEFAULT_TIER;
  else if (VULN_TIER_CHOICES.includes(tierParam)) out.vuln.tier = tierParam;
  const vns = cleanParam(params.get('vns'), 253);
  if (vns && VULN_NAMESPACE_RE.test(vns)) out.vuln.namespace = vns;
  out.vuln.kev = params.get('kev') === '1' || params.get('kev') === 'true';
  out.vuln.resolved = params.get('resolved') === '1' || params.get('resolved') === 'true';
  return out;
}

function buildUrlParams() {
  const params = new URLSearchParams();
  if (state.activeTab !== 'logs') params.set('tab', state.activeTab);
  for (const [key, field] of URL_FILTERS) {
    const value = el(field).value.trim();
    if (value) params.set(key, value);
  }
  for (const [field, param] of FILTER_EXCLUDES) {
    if (state.exclude[field].length) params.set(param, state.exclude[field].join(','));
  }
  const q = el('q').value.trim();
  if (q) params.set('q', q);
  if (currentQmode()) params.set('qmode', currentQmode());
  const preset = el('rangePreset').value;
  if (!state.rangeExact && URL_RANGES.includes(preset)) {
    if (preset !== 'today') params.set('range', preset);
  } else {
    const range = currentRange();
    if (range.start) params.set('from', range.start);
    if (range.before) params.set('to', range.before);
    if (!range.start && !range.before) params.set('range', 'all');
  }
  if (state.views.currentId !== null) params.set('view', String(state.views.currentId));
  if (state.activeTab === 'logs' && state.context.recordId !== null) {
    params.set('rec', String(state.context.recordId));
    if (state.context.lines !== 10) params.set('ctx', String(state.context.lines));
    if (!state.context.limitToRange) params.set('ctxall', '1');
  }
  if ((state.activeTab === 'insights' || state.activeTab === 'actionable') && state.focusAnomalyId !== null
    && (state.activeTab === 'insights' || state.actionable.sourceType === 'anomaly')) {
    params.set('anomaly', String(state.focusAnomalyId));
  }
  if (state.activeTab === 'actionable' && state.actionable.sourceType === 'line' && state.actionable.lineItem) {
    params.set('line', String(state.actionable.lineItem.id));
  }
  if (state.activeTab === 'vulnscan') {
    const f = vulnFilters();
    if (f.tier !== VULN_DEFAULT_TIER) params.set('tier', f.tier);
    if (f.namespace && VULN_NAMESPACE_RE.test(f.namespace)) params.set('vns', f.namespace);
    if (f.kev) params.set('kev', '1');
    if (f.resolved) params.set('resolved', '1');
  }
  return params;
}

function updateUrl(mode = 'replace') {
  if (!state.urlApplying) renderViewBar();
  if (!mode || state.urlApplying) return;
  const qs = buildUrlParams().toString();
  const next = `${window.location.pathname}${qs ? `?${qs}` : ''}`;
  if (next === `${window.location.pathname}${window.location.search}`) return;
  try {
    if (mode === 'push') window.history.pushState(null, '', next);
    else window.history.replaceState(null, '', next);
  } catch (_) {
    // e.g. too many history updates; the view still works without the URL.
  }
}

// Sets a <select>, adding the value as an option when the cached facets do
// not list it (e.g. a namespace from a shared link that has aged out).
function setSelectValue(select, value) {
  if (!value) {
    select.value = '';
    return;
  }
  const exists = Array.from(select.options).some((opt) => opt.value === value);
  if (!exists) {
    const opt = document.createElement('option');
    opt.value = value;
    opt.textContent = `${value} (not in cached facets)`;
    select.appendChild(opt);
  }
  select.value = value;
}

async function fetchLogEntry(id) {
  const params = new URLSearchParams({ id: String(id), lines_before: '0', lines_after: '0' });
  const data = await fetchJson(`/api/logs/context?${params.toString()}`);
  return data.anchor;
}

// Apply a parsed URL to the page: filters, range, tab, then the selected
// entry / anomaly. Adds a history entry only with history: 'push' (opening
// a saved view); otherwise it replaces the current one.
async function applyUrlState(parsed, { history = 'replace' } = {}) {
  state.urlApplying = true;
  try {
    state.views.currentId = parsed.view;
    if (state.views.loaded && !currentView()) state.views.currentId = null; // deleted since
    for (const field of ['scope', 'namespace', 'severity_bucket']) {
      setSelectValue(el(field), parsed.filters[field] || '');
    }
    el('pod').value = parsed.filters.pod || '';
    el('container').value = parsed.filters.container || '';
    for (const [field] of FILTER_EXCLUDES) state.exclude[field] = [...(parsed.exclude[field] || [])];
    forgetHistogramZoom();
    el('q').value = parsed.q || '';
    el('qmodeRaw').checked = parsed.qmode === 'raw';
    if (parsed.from || parsed.to) {
      setExactRange(parsed.from, parsed.to);
    } else {
      const preset = parsed.range || 'today';
      el('rangePreset').value = preset;
      RANGE_PRESETS[preset].apply();
    }
    state.context.lines = parsed.ctx;
    state.context.limitToRange = !parsed.ctxAll;
    state.focusAnomalyId = parsed.anomaly;
    const vulnChanged = el('vulnsTier').value !== parsed.vuln.tier || el('vulnsNamespace').value.trim() !== parsed.vuln.namespace
      || el('vulnsKev').checked !== parsed.vuln.kev || el('vulnsResolved').checked !== parsed.vuln.resolved;
    el('vulnsTier').value = parsed.vuln.tier;
    el('vulnsNamespace').value = parsed.vuln.namespace;
    el('vulnsKev').checked = parsed.vuln.kev;
    el('vulnsResolved').checked = parsed.vuln.resolved;
    if (vulnChanged) vulnsState.loaded = false; // reloaded when the tab is shown
    resetOlderLogsState();
    if (parsed.tab !== 'logs' || parsed.rec === null) closeContext({ history: null });
    switchTab(parsed.tab, { history: null });
    await loadLogs();
    if (parsed.tab === 'logs' && parsed.rec !== null) openContext(parsed.rec, { history: null });
    if (parsed.anomaly !== null && (parsed.tab === 'insights' || parsed.tab === 'actionable')) {
      await focusAnomaly(parsed.anomaly, { openInActionable: parsed.tab === 'actionable' });
    } else if (parsed.tab === 'actionable' && parsed.line !== null) {
      try {
        const same = state.actionable.sourceType === 'line' && Number(state.actionable.lineItem?.id) === parsed.line;
        if (!same) openLineInActionable(await fetchLogEntry(parsed.line), { history: null });
      } catch (err) {
        el('actionableContextDesc').textContent = `Log entry #${parsed.line} from the link is unavailable: ${err.message}`;
      }
    }
  } finally {
    state.urlApplying = false;
  }
  // Normalise the address bar (drops invalid or redundant parameters).
  updateUrl(history);
}

window.addEventListener('popstate', () => {
  applyUrlState(parseUrlState(window.location.search)).catch((err) => {
    showToast(`Could not open this link: ${err.message}`, { key: 'url' });
  });
});

el('copyLinkBtn').addEventListener('click', () => {
  updateUrl('replace');
  copyToClipboard(window.location.href, el('copyLinkBtn'));
});

// ─── Saved views ─────────────────────────────────────────────────────────────
// Named filter sets stored server-side (/api/views) in the URL's own keys.
// A relative range (range=1h) stays relative, so a view reopens relative to
// now; only an absolute range is stored as from/to. Opening a view applies
// it like a link and adds view=<id> to the URL.

const VIEW_FILTER_KEYS = ['scope', 'ns', 'pod', 'ctr', 'sev', 'q', 'qmode', 'xscope', 'xns', 'xpod', 'xctr', 'xsev', 'range', 'from', 'to'];
const VIEW_EXCLUDE_KEYS = new Set(FILTER_EXCLUDES.map(([, param]) => param));
// URL key -> API parameter (exclusion keys are the same in both).
const VIEW_API_PARAMS = { scope: 'scope', ns: 'namespace', pod: 'pod', ctr: 'container', sev: 'severity_bucket', q: 'q', qmode: 'qmode' };
const PINNED_CARDS_MAX = 12;
const PINNED_COUNTS_TTL_MS = 60000;

function currentView() {
  return state.views.list.find((view) => view.id === state.views.currentId) || null;
}

// The filters on screen, in the URL form a view stores.
function currentViewFilters() {
  const params = buildUrlParams();
  const out = {};
  for (const key of VIEW_FILTER_KEYS) {
    const value = params.get(key);
    if (value) out[key] = value;
  }
  return out;
}

// Comparable form: fixed key order, exclusion lists order-insensitive.
function viewFiltersKey(filters) {
  return JSON.stringify(VIEW_FILTER_KEYS.filter((key) => filters?.[key]).map((key) => {
    const value = String(filters[key]);
    return [key, VIEW_EXCLUDE_KEYS.has(key) ? value.split(',').sort().join(',') : value];
  }));
}

function viewRequest(method, url, payload) {
  const options = { method };
  if (payload !== undefined) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(payload);
  }
  return fetchJson(url, options);
}

// Never rejects: a failure is shown in the Views menu.
async function loadViews() {
  try {
    const data = await fetchJson('/api/views');
    state.views.list = Array.isArray(data.views) ? data.views : [];
    state.views.loaded = true;
    state.views.error = '';
  } catch (err) {
    state.views.error = `Could not load saved views: ${err.message}`;
  }
  state.views.countsAt = 0; // filters or pins may have changed
  if (state.views.loaded && state.views.currentId !== null && !currentView()) {
    state.views.currentId = null;
    updateUrl('replace');
  }
  renderViews();
  loadPinnedCounts();
}

function renderViews() {
  updateCreateAlertButton();
  el('viewsCount').textContent = state.views.loaded ? `(${state.views.list.length})` : '';
  renderViewBar();
  renderViewsMenu();
  renderPinnedViews();
}

function renderViewBar() {
  const view = currentView();
  el('viewBar').hidden = !view;
  if (!view) return;
  el('viewBarName').textContent = view.name;
  el('viewBar').title = view.description || view.name;
  const modified = viewFiltersKey(currentViewFilters()) !== viewFiltersKey(view.filters);
  el('viewModifiedDot').hidden = !modified;
  el('viewRevertBtn').hidden = !modified;
  el('viewUpdateBtn').hidden = !modified;
}

function renderViewsMenu() {
  const errorBox = el('viewsError');
  errorBox.hidden = !state.views.error;
  errorBox.textContent = state.views.error;
  const list = el('viewsList');
  const search = state.views.search.trim().toLowerCase();
  const all = state.views.list;
  const shown = all.filter((view) => !search
    || view.name.toLowerCase().includes(search)
    || (view.description || '').toLowerCase().includes(search));
  if (!shown.length) {
    const text = all.length ? 'No views match.' : 'No saved views yet. Set filters, then “Save view”.';
    list.innerHTML = `<div class="views-empty">${escapeHtml(text)}</div>`;
    return;
  }
  list.innerHTML = shown.map((view) => {
    const index = all.indexOf(view);
    // Reorder within the pinned / unpinned group; not while filtering the list.
    const canUp = !search && index > 0 && all[index - 1].pinned === view.pinned;
    const canDown = !search && index < all.length - 1 && all[index + 1].pinned === view.pinned;
    const id = Number(view.id);
    const name = escapeHtml(view.name);
    const description = view.description ? escapeHtml(view.description) : '';
    const pinLabel = view.pinned ? 'Unpin from the dashboard' : 'Pin to the dashboard';
    return `<div class="view-item${id === state.views.currentId ? ' current' : ''}" data-view-id="${id}">
      <button type="button" class="view-item-open" data-view-action="open" title="${description || name}">
        <span class="view-item-name">${name}</span>
        ${description ? `<span class="view-item-desc">${description}</span>` : ''}
      </button>
      <button type="button" class="view-item-btn${view.pinned ? ' pinned' : ''}" data-view-action="pin" aria-pressed="${view.pinned ? 'true' : 'false'}" title="${pinLabel}" aria-label="${pinLabel}: ${name}">${view.pinned ? '★' : '☆'}</button>
      <button type="button" class="view-item-btn" data-view-action="up" title="Move up" aria-label="Move ${name} up"${canUp ? '' : ' disabled'}>↑</button>
      <button type="button" class="view-item-btn" data-view-action="down" title="Move down" aria-label="Move ${name} down"${canDown ? '' : ' disabled'}>↓</button>
      <button type="button" class="view-item-btn" data-view-action="alert" title="Create an alert on this view" aria-label="Create an alert on ${name}">🔔</button>
      <button type="button" class="view-item-btn" data-view-action="edit" title="Rename or edit" aria-label="Rename ${name}">✎</button>
      <button type="button" class="view-item-btn" data-view-action="delete" title="Delete" aria-label="Delete ${name}">✕</button>
    </div>`;
  }).join('');
}

function showViewsError(err) {
  state.views.error = err instanceof Error ? err.message : String(err);
  renderViewsMenu();
}

// One mutation at a time; the list is reloaded afterwards (server order).
async function runViewChange(change) {
  if (state.views.busy) return;
  state.views.busy = true;
  try {
    await change();
    state.views.error = '';
  } catch (err) {
    showViewsError(err);
  } finally {
    state.views.busy = false;
    await loadViews();
  }
}

async function openView(view, { tab = state.activeTab } = {}) {
  const params = new URLSearchParams(view.filters || {});
  if (tab !== 'logs') params.set('tab', tab);
  params.set('view', String(view.id));
  await applyUrlState(parseUrlState(params.toString()), { history: 'push' });
  viewRequest('POST', `/api/views/${Number(view.id)}/use`).then((data) => {
    if (data?.view) view.last_used_at = data.view.last_used_at;
  }).catch(() => {});
}

function moveView(view, delta) {
  const group = state.views.list.filter((item) => item.pinned === view.pinned);
  const from = group.indexOf(view);
  const to = from + delta;
  if (from < 0 || to < 0 || to >= group.length) return Promise.resolve();
  group.splice(from, 1);
  group.splice(to, 0, view);
  return runViewChange(async () => {
    for (const [order, item] of group.entries()) {
      if (item.sort_order !== order) await viewRequest('PATCH', `/api/views/${Number(item.id)}`, { sort_order: order });
    }
  });
}

function setViewsMenuOpen(open) {
  el('viewsMenu').hidden = !open;
  el('viewsMenuBtn').setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) {
    renderViewsMenu();
    el('viewsSearch').focus();
  }
}

// mode 'save': save the current filters (update the open view, or a new
// one); 'edit': rename / describe / pin `view` without touching its filters.
function openSaveViewDialog(mode, view = null) {
  const target = mode === 'edit' ? view : currentView();
  state.views.dialog = { mode, viewId: target ? target.id : null };
  el('saveViewTitle').textContent = mode === 'edit' ? 'Edit view' : 'Save view';
  el('saveViewName').value = target?.name || '';
  el('saveViewDescription').value = target?.description || '';
  el('saveViewPinned').checked = Boolean(target?.pinned);
  el('saveViewSubmit').textContent = mode === 'save' && target ? 'Update' : 'Save';
  el('saveViewSubmit').title = mode === 'save' && target ? 'Save the current filters into the open view' : '';
  el('saveViewAsNew').hidden = !(mode === 'save' && target);
  el('saveViewError').hidden = true;
  el('saveViewModal').showModal();
  el('saveViewName').focus();
  el('saveViewName').select();
}

async function submitSaveView(asNew) {
  const dialog = state.views.dialog;
  if (!dialog || state.views.busy) return;
  const body = {
    name: el('saveViewName').value.trim(),
    description: el('saveViewDescription').value.trim(),
    pinned: el('saveViewPinned').checked,
  };
  if (dialog.mode === 'save') body.filters = currentViewFilters();
  const errorBox = el('saveViewError');
  if (!body.name) {
    errorBox.textContent = 'Enter a name.';
    errorBox.hidden = false;
    return;
  }
  state.views.busy = true;
  try {
    let saved;
    if (asNew || dialog.viewId === null) {
      saved = (await viewRequest('POST', '/api/views', body)).view;
    } else {
      saved = (await viewRequest('PATCH', `/api/views/${Number(dialog.viewId)}`, body)).view;
    }
    el('saveViewModal').close();
    state.views.dialog = null;
    if (dialog.mode === 'save' && saved) {
      state.views.currentId = saved.id;
      updateUrl('replace');
    }
  } catch (err) {
    errorBox.textContent = err.message;
    errorBox.hidden = false;
    return;
  } finally {
    state.views.busy = false;
  }
  await loadViews();
}

function openDeleteViewDialog(view) {
  state.views.dialog = { mode: 'delete', viewId: view.id };
  el('deleteViewText').textContent = `Delete the saved view “${view.name}”? This cannot be undone.`;
  el('deleteViewModal').showModal();
}

// ── Dashboard strip: pinned views with their last-hour counts ──

function viewApiParams(filters, extra = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters || {})) {
    if (VIEW_API_PARAMS[key]) params.set(VIEW_API_PARAMS[key], value);
    else if (VIEW_EXCLUDE_KEYS.has(key)) params.set(key, value);
  }
  for (const [key, value] of Object.entries(extra)) params.set(key, value);
  return params;
}

function renderPinnedViews() {
  const pinned = state.views.list.filter((view) => view.pinned);
  el('pinnedViews').hidden = !pinned.length;
  if (!pinned.length) {
    el('pinnedViewsCards').innerHTML = '';
    return;
  }
  const cards = pinned.slice(0, PINNED_CARDS_MAX).map((view) => {
    const counts = state.views.counts.get(view.id);
    let body;
    if (!counts) {
      body = '<span>…</span>';
    } else if (counts.error) {
      body = `<span class="pinned-view-note">Counts unavailable: ${escapeHtml(counts.error)}</span>`;
    } else {
      body = `<span>${formatCount(counts.total)} logs</span><span class="pinned-view-errors">${formatCount(counts.errors)} errors</span>`;
    }
    const title = view.description ? `${view.description}\n\nOpen in Logs` : 'Open in Logs';
    return `<button type="button" class="pinned-view-card" data-pinned-view-id="${Number(view.id)}" title="${escapeHtml(title)}">
      <span class="pinned-view-name">${escapeHtml(view.name)}</span>
      <span class="pinned-view-counts">${body}</span>
    </button>`;
  });
  if (pinned.length > PINNED_CARDS_MAX) {
    cards.push(`<div class="pinned-view-note">${pinned.length - PINNED_CARDS_MAX} more pinned views in the Views menu</div>`);
  }
  el('pinnedViewsCards').innerHTML = cards.join('');
}

// Last-hour total and error count per pinned card (the view's own range is
// not used). Only while the dashboard is shown; never rejects.
async function loadPinnedCounts({ force = false } = {}) {
  if (state.activeTab !== 'dashboard' || !state.views.loaded) return;
  if (!force && state.views.countsAt && Date.now() - state.views.countsAt < PINNED_COUNTS_TTL_MS) return;
  state.views.countsAt = Date.now();
  const requestId = ++state.views.countsRequestId;
  const pinned = state.views.list.filter((view) => view.pinned).slice(0, PINNED_CARDS_MAX);
  if (!pinned.length) return;
  const start = new Date(Date.now() - HOUR_MS).toISOString();
  const results = await Promise.allSettled(pinned.map((view) => (
    fetchJson(`/api/histogram?${viewApiParams(view.filters, { start }).toString()}`)
  )));
  if (requestId !== state.views.countsRequestId) return;
  const counts = new Map();
  pinned.forEach((view, index) => {
    const result = results[index];
    if (result.status !== 'fulfilled') {
      counts.set(view.id, { error: result.reason?.message || 'request failed' });
      return;
    }
    const buckets = Array.isArray(result.value?.buckets) ? result.value.buckets : [];
    counts.set(view.id, {
      total: buckets.reduce((sum, bucket) => sum + Number(bucket.total || 0), 0),
      errors: buckets.reduce((sum, bucket) => sum + Number(bucket.error || 0), 0),
    });
  });
  state.views.counts = counts;
  renderPinnedViews();
}

el('saveViewBtn').addEventListener('click', () => openSaveViewDialog('save'));
el('viewsMenuBtn').addEventListener('click', () => setViewsMenuOpen(el('viewsMenu').hidden));
el('viewsSearch').addEventListener('input', () => {
  state.views.search = el('viewsSearch').value;
  renderViewsMenu();
});
el('viewsList').addEventListener('click', (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-view-action]') : null;
  if (!(button instanceof HTMLButtonElement) || button.disabled) return;
  const id = Number(button.closest('[data-view-id]')?.dataset.viewId);
  const view = state.views.list.find((item) => item.id === id);
  if (!view) return;
  const action = button.dataset.viewAction;
  if (action === 'open') {
    setViewsMenuOpen(false);
    openView(view).catch(showViewsError);
  } else if (action === 'pin') {
    runViewChange(() => viewRequest('PATCH', `/api/views/${id}`, { pinned: !view.pinned }));
  } else if (action === 'up' || action === 'down') {
    moveView(view, action === 'up' ? -1 : 1);
  } else if (action === 'alert') {
    setViewsMenuOpen(false);
    openAlertForm({ viewId: view.id });
  } else if (action === 'edit') {
    openSaveViewDialog('edit', view);
  } else if (action === 'delete') {
    openDeleteViewDialog(view);
  }
});
document.addEventListener('click', (event) => {
  if (el('viewsMenu').hidden || !(event.target instanceof Node)) return;
  if (el('viewsMenu').contains(event.target) || el('viewsMenuBtn').contains(event.target)) return;
  if (el('saveViewModal').open || el('deleteViewModal').open) return;
  setViewsMenuOpen(false);
});
window.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape' || el('viewsMenu').hidden) return;
  if (el('saveViewModal').open || el('deleteViewModal').open) return;
  setViewsMenuOpen(false);
  el('viewsMenuBtn').focus();
});
// Typing in the filters marks the open view as modified right away.
for (const type of ['input', 'change']) {
  document.querySelector('.filters').addEventListener(type, (event) => {
    if (event.target instanceof Element && !event.target.closest('#viewsMenu')) renderViewBar();
  });
}
el('viewRevertBtn').addEventListener('click', () => {
  const view = currentView();
  if (view) openView(view).catch(showViewsError);
});
el('viewUpdateBtn').addEventListener('click', () => {
  const view = currentView();
  if (view) runViewChange(() => viewRequest('PATCH', `/api/views/${Number(view.id)}`, { filters: currentViewFilters() }));
});
el('viewCloseBtn').addEventListener('click', () => {
  state.views.currentId = null;
  updateUrl('replace');
  renderViews();
});
el('saveViewSubmit').addEventListener('click', () => submitSaveView(false));
el('saveViewAsNew').addEventListener('click', () => submitSaveView(true));
el('saveViewModal').querySelector('form').addEventListener('submit', (event) => {
  event.preventDefault(); // Enter in the name field
  submitSaveView(false);
});
el('saveViewCancel').addEventListener('click', () => {
  el('saveViewModal').close();
  state.views.dialog = null;
});
el('deleteViewCancel').addEventListener('click', () => {
  el('deleteViewModal').close();
  state.views.dialog = null;
});
el('deleteViewConfirm').addEventListener('click', () => {
  const dialog = state.views.dialog;
  el('deleteViewModal').close();
  state.views.dialog = null;
  if (!dialog || dialog.mode !== 'delete') return;
  runViewChange(async () => {
    await viewRequest('DELETE', `/api/views/${Number(dialog.viewId)}`);
    if (state.views.currentId === dialog.viewId) {
      state.views.currentId = null;
      updateUrl('replace');
    }
  });
});
el('pinnedViewsCards').addEventListener('click', (event) => {
  const card = event.target instanceof Element ? event.target.closest('[data-pinned-view-id]') : null;
  if (!(card instanceof HTMLElement)) return;
  const view = state.views.list.find((item) => item.id === Number(card.dataset.pinnedViewId));
  if (view) {
    openView(view, { tab: 'logs' }).catch((err) => {
      showToast(`Could not open the view: ${err.message}`, { key: 'view' });
    });
  }
});

// ─── Alerts ──────────────────────────────────────────────────────────────────
// Rules on saved views (/api/alerts/...). Reads are open; creating, editing
// and deleting rules or channels needs the admin token (the Settings tab's,
// kept in sessionStorage); muting does not, so on-call can silence a rule.

const ALERT_STATE_LABELS = { ok: 'ok', pending: 'pending', firing: 'firing', unknown: 'unknown', resolved: 'resolved', disabled: 'disabled' };
const ALERT_METRIC_LABELS = { count: 'entries', error_count: 'error entries', distinct_pods: 'distinct pods' };
const alertsState = {
  rules: [], channels: [], watermark: null, loaded: false, loading: false, error: '',
  expanded: new Set(), history: new Map(), editingId: null, backtestTimer: null, backtestId: 0, requestId: 0,
};

function updateAlertsBadge(status) {
  const firing = Number(status?.alerts?.firing || 0);
  const badge = el('alertsBadge');
  badge.hidden = !(firing > 0);
  badge.textContent = firing > 0 ? String(firing) : '';
  badge.title = firing > 0 ? `${firing} alert rule${firing === 1 ? '' : 's'} firing` : '';
}

// fetch for /api/alerts; admin requests carry the Settings admin token.
async function alertsRequest(url, { method = 'GET', body, admin = false } = {}) {
  const headers = {};
  if (admin) headers.Authorization = `Bearer ${settingsToken()}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (err) {
    throw new Error(`Network error: ${err instanceof Error ? err.message : String(err)}`);
  }
  let data = {};
  try { data = await res.json(); } catch (_) {}
  if (res.status === 401) throw new SettingsAuthError(data.error || 'A valid admin token is required');
  if (!res.ok) {
    const err = new Error(data.error || `${res.status} ${res.statusText}`);
    err.field = data.field;
    throw err;
  }
  return data;
}

async function loadAlerts() {
  const requestId = ++alertsState.requestId;
  alertsState.loading = true;
  try {
    const [rules, channels] = await Promise.all([
      alertsRequest('/api/alerts/rules'), alertsRequest('/api/alerts/channels'),
    ]);
    if (requestId !== alertsState.requestId) return;
    alertsState.rules = Array.isArray(rules.rules) ? rules.rules : [];
    alertsState.watermark = rules.watermark || null;
    alertsState.channels = Array.isArray(channels.channels) ? channels.channels : [];
    alertsState.loaded = true;
    alertsState.error = '';
    updateAlertsBadge({ alerts: { firing: rules.firing } });
  } catch (err) {
    if (requestId === alertsState.requestId) alertsState.error = `Could not load alerts: ${err.message}`;
  } finally {
    if (requestId === alertsState.requestId) alertsState.loading = false;
  }
  if (!state.views.loaded) await loadViews();
  renderAlerts();
}

function alertMinutes(seconds) {
  const minutes = Number(seconds) / 60;
  return minutes >= 60 && minutes % 60 === 0 ? `${minutes / 60}h` : `${minutes}m`;
}

function alertConditionText(rule) {
  const metric = ALERT_METRIC_LABELS[rule.metric] || rule.metric;
  const per = rule.group_by !== 'none' ? ` per ${rule.group_by}` : '';
  const times = Number(rule.for_evals) > 1 ? `, ${rule.for_evals}× in a row` : '';
  return `${metric}${per} ${rule.op} ${rule.threshold} over ${alertMinutes(rule.window_s)} (every ${alertMinutes(rule.interval_s)}${times})`;
}

// Small bar sparkline (inline SVG) of the latest evaluations.
function alertSparkMarkup(values, threshold) {
  const points = (Array.isArray(values) ? values : []).map(Number).filter(Number.isFinite);
  if (!points.length) return '<span class="alert-spark-empty">—</span>';
  const max = Math.max(...points, Number(threshold) || 0, 1);
  const width = 3;
  const gap = 1;
  const height = 18;
  const bars = points.map((value, i) => {
    const h = Math.max(1, Math.round((value / max) * height));
    return `<rect x="${i * (width + gap)}" y="${height - h}" width="${width}" height="${h}"></rect>`;
  }).join('');
  const t = Number(threshold);
  const line = Number.isFinite(t) && t > 0
    ? `<line x1="0" x2="${points.length * (width + gap)}" y1="${height - Math.round((t / max) * height)}" y2="${height - Math.round((t / max) * height)}"></line>` : '';
  return `<svg class="alert-spark" width="${points.length * (width + gap)}" height="${height}" viewBox="0 0 ${points.length * (width + gap)} ${height}" aria-hidden="true">${bars}${line}</svg>`;
}

function alertBadgeMarkup(status) {
  const stateName = ALERT_STATE_LABELS[status?.state] || 'unknown';
  const badges = [`<span class="alert-badge alert-badge-${escapeHtml(stateName)}">${escapeHtml(stateName)}</span>`];
  if (status?.muted) badges.push('<span class="alert-badge alert-badge-muted">muted</span>');
  return badges.join(' ');
}

function alertWatermarkText(mark) {
  if (!mark) return 'Rules on saved views, evaluated up to the ingest watermark.';
  if (!mark.at) return 'Waiting for the first complete S3 poll: rules report unknown until then.';
  const lag = Number(mark.lag_secs);
  const text = `Data complete up to ${formatDateTime(mark.at)}${Number.isFinite(lag) ? ` (${Math.round(lag / 60)} min behind)` : ''}.`;
  return mark.stale ? `${text} The pipeline is stale: absence rules (<, <=) report unknown.` : text;
}

function renderAlerts() {
  el('alertsSubtitle').textContent = alertWatermarkText(alertsState.watermark);
  updateCreateAlertButton();
  const errorBox = el('alertsError');
  errorBox.hidden = !alertsState.error;
  errorBox.textContent = alertsState.error;
  const list = el('alertsList');
  if (!alertsState.rules.length) {
    // Before the first successful load, a failure shows only the error box.
    const message = alertsState.loaded
      ? (state.views.list.length
        ? 'No alert rules yet. Use “Create alert”, or the 🔔 in the Views menu.'
        : 'No alert rules yet. Alerts watch a saved view: save one in Logs first.')
      : alertsState.error ? '' : 'Loading…';
    list.innerHTML = message ? `<div class="empty-state">${escapeHtml(message)}</div>` : '';
    return;
  }
  const viewNames = new Map(state.views.list.map((view) => [view.id, view.name]));
  list.innerHTML = alertsState.rules.map((rule) => {
    const id = Number(rule.id);
    const status = rule.status || {};
    const lastValue = status.last_value === null || status.last_value === undefined ? '—' : String(status.last_value);
    const viewName = rule.view_id === null ? '(no view)' : viewNames.get(rule.view_id) || `view #${Number(rule.view_id)}`;
    const muteText = status.muted && rule.mute_until ? ` · muted until ${formatDateTime(rule.mute_until)}` : '';
    const notes = [];
    if (rule.disabled_reason) notes.push(rule.disabled_reason);
    if (status.unknown_reason) notes.push(`Unknown: ${status.unknown_reason}`);
    if (status.overflow) notes.push(`${status.overflow} more groups than max_groups were not evaluated`);
    const groups = (status.groups || []).filter((g) => g.group && g.state !== 'ok').slice(0, 10);
    const expanded = alertsState.expanded.has(id);
    return `<div class="alert-rule" data-alert-id="${id}">
      <div class="alert-rule-main">
        <div class="alert-rule-title">${alertBadgeMarkup(status)} <span class="alert-rule-name">${escapeHtml(rule.name)}</span></div>
        <div class="alert-rule-meta">${escapeHtml(viewName)} · ${escapeHtml(alertConditionText(rule))} · urgency ${escapeHtml(rule.urgency)}${escapeHtml(muteText)}</div>
        ${notes.length ? `<div class="alert-rule-note">${notes.map(escapeHtml).join(' · ')}</div>` : ''}
        ${groups.length ? `<div class="alert-groups">${groups.map((g) => `<span class="chip alert-group alert-group-${escapeHtml(g.state)}">${escapeHtml(g.group)}: ${escapeHtml(String(g.value ?? '—'))}</span>`).join('')}</div>` : ''}
      </div>
      <div class="alert-rule-value" title="Latest value">${escapeHtml(lastValue)}</div>
      <div class="alert-rule-spark" title="Latest evaluations">${alertSparkMarkup(status.spark, rule.threshold)}</div>
      <div class="alert-rule-actions">
        ${status.muted
          ? '<button type="button" class="ghost" data-alert-action="unmute">Unmute</button>'
          : `<details class="alert-mute"><summary class="ghost-like">Mute</summary>
              <div class="alert-mute-menu">
                <button type="button" data-alert-action="mute" data-mute="1h">1 hour</button>
                <button type="button" data-alert-action="mute" data-mute="4h">4 hours</button>
                <button type="button" data-alert-action="mute" data-mute="24h">24 hours</button>
                <span class="alert-inline"><input type="number" min="1" max="720" step="1" placeholder="hours" aria-label="Custom mute in hours" data-mute-hours />
                <button type="button" data-alert-action="mute" data-mute="custom">Mute</button></span>
              </div></details>`}
        <button type="button" class="ghost" data-alert-action="history" aria-expanded="${expanded ? 'true' : 'false'}">History</button>
        <button type="button" class="ghost" data-alert-action="edit">Edit</button>
        <button type="button" class="ghost" data-alert-action="delete">Delete</button>
      </div>
      ${expanded ? `<div class="alert-history">${alertHistoryMarkup(alertsState.history.get(id))}</div>` : ''}
    </div>`;
  }).join('');
}

function alertHistoryMarkup(history) {
  if (!history) return '<div class="subtle">Loading…</div>';
  if (history.error) return `<div class="views-error">${escapeHtml(history.error)}</div>`;
  if (!history.items.length) return '<div class="subtle">No state changes recorded yet (kept 30 days).</div>';
  const rows = history.items.map((e) => `<tr>
      <td>${escapeHtml(formatDateTime(e.ts))}</td>
      <td>${escapeHtml(e.group_key || '—')}</td>
      <td>${escapeHtml(e.from_state || '—')} → <b>${escapeHtml(e.state)}</b>${e.muted ? ' (muted)' : ''}</td>
      <td>${escapeHtml(e.value === null || e.value === undefined ? '—' : String(e.value))}</td>
      <td>${alertDeliveryMarkup(e)}${e.detail ? ` <span class="subtle">${escapeHtml(e.detail)}</span>` : ''}</td>
    </tr>`).join('');
  return `<table class="alert-history-table"><thead><tr><th>When</th><th>Group</th><th>State</th><th>Value</th><th>Notification</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// Delivery status of one history row: sent, queued / retrying (with the next
// attempt), failed_final, superseded; "Retry now" (admin) when retryable.
const ALERT_DELIVERY_LABELS = {
  no: '—', sent: 'sent', queued: 'queued', retrying: 'retrying', failed: 'failed',
  failed_final: 'failed (gave up)', superseded: 'superseded',
};

function alertDeliveryStatusMarkup(status, attempts, nextAt, error) {
  const label = ALERT_DELIVERY_LABELS[status] || String(status || '—');
  const parts = [`<span class="alert-delivery alert-delivery-${escapeHtml(status || 'no')}">${escapeHtml(label)}</span>`];
  const n = Number(attempts || 0);
  if (n > 1 || (n && status !== 'sent')) parts.push(`<span class="subtle">${n} attempt${n === 1 ? '' : 's'}</span>`);
  if ((status === 'retrying' || status === 'queued') && nextAt) {
    parts.push(`<span class="subtle">next ${escapeHtml(formatDateTime(nextAt))}</span>`);
  }
  if (error) parts.push(`<span class="alert-error-text">${escapeHtml(error)}</span>`);
  return parts.join(' ');
}

// One line per channel when the event has per-channel delivery rows (each
// channel is retried on its own); the event's aggregate otherwise.
function alertDeliveryMarkup(e) {
  const deliveries = Array.isArray(e.deliveries) ? e.deliveries : [];
  const names = new Map(alertsState.channels.map((c) => [Number(c.id), c.name]));
  const body = deliveries.length
    ? `<ul class="alert-deliveries">${deliveries.map((d) => `<li><span class="alert-delivery-channel">${escapeHtml(names.get(Number(d.channel_id)) || `channel ${Number(d.channel_id)}`)}</span> ${alertDeliveryStatusMarkup(d.state, d.attempts, d.next_attempt_at, d.last_error)}</li>`).join('')}</ul>`
    : alertDeliveryStatusMarkup(e.notified, e.attempts, e.next_attempt_at, e.error);
  const retry = e.retryable
    ? ` <button type="button" class="ghost alert-retry" data-alert-action="retry" data-event-id="${Number(e.id)}">Retry now</button>`
    : '';
  return body + retry;
}

async function loadAlertHistory(id) {
  try {
    const data = await alertsRequest(`/api/alerts/events?rule=${encodeURIComponent(id)}&limit=25`);
    alertsState.history.set(id, { items: Array.isArray(data.items) ? data.items : [] });
  } catch (err) {
    alertsState.history.set(id, { error: err.message, items: [] });
  }
  renderAlerts();
}

async function alertAction(rule, action, button) {
  const id = Number(rule.id);
  try {
    if (action === 'mute') {
      let duration = button.dataset.mute;
      if (duration === 'custom') {
        const hours = Number(button.closest('.alert-mute-menu')?.querySelector('[data-mute-hours]')?.value);
        if (!Number.isFinite(hours) || hours <= 0 || hours > 720) throw new Error('Enter 1 to 720 hours');
        duration = Math.round(hours * 3600);
      }
      await alertsRequest(`/api/alerts/rules/${id}/mute`, { method: 'POST', body: { duration } });
    } else if (action === 'unmute') {
      await alertsRequest(`/api/alerts/rules/${id}/mute`, { method: 'DELETE' });
    } else if (action === 'history') {
      if (alertsState.expanded.has(id)) {
        alertsState.expanded.delete(id);
        renderAlerts();
      } else {
        alertsState.expanded.add(id);
        renderAlerts();
        await loadAlertHistory(id);
      }
      return;
    } else if (action === 'edit') {
      openAlertForm({ rule });
      return;
    } else if (action === 'delete') {
      if (!window.confirm(`Delete the alert rule “${rule.name}” and its history?`)) return;
      await alertsRequest(`/api/alerts/rules/${id}`, { method: 'DELETE', admin: true });
    } else if (action === 'retry') {
      const eventId = Number(button.dataset.eventId);
      if (!Number.isInteger(eventId)) return;
      button.disabled = true;
      await alertsRequest(`/api/alerts/events/${eventId}/retry`, { method: 'POST', admin: true });
      // The delivery thread picks it up right away; show the outcome shortly.
      await loadAlertHistory(id);
      window.setTimeout(() => { if (alertsState.expanded.has(id)) loadAlertHistory(id); }, 3000);
      return;
    }
    await loadAlerts();
  } catch (err) {
    alertsState.error = err instanceof SettingsAuthError
      ? `${action === 'retry' ? 'Retrying' : 'Deleting'} needs the admin token: unlock the Settings tab first.`
      : `${err.message}`;
    renderAlerts();
  }
}

// ── Rule form with a live backtest ──

function renderAlertChannels(selected) {
  const box = el('alertChannelList');
  if (!alertsState.channels.length) {
    box.innerHTML = '<div class="subtle">No channels yet: add one under Channels. Events are still recorded.</div>';
    return;
  }
  box.innerHTML = alertsState.channels.map((channel) => {
    const id = Number(channel.id);
    const checked = selected.includes(id) ? ' checked' : '';
    return `<label class="toggle"><input type="checkbox" data-alert-channel="${id}"${checked} /> ${escapeHtml(channel.name)} <span class="subtle">(${escapeHtml(channel.type)}${channel.read_only ? ', environment' : ''})</span></label>`;
  }).join('');
}

async function openAlertForm({ viewId = null, rule = null } = {}) {
  if (!state.views.loaded) await loadViews();
  if (!alertsState.loaded) await loadAlerts();
  alertsState.editingId = rule ? Number(rule.id) : null;
  el('alertFormTitle').textContent = rule ? 'Edit alert' : 'Create alert';
  const select = el('alertView');
  select.innerHTML = state.views.list.map((view) => `<option value="${Number(view.id)}">${escapeHtml(view.name)}</option>`).join('');
  const chosen = rule?.view_id ?? viewId ?? state.views.currentId ?? state.views.list[0]?.id ?? null;
  if (chosen !== null) select.value = String(chosen);
  const viewName = state.views.list.find((view) => view.id === Number(chosen))?.name || '';
  el('alertName').value = rule?.name || (viewName ? `${viewName}: too many entries` : '');
  el('alertMetric').value = rule?.metric || 'count';
  el('alertOp').value = rule?.op || '>';
  el('alertThreshold').value = rule ? String(rule.threshold) : '10';
  el('alertWindow').value = String((rule?.window_s || 300) / 60);
  el('alertInterval').value = String((rule?.interval_s || 60) / 60);
  el('alertFor').value = String(rule?.for_evals || 1);
  el('alertGroupBy').value = rule?.group_by || 'none';
  el('alertUrgency').value = rule?.urgency || 'high';
  el('alertRenotify').value = String(rule ? rule.renotify_s / 3600 : 6);
  el('alertResolved').checked = rule ? Boolean(rule.notify_resolved) : true;
  el('alertAi').checked = Boolean(rule?.ai_summary);
  el('alertEnabled').checked = rule ? Boolean(rule.enabled) : true;
  renderAlertChannels(rule?.channel_ids || []);
  el('alertTokenField').hidden = Boolean(settingsToken());
  el('alertToken').value = '';
  el('alertFormError').hidden = true;
  el('alertBacktest').textContent = state.views.list.length ? '' : 'Save a view first: alerts count what a saved view matches.';
  el('alertModal').showModal();
  el('alertName').focus();
  scheduleAlertBacktest();
}

function alertFormBody() {
  const minutes = (id) => Math.round(Number(el(id).value) * 60);
  return {
    name: el('alertName').value.trim(),
    view_id: el('alertView').value ? Number(el('alertView').value) : null,
    metric: el('alertMetric').value,
    op: el('alertOp').value,
    threshold: Number(el('alertThreshold').value),
    window_s: minutes('alertWindow'),
    interval_s: minutes('alertInterval'),
    for_evals: Math.round(Number(el('alertFor').value)),
    group_by: el('alertGroupBy').value,
    urgency: el('alertUrgency').value,
    renotify_s: Math.round(Number(el('alertRenotify').value) * 3600),
    notify_resolved: el('alertResolved').checked,
    ai_summary: el('alertAi').checked,
    enabled: el('alertEnabled').checked,
    channel_ids: Array.from(el('alertChannelList').querySelectorAll('[data-alert-channel]'))
      .filter((box) => box.checked).map((box) => Number(box.dataset.alertChannel)),
  };
}

function scheduleAlertBacktest() {
  window.clearTimeout(alertsState.backtestTimer);
  alertsState.backtestTimer = window.setTimeout(runAlertBacktest, 500);
}

async function runAlertBacktest() {
  const body = alertFormBody();
  if (body.view_id === null) return;
  const requestId = ++alertsState.backtestId;
  const box = el('alertBacktest');
  box.textContent = 'Backtesting the last 7 days…';
  try {
    const result = await alertsRequest('/api/alerts/backtest', {
      method: 'POST',
      body: {
        view_id: body.view_id, metric: body.metric, op: body.op, threshold: body.threshold,
        window_s: body.window_s, interval_s: body.interval_s, for_evals: body.for_evals, range_s: 604800,
      },
    });
    if (requestId !== alertsState.backtestId) return;
    const fired = Number(result.fired || 0);
    const series = (result.series || []).map((point) => Number(point.value));
    const last = (result.fires || []).slice(-3).map((f) => formatDateTime(f.at)).join(', ');
    box.innerHTML = `<div><b>Would have fired ${escapeHtml(String(fired))} time${fired === 1 ? '' : 's'} in 7 days</b>${body.group_by !== 'none' ? ' (all groups together)' : ''}${result.approximate ? ' · approximate' : ''}</div>
      ${last ? `<div class="subtle">Latest: ${escapeHtml(last)}</div>` : ''}
      <div class="alert-backtest-spark">${alertSparkMarkup(series.slice(-200), body.threshold)}</div>`;
  } catch (err) {
    if (requestId !== alertsState.backtestId) return;
    box.textContent = `Backtest unavailable: ${err.message}`;
  }
}

async function submitAlertForm() {
  const body = alertFormBody();
  const errorBox = el('alertFormError');
  errorBox.hidden = true;
  const token = el('alertToken').value.trim();
  if (token) setSettingsToken(token);
  if (!body.name) {
    errorBox.textContent = 'Enter a name.';
    errorBox.hidden = false;
    return;
  }
  const id = alertsState.editingId;
  try {
    await alertsRequest(id === null ? '/api/alerts/rules' : `/api/alerts/rules/${id}`, {
      method: id === null ? 'POST' : 'PATCH', body, admin: true,
    });
  } catch (err) {
    if (err instanceof SettingsAuthError) {
      setSettingsToken('');
      el('alertTokenField').hidden = false;
      errorBox.textContent = 'Saving an alert needs the admin token (the same one as the Settings tab).';
    } else {
      errorBox.textContent = err.field ? `${err.field}: ${err.message}` : err.message;
    }
    errorBox.hidden = false;
    return;
  }
  el('alertModal').close();
  await loadAlerts();
}

// ── Channels (admin) ──

function renderChannels() {
  const list = el('channelsList');
  if (!alertsState.channels.length) {
    list.innerHTML = '<div class="subtle">No channels yet.</div>';
    return;
  }
  list.innerHTML = alertsState.channels.map((channel) => {
    const id = Number(channel.id);
    const readOnly = Boolean(channel.read_only);
    return `<div class="channel-row" data-channel-id="${id}">
      <span class="channel-name">${escapeHtml(channel.name)}</span>
      <span class="subtle">${escapeHtml(channel.type)} · ${escapeHtml(channel.url_hint || '')}${channel.has_secret ? ' · signed' : ''}${readOnly ? ' · from the environment, read-only' : ''}</span>
      <span class="channel-actions">
        <button type="button" class="ghost" data-channel-action="test">Test</button>
        ${readOnly ? '' : '<button type="button" class="ghost" data-channel-action="delete">Delete</button>'}
      </span>
      <span class="channel-result" data-channel-result></span>
    </div>`;
  }).join('');
}

async function openChannels() {
  if (!alertsState.loaded) await loadAlerts();
  renderChannels();
  el('channelTokenField').hidden = Boolean(settingsToken());
  el('channelError').hidden = true;
  el('channelsModal').showModal();
}

function channelAuthFailed() {
  setSettingsToken('');
  el('channelTokenField').hidden = false;
  el('channelError').textContent = 'Channel changes need the admin token (the same one as the Settings tab).';
  el('channelError').hidden = false;
}

async function addChannel() {
  const token = el('channelToken').value.trim();
  if (token) setSettingsToken(token);
  const body = { name: el('channelName').value.trim(), type: el('channelType').value, url: el('channelUrl').value.trim() };
  const secret = el('channelSecret').value;
  if (secret) body.secret = secret;
  el('channelError').hidden = true;
  try {
    await alertsRequest('/api/alerts/channels', { method: 'POST', body, admin: true });
  } catch (err) {
    if (err instanceof SettingsAuthError) {
      channelAuthFailed();
    } else {
      el('channelError').textContent = err.field ? `${err.field}: ${err.message}` : err.message;
      el('channelError').hidden = false;
    }
    return;
  }
  el('channelName').value = '';
  el('channelUrl').value = '';
  el('channelSecret').value = '';
  await loadAlerts();
  renderChannels();
}

el('alertsRefresh').addEventListener('click', () => loadAlerts());
// With no saved view to alert on, the button goes to Logs to save one.
el('alertsCreateBtn').addEventListener('click', () => {
  if (state.views.list.length) {
    openAlertForm();
    return;
  }
  switchTab('logs');
  if (isDrawerMode()) openFiltersDrawer();
  else if (state.filtersCollapsed) el('filtersToggle').click();
  el('saveViewBtn').focus();
});

function updateCreateAlertButton() {
  const button = el('alertsCreateBtn');
  const none = state.views.loaded && !state.views.list.length;
  button.textContent = none ? 'Save a view first' : 'Create alert';
  button.title = none ? 'Alerts watch a saved view: open Logs, set filters and Save view' : 'Create an alert rule on a saved view';
}
el('alertsChannelsBtn').addEventListener('click', () => openChannels());
el('alertsList').addEventListener('click', (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-alert-action]') : null;
  if (!(button instanceof HTMLButtonElement)) return;
  const id = Number(button.closest('[data-alert-id]')?.dataset.alertId);
  const rule = alertsState.rules.find((item) => Number(item.id) === id);
  if (rule) alertAction(rule, button.dataset.alertAction, button);
});
el('alertForm').addEventListener('input', (event) => {
  if (event.target instanceof HTMLElement && ['alertName', 'alertToken'].includes(event.target.id)) return;
  scheduleAlertBacktest();
});
el('alertForm').addEventListener('change', () => scheduleAlertBacktest());
el('alertForm').addEventListener('submit', (event) => {
  event.preventDefault();
  submitAlertForm();
});
el('alertCancel').addEventListener('click', () => el('alertModal').close());
el('channelForm').addEventListener('submit', (event) => {
  event.preventDefault();
  addChannel();
});
el('channelsClose').addEventListener('click', () => el('channelsModal').close());
el('channelsList').addEventListener('click', async (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-channel-action]') : null;
  if (!(button instanceof HTMLButtonElement)) return;
  const row = button.closest('[data-channel-id]');
  const id = Number(row?.dataset.channelId);
  const result = row?.querySelector('[data-channel-result]');
  const token = el('channelToken').value.trim();
  if (token) setSettingsToken(token);
  try {
    if (button.dataset.channelAction === 'test') {
      if (result) result.textContent = 'Sending…';
      const data = await alertsRequest(`/api/alerts/channels/${id}/test`, { method: 'POST', admin: true });
      if (result) result.textContent = data.ok ? 'Delivered' : `Failed: ${data.error || 'unknown error'}`;
    } else if (button.dataset.channelAction === 'delete') {
      if (!window.confirm('Delete this channel? Rules stop sending to it.')) return;
      await alertsRequest(`/api/alerts/channels/${id}`, { method: 'DELETE', admin: true });
      await loadAlerts();
      renderChannels();
    }
  } catch (err) {
    if (err instanceof SettingsAuthError) channelAuthFailed();
    else if (result) result.textContent = err.message;
  }
});

// ─── Ask: natural-language filters ───────────────────────────────────────────
// POST /api/ai/filters turns a request into proposed filters (URL form, see
// VIEW_FILTER_KEYS). The proposal is only previewed; Apply writes it into the
// filter controls and the URL like opening a link. Shown while AI is
// configured and nl_filters is on.

const ASK_KEY_LABELS = {
  scope: 'Scope', ns: 'Namespace', pod: 'Pod', ctr: 'Container', sev: 'Severity',
  q: 'Search', qmode: 'Search mode',
  xscope: 'Not scope', xns: 'Not namespace', xpod: 'Not pod', xctr: 'Not container', xsev: 'Not severity',
  range: 'Range', from: 'From', to: 'To',
};
const ASK_RANGE_LABELS = { today: 'Today', '1h': 'Last hour', '6h': 'Last 6 hours', '24h': 'Last 24 hours', '7d': 'Last 7 days', all: 'All time' };
const askState = { requestId: 0, loading: false, proposal: null, text: '' };

function renderAskBox() {
  const on = aiFeatureOn('nl_filters');
  el('askBox').hidden = !on;
  if (!on) dismissAsk();
}

function askValueText(key, value) {
  if (key === 'range') return ASK_RANGE_LABELS[value] || value;
  if (key === 'from' || key === 'to') return formatDateTime(value);
  return value;
}

// Changes from the filters on screen: added / removed / changed chips. The
// default range (today) and search mode (phrase) are absent in both forms.
function askChanges(current, proposed) {
  const changes = [];
  for (const key of VIEW_FILTER_KEYS) {
    const before = current[key] || '';
    const after = proposed[key] || '';
    if (before === after) continue;
    if (VIEW_EXCLUDE_KEYS.has(key) && before && after
      && before.split(',').sort().join(',') === after.split(',').sort().join(',')) continue;
    changes.push({ key, kind: !before ? 'added' : !after ? 'removed' : 'changed', before, after });
  }
  return changes;
}

function askChipMarkup(change) {
  const label = escapeHtml(ASK_KEY_LABELS[change.key] || change.key);
  const before = escapeHtml(askValueText(change.key, change.before));
  const after = escapeHtml(askValueText(change.key, change.after));
  const sign = { added: '+', removed: '−', changed: '~' }[change.kind];
  const value = change.kind === 'added' ? after
    : change.kind === 'removed' ? `<s>${before}</s>`
      : `<s>${before}</s> → ${after}`;
  return `<span class="chip ask-chip ask-chip-${change.kind}" title="${escapeHtml(change.kind)}"><b>${sign}</b> ${label}: ${value}</span>`;
}

function renderAskPreview() {
  const box = el('askPreview');
  const proposal = askState.proposal;
  if (!proposal) {
    box.hidden = true;
    box.innerHTML = '';
    return;
  }
  const filters = proposal.filters && typeof proposal.filters === 'object' ? proposal.filters : {};
  const changes = askChanges(currentViewFilters(), filters);
  const warnings = Array.isArray(proposal.warnings) ? proposal.warnings : [];
  const confidence = Number(proposal.confidence);
  const confidenceText = proposal.confidence !== null && proposal.confidence !== undefined && Number.isFinite(confidence)
    ? `${Math.round(confidence * 100)}% confident` : '';
  const chips = changes.length
    ? `<div class="ask-chips">${changes.map(askChipMarkup).join('')}</div>`
    : '<div class="ask-note">Same as the filters already applied.</div>';
  box.innerHTML = `
    ${proposal.explanation ? `<p class="ask-explanation">${escapeHtml(proposal.explanation)}</p>` : ''}
    ${confidenceText || proposal.cached ? `<div class="ask-meta">${escapeHtml([confidenceText, proposal.cached ? 'cached answer' : ''].filter(Boolean).join(' · '))}</div>` : ''}
    ${chips}
    ${warnings.length ? `<ul class="ask-warnings">${warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul>` : ''}
    <div class="ask-actions">
      <button type="button" data-ask-action="apply"${changes.length ? '' : ' disabled'}>Apply</button>
      <button type="button" class="ghost" data-ask-action="save">Apply &amp; save as view</button>
      <button type="button" class="ghost" data-ask-action="dismiss">Dismiss</button>
    </div>`;
  box.hidden = false;
}

function setAskStatus(text, kind = '') {
  const status = el('askStatus');
  status.hidden = !text;
  status.textContent = text;
  status.className = `ask-status${kind ? ` ask-status-${kind}` : ''}`;
}

function dismissAsk() {
  askState.requestId += 1; // a reply still in flight is ignored
  askState.loading = false;
  askState.proposal = null;
  el('askSubmit').disabled = false;
  el('askSubmit').textContent = 'Ask';
  setAskStatus('');
  renderAskPreview();
}

async function submitAsk() {
  const text = el('askInput').value.trim();
  if (!text || askState.loading) return;
  if (text.length > 500) {
    setAskStatus('Keep the request under 500 characters.', 'error');
    return;
  }
  const requestId = ++askState.requestId;
  askState.loading = true;
  askState.proposal = null;
  askState.text = text;
  renderAskPreview();
  el('askSubmit').disabled = true;
  el('askSubmit').textContent = 'Asking…';
  setAskStatus('Working out the filters…');
  let tz = 'UTC';
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (_) {}
  let res = null;
  let data = {};
  let networkError = '';
  try {
    res = await fetch('/api/ai/filters', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, tz, current: currentViewFilters() }),
    });
    data = await res.json().catch(() => ({}));
  } catch (err) {
    networkError = err instanceof Error ? err.message : String(err);
  }
  if (requestId !== askState.requestId) return;
  askState.loading = false;
  el('askSubmit').disabled = false;
  el('askSubmit').textContent = 'Ask';
  if (networkError) {
    setAskStatus(`Network error: ${networkError}`, 'error');
    return;
  }
  if (!res.ok) {
    if (res.status === 403 && data.error === 'ai_feature_disabled') {
      state.aiFeatures = { ...state.aiFeatures, nl_filters: false };
      renderAskBox();
      return;
    }
    if (res.status === 503 && data.error === 'ai_disabled') {
      setAskStatus('No AI provider is configured (Settings → AI).', 'error');
      return;
    }
    if (res.status === 503 && data.error === 'budget') {
      setAskStatus(data.message || 'The daily AI budget is used up; try again after 00:00 UTC.', 'error');
      return;
    }
    const message = typeof data.error === 'string' && data.error ? data.error : `${res.status} ${res.statusText}`;
    setAskStatus(`Could not work out filters: ${message}`, 'error');
    return;
  }
  setAskStatus('');
  askState.proposal = data;
  renderAskPreview();
}

// Writes the proposal into the filter controls and the URL (same tab; the
// open view, if any, shows as modified).
async function applyAsk() {
  const proposal = askState.proposal;
  if (!proposal) return;
  const params = new URLSearchParams();
  for (const key of VIEW_FILTER_KEYS) {
    const value = proposal.filters?.[key];
    if (typeof value === 'string' && value) params.set(key, value);
  }
  if (state.activeTab !== 'logs') params.set('tab', state.activeTab);
  if (state.views.currentId !== null) params.set('view', String(state.views.currentId));
  await applyUrlState(parseUrlState(params.toString()), { history: 'push' });
}

el('askForm').addEventListener('submit', (event) => {
  event.preventDefault();
  submitAsk();
});
el('askPreview').addEventListener('click', (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-ask-action]') : null;
  if (!(button instanceof HTMLButtonElement) || button.disabled) return;
  const action = button.dataset.askAction;
  if (action === 'dismiss') {
    dismissAsk();
    return;
  }
  const proposal = askState.proposal;
  const text = askState.text;
  applyAsk().then(() => {
    dismissAsk();
    if (action !== 'save') return;
    state.views.currentId = null; // a new view, not an update of the open one
    updateUrl('replace');
    openSaveViewDialog('save');
    el('saveViewName').value = text.slice(0, 80);
    el('saveViewDescription').value = (proposal?.explanation || '').slice(0, 500);
    el('saveViewName').select();
  }).catch((err) => setAskStatus(`Could not apply the filters: ${err.message}`, 'error'));
});

// ─── AI features and the Settings tab ────────────────────────────────────────

// A feature's buttons show only when AI is configured and the feature is on.
function aiFeatureOn(name) {
  return state.aiConfigured && state.aiFeatures[name] !== false;
}

function applyAiStatus(status) {
  const features = status.ai_features && typeof status.ai_features === 'object' ? status.ai_features : {};
  const configured = Boolean(status.ai_configured);
  const changed = configured !== state.aiConfigured
    || JSON.stringify(features) !== JSON.stringify(state.aiFeatures);
  state.aiConfigured = configured;
  state.aiFeatures = { ...features };
  const warnings = Array.isArray(status.ai_warnings) ? status.ai_warnings : [];
  const badge = el('settingsBadge');
  badge.hidden = warnings.length === 0;
  badge.textContent = warnings.length ? '!' : '';
  badge.title = warnings.join('\n');
  if (!changed) return;
  updateExplainButton();
  renderAskBox();
  if (state.items && state.items.length) renderAll();
  if (state.insightsLoaded) renderAnomalies();
}

// Summarize / Deep from the row menu: progress and failures are shown on the
// row (the menu has closed by then), and the list reloads on success.
async function summarizeAnomaly(anomaly, rowNode, options = {}) {
  const note = rowNode.querySelector('.anomaly-row-note');
  const errorBox = rowNode.querySelector('.anomaly-row-error');
  note.textContent = options.tier === 'deep' ? '✦ Deep analysis running…' : '✦ Summarizing…';
  note.hidden = false;
  errorBox.hidden = true;
  try {
    const result = await postJson(`/api/anomalies/${encodeURIComponent(anomaly.id)}/summarize`,
      explainOptionsQuery(options));
    if (result.degraded) throw new Error(result.error || 'The daily AI budget is used up');
    await fetchInsights();
  } catch (err) {
    note.hidden = true;
    errorBox.textContent = `AI summary failed: ${err.message}`;
    errorBox.hidden = false;
  }
}

const SETTINGS_TOKEN_KEY = 'logscope.settings.adminToken';
const FEATURE_LABELS = {
  explain_line: ['Explain this line', 'Per-line AI explanation in the Logs tab'],
  explain_filtered: ['Explain these logs', 'AI summary of the currently filtered logs'],
  anomaly_auto_summary: ['Automatic anomaly summaries', 'Every detected anomaly is summarized in the background (uses the deep model)'],
  anomaly_manual_summary: ['Summarize anomaly on request', 'The ✦ Summarize button on Insights rows (uses the deep model)'],
  nl_filters: ['Natural-language filters', 'The Ask box above the filters: proposes filters from a plain-language request'],
  deep_analysis: ['Deep analysis', 'Every "Deep analysis" run (deep model), whatever it explains'],
  settings_test: ['Connection tests', 'Settings → Test connection'],
};
const SOURCE_LABELS = { env: 'environment', ui: 'Settings', config: 'config.yaml', none: 'not set' };
const settingsState = { data: null, usage: null, loading: false, test: null, prices: null };

function settingsToken() {
  try { return window.sessionStorage.getItem(SETTINGS_TOKEN_KEY) || ''; } catch (_) { return ''; }
}

function setSettingsToken(value) {
  try {
    if (value) window.sessionStorage.setItem(SETTINGS_TOKEN_KEY, value);
    else window.sessionStorage.removeItem(SETTINGS_TOKEN_KEY);
  } catch (_) {}
}

class SettingsAuthError extends Error {}

// fetch with the admin token; a 401 locks the tab again.
async function settingsRequest(url, { method = 'GET', body } = {}) {
  const headers = { Authorization: `Bearer ${settingsToken()}` };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (err) {
    throw new Error(`Network error: ${err instanceof Error ? err.message : String(err)}`);
  }
  let data = {};
  try { data = await res.json(); } catch (_) {}
  if (res.status === 401) throw new SettingsAuthError(data.error || 'The admin token was not accepted');
  if (!res.ok) {
    const err = new Error(data.error || `${res.status} ${res.statusText}`);
    err.field = data.field;
    throw err;
  }
  return data;
}

function lockSettings(message = '') {
  setSettingsToken('');
  settingsState.data = null;
  settingsState.usage = null;
  settingsState.test = null;
  settingsState.prices = null;
  el('settingsBody').hidden = true;
  el('settingsUnlock').hidden = false;
  el('settingsLock').hidden = true;
  el('settingsRefresh').hidden = true;
  el('settingsSubtitle').textContent = 'Unlock with the admin token to view or change AI settings.';
  const errorEl = el('settingsUnlockError');
  errorEl.hidden = !message;
  errorEl.textContent = message;
  el('settingsContent').innerHTML = '';
}

function openSettings() {
  if (!settingsToken()) {
    lockSettings();
    return;
  }
  if (!settingsState.data && !settingsState.loading) loadSettings().catch(() => {});
}

function settingsMessage(text, tone = 'ok') {
  const node = el('settingsMessage');
  node.hidden = !text;
  node.className = `settings-message tone-${tone}`;
  node.textContent = text;
}

async function loadSettings() {
  settingsState.loading = true;
  el('settingsSubtitle').textContent = 'Loading…';
  try {
    const [data, usage] = await Promise.all([
      settingsRequest('/api/settings/ai'),
      settingsRequest('/api/settings/ai/usage?days=7'),
    ]);
    settingsState.data = data;
    settingsState.usage = usage;
    settingsState.prices = null;
    el('settingsUnlock').hidden = true;
    el('settingsBody').hidden = false;
    el('settingsLock').hidden = false;
    el('settingsRefresh').hidden = false;
    el('settingsSubtitle').textContent = 'Changes apply immediately, without a restart. Values set by environment variables are read-only here.';
    renderSettings();
  } catch (err) {
    if (err instanceof SettingsAuthError) lockSettings(err.message);
    else el('settingsSubtitle').textContent = `Could not load settings: ${err.message}`;
  } finally {
    settingsState.loading = false;
  }
}

async function saveSettings(body, okText) {
  settingsMessage('Saving…', 'info');
  try {
    settingsState.data = await settingsRequest('/api/settings/ai', { method: 'PUT', body });
    settingsState.usage = await settingsRequest('/api/settings/ai/usage?days=7').catch(() => settingsState.usage);
    settingsState.prices = null;
    settingsMessage(okText, 'ok');
    renderSettings();
    refreshStatus().catch(() => {});
  } catch (err) {
    if (err instanceof SettingsAuthError) {
      lockSettings(err.message);
      return;
    }
    settingsMessage(`Not saved: ${err.message}`, 'error');
  }
}

function sourceBadge(source) {
  const label = SOURCE_LABELS[source] || source || '';
  return `<span class="settings-source source-${escapeHtml(source || 'none')}" title="Value comes from ${escapeHtml(label)}">${escapeHtml(label)}</span>`;
}

function settingsField(id, label, value, source, { placeholder = '', type = 'text' } = {}) {
  const locked = source === 'env';
  return `
    <label class="settings-field">
      <span class="settings-label">${escapeHtml(label)} ${sourceBadge(source)}</span>
      <input id="${escapeHtml(id)}" type="${escapeHtml(type)}" value="${escapeHtml(value || '')}" placeholder="${escapeHtml(placeholder)}" autocomplete="off" spellcheck="false" ${locked ? 'disabled title="Set by an environment variable"' : ''} />
    </label>`;
}

function numberOrNull(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return null;
  const value = Number(text);
  if (!Number.isFinite(value)) throw new Error(`'${text}' is not a number`);
  return value;
}

function formatUsd(value) {
  const number = Number(value || 0);
  return `$${number < 1 ? number.toFixed(4) : number.toFixed(2)}`;
}

function settingsBarRow(label, value, max, text, alt = false) {
  const width = max > 0 ? Math.max(value > 0 ? 4 : 0, Math.round((value / max) * 100)) : 0;
  return `
    <div class="dashboard-bar-row settings-bar-row">
      <span class="dashboard-bar-label">${escapeHtml(label)}</span>
      <span class="dashboard-bar-track"><span class="dashboard-bar-fill${alt ? ' dashboard-bar-fill-alt' : ''}" style="width:${Math.min(100, width)}%"></span></span>
      <span class="dashboard-bar-count">${escapeHtml(text)}</span>
    </div>`;
}

function providerCardMarkup(data) {
  const src = data.sources || {};
  const providerLocked = src.provider === 'env';
  const options = ['<option value="">(config.yaml default)</option>']
    .concat((data.providers || []).map((p) => `<option value="${escapeHtml(p)}" ${p === data.provider ? 'selected' : ''}>${escapeHtml(p)}</option>`));
  const keyLocked = data.key_source === 'env';
  const keyState = data.key_set
    ? `Set (${escapeHtml(SOURCE_LABELS[data.key_source] || data.key_source)}) · ends in ${escapeHtml(data.key_last4 || '????')}`
    : 'Not set';
  const keyNote = keyLocked
    ? `Set by $${escapeHtml(data.key_env)}; change it there (it takes precedence over a stored key).`
    : data.key_storage_available
      ? 'Write-only: the stored key is never shown. Leave empty to keep it.'
      : 'Key storage is unavailable on this server; set the key by environment variable.';
  const test = settingsState.test;
  const testText = !test ? ''
    : test.pending ? 'Testing…'
      : test.ok ? `OK · ${escapeHtml(formatCount(test.latency_ms))} ms · ${test.model}`
        : `Failed${test.model ? ` (${test.model})` : ''}: ${test.error || 'unknown error'}`;
  return `
    <section class="settings-card">
      <div class="pipeline-card-head"><h3>Provider</h3></div>
      <label class="settings-field">
        <span class="settings-label">Provider ${sourceBadge(src.provider)}</span>
        <select id="setProvider" ${providerLocked ? 'disabled title="Set by an environment variable"' : ''}>${options.join('')}</select>
      </label>
      ${settingsField('setModel', 'Model', data.model, src.model, { placeholder: 'model id' })}
      ${settingsField('setDeepModel', 'Deep model (anomaly summaries)', data.deep_model, src.deep_model, { placeholder: 'empty = same as model' })}
      ${settingsField('setBaseUrl', 'Base URL', data.base_url, src.base_url, { placeholder: 'empty = provider default' })}
      <div class="subtle settings-hint">Allowed hosts: ${escapeHtml((data.allowed_hosts || []).join(', '))}. https is required except for localhost.</div>
      <label class="settings-field">
        <span class="settings-label">API key ${sourceBadge(data.key_source)}</span>
        <input id="setApiKey" type="password" value="" placeholder="${escapeHtml(keyState)}" autocomplete="new-password" spellcheck="false" ${keyLocked || !data.key_storage_available ? 'disabled' : ''} />
      </label>
      <div class="subtle settings-hint">${keyNote}</div>
      ${data.key_source === 'ui' ? '<label class="toggle settings-clear"><input id="setClearKey" type="checkbox" /> Remove the stored key</label>' : ''}
      <div class="settings-actions">
        <button id="saveProvider" type="button">Save</button>
        <button id="testProvider" type="button" class="ghost" title="One minimal request with the saved settings (no log content)">Test connection</button>
      </div>
      <div id="settingsTestResult" class="settings-test ${test && !test.pending ? (test.ok ? 'tone-ok' : 'tone-error') : ''}" ${testText ? '' : 'hidden'}>${escapeHtml(testText)}</div>
    </section>`;
}

function featuresCardMarkup(data) {
  const rows = (data.features || []).map((name) => {
    const [label, help] = FEATURE_LABELS[name] || [name, ''];
    return `
      <label class="settings-toggle">
        <input type="checkbox" data-feature="${escapeHtml(name)}" ${data.flags && data.flags[name] ? 'checked' : ''} />
        <span><strong>${escapeHtml(label)}</strong><span class="subtle">${escapeHtml(help)}</span></span>
      </label>`;
  });
  return `
    <section class="settings-card">
      <div class="pipeline-card-head"><h3>Features</h3></div>
      <div class="settings-toggles">${rows.join('')}</div>
      <div class="subtle settings-hint">A feature that is off answers 403 and its buttons are hidden.</div>
      <div class="settings-actions"><button id="saveFeatures" type="button">Save features</button></div>
    </section>`;
}

function budgetsCardMarkup(data) {
  const budgets = data.budgets || {};
  const calls = budgets.daily_calls || {};
  const valueOf = (v) => (v === null || v === undefined ? '' : String(v));
  const callInputs = (data.budget_features || data.features || []).map((name) => `
      <label class="settings-field settings-field-compact">
        <span class="settings-label">${escapeHtml((FEATURE_LABELS[name] || [name])[0])}</span>
        <input type="number" min="0" step="1" data-budget-calls="${escapeHtml(name)}" value="${escapeHtml(valueOf(calls[name]))}" placeholder="no limit" />
      </label>`);
  const status = (data.budget_status || []).map((item) => settingsBarRow(
    item.budget, Math.min(item.ratio, 1), 1,
    `${item.budget === 'daily_cost_usd' ? formatUsd(item.used) : formatCount(item.used)} / ${item.budget === 'daily_cost_usd' ? formatUsd(item.limit) : formatCount(item.limit)}`,
    item.ratio >= 0.8,
  ));
  return `
    <section class="settings-card">
      <div class="pipeline-card-head"><h3>Daily budgets <span class="subtle">· UTC days</span></h3></div>
      <div class="settings-row">
        <label class="settings-field settings-field-compact">
          <span class="settings-label">Tokens per day</span>
          <input id="setDailyTokens" type="number" min="0" step="1" value="${escapeHtml(valueOf(budgets.daily_tokens))}" placeholder="no limit" />
        </label>
        <label class="settings-field settings-field-compact">
          <span class="settings-label">Cost per day (USD)</span>
          <input id="setDailyCost" type="number" min="0" step="0.01" value="${escapeHtml(valueOf(budgets.daily_cost_usd))}" placeholder="no limit" />
        </label>
      </div>
      <div class="settings-label settings-sub">Calls per day, by feature</div>
      <div class="settings-row settings-row-wrap">${callInputs.join('')}</div>
      <div class="subtle settings-hint">Empty = no limit. Over budget, calls are skipped (the answer says so) until 00:00 UTC; at 80% a warning shows in the Pipeline tab and, when notifications are on, in Mattermost.</div>
      ${status.length ? `<div class="dashboard-bars settings-bars">${status.join('')}</div>` : ''}
      <div class="settings-actions"><button id="saveBudgets" type="button">Save budgets</button></div>
    </section>`;
}

function pricesCardMarkup(data) {
  if (!settingsState.prices) {
    settingsState.prices = Object.entries(data.prices || {}).map(([model, p]) => ({
      model, input: p.input ?? '', output: p.output ?? '', cached: p.cached ?? '',
    }));
  }
  const rows = settingsState.prices.map((row, index) => `
      <tr>
        <td><input type="text" data-price="${index}" data-col="model" value="${escapeHtml(row.model)}" placeholder="model id" spellcheck="false" /></td>
        <td><input type="number" min="0" step="0.001" data-price="${index}" data-col="input" value="${escapeHtml(String(row.input))}" /></td>
        <td><input type="number" min="0" step="0.001" data-price="${index}" data-col="output" value="${escapeHtml(String(row.output))}" /></td>
        <td><input type="number" min="0" step="0.001" data-price="${index}" data-col="cached" value="${escapeHtml(String(row.cached))}" placeholder="= input" /></td>
        <td><button type="button" class="ghost" data-price-remove="${index}" aria-label="Remove ${escapeHtml(row.model || 'row')}">✕</button></td>
      </tr>`);
  return `
    <section class="settings-card settings-card-wide">
      <div class="pipeline-card-head"><h3>Prices <span class="subtle">· USD per million tokens</span></h3>${sourceBadge(data.prices_source)}</div>
      <div class="settings-table-wrap"><table class="pipeline-table settings-prices">
        <thead><tr><th>Model</th><th>Input</th><th>Output</th><th>Cached input</th><th></th></tr></thead>
        <tbody>${rows.join('') || '<tr><td colspan="5" class="subtle">No prices: tokens are counted, cost is unknown.</td></tr>'}</tbody>
      </table></div>
      <div class="settings-actions">
        <button id="addPrice" type="button" class="ghost">Add model</button>
        <button id="savePrices" type="button">Save prices</button>
        ${data.prices_source === 'ui' ? '<button id="resetPrices" type="button" class="ghost" title="Use webapp.ai.prices from config.yaml again">Use config.yaml prices</button>' : ''}
      </div>
    </section>`;
}

function usageCardMarkup(usage) {
  if (!usage) return '';
  const featureRows = (scope) => {
    const entries = Object.entries(scope.by_feature || {});
    if (!entries.length) return '<tr><td colspan="7" class="subtle">No AI requests.</td></tr>';
    return entries.map(([name, u]) => `
        <tr>
          <td>${escapeHtml((FEATURE_LABELS[name] || [name])[0])}</td>
          <td>${escapeHtml(formatCount(u.calls))}${u.errors ? ` <span class="subtle">(${escapeHtml(formatCount(u.errors))} failed)</span>` : ''}</td>
          <td>${escapeHtml(formatCount(u.tokens))}</td>
          <td>${escapeHtml(formatUsd(u.cost_usd))}${u.unpriced_calls ? ' <span class="subtle" title="Calls to models without a price">+?</span>' : ''}</td>
          <td>${escapeHtml(String(u.cache_hit_pct))}%</td>
          <td>${escapeHtml(String(u.signature_hit_pct ?? 0))}%</td>
          <td>${escapeHtml(formatCount(u.blocked))}</td>
        </tr>`).join('');
  };
  const table = (title, scope) => `
      <h4 class="settings-sub">${escapeHtml(title)}</h4>
      <div class="settings-table-wrap"><table class="pipeline-table settings-usage">
        <thead><tr><th>Feature</th><th>AI calls</th><th>Tokens</th><th>Cost</th><th>Cache hits</th><th>Signature hits</th><th>Blocked</th></tr></thead>
        <tbody>${featureRows(scope)}</tbody>
      </table></div>`;
  const days = usage.by_day || [];
  const served = (d) => d.calls + d.cache_hits + (d.signature_hits || 0);
  const maxCalls = Math.max(0, ...days.map(served));
  // settingsBarRow escapes the label and text.
  const dayBars = days.map((d) => settingsBarRow(
    d.day, served(d), maxCalls,
    `${formatCount(d.calls)} AI · ${formatCount(served(d) - d.calls)} free · ${formatCount(d.tokens)} tok · ${formatUsd(d.cost_usd)}`,
  ));
  const features = Object.entries((usage.period || {}).by_feature || {});
  const maxTokens = Math.max(0, ...features.map(([, u]) => u.tokens));
  const featureBars = features.map(([name, u]) => settingsBarRow(
    (FEATURE_LABELS[name] || [name])[0], u.tokens, maxTokens, `${escapeHtml(formatCount(u.tokens))} tok`, true,
  ));
  return `
    <section class="settings-card settings-card-wide">
      <div class="pipeline-card-head"><h3>Usage</h3><span class="subtle">UTC days · cached answers and blocked calls are free</span></div>
      ${table(`Today (${usage.today ? usage.today.date : ''})`, usage.today || {})}
      ${table(`Last ${usage.days} days (from ${usage.period ? usage.period.from : ''})`, usage.period || {})}
      ${(() => {
        const t = (usage.period || {}).total || {};
        const labels = ['cache hits', 'signature hits', 'answered without an AI call'];
        return `<div class="settings-rates">${['cache_hit_pct', 'signature_hit_pct', 'free_pct'].map((k, i) => `
          <div class="settings-rate"><span class="settings-rate-value">${escapeHtml(String(t[k] ?? 0))}%</span>
          <span class="subtle">${escapeHtml(labels[i])}, last ${escapeHtml(String(usage.days))} days</span></div>`).join('')}</div>`;
      })()}
      <h4 class="settings-sub">Requests per day</h4>
      <div class="dashboard-bars settings-bars">${dayBars.join('')}</div>
      ${featureBars.length ? `<h4 class="settings-sub">Tokens by feature, last ${usage.days} days</h4><div class="dashboard-bars settings-bars">${featureBars.join('')}</div>` : ''}
    </section>`;
}

function renderSettings() {
  const data = settingsState.data;
  if (!data) return;
  const warnings = (data.warnings || []).concat((data.budget_status || [])
    .filter((b) => b.ratio >= 0.8)
    .map((b) => `Budget ${b.budget} is at ${Math.round(b.ratio * 100)}% today${b.used >= b.limit ? ' — calls are being skipped' : ''}.`));
  const warnEl = el('settingsWarnings');
  warnEl.hidden = !warnings.length;
  warnEl.innerHTML = warnings.map((w) => `<div>${escapeHtml(w)}</div>`).join('');
  el('settingsContent').innerHTML = providerCardMarkup(data) + featuresCardMarkup(data) + budgetsCardMarkup(data)
    + pricesCardMarkup(data) + usageCardMarkup(settingsState.usage);
  bindSettingsEvents(data);
}

function collectPriceRows() {
  for (const input of el('settingsContent').querySelectorAll('[data-price]')) {
    const row = settingsState.prices[Number(input.dataset.price)];
    if (row) row[input.dataset.col] = input.value;
  }
}

function bindSettingsEvents(data) {
  const src = data.sources || {};
  el('saveProvider').addEventListener('click', () => {
    const body = {};
    if (src.provider !== 'env') body.provider = el('setProvider').value;
    if (src.model !== 'env') body.model = el('setModel').value.trim();
    if (src.deep_model !== 'env') body.deep_model = el('setDeepModel').value.trim();
    if (src.base_url !== 'env') body.base_url = el('setBaseUrl').value.trim();
    const clear = el('setClearKey');
    const key = el('setApiKey').value;
    if (clear && clear.checked) body.api_key = '__clear__';
    else if (key && data.key_source !== 'env') body.api_key = key;
    el('setApiKey').value = '';
    saveSettings(body, 'Provider settings saved.');
  });
  el('testProvider').addEventListener('click', async () => {
    settingsState.test = { pending: true };
    renderSettings();
    try {
      settingsState.test = await settingsRequest('/api/settings/ai/test', { method: 'POST' });
      [settingsState.data, settingsState.usage] = await Promise.all([
        settingsRequest('/api/settings/ai'), settingsRequest('/api/settings/ai/usage?days=7'),
      ]);
    } catch (err) {
      if (err instanceof SettingsAuthError) {
        lockSettings(err.message);
        return;
      }
      settingsState.test = { ok: false, error: err.message };
    }
    renderSettings();
  });
  el('saveFeatures').addEventListener('click', () => {
    const flags = {};
    for (const box of el('settingsContent').querySelectorAll('[data-feature]')) flags[box.dataset.feature] = box.checked;
    saveSettings({ flags }, 'Features saved.');
  });
  el('saveBudgets').addEventListener('click', () => {
    try {
      const dailyCalls = {};
      for (const input of el('settingsContent').querySelectorAll('[data-budget-calls]')) {
        dailyCalls[input.dataset.budgetCalls] = numberOrNull(input.value);
      }
      saveSettings({
        budgets: {
          daily_tokens: numberOrNull(el('setDailyTokens').value),
          daily_cost_usd: numberOrNull(el('setDailyCost').value),
          daily_calls: dailyCalls,
        },
      }, 'Budgets saved.');
    } catch (err) {
      settingsMessage(`Not saved: ${err.message}`, 'error');
    }
  });
  el('addPrice').addEventListener('click', () => {
    collectPriceRows();
    settingsState.prices.push({ model: '', input: '', output: '', cached: '' });
    renderSettings();
  });
  for (const btn of el('settingsContent').querySelectorAll('[data-price-remove]')) {
    btn.addEventListener('click', () => {
      collectPriceRows();
      settingsState.prices.splice(Number(btn.dataset.priceRemove), 1);
      renderSettings();
    });
  }
  el('savePrices').addEventListener('click', () => {
    collectPriceRows();
    try {
      const prices = {};
      for (const row of settingsState.prices) {
        const model = String(row.model || '').trim();
        if (!model) continue;
        const entry = { input: numberOrNull(row.input), output: numberOrNull(row.output) };
        const cached = numberOrNull(row.cached);
        if (cached !== null) entry.cached = cached;
        prices[model] = entry;
      }
      saveSettings({ prices }, 'Prices saved.');
    } catch (err) {
      settingsMessage(`Not saved: ${err.message}`, 'error');
    }
  });
  const reset = el('resetPrices');
  if (reset) reset.addEventListener('click', () => saveSettings({ prices: null }, 'Using the config.yaml prices.'));
}

el('settingsUnlock').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const token = el('settingsToken').value.trim();
  el('settingsToken').value = '';
  if (!token) return;
  setSettingsToken(token);
  el('settingsUnlockError').hidden = true;
  loadSettings().catch(() => {});
});
el('settingsLock').addEventListener('click', () => lockSettings());
el('settingsRefresh').addEventListener('click', () => {
  settingsMessage('');
  loadSettings().catch(() => {});
});

// ─── Init ────────────────────────────────────────────────────────────────────

async function init() {
  state.filtersCollapsed = readFlag(FILTERS_COLLAPSED_KEY);
  applyFiltersLayout();
  // At 1280px and below the Fields panel stacks above the rows, so it starts
  // hidden there unless the reader opened it before.
  const stacked = Boolean(window.matchMedia && window.matchMedia('(max-width: 1280px)').matches);
  setFieldsCollapsed(readFlag(FIELDS_COLLAPSED_KEY, stacked));
  updateTabFades();
  setDefaultDateRange();
  buildCombobox('pod', 'pod');
  buildCombobox('container', 'container');
  const parsed = parseUrlState(window.location.search);
  let status = null;
  try {
    status = await refreshStatus();
  } catch (err) {
    // The logs still load; the Pipeline tab shows the status as unavailable.
    setHealth('unknown', 'Status unavailable', `Status unavailable: ${err.message}`);
  }
  if (status) {
    applyAiStatus(status);
    state.actionsEnabled = status.actions_enabled === true;
    renderFreshness();
  }
  updateExplainButton();
  await loadFacets();
  // Facets first, so values from the link select existing options.
  await applyUrlState(parsed);
  loadViews();
  startTailPolling();
  startBackgroundStatusRefresh();
  if (!state.insightsLoaded && !state.insightsLoading) loadInsights().catch(() => { });
}

// ─── Event listeners ─────────────────────────────────────────────────────────

// Applying filters is a navigation: one history entry, results view shown.
function reloadLogs() {
  resetOlderLogsState();
  closeContext({ history: null });
  updateUrl('push');
  return loadLogs().catch((err) => showLogsError(`Could not load logs: ${err.message}`));
}

// Search and dates apply on Enter (form submit) or Apply; dropdowns at once.
el('filtersForm').addEventListener('submit', (event) => {
  event.preventDefault();
  reloadLogs();
  closeFiltersDrawer(); // in the drawer, Apply also shows the results
});
for (const id of ['scope', 'namespace', 'severity_bucket']) {
  el(id).addEventListener('change', () => reloadLogs());
}
// Typing an End time makes the range end there (no longer "now"). Editing
// either bound drops exact bounds from a link or drilldown.
el('end').addEventListener('change', () => {
  forgetHistogramZoom();
  state.endIsLive = !el('end').value;
  state.rangeExact = null;
  el('rangePreset').value = 'custom';
});
el('start').addEventListener('change', () => {
  forgetHistogramZoom();
  if (state.rangeExact) {
    state.endIsLive = !state.rangeExact.before;
    state.rangeExact = null;
  }
  el('rangePreset').value = 'custom';
});
el('loadMore').addEventListener('click', () => {
  loadOlderLogsPage();
});
// Infinite scroll: the next page loads when "Load older" scrolls into view,
// but only after the reader has scrolled since the last page, so a list that
// collapses to a few rows does not page through the whole range by itself.
const markScrolled = () => { state.scrolledSincePage = true; };
el('logListHost').addEventListener('scroll', markScrolled, { passive: true });
window.addEventListener('scroll', markScrolled, { passive: true });
if (typeof IntersectionObserver === 'function') { // without it the button still works
  new IntersectionObserver((entries) => {
    if (!entries.some((entry) => entry.isIntersecting) || !state.scrolledSincePage) return;
    if (state.olderTrimmed || state.olderLoading || !state.nextCursor) return;
    state.scrolledSincePage = false;
    loadOlderLogsPage();
  }, { rootMargin: '0px 0px 300px 0px' }).observe(el('loadMore'));
}

window.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape') return;
  if (state.context.recordId !== null && state.activeTab === 'logs'
    && !el('actionConfirmModal').open && !(event.target instanceof HTMLInputElement)) {
    closeContext();
  }
});
el('clearFilters').addEventListener('click', () => {
  el('scope').value = '';
  el('namespace').value = '';
  el('pod').value = '';
  el('container').value = '';
  el('severity_bucket').value = '';
  for (const [field] of FILTER_EXCLUDES) state.exclude[field] = [];
  forgetHistogramZoom();
  el('q').value = '';
  el('qmodeRaw').checked = false;
  el('rangePreset').value = 'today';
  setDefaultDateRange();
  reloadLogs();
});
// Switching the search mode re-runs a search that is already there.
el('qmodeRaw').addEventListener('change', () => {
  if (el('q').value.trim()) reloadLogs();
  else updateUrl('replace');
});
el('securityShortcut').addEventListener('click', () => {
  el('scope').value = 'security';
  reloadLogs();
});
el('rangePreset').addEventListener('change', () => {
  const preset = RANGE_PRESETS[el('rangePreset').value];
  if (!preset) {
    // "Custom range": go to the Start field (in the drawer on narrow screens).
    if (isDrawerMode()) openFiltersDrawer();
    else if (state.filtersCollapsed) el('filtersToggle').click();
    el('start').focus();
    return;
  }
  forgetHistogramZoom();
  preset.apply();
  reloadLogs();
});
el('collapseDuplicates').addEventListener('change', () => {
  state.collapseDuplicates = el('collapseDuplicates').checked;
  renderAll();
});
el('refreshInsights').addEventListener('click', () => {
  loadInsights().catch((err) => showInsightsError(err.message));
});
el('insightsStatusFilter').addEventListener('change', () => {
  loadInsights().catch((err) => showInsightsError(err.message));
});
el('refreshDashboard').addEventListener('click', () => {
  loadDashboard().catch((err) => showToast(`Dashboard: ${err.message}`, { key: 'dashboard' }));
  loadPinnedCounts({ force: true });
});
document.addEventListener('click', async (event) => {
  const target = event.target;
  const dashboardAction = target instanceof HTMLElement ? target.closest('[data-dashboard-action]') : null;
  if (dashboardAction instanceof HTMLElement) {
    event.preventDefault();
    if (dashboardAction instanceof HTMLButtonElement && dashboardAction.disabled) return;
    const action = dashboardAction.dataset.dashboardAction || '';
    const value = dashboardAction.dataset.dashboardValue || '';
    const severity = dashboardAction.dataset.dashboardSeverity || '';
    drillDownFromDashboard(action, value, severity).catch((err) => {
      showToast(`Could not open these logs: ${err.message}`, { key: 'drilldown' });
    });
    return;
  }
  if (target instanceof HTMLElement && target.id === 'loadLatestCached') {
    const latest = state.lastStatus?.latest_record_timestamp;
    if (!latest) return;
    const latestDate = new Date(latest);
    if (!Number.isFinite(latestDate.getTime())) return;
    const start = new Date(latestDate);
    start.setHours(0, 0, 0, 0);
    const end = new Date(start);
    end.setDate(end.getDate() + 1); // exclusive: up to the next local midnight
    forgetHistogramZoom();
    setExactRange(start.toISOString(), end.toISOString()); // a fixed past day
    reloadLogs();
  }
});
// The Fields panel can be hidden (remembered), which also shortens the
// keyboard path to the rows.
function setFieldsCollapsed(collapsed) {
  el('logsBody').classList.toggle('fields-collapsed', collapsed);
  const toggle = el('fieldSidebarToggle');
  toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  toggle.textContent = collapsed ? '›' : '‹';
  toggle.title = collapsed ? 'Show fields' : 'Hide fields';
  toggle.setAttribute('aria-label', toggle.title);
  el('fieldSidebarBody').hidden = collapsed;
}
el('fieldSidebarToggle').addEventListener('click', () => {
  const collapsed = !el('logsBody').classList.contains('fields-collapsed');
  setFieldsCollapsed(collapsed);
  writeFlag(FIELDS_COLLAPSED_KEY, collapsed);
});
// Arrow keys, Home and End move within one field's value list.
el('fieldList').addEventListener('keydown', (event) => {
  const button = event.target instanceof Element ? event.target.closest('.field-value') : null;
  const list = button ? button.closest('.field-values') : null;
  if (!list) return;
  const buttons = Array.from(list.querySelectorAll('.field-value'));
  const index = buttons.indexOf(button);
  let next = null;
  if (event.key === 'ArrowDown' || event.key === 'ArrowRight') next = Math.min(buttons.length - 1, index + 1);
  else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') next = Math.max(0, index - 1);
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = buttons.length - 1;
  if (next === null) return;
  event.preventDefault();
  button.tabIndex = -1;
  buttons[next].tabIndex = 0;
  buttons[next].focus();
});
el('fieldList').addEventListener('mousedown', (event) => {
  if (event.shiftKey) event.preventDefault(); // no text selection on Shift-click
});
el('fieldList').addEventListener('click', (event) => {
  const target = event.target instanceof Element ? event.target : null;
  const chip = target?.closest('[data-field-unexclude]');
  if (chip instanceof HTMLElement) {
    const field = chip.dataset.fieldUnexclude;
    if (!state.exclude[field]) return;
    state.exclude[field] = state.exclude[field].filter((v) => v !== chip.dataset.value);
    reloadLogs();
    return;
  }
  const button = target?.closest('[data-field][data-value]');
  if (!(button instanceof HTMLElement) || !state.exclude[button.dataset.field]) return;
  event.preventDefault();
  applyFieldValue(button.dataset.field, button.dataset.value ?? '', event.altKey || event.shiftKey);
});
el('histogramReset').addEventListener('click', () => resetHistogramRange());
// Show the held-back rows: insert them and go back to the top of the list
// (rows that are open stay open).
el('newRowsBanner').addEventListener('click', () => {
  flushPendingTail();
  el('logListHost').scrollTop = 0;
  if (el('logListHost').getBoundingClientRect().top < 0) el('logListHost').scrollIntoView({ block: 'start' });
});
el('healthStatus').addEventListener('click', () => switchTab('pipeline'));
el('live').addEventListener('change', () => {
  renderFreshness();
  if (el('live').checked) startTailPolling(); else stopTailPolling();
});
el('investigateGoInsights').addEventListener('click', () => switchTab('insights'));
el('openInActionableBtn').addEventListener('click', () => {
  switchTab('actionable');
});

el('actionableRefreshBtn').addEventListener('click', async () => {
  const selVal = el('actionableSourceSelect').value;
  if (selVal && selVal.startsWith('anomaly-')) {
    const anomId = parseInt(selVal.replace('anomaly-', ''), 10);
    const anom = state.anomalies.find((a) => a.id === anomId);
    if (anom) openAnomalyInActionable(anom);
  } else {
    await runExplain();
    switchTab('actionable');
  }
});

init().catch((err) => {
  showToast(`Logscope did not start correctly: ${err.message}`, { key: 'init' });
});

el('actionableSourceSelect').addEventListener('change', () => {
  const selVal = el('actionableSourceSelect').value;
  if (selVal && selVal.startsWith('anomaly-')) {
    const anomId = parseInt(selVal.replace('anomaly-', ''), 10);
    const anom = state.anomalies.find((a) => a.id === anomId);
    if (anom) openAnomalyInActionable(anom);
  } else {
    state.actionable.sourceType = 'logs';
    state.actionable.anomalyId = null;
    renderActionableWorkspace();
  }
});

el('actionableRunNextBtn').addEventListener('click', () => {
  runNextActionableStep();
});

el('actionableResetStepsBtn').addEventListener('click', () => {
  resetActionableSteps();
});

// Every way out of the confirm dialog except "Execute" drops the pending
// mutation: the Cancel button, Esc (the dialog's cancel event) and a click on
// the backdrop. A stale confirmation must never run later.
function dismissConfirmModal() {
  state.actionable.pendingMutation = null;
  const modal = el('actionConfirmModal');
  if (modal.open) modal.close();
}

el('confirmCancelBtn').addEventListener('click', dismissConfirmModal);
el('actionConfirmModal').addEventListener('cancel', dismissConfirmModal);
el('actionConfirmModal').addEventListener('click', (event) => {
  // A click on the dialog element itself (not its content) is the backdrop.
  if (event.target === el('actionConfirmModal')) dismissConfirmModal();
});

el('confirmExecuteBtn').addEventListener('click', () => {
  const pending = state.actionable.pendingMutation;
  dismissConfirmModal();
  if (pending) executeActionableStep(pending.key, pending);
});