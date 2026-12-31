// -- Auto-Refresh (Status + Link Monitor tabs) --
const TAB_NAMES = ['ztp','eth','etop','spx','spx_val','spx_link','itop','ibl','nvl','p2p','air'];
const AUTO_REFRESH_TABS = new Set(['ztp','eth','spx','spx_link','ibl','nvl']);
const LINK_REFRESH_TABS = new Set(['spx', 'spx_link', 'ibl', 'nvl']);
const AUTO_REFRESH_KEY = 'network-monitor:auto-refresh';
const LINK_REFRESH_MIGRATED_KEY = 'network-monitor:auto-refresh-v3117-migrated';
const ACTIVE_TAB_KEY = 'network-monitor:active-tab';
const SWITCH_VIEW_KEY = 'network-monitor:switch-view:' + window.location.pathname;
const COLLAPSE_STATE_KEY = 'network-monitor:collapse-state:' + window.location.pathname;
const SORT_STATE_KEY = 'network-monitor:sort-state:' + window.location.pathname;
const ZTP_SORT_STATUS_RANK = __TPL_ZTP_SORT_STATUS_RANK__;
const COLLAPSE_TOGGLE_SELECTOR = [
  '.ztp-environment', '.ztp-group',
  '.lst-env', '.lst-sec', '.lst-cat', '.topo-section > h3',
  'tr.grp',
].join(',');
const autoRefreshSettings = Object.fromEntries(
  Array.from(AUTO_REFRESH_TABS, tab => [
    tab,
    {enabled: tab !== 'eth', seconds: LINK_REFRESH_TABS.has(tab) ? 600 : 15},
  ])
);
let autoRefreshTimer = null;
let autoRefreshCountdownTimer = null;
let autoRefreshDeadline = 0;
const ZTP_CONTROL_URL = '/monitor/control/ztp-monitor';
const SWITCH_COLLECTION_URL = '/monitor/control/switch-collection';
const MANUAL_ZTP_URL = '/monitor/control/manual-ztp';
function formatControlError(error) {
  const detail = String(error?.message || error);
  const hostname = String(window.location.hostname || '').toLowerCase();
  const transportFailed = error instanceof TypeError;
  const originDenied = /invalid Host header|same-origin POST is required|cross-site control request rejected/.test(detail);
  const messages = [detail];
  if (transportFailed) messages.push(
    'HTTP response was interrupted and submission status is unknown; check the control state before retrying.'
  );
  if (originDenied
      && ['127.0.0.1', 'localhost', '[::1]'].includes(hostname)) messages.push(
    'Same-origin security check rejected this request. Plain SSH -L supports literal 127.0.0.1 and any valid local port, '
    + 'provided Host/Origin match that exact local address/port and backend auth remains valid. '
    + 'localhost, IPv6, or other 127.x addresses are excluded; verify the browser URL or use the managed server IPv4.'
  );
  return messages.join(' ');
}
const MANUAL_ZTP_INTENTS_KEY = 'monitor.manualZtpIntents.v1:'
  + __TPL_MANUAL_ZTP_SCOPE_PROJECT__;
let ztpMonitorState = 'unknown';
let switchCollectionState = 'unknown';
let switchCollectionCooling = false;
let yamlBackupState = 'unknown';
let yamlBackupCooling = false;
let continuousCollectionEnabled = false;
let continuousCollectionState = 'unknown';
let continuousCollectionStartPending = false;
let continuousBackupEnabled = false;
let continuousBackupState = 'unknown';
let continuousBackupStartPending = false;
let yamlBackupDialogMode = 'manual';
let manualZtpStates = {};
let manualZtpIntents = loadManualZtpIntents();
let manualZtpPollTimer = null;
let _switchCollectPollTimer = null;
let _yamlBackupPollTimer = null;
let _contCollectPollTimer = null;
let _contBackupPollTimer = null;
let _switchCooldownTimer = null;
let _yamlCooldownTimer = null;

function clearAllControlPollTimers() {
  clearRefreshTimers();
  [
    manualZtpPollTimer,
    _switchCollectPollTimer,
    _yamlBackupPollTimer,
    _contCollectPollTimer,
    _contBackupPollTimer,
    _switchCooldownTimer,
    _yamlCooldownTimer,
  ].forEach(tid => {
    if (tid !== null) window.clearTimeout(tid);
  });
  manualZtpPollTimer = null;
  _switchCollectPollTimer = null;
  _yamlBackupPollTimer = null;
  _contCollectPollTimer = null;
  _contBackupPollTimer = null;
  _switchCooldownTimer = null;
  _yamlCooldownTimer = null;
}
const PAGE_SOURCE_TIME_ZONE = __TPL_PAGE_SOURCE_TIME_ZONE__;
const _SOURCE_TZ_FORMATTER = (() => {
  try {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: PAGE_SOURCE_TIME_ZONE, year: 'numeric', month: '2-digit',
      day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
      hourCycle: 'h23',
    });
  } catch (_err) {
    return new Intl.DateTimeFormat('en-CA', {
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    });
  }
})();
const _TIME_CONVERT_CACHE = new Map();

function sourceWallTimeToDate(dateText, timeText) {
  const dateParts = dateText.replaceAll('/', '-').split('-').map(Number);
  const timeParts = timeText.split(':').map(Number);
  const target = Date.UTC(
    dateParts[0], dateParts[1] - 1, dateParts[2],
    timeParts[0], timeParts[1], timeParts[2] || 0
  );
  let guess = target;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const parts = Object.fromEntries(
      _SOURCE_TZ_FORMATTER.formatToParts(new Date(guess))
        .filter(part => part.type !== 'literal')
        .map(part => [part.type, Number(part.value)])
    );
    const represented = Date.UTC(
      parts.year, parts.month - 1, parts.day,
      parts.hour, parts.minute, parts.second
    );
    const correction = target - represented;
    guess += correction;
    if (correction === 0) break;
  }
  return new Date(guess);
}

function localTimeText(date, includeSeconds = true) {
  const pad = value => String(value).padStart(2, '0');
  const offsetMinutes = -date.getTimezoneOffset();
  const sign = offsetMinutes >= 0 ? '+' : '-';
  const absoluteOffset = Math.abs(offsetMinutes);
  const seconds = includeSeconds ? `:${pad(date.getSeconds())}` : '';
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
    + `${pad(date.getHours())}:${pad(date.getMinutes())}${seconds} `
    + `UTC${sign}${pad(Math.floor(absoluteOffset / 60))}:${pad(absoluteOffset % 60)}`;
}

function convertDisplayedTimes(root = document.body) {
  if (!root) return;
  const pattern = /(\d{4}[-/]\d{2}[-/]\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)(?:(?:\s*UTC)?([+-]\d{2}:\d{2})|(Z))?/g;
  const convertOne = (match, dateText, timeText, offset, zulu) => {
    const cached = _TIME_CONVERT_CACHE.get(match);
    if (cached !== undefined) return cached;
    const isoDate = dateText.replaceAll('/', '-');
    const date = offset || zulu
      ? new Date(`${isoDate}T${timeText}${zulu ? 'Z' : offset}`)
      : sourceWallTimeToDate(isoDate, timeText);
    const formatted = Number.isNaN(date.valueOf()) ? match : localTimeText(date, timeText.length === 8);
    if (_TIME_CONVERT_CACHE.size < 4096) _TIME_CONVERT_CACHE.set(match, formatted);
    return formatted;
  };
  const convert = text => {
    const str = String(text);
    if (!str.includes('-') && !str.includes('/')) return str;
    return str.replace(pattern, convertOne);
  };
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      const val = node.nodeValue || '';
      if (val.length < 15 || (!val.includes('-') && !val.includes('/'))) return NodeFilter.FILTER_REJECT;
      const parent = node.parentElement;
      if (!parent || parent.dataset?.localTime === '1' || ['SCRIPT', 'STYLE', 'TEXTAREA'].includes(parent.tagName))
        return NodeFilter.FILTER_REJECT;
      pattern.lastIndex = 0;
      const matched = pattern.test(val);
      pattern.lastIndex = 0;
      return matched ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
    },
  });
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  nodes.forEach(node => { node.nodeValue = convert(node.nodeValue); });
  root.querySelectorAll('[title]').forEach(element => {
    const orig = element.getAttribute('title') || '';
    if (orig.length >= 15 && (orig.includes('-') || orig.includes('/'))) {
      const next = convert(orig);
      if (next !== orig) element.setAttribute('title', next);
    }
  });
  root.querySelectorAll('.ztp-event-time').forEach(element => {
    const full = String(element.textContent || '').trim();
    const match = full.match(
      /^(\d{4})-(\d{2})-(\d{2}) (\d{2}:\d{2}:\d{2})(?: UTC[+-]\d{2}:\d{2})?$/
    );
    if (!match) return;
    if (!element.title) element.title = full;
    element.textContent = `${match[2]}-${match[3]} ${match[4]}`;
  });
}

function storageGet(key) {
  try { return window.localStorage.getItem(key); } catch (_error) { return null; }
}

function storageSet(key, value) {
  try { window.localStorage.setItem(key, value); } catch (_error) { /* unavailable */ }
}

function sessionGet(key) {
  try { return window.sessionStorage.getItem(key); } catch (_error) { return null; }
}

function sessionSet(key, value) {
  try { window.sessionStorage.setItem(key, value); } catch (_error) { /* unavailable */ }
}

function collapseEnvironment(element) {
  if (element.dataset.environment) return element.dataset.environment;
  let previous = element.previousElementSibling;
  while (previous) {
    if (previous.classList?.contains('lst-env'))
      return previous.dataset.environment || 'all';
    previous = previous.previousElementSibling;
  }
  return 'all';
}

function collapseLabel(element) {
  const title = element.querySelector?.('.topo-section-title') || element.querySelector?.('.grp-title');
  const raw = title?.textContent || element.cells?.[0]?.textContent || element.textContent || '';
  return raw.replace(/[\uFF08(]\s*\d+(?:\s*\/\s*\d+)?(?:\s*(?:devices|ports|rows|\u53F0))?\s*[\uFF09)]\s*$/i, '')
    .replace(/\s+/g, ' ').trim().toLowerCase();
}

function collapseStateKey(element) {
  const panel = element.closest('.panel')?.id || 'page';
  if (element.classList.contains('ztp-environment'))
    return `${panel}|ztp-environment|${element.dataset.environment || ''}`;
  if (element.classList.contains('ztp-group'))
    return `${panel}|ztp-group|${element.dataset.group || ''}`;
  if (element.matches('.topo-section > h3')) {
    const section = element.closest('.topo-section');
    return `${panel}|topology|${section?.dataset.category || ''}|${collapseLabel(element)}`;
  }
  if (element.classList.contains('lst-env'))
    return `${panel}|list-env|${collapseEnvironment(element)}`;
  if (element.classList.contains('lst-cat'))
    return `${panel}|list-cat|${collapseEnvironment(element)}|${element.dataset.cat || collapseLabel(element)}`;
  if (element.classList.contains('lst-sec'))
    return `${panel}|list-section|${collapseEnvironment(element)}|${collapseLabel(element)}`;
  if (element.classList.contains('grp'))
    return `${panel}|link-group|${element.dataset.dev || collapseLabel(element)}`;
  return '';
}

function isCollapseElementClosed(element) {
  if (element.matches('.topo-section > h3'))
    return element.closest('.topo-section')?.classList.contains('collapsed') || false;
  return element.classList.contains('collapsed');
}

function loadCollapseState() {
  const raw = storageGet(COLLAPSE_STATE_KEY);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (_error) {
    return {};
  }
}

function saveCollapseElement(element) {
  const key = collapseStateKey(element);
  if (!key) return;
  const state = loadCollapseState();
  if (isCollapseElementClosed(element)) state[key] = true;
  else delete state[key];
  storageSet(COLLAPSE_STATE_KEY, JSON.stringify(state));
}

function initCollapsePersistence() {
  const state = loadCollapseState();
  document.querySelectorAll(COLLAPSE_TOGGLE_SELECTOR).forEach(element => {
    const key = collapseStateKey(element);
    if (key && state[key] && !isCollapseElementClosed(element)) element.click();
  });
  const remember = event => {
    const element = event.target.closest?.(COLLAPSE_TOGGLE_SELECTOR);
    if (element) window.setTimeout(() => saveCollapseElement(element), 0);
  };
  document.addEventListener('click', remember);
  document.addEventListener('keydown', event => {
    if (event.key === 'Enter' || event.key === ' ') remember(event);
  });
}

function normalizeRefreshSeconds(value) {
  const parsed = Number.parseInt(String(value), 10);
  return Number.isFinite(parsed) ? Math.min(3600, Math.max(2, parsed)) : 15;
}

function normalizeLinkRefreshMinutes(value) {
  const parsed = Number.parseInt(String(value), 10);
  return Number.isFinite(parsed) ? Math.min(60, Math.max(1, parsed)) : 10;
}

function activeTabName() {
  return document.querySelector('.panel.active')?.id.replace(/^panel-/, '') || 'ztp';
}

const TAB_HASHES = {spx:'eth_spx', spx_link:'spx-link', spx_val:'spx-val'};
function tabFromLocation() {
  // The Switch Status filters follow the tab name after '?' (R-027 V2).
  const value = window.location.hash.replace(/^#/, '').split('?')[0].trim().toLowerCase();
  return Object.keys(TAB_HASHES).find(k => TAB_HASHES[k] === value) || (TAB_NAMES.includes(value) ? value : '');
}

let _initialPageHeadSig = null;
let _lastAutoRefreshCheckedAt = '';
let _lastAutoRefreshCheckFailed = false;
function _formatRefreshClockTime(date = new Date()) {
  const pad = value => String(value).padStart(2, '0');
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

async function _fetchPageHeadSig() {
  if (window.location?.protocol === 'file:') return null;
  try {
    const search = window.location.search || '';
    const sep = search ? '&' : '?';
    const url = `${window.location.pathname}${search}${sep}_ts=${Date.now()}`;
    const resp = await fetch(url, {method: 'HEAD', credentials: 'same-origin', cache: 'no-store'});
    if (!resp.ok) return null;
    const etag = resp.headers.get('etag') || '';
    const lm = resp.headers.get('last-modified') || '';
    const cl = resp.headers.get('content-length') || '';
    const sig = `${etag}|${lm}|${cl}`;
    return sig === '||' ? null : sig;
  } catch (_err) {
    return null;
  }
}

function reloadActiveTab() {
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) {
    clearRefreshTimers();
    return;
  }
  const forceReload = Boolean(arguments[0]);
  const tab = activeTabName();
  storageSet(ACTIVE_TAB_KEY, tab);
  const target = '#' + (TAB_HASHES[tab] || tab)
    + (tab === 'eth' ? switchHashSuffix() : tab === 'ztp' ? ztpHashSuffix() : '');
  if (window.location.hash !== target)
    window.history.replaceState(null, '', window.location.pathname + window.location.search + target);
  if (window.location.protocol === 'file:') return;
  if (!forceReload && typeof RefreshCoordinator !== 'undefined' && RefreshCoordinator.isManagedOnline()) {
    if (tab === 'eth') refreshAutoScheduleControl();
    RefreshCoordinator.pollSummaryNow()
      .then(ok => {
        _lastAutoRefreshCheckFailed = !ok;
        if (ok) _lastAutoRefreshCheckedAt = _formatRefreshClockTime(new Date());
      })
      .catch(() => {
        _lastAutoRefreshCheckFailed = true;
      })
      .finally(() => {
        if (typeof RefreshCoordinator === 'undefined' || typeof RefreshCoordinator.isAuthHalted !== 'function' || !RefreshCoordinator.isAuthHalted()) {
          scheduleAutoRefresh();
        }
      });
    return;
  }
  if (!forceReload) {
    _fetchPageHeadSig().then(curSig => {
      if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) {
        clearRefreshTimers();
        return;
      }
      if (!curSig) {
        _lastAutoRefreshCheckFailed = true;
        scheduleAutoRefresh();
        return;
      }
      if (!_initialPageHeadSig) {
        _initialPageHeadSig = curSig;
      }
      if (curSig === _initialPageHeadSig) {
        _lastAutoRefreshCheckFailed = false;
        _lastAutoRefreshCheckedAt = _formatRefreshClockTime(new Date());
        if (tab === 'ztp') {
          refreshZtpMonitorControl();
          refreshManualZtpControl();
        } else if (tab === 'eth') {
          refreshSwitchCollectionControl();
          refreshYamlBackupControl();
          refreshContinuousCollectionControl();
          refreshContinuousBackupControl();
          if (typeof refreshAutoScheduleControl === 'function') refreshAutoScheduleControl();
        }
        scheduleAutoRefresh();
        return;
      }
      window.location.reload();
    });
    return;
  }
  window.location.reload();
}

function refreshSettings(tab = activeTabName()) {
  return autoRefreshSettings[tab] || {enabled: false, seconds: 15};
}

function setRefreshStatus(tab, text) {
  const node = document.querySelector(
    `.auto-refresh[data-refresh-tab="${tab}"] .auto-refresh-countdown`
  );
  if (node) node.textContent = text;
}

function syncRefreshControls() {
  document.querySelectorAll('.auto-refresh[data-refresh-tab]').forEach(control => {
    const tab = control.dataset.refreshTab;
    const settings = refreshSettings(tab);
    const toggle = control.querySelector('.auto-refresh-toggle');
    const seconds = control.querySelector('.auto-refresh-seconds');
    const minutes = control.querySelector('.auto-refresh-minutes');
    if (toggle) toggle.checked = settings.enabled;
    if (seconds) {
      seconds.value = String(settings.seconds);
      seconds.disabled = !settings.enabled;
    }
    if (minutes) {
      minutes.value = String(normalizeLinkRefreshMinutes(Math.round(settings.seconds / 60)));
      minutes.disabled = !settings.enabled;
    }
  });
}

function saveRefreshSettings() {
  storageSet(AUTO_REFRESH_KEY, JSON.stringify(autoRefreshSettings));
}

function clearRefreshTimers() {
  if (autoRefreshTimer !== null) window.clearTimeout(autoRefreshTimer);
  if (autoRefreshCountdownTimer !== null) window.clearInterval(autoRefreshCountdownTimer);
  autoRefreshTimer = null;
  autoRefreshCountdownTimer = null;
}

function updateRefreshCountdown() {
  const tab = activeTabName();
  const settings = refreshSettings(tab);
  if (!settings.enabled) { setRefreshStatus(tab, 'Off'); return; }
  if (!AUTO_REFRESH_TABS.has(tab)) return;
  const remaining = Math.max(0, Math.ceil((autoRefreshDeadline - Date.now()) / 1000));
  const statusSuffix = _lastAutoRefreshCheckFailed
    ? ' (Check failed)'
    : (_lastAutoRefreshCheckedAt ? ` (Checked ${_lastAutoRefreshCheckedAt})` : '');
  setRefreshStatus(tab, `${remaining}s${statusSuffix}`);
}

function scheduleAutoRefresh() {
  clearRefreshTimers();
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return;
  syncRefreshControls();
  const tab = activeTabName();
  if (!AUTO_REFRESH_TABS.has(tab)) return;
  const settings = refreshSettings(tab);
  if (!settings.enabled) { setRefreshStatus(tab, 'Off'); return; }
  autoRefreshDeadline = Date.now() + settings.seconds * 1000;
  updateRefreshCountdown();
  autoRefreshCountdownTimer = window.setInterval(updateRefreshCountdown, 250);
  autoRefreshTimer = window.setTimeout(reloadActiveTab, settings.seconds * 1000);
}

function initAutoRefresh() {
  const saved = storageGet(AUTO_REFRESH_KEY);
  const migrated = storageGet(LINK_REFRESH_MIGRATED_KEY) === '1';
  if (saved) {
    try {
      const settings = JSON.parse(saved);
      if (settings && typeof settings === 'object') {
        for (const tab of AUTO_REFRESH_TABS) {
          if (LINK_REFRESH_TABS.has(tab) && !migrated) continue;
          if (!settings[tab]) continue;
          if (LINK_REFRESH_TABS.has(tab)) {
            const mins = normalizeLinkRefreshMinutes(Math.round((Number(settings[tab].seconds) || 600) / 60));
            autoRefreshSettings[tab] = {
              enabled: settings[tab].enabled !== false,
              seconds: mins * 60,
            };
          } else {
            autoRefreshSettings[tab] = {
              enabled: settings[tab].enabled !== false,
              seconds: normalizeRefreshSeconds(settings[tab].seconds),
            };
          }
        }
      }
    } catch (_error) { /* use per-tab defaults */ }
  }
  if (!migrated) {
    for (const tab of LINK_REFRESH_TABS) {
      autoRefreshSettings[tab] = {enabled: true, seconds: 600};
    }
    storageSet(LINK_REFRESH_MIGRATED_KEY, '1');
    saveRefreshSettings();
  }
  document.querySelectorAll('.auto-refresh-toggle').forEach(input => {
    input.addEventListener('change', event => {
      const tab = event.currentTarget.closest('.auto-refresh')?.dataset.refreshTab;
      if (!tab || !autoRefreshSettings[tab]) return;
      autoRefreshSettings[tab].enabled = event.currentTarget.checked;
      saveRefreshSettings();
      scheduleAutoRefresh();
    });
  });
  document.querySelectorAll('.auto-refresh-seconds').forEach(input => {
    input.addEventListener('change', event => {
      const tab = event.currentTarget.closest('.auto-refresh')?.dataset.refreshTab;
      if (!tab || !autoRefreshSettings[tab]) return;
      autoRefreshSettings[tab].seconds = normalizeRefreshSeconds(event.currentTarget.value);
      saveRefreshSettings();
      scheduleAutoRefresh();
    });
  });
  document.querySelectorAll('.auto-refresh-minutes').forEach(input => {
    input.addEventListener('change', event => {
      const tab = event.currentTarget.closest('.auto-refresh')?.dataset.refreshTab;
      if (!tab || !autoRefreshSettings[tab]) return;
      autoRefreshSettings[tab].seconds = normalizeLinkRefreshMinutes(event.currentTarget.value) * 60;
      saveRefreshSettings();
      scheduleAutoRefresh();
    });
  });
  const savedTab = tabFromLocation() || storageGet(ACTIVE_TAB_KEY) || 'ztp';
  switchTab(TAB_NAMES.includes(savedTab) ? savedTab : 'ztp', false);
}

function renderZtpMonitorControl(payload) {
  const button = document.getElementById('ztp-monitor-toggle');
  const label = document.getElementById('ztp-monitor-state');
  const warning = document.querySelector('.factory-credentials-warning');
  const factoryActive = payload?.control_auth?.factory_records_active;
  if (warning && typeof factoryActive === 'boolean')
    warning.classList.toggle('hidden', factoryActive !== true);
  const alive = payload?.process_alive === true;
  ztpMonitorState = alive ? (payload?.state === 'paused' ? 'paused' : 'running') : 'stopped';
  if (button) button.classList.remove('running', 'paused');
  if (ztpMonitorState === 'running') {
    if (button) { button.textContent = 'Stop ZTP Monitor'; button.classList.add('running'); button.disabled = false; }
    if (label) label.textContent = 'Running';
  } else if (ztpMonitorState === 'paused') {
    if (button) { button.textContent = 'Start ZTP Monitor'; button.classList.add('paused'); button.disabled = false; }
    if (label) label.textContent = 'Paused';
  } else {
    if (button) { button.textContent = 'Monitor Stopped'; button.disabled = true; }
    if (label) label.textContent = 'Recover via backend';
  }
}

async function refreshZtpMonitorControl() {
  try {
    const response = await fetch(ZTP_CONTROL_URL, {
      credentials: 'same-origin', cache: 'no-store',
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderZtpMonitorControl(await response.json());
    return true;
  } catch (error) {
    const button = document.getElementById('ztp-monitor-toggle');
    const label = document.getElementById('ztp-monitor-state');
    if (button) { button.textContent = 'Control Unavailable'; button.disabled = true; }
    if (label) label.textContent = String(error.message || error);
    return false;
  }
}

async function toggleZtpMonitor() {
  const button = document.getElementById('ztp-monitor-toggle');
  if (!button || !['running', 'paused'].includes(ztpMonitorState)) return;
  button.disabled = true;
  const action = ztpMonitorState === 'running' ? 'stop' : 'start';
  try {
    const response = await fetch(ZTP_CONTROL_URL, {
      credentials: 'same-origin',
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'ZTPMonitorControl',
      },
      body: `action=${encodeURIComponent(action)}`,
      cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    renderZtpMonitorControl(payload);
  } catch (error) {
    window.alert(`ZTP Monitor control result: ${formatControlError(error)}`);
    await refreshZtpMonitorControl();
  }
}

async function requestSwitchCollection() {
  const button = document.getElementById('switch-collect-button');
  if (!button || button.disabled || continuousCollectionEnabled || switchCollectionCooling
      || ['queued', 'collecting', 'stopped'].includes(switchCollectionState)) return;
  const action = 'collect';
  button.disabled = true;
  button.textContent = 'Submitting...';
  try {
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'SwitchCollectionControl',
      },
      body: `action=${action}`,
      cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    renderSwitchCollectionControl(payload);
    _switchCollectPollTimer = window.setTimeout(pollSwitchCollection, 1000);
  } catch (error) {
    window.alert(`Collection request result: ${formatControlError(error)}`);
    await refreshSwitchCollectionControl();
  }
}

function compressHostnameRanges(rawNames) {
  const names = Array.from(new Set(rawNames.map(n => String(n || '').trim()).filter(Boolean)));
  if (names.length <= 1) return names;
  const segsByName = new Map();
  const valuesByKey = new Map();
  const segKey = (name, start, end) =>
    `${name.slice(0, start).toLowerCase()}|${end - start}|${name.slice(end).toLowerCase()}`;

  names.forEach(name => {
    const spans = [];
    const re = /[0-9]+/g;
    let m;
    while ((m = re.exec(name)) !== null) {
      const span = [m.index, m.index + m[0].length];
      spans.push(span);
      const k = segKey(name, span[0], span[1]);
      if (!valuesByKey.has(k)) valuesByKey.set(k, new Set());
      valuesByKey.get(k).add(m[0]);
    }
    segsByName.set(name, spans);
  });

  const entries = [];
  const groups = new Map();
  names.forEach(name => {
    const varying = (segsByName.get(name) || []).filter(
      ([s, e]) => (valuesByKey.get(segKey(name, s, e))?.size || 0) > 1
    );
    if (!varying.length) {
      entries.push([name, name]);
      return;
    }
    const [start, end] = varying[varying.length - 1];
    const gk = segKey(name, start, end);
    if (!groups.has(gk)) groups.set(gk, new Map());
    const val = name.slice(start, end);
    if (!groups.get(gk).has(val)) groups.get(gk).set(val, [name, start, end]);
  });

  groups.forEach(members => {
    const order = Array.from(members.keys()).sort((a, b) => Number(a) - Number(b));
    const runs = [[order[0]]];
    for (let i = 1; i < order.length; i++) {
      if (Number(order[i]) - Number(runs[runs.length - 1][runs[runs.length - 1].length - 1]) === 1) {
        runs[runs.length - 1].push(order[i]);
      } else {
        runs.push([order[i]]);
      }
    }
    runs.forEach(run => {
      const [firstName, s, e] = members.get(run[0]);
      const formatted = run.length === 1
        ? firstName
        : `${firstName.slice(0, s)}[${run[0]}-${run[run.length - 1]}]${firstName.slice(e)}`;
      entries.push([firstName, formatted]);
    });
  });

  entries.sort((a, b) => a[0].localeCompare(b[0], undefined, {numeric: true, sensitivity: 'base'}));
  return entries.map(item => item[1]);
}

function failedDeviceFullDetail(payload) {
  const failures = Array.isArray(payload?.failed_devices) ? payload.failed_devices : [];
  const items = failures
    .map(item => {
      const hn = String(item?.hostname || '').trim();
      const rsn = String(item?.reason || '').trim();
      return hn ? (rsn ? `${hn} (${rsn})` : hn) : '';
    })
    .filter(Boolean);
  return items.length ? `Failed devices (${items.length}): ${items.join(', ')}` : '';
}

function failedDeviceSummary(payload) {
  const failures = Array.isArray(payload?.failed_devices)
    ? payload.failed_devices : [];
  const names = failures.map(item => String(item?.hostname || '').trim())
    .filter(Boolean);
  const count = Number.isInteger(payload?.failed_count)
    ? payload.failed_count : names.length;
  if (!names.length) return `${count} failed`;
  const compressed = compressHostnameRanges(names);
  const maxInline = 4;
  const shown = compressed.slice(0, maxInline);
  const more = compressed.length - shown.length;
  return `${count} failed: ${shown.join(', ')}${more > 0 ? ` (+${more} more)` : ''}`;
}

function renderTaskProgress(id, payload) {
  const box=document.getElementById(id);
  if(!box)return;
  const progress=payload?.progress;
  box.hidden=!progress;
  if(!progress)return;
  const rows=Object.entries(progress.networks||{}), files=new Set(), parts=[];
  const label=progress.category==='config'?'Backup':progress.category;
  const summary=document.createElement('summary');
  const text=[progress.trigger,label,payload.state,payload.started_at,payload.reason].filter(Boolean).join(' | ');
  for(const [net,row] of rows){
    parts.push(net+' | '+row.phase+' | planned '+row.planned+' | OK '+row.succeeded+' | failed '+row.failed_count+
      ' | remaining '+row.remaining+' | '+row.elapsed_seconds+'s | updated '+row.updated_at);
    if(row.log_path)files.add(row.log_path);
  }
  const labelCount=Number.isInteger(payload.planned)?(' | '+payload.succeeded+'/'+payload.planned+' OK, '+payload.failed_count+' failed'):'';
  summary.textContent=text+labelCount+' | '+(rows.length?'Progress and server logs':'Counts unknown');
  const body=document.createElement('pre');
  if(files.size)parts.push('View live logs on the deployment server:');
  for(const file of files)parts.push('sudo tail -F '+(/^[A-Za-z0-9_./-]+$/.test(file)?file:"'"+file.replaceAll("'","'\\''")+"'"));
  body.textContent=parts.join('\n');
  box.replaceChildren(summary,body);
}

function renderSwitchCollectionControl(payload) {
  renderTaskProgress('switch-task-progress',payload);
  const button = document.getElementById('switch-collect-button');
  const label = document.getElementById('switch-collect-state');
  if (!button || !label) return;
  const alive = payload?.process_alive === true;
  switchCollectionState = alive ? (payload?.state || 'idle') : 'stopped';
  const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
  switchCollectionCooling = remaining > 0;
  const fullFailTip = failedDeviceFullDetail(payload);
  if (fullFailTip && ['partial', 'failed'].includes(switchCollectionState)) {
    label.title = fullFailTip;
  } else {
    label.removeAttribute('title');
  }
  if (['queued', 'collecting'].includes(switchCollectionState)) {
    button.textContent = 'Collecting...';
    button.disabled = true;
    label.textContent = 'Collecting';
  } else if (switchCollectionState === 'stopped') {
    button.textContent = 'Collector Stopped';
    button.disabled = true;
    label.textContent = 'Stopped (recover via backend)';
  } else if (switchCollectionCooling) {
    button.textContent = 'Cooldown';
    button.disabled = true;
    label.textContent = switchCollectionState === 'partial'
      ? `Completed with warnings (${failedDeviceSummary(payload)}); 10m cooldown (~${Math.ceil(remaining / 60)}m left)`
      : `Switch: 10m cooldown (~${Math.ceil(remaining / 60)}m left)`;
    _switchCooldownTimer = window.setTimeout(refreshSwitchCollectionControl, Math.min(remaining, 60) * 1000);
  } else {
    button.textContent = 'Collect Now';
    button.disabled = false;
    if (switchCollectionState === 'success') {
      if (payload?.cooldown_skipped) {
        label.textContent = `10m cooldown: reused ${payload?.last_success_at || 'latest snapshot'}; `
          + `next allowed ${payload?.next_allowed_at || '-'}`;
      } else {
        label.textContent = `Last OK: ${payload?.finished_at || payload?.updated_at || '-'}`;
      }
    } else if (switchCollectionState === 'partial') {
      label.textContent = `Completed with warnings: ${failedDeviceSummary(payload)}`;
    } else if (switchCollectionState === 'failed') {
      const detail = payload?.failed_count ? failedDeviceSummary(payload)
        : (payload?.reason || 'unknown reason');
      label.textContent = `Last failed: ${detail}`;
    } else {
      label.textContent = 'Ready';
    }
  }
  convertDisplayedTimes(label);
  renderCollectionControls();
}

async function refreshSwitchCollectionControl() {
  try {
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin', cache: 'no-store',
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (RefreshCoordinator.isAuthHalted()) return false;
    renderSwitchCollectionControl(data);
    return true;
  } catch (error) {
    const button = document.getElementById('switch-collect-button');
    const label = document.getElementById('switch-collect-state');
    switchCollectionState = 'stopped';
    if (button) { button.textContent = 'Control Unavailable'; button.disabled = true; }
    if (label) label.textContent = String(error.message || error);
    return false;
  }
}

async function pollSwitchCollection() {
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return;
  if (!await refreshSwitchCollectionControl()) return;
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return;
  if (['queued', 'collecting'].includes(switchCollectionState)) {
    _switchCollectPollTimer = window.setTimeout(pollSwitchCollection, 2000);
  } else if (['success', 'partial'].includes(switchCollectionState)) {
    if (typeof RefreshCoordinator !== 'undefined' && RefreshCoordinator.isManagedOnline()) {
      await RefreshCoordinator.pollSummaryNow();
    }
  }
}

const YAML_BACKUP_PLATFORM_PW_SPECS = [
  ['yaml-backup-pw-eth', 'eth_password'],
  ['yaml-backup-pw-spx', 'spx_password'],
  ['yaml-backup-pw-ib', 'ib_password'],
  ['yaml-backup-pw-nvl', 'nvl_password'],
];
let _pendingYamlBackupPlatformPws = null;

function resetYamlBackupPlatformInputs() {
  YAML_BACKUP_PLATFORM_PW_SPECS.forEach(([id]) => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  const adv = document.querySelector('#yaml-backup-dialog details.yaml-backup-adv');
  if (adv) adv.removeAttribute('open');
}

function consumeYamlBackupPlatformInputs() {
  const out = {};
  YAML_BACKUP_PLATFORM_PW_SPECS.forEach(([id, key]) => {
    const el = document.getElementById(id);
    const val = el?.value || '';
    if (el) el.value = '';
    if (val) out[key] = val;
  });
  const adv = document.querySelector('#yaml-backup-dialog details.yaml-backup-adv');
  if (adv) adv.removeAttribute('open');
  return out;
}

function applyPlatformBackupParams(params, extraPws) {
  if (!extraPws || typeof extraPws !== 'object') return;
  YAML_BACKUP_PLATFORM_PW_SPECS.forEach(([, key]) => {
    const val = String(extraPws[key] || '');
    if (val) params.set(key, val);
  });
}

function openYamlBackupDialog(mode = 'manual') {
  if (window.location.protocol === 'file:') return;
  yamlBackupDialogMode = mode;
  const dialog = document.getElementById('yaml-backup-dialog');
  const input = document.getElementById('yaml-backup-password');
  const title = document.getElementById('yaml-backup-dialog-title');
  if (!dialog || !input) return;
  input.value = '';
  resetYamlBackupPlatformInputs();
  if (title) title.textContent = mode === 'continuous'
    ? 'Start Auto Backup' : 'Backup Config';
  dialog.showModal();
  input.focus();
}

function closeYamlBackupDialog() {
  _pendingYamlBackupPlatformPws = null;
  const dialog = document.getElementById('yaml-backup-dialog');
  const input = document.getElementById('yaml-backup-password');
  if (input) input.value = '';
  resetYamlBackupPlatformInputs();
  if (dialog?.open) dialog.close();
}

function clearYamlBackupPassword() {
  const input = document.getElementById('yaml-backup-password');
  if (input) input.value = '';
}

const yamlBackupDialog = document.getElementById('yaml-backup-dialog');
yamlBackupDialog?.addEventListener('cancel', clearYamlBackupPassword);
yamlBackupDialog?.addEventListener('close', () => {
  if (!yamlBackupDialog.open) clearYamlBackupPassword();
});
document.getElementById('yaml-backup-dialog')?.addEventListener('cancel', () => {
  _pendingYamlBackupPlatformPws = null;
  resetYamlBackupPlatformInputs();
});
document.getElementById('yaml-backup-dialog')?.addEventListener('close', event => {
  if (!event.currentTarget?.open) resetYamlBackupPlatformInputs();
});

async function submitYamlBackupDialog(event) {
  event.preventDefault();
  const input = document.getElementById('yaml-backup-password');
  const password = input?.value || '';
  if (input) input.value = '';
  _pendingYamlBackupPlatformPws = consumeYamlBackupPlatformInputs();
  const dialog = document.getElementById('yaml-backup-dialog');
  if (dialog?.open) dialog.close();
  if (yamlBackupDialogMode === 'continuous') await requestContinuousBackupStart(password);
  else await requestYamlBackup(password);
}

async function requestYamlBackup(password, platformPws = null) {
  const extraPws = platformPws || _pendingYamlBackupPlatformPws;
  _pendingYamlBackupPlatformPws = null;
  const button = document.getElementById('yaml-backup-button');
  if (!button || button.disabled || yamlBackupCooling
      || ['queued', 'collecting'].includes(yamlBackupState)) return;
  button.disabled = true;
  button.textContent = 'Submitting...';
  try {
    const body = new URLSearchParams({action: 'yaml_backup'});
    body.set('password', password);
    applyPlatformBackupParams(\u0062ody, extraPws);
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'SwitchCollectionControl',
      },
      body: body.toString(), cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    renderYamlBackupControl(payload);
    _yamlBackupPollTimer = window.setTimeout(pollYamlBackup, 1000);
  } catch (error) {
    window.alert(`Config backup request result: ${formatControlError(error)}`);
    await refreshYamlBackupControl();
  }
}

function renderYamlBackupControl(payload) {
  renderTaskProgress('backup-task-progress',payload);
  const button = document.getElementById('yaml-backup-button');
  const label = document.getElementById('yaml-backup-state');
  if (!button || !label) return;
  const alive = payload?.process_alive === true;
  yamlBackupState = alive ? (payload?.state || 'idle') : 'stopped';
  const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
  yamlBackupCooling = remaining > 0;
  const fullFailTip = failedDeviceFullDetail(payload);
  if (fullFailTip && ['partial', 'failed'].includes(yamlBackupState)) {
    label.title = fullFailTip;
  } else {
    label.removeAttribute('title');
  }
  if (['queued', 'collecting'].includes(yamlBackupState)) {
    button.textContent = 'Backing Up...';
    label.textContent = 'YAML: Collecting';
  } else if (yamlBackupState === 'stopped') {
    button.textContent = 'Backup Unavailable';
    label.textContent = 'YAML: Stopped';
  } else if (yamlBackupCooling) {
    button.textContent = 'Backup Cooldown';
    label.textContent = yamlBackupState === 'partial'
      ? `YAML: Completed with warnings (${failedDeviceSummary(payload)}); 10m cooldown (~${Math.ceil(remaining / 60)}m left)`
      : `YAML: 10m cooldown (~${Math.ceil(remaining / 60)}m left)`;
    _yamlCooldownTimer = window.setTimeout(refreshYamlBackupControl, Math.min(remaining, 60) * 1000);
  } else {
    button.textContent = 'Backup Config';
    label.textContent = yamlBackupState === 'partial'
      ? `YAML: Completed with warnings (${failedDeviceSummary(payload)})`
      : (yamlBackupState === 'failed'
        ? `YAML: Last failed (${payload?.failed_count ? failedDeviceSummary(payload) : (payload?.reason || 'unknown reason')})`
        : `YAML: ${yamlBackupState === 'success' ? 'Last OK' : 'Ready'}`);
  }
  renderCollectionControls();
  convertDisplayedTimes(label);
}

async function refreshYamlBackupControl() {
  try {
    const response = await fetch(
      `${SWITCH_COLLECTION_URL}?view=yaml_backup`, {
        credentials: 'same-origin', cache: 'no-store',
      }
    );
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (RefreshCoordinator.isAuthHalted()) return false;
    renderYamlBackupControl(data);
    return true;
  } catch (error) {
    yamlBackupState = 'stopped';
    const label = document.getElementById('yaml-backup-state');
    if (label) label.textContent = `YAML: ${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

async function pollYamlBackup() {
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return;
  if (!await refreshYamlBackupControl()) return;
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return;
  if (['queued', 'collecting'].includes(yamlBackupState)) {
    _yamlBackupPollTimer = window.setTimeout(pollYamlBackup, 2000);
  }
}

function renderContinuousCollectionControl(payload) {
  const label = document.getElementById('continuous-collection-state');
  const alive = payload?.process_alive === true;
  const reportedEnabled = alive && payload?.enabled === true;
  if (reportedEnabled) continuousCollectionStartPending = false;
  continuousCollectionEnabled = reportedEnabled
    || (alive && continuousCollectionStartPending);
  continuousCollectionState = alive
    ? (reportedEnabled ? (payload?.state || 'scheduled')
      : (continuousCollectionStartPending ? 'waiting' : (payload?.state || 'stopped')))
    : 'stopped';
  if (label) {
    if (continuousCollectionEnabled) {
      if (continuousCollectionState === 'running') {
        label.textContent = 'Auto Collect: Collecting';
      } else if (continuousCollectionState === 'stopping') {
        label.textContent = 'Auto Collect: Stopping after current round';
      } else if (continuousCollectionState === 'waiting') {
        const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
        label.textContent = remaining > 0
          ? `Auto Collect: Waiting cooldown (~${Math.ceil(remaining / 60)}m)`
          : 'Auto Collect: Queued';
      } else {
        label.textContent = `Auto Collect: Enabled (${payload?.interval_minutes || __TPL_MIN_CONT_INTERVAL_MINUTES__} min)`;
      }
    } else {
      label.textContent = 'Auto Collect: Stopped';
    }
  }
  renderCollectionControls();
  convertDisplayedTimes(label);
}

function renderContinuousBackupControl(payload) {
  const label = document.getElementById('continuous-backup-state');
  const alive = payload?.process_alive === true;
  const reportedEnabled = alive && payload?.enabled === true;
  if (reportedEnabled) continuousBackupStartPending = false;
  continuousBackupEnabled = reportedEnabled || (alive && continuousBackupStartPending);
  continuousBackupState = alive
    ? (reportedEnabled ? (payload?.state || 'scheduled')
      : (continuousBackupStartPending ? 'waiting' : (payload?.state || 'stopped')))
    : 'stopped';
  if (label) {
    if (continuousBackupEnabled) {
      if (continuousBackupState === 'running') {
        label.textContent = 'Auto Backup: Collecting';
      } else if (continuousBackupState === 'stopping') {
        label.textContent = 'Auto Backup: Stopping after current round';
      } else if (continuousBackupState === 'waiting') {
        const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
        label.textContent = remaining > 0
          ? `Auto Backup: Waiting cooldown (~${Math.ceil(remaining / 60)}m)`
          : 'Auto Backup: Queued';
      } else {
        label.textContent = `Auto Backup: Enabled (${payload?.interval_minutes || __TPL_MIN_CONT_BACKUP_INTERVAL_MINUTES__} min)`;
      }
    } else {
      label.textContent = 'Auto Backup: Stopped';
    }
  }
  renderCollectionControls();
  convertDisplayedTimes(label);
}

function autoOwnsJob(category) {
  const job = _autoScheduleSnapshot?.categories?.[category];
  return job?.enabled === true || job?.status === 'Running' || job?.status === 'Scheduled'
    || Boolean(job?.in_flight_run_id);
}

function renderCollectionControls() {
  const isOfflineFile = window.location?.protocol === 'file:';
  const collectButton = document.getElementById('switch-collect-button');
  const backupButton = document.getElementById('yaml-backup-button');
  const autoButton = document.getElementById('auto-schedule-button');
  const continuousCollectionButton = document.getElementById('continuous-collection-button');
  const continuousBackupButton = document.getElementById('continuous-backup-button');
  const collectionInterval = document.getElementById('continuous-collection-interval');
  const backupInterval = document.getElementById('continuous-backup-interval');
  const collectionBusy = ['queued', 'collecting', 'stopping'].includes(switchCollectionState);
  const backupBusy = ['queued', 'collecting'].includes(yamlBackupState);
  const pending = !_autoScheduleSnapshot?.categories || _autoScheduleProcessAlive === false;
  const managed = ['device', 'link'].filter(autoOwnsJob).map(k => k === 'link' ? 'Link' : 'Device');
  if (collectButton) {
    collectButton.disabled = isOfflineFile || pending || collectionBusy || managed.length > 0
      || switchCollectionCooling || switchCollectionState === 'stopped';
    collectButton.title = pending ? 'Waiting for Auto status' :
      (managed.length ? 'Pause Auto ' + managed.join(' and ') + ' and wait for completion' : '');
  }
  if (backupButton) {
    backupButton.disabled = isOfflineFile || pending || autoOwnsJob('config')
      || yamlBackupCooling || backupBusy || yamlBackupState === 'stopped';
    backupButton.title = pending ? 'Waiting for Auto status' :
      (autoOwnsJob('config') ? 'Pause Auto Backup and wait for completion' : '');
  }
  if (autoButton) {
    autoButton.disabled = isOfflineFile || _autoScheduleProcessAlive === false;
  }
  if (continuousCollectionButton) {
    continuousCollectionButton.textContent = continuousCollectionState === 'stopping'
      ? 'Stopping...' : (continuousCollectionEnabled ? 'Stop Auto Collect' : 'Auto Collect');
    continuousCollectionButton.disabled = continuousCollectionState === 'unknown'
      || continuousCollectionState === 'stopping'
      || (!continuousCollectionEnabled && collectionBusy);
  }
  if (continuousBackupButton) {
    continuousBackupButton.textContent = continuousBackupState === 'stopping'
      ? 'Stopping...' : (continuousBackupEnabled ? 'Stop Auto Backup' : 'Auto Backup');
    continuousBackupButton.disabled = continuousBackupState === 'unknown'
      || continuousBackupState === 'stopping'
      || (!continuousBackupEnabled && backupBusy);
  }
  if (collectionInterval) collectionInterval.disabled = continuousCollectionEnabled;
  if (backupInterval) backupInterval.disabled = continuousBackupEnabled;
}

function continuousInterval(inputId) {
  const intervalNode = document.getElementById(inputId);
  const interval = Number.parseInt(intervalNode?.value || '', 10);
  const minimum = Number.parseInt(intervalNode?.min || '', 10);
  const maximum = Number.parseInt(intervalNode?.max || '', 10);
  if (!Number.isInteger(interval) || !Number.isInteger(minimum)
      || !Number.isInteger(maximum) || interval < minimum || interval > maximum) {
    window.alert(`Interval must be an integer between ${minimum} and ${maximum} minutes`);
    return null;
  }
  return interval;
}

async function requestContinuousCollectionStart() {
  const interval = continuousInterval('continuous-collection-interval');
  if (interval === null) return;
  const body = new URLSearchParams({
    action: 'continuous_collection_start', interval_minutes: String(interval),
  });
  try {
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST', headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'SwitchCollectionControl',
      }, body: body.toString(), cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    continuousCollectionStartPending = true;
    renderContinuousCollectionControl(payload);
    _contCollectPollTimer = window.setTimeout(pollContinuousCollection, 1000);
  } catch (error) {
    window.alert(`Auto Collect start result: ${formatControlError(error)}`);
    await refreshContinuousCollectionControl();
  }
}

async function requestContinuousBackupStart(password, platformPws = null) {
  const extraPws = platformPws || _pendingYamlBackupPlatformPws;
  _pendingYamlBackupPlatformPws = null;
  const interval = continuousInterval('continuous-backup-interval');
  if (interval === null) return;
  const body = new URLSearchParams({
    action: 'continuous_backup_start', interval_minutes: String(interval),
  });
  body.set('password', password);
  applyPlatformBackupParams(\u0062ody, extraPws);
  try {
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST', headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'SwitchCollectionControl',
      }, body: body.toString(), cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    continuousBackupStartPending = true;
    renderContinuousBackupControl(payload);
    _contBackupPollTimer = window.setTimeout(pollContinuousBackup, 1000);
  } catch (error) {
    window.alert(`Auto Backup start result: ${formatControlError(error)}`);
    await refreshContinuousBackupControl();
  }
}

async function toggleContinuousCollection() {
  if (!continuousCollectionEnabled) {
    await requestContinuousCollectionStart();
    return;
  }
  try {
    const body = new URLSearchParams({action: 'continuous_collection_stop'});
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST', headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'SwitchCollectionControl',
      }, body: body.toString(), cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    continuousCollectionStartPending = false;
    renderContinuousCollectionControl(payload);
    _contCollectPollTimer = window.setTimeout(pollContinuousCollection, 1000);
  } catch (error) {
    window.alert(`Auto Collect stop result: ${formatControlError(error)}`);
  }
}

async function refreshContinuousCollectionControl() {
  try {
    const response = await fetch(
      `${SWITCH_COLLECTION_URL}?view=continuous_collection`, {
        credentials: 'same-origin', cache: 'no-store',
      }
    );
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderContinuousCollectionControl(await response.json());
    return true;
  } catch (error) {
    continuousCollectionStartPending = false;
    continuousCollectionEnabled = false;
    continuousCollectionState = 'stopped';
    const label = document.getElementById('continuous-collection-state');
    if (label) label.textContent = `Auto Collect: ${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

async function pollContinuousCollection() {
  if (RefreshCoordinator.isAuthHalted()) return;
  if (!await refreshContinuousCollectionControl()) return;
  if (!RefreshCoordinator.isAuthHalted() && (continuousCollectionEnabled || continuousCollectionState === 'stopping'))
    _contCollectPollTimer = window.setTimeout(
      pollContinuousCollection,
      continuousCollectionState === 'running' ? 2000 : 30000,
    );
}

async function toggleContinuousBackup() {
  if (!continuousBackupEnabled) {
    openYamlBackupDialog('continuous');
    return;
  }
  try {
    const body = new URLSearchParams({action: 'continuous_backup_stop'});
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST', headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'SwitchCollectionControl',
      }, body: body.toString(), cache: 'no-store',
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    continuousBackupStartPending = false;
    renderContinuousBackupControl(payload);
    _contBackupPollTimer = window.setTimeout(pollContinuousBackup, 1000);
  } catch (error) {
    window.alert(`Auto Backup stop result: ${formatControlError(error)}`);
  }
}

async function refreshContinuousBackupControl() {
  try {
    const response = await fetch(
      `${SWITCH_COLLECTION_URL}?view=continuous_backup`, {
        credentials: 'same-origin', cache: 'no-store',
      }
    );
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderContinuousBackupControl(await response.json());
    return true;
  } catch (error) {
    continuousBackupStartPending = false;
    continuousBackupEnabled = false;
    continuousBackupState = 'stopped';
    const label = document.getElementById('continuous-backup-state');
    if (label) label.textContent = `Auto Backup: ${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

async function pollContinuousBackup() {
  if (RefreshCoordinator.isAuthHalted()) return;
  if (!await refreshContinuousBackupControl()) return;
  if (!RefreshCoordinator.isAuthHalted() && (continuousBackupEnabled || continuousBackupState === 'stopping'))
    _contBackupPollTimer = window.setTimeout(
      pollContinuousBackup,
      continuousBackupState === 'running' ? 2000 : 30000,
    );
}

// -- Unified Auto Schedule Dialog & RAM Password Controls (v3.1.25 R25-21/23) --
const AUTO_SCHEDULE_CATEGORIES = ['device', 'link', 'config'];
const AUTO_SCHEDULE_PW_SLOTS = [
  ['auto-pw-eth', 'eth', 'eth_password'],
  ['auto-pw-spx', 'spx', 'spx_password'],
  ['auto-pw-ib', 'ib', 'ib_password'],
  ['auto-pw-nvl', 'nvl', 'nvl_password'],
];
let _autoScheduleSnapshot = null;
let _autoScheduleProcessAlive = null;
const _autoDraftDirty = new Set();

function clearAutoSchedulePasswordInputs() {
  AUTO_SCHEDULE_PW_SLOTS.forEach(([id]) => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  const details = document.getElementById('auto-config-passwords-details');
  if (details) details.removeAttribute('open');
}

function consumeAutoSchedulePasswordInputs() {
  const out = {};
  AUTO_SCHEDULE_PW_SLOTS.forEach(([id, slot]) => {
    const el = document.getElementById(id);
    const val = el?.value || '';
    if (el) el.value = '';
    out[slot] = val;
  });
  const details = document.getElementById('auto-config-passwords-details');
  if (details) details.removeAttribute('open');
  return out;
}

function _setAutoScheduleFeedback(text, isError = false) {
  const box = document.getElementById('auto-schedule-feedback');
  if (!box) return;
  if (!text) {
    box.textContent = '';
    box.classList.add('hidden');
    return;
  }
  box.textContent = String(text);
  box.style.borderColor = isError ? '#dc2626' : '#3b82f6';
  box.style.color = isError ? '#991b1b' : '#1e3a8a';
  box.classList.remove('hidden');
}

function syncAutoScheduleButtons() {
  const anyChecked = AUTO_SCHEDULE_CATEGORIES.some(
    cat => Boolean(document.getElementById('auto-cat-' + cat)?.checked)
  );
  const applyBtn = document.getElementById('auto-apply-btn');
  const stopBtn = document.getElementById('auto-stop-btn');
  if (applyBtn) applyBtn.disabled = !anyChecked;
  if (stopBtn) stopBtn.disabled = !anyChecked;
}

function _populateAutoScheduleInputsFromSnapshot(snapshot, preserveDirty = false) {
  const cats = snapshot?.categories || {};
  const defaults = {
    device: { min: 1, max: 24, saved: 1, status: 'Paused' },
    link: { min: 20, max: 360, saved: 30, status: 'Paused' },
    config: { min: 1, max: 24, saved: 12, status: 'Paused' },
  };
  AUTO_SCHEDULE_CATEGORIES.forEach(cat => {
    const info = cats[cat] || {};
    const d = defaults[cat];
    const lo = Number.isInteger(info.min_interval) ? info.min_interval : d.min;
    const hi = Number.isInteger(info.max_interval) ? info.max_interval : d.max;
    const saved = Number.isInteger(info.saved_interval) ? info.saved_interval : d.saved;
    const st = ['Paused', 'Scheduled', 'Running'].includes(info.status) ? info.status : d.status;
    const input = document.getElementById('auto-interval-' + cat);
    if (input) {
      input.setAttribute('min', String(lo));
      input.setAttribute('max', String(hi));
      if (!preserveDirty || !_autoDraftDirty.has(cat)) {
        input.value = String(saved);
      }
    }
    const stEl = document.getElementById('auto-status-' + cat);
    if (stEl) {
      stEl.textContent = st;
      stEl.classList.toggle('st-scheduled', st === 'Scheduled');
      stEl.classList.toggle('st-running', st === 'Running');
    }
  });
  const creds = cats.config?.credentials || {};
  AUTO_SCHEDULE_PW_SLOTS.forEach(([, slot]) => {
    const badge = document.getElementById('auto-cred-status-' + slot);
    if (!badge) return;
    const c = creds[slot] || {};
    const halted = c.auth_halted === true;
    const hasPw = c.has_password === true;
    badge.classList.toggle('cred-halted', halted);
    badge.classList.toggle('cred-ok', !halted && hasPw);
    if (halted) {
      badge.textContent = c.halt_reason
        ? `Auth halted (${c.halt_reason})` : 'Auth halted';
    } else if (hasPw) {
      badge.textContent = 'Password in memory';
    } else {
      badge.textContent = 'No password in memory';
    }
  });
  const migBox = document.getElementById('auto-schedule-migration-notices');
  if (migBox) {
    const notices = Array.isArray(snapshot?.migration_notices)
      ? snapshot.migration_notices.map(x => String(x || '').trim()).filter(Boolean)
      : [];
    if (notices.length) {
      migBox.textContent = notices.join(' | ');
      migBox.classList.remove('hidden');
    } else {
      migBox.textContent = '';
      migBox.classList.add('hidden');
    }
  }
}

function renderAutoScheduleControl(payload) {
  if (payload && typeof payload === 'object') {
    _autoScheduleSnapshot = payload;
    _autoScheduleProcessAlive = payload.process_alive !== false;
  }
  const dlg = document.getElementById('auto-schedule-dialog');
  _populateAutoScheduleInputsFromSnapshot(_autoScheduleSnapshot, Boolean(dlg?.open));
  const stateLabel = document.getElementById('auto-schedule-state');
  if (stateLabel) {
    if (_autoScheduleProcessAlive === false) {
      stateLabel.textContent = 'Auto: Stopped';
    } else {
      const cats = _autoScheduleSnapshot?.categories || {};
      const table = document.createElement('table');
      const addRow = (values, tag) => {
        const row = document.createElement('tr');
        values.forEach(value => {
          const cell = document.createElement(tag);
          cell.textContent = value;
          row.appendChild(cell);
        });
        table.appendChild(row);
        return row;
      };
      addRow(['Cronjob', 'Status', 'Last-Run'], 'th');
      for (const [key, label] of [['device', 'Device'], ['link', 'Link'], ['config', 'Backup']]) {
        const job = cats[key] || {};
        const epoch = job.last_actual_started_epoch;
        const started = Number.isFinite(epoch) ? localTimeText(new Date(epoch * 1000)).slice(0, 19) : '\u2014';
        const row = addRow([label, job.status || 'Paused', started], 'td');
        row.children[2].dataset.localTime = '1';
        if(job.enabled && Number.isFinite(job.next_due_epoch)) {
          row.children[1].title = 'Next due: ' + localTimeText(new Date(job.next_due_epoch*1000));
        }
      }
      stateLabel.replaceChildren(table);
      const scan=cats.link?.ufm_slow;
      if(scan?.status && !['not_applicable','idle'].includes(scan.status)){
        const badge=document.createElement("small");
        badge.textContent='UFM ibdiagnet: '+scan.status;
        stateLabel.appendChild(badge);
      }
    }
  }
  renderCollectionControls();
}

async function refreshAutoScheduleControl() {
  if (window.location?.protocol === 'file:') return false;
  try {
    const response = await fetch(
      `${SWITCH_COLLECTION_URL}?view=auto_schedule`,
      { credentials: 'same-origin', cache: 'no-store' }
    );
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    renderAutoScheduleControl(payload);
    return true;
  } catch (error) {
    _autoScheduleProcessAlive = false;
    const stateLabel = document.getElementById('auto-schedule-state');
    if (stateLabel) stateLabel.textContent = `Auto: ${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

function openAutoScheduleDialog() {
  if (window.location?.protocol === 'file:') return;
  const dialog = document.getElementById('auto-schedule-dialog');
  if (!dialog) return;
  clearAutoSchedulePasswordInputs();
  _autoDraftDirty.clear();
  _setAutoScheduleFeedback('');
  AUTO_SCHEDULE_CATEGORIES.forEach(cat => {
    const cb = document.getElementById('auto-cat-' + cat);
    if (cb) cb.checked = false;
    const inp = document.getElementById('auto-interval-' + cat);
    if (inp && !inp.dataset.dirtyBound) {
      inp.dataset.dirtyBound = '1';
      inp.addEventListener('input', () => _autoDraftDirty.add(cat));
    }
  });
  _populateAutoScheduleInputsFromSnapshot(_autoScheduleSnapshot, false);
  syncAutoScheduleButtons();
  dialog.showModal();
  refreshAutoScheduleControl();
}

function closeAutoScheduleDialog() {
  clearAutoSchedulePasswordInputs();
  _autoDraftDirty.clear();
  _setAutoScheduleFeedback('');
  const dialog = document.getElementById('auto-schedule-dialog');
  if (dialog?.open) dialog.close();
}

function _makeAutoRequestId() {
  return 'req-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
}

function _resolveAutoContextFields() {
  const idInfo = (typeof RefreshCoordinator !== 'undefined' && RefreshCoordinator.activeIdentity)
    ? RefreshCoordinator.activeIdentity()
    : null;
  const expected_project = _autoScheduleSnapshot?.project || idInfo?.project || 'default';
  const expected_scope = _autoScheduleSnapshot?.scope || idInfo?.scope || 'prod';
  const expected_activation_epoch = Number.isInteger(_autoScheduleSnapshot?.activation_epoch)
    ? _autoScheduleSnapshot.activation_epoch
    : (Number.isInteger(idInfo?.activation_epoch) ? idInfo.activation_epoch : 1);
  const expected_schedule_version = Number.isInteger(_autoScheduleSnapshot?.schedule_version)
    ? _autoScheduleSnapshot.schedule_version
    : 1;
  return {
    expected_project,
    expected_scope,
    expected_activation_epoch,
    expected_schedule_version,
    request_id: _makeAutoRequestId(),
  };
}

async function postAutoScheduleAction(action, extraFields = {}) {
  const ctx = _resolveAutoContextFields();
  const reqPayload = {
    action,
    expected_project: ctx.expected_project,
    expected_scope: ctx.expected_scope,
    expected_activation_epoch: ctx.expected_activation_epoch,
    expected_schedule_version: ctx.expected_schedule_version,
    request_id: ctx.request_id,
    ...extraFields,
  };
  try {
    const response = await fetch(SWITCH_COLLECTION_URL, {
      credentials: 'same-origin',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SwitchCollectionControl',
      },
      body: JSON.stringify(reqPayload),
      cache: 'no-store',
    });
    const payload = await response.json().catch(() => ({}));
    if (response.status === 202 || payload?.pending_verification === true) {
      _setAutoScheduleFeedback('Pending backend confirmation - re-reading actual status');
      await refreshAutoScheduleControl();
      return { ok: true, confirmed: false, pending: true, payload };
    }
    if (response.status === 409) {
      _setAutoScheduleFeedback(
        `Schedule conflict (${payload?.error || 'state changed'}) - refreshed latest backend status.`,
        true
      );
      await refreshAutoScheduleControl();
      if (payload?.error === 'active_project_changed' && typeof RefreshCoordinator !== 'undefined') {
        await RefreshCoordinator.pollSummaryNow();
      }
      return { ok: false, confirmed: false, payload };
    }
    if (!response.ok) {
      throw new Error(payload?.message || payload?.error || `HTTP ${response.status}`);
    }
    _setAutoScheduleFeedback('');
    await refreshAutoScheduleControl();
    return { ok: true, confirmed: payload?.confirmed !== false, payload };
  } catch (error) {
    _setAutoScheduleFeedback(`Auto schedule request error: ${formatControlError(error)}`, true);
    await refreshAutoScheduleControl();
    return { ok: false, confirmed: false, error };
  }
}

const autoScheduleDialog = document.getElementById('auto-schedule-dialog');
autoScheduleDialog?.addEventListener('cancel', clearAutoSchedulePasswordInputs);
autoScheduleDialog?.addEventListener('close', () => {
  if (!autoScheduleDialog.open) clearAutoSchedulePasswordInputs();
});

async function submitAutoScheduleDialog(event) {
  event.preventDefault();
  const pwMap = consumeAutoSchedulePasswordInputs();
  const selected_categories = AUTO_SCHEDULE_CATEGORIES.filter(
    cat => Boolean(document.getElementById('auto-cat-' + cat)?.checked)
  );
  if (!selected_categories.length) {
    _setAutoScheduleFeedback('Select at least one category before clicking Apply.', true);
    return;
  }
  const intervals = {};
  for (const cat of selected_categories) {
    const inp = document.getElementById('auto-interval-' + cat);
    const raw = String(inp?.value ?? '').trim();
    const lo = Number.parseInt(inp?.getAttribute('min') || (cat === 'link' ? '20' : '1'), 10);
    const hi = Number.parseInt(inp?.getAttribute('max') || (cat === 'link' ? '360' : '24'), 10);
    if (!/^[1-9]\d*$/.test(raw)) {
      _setAutoScheduleFeedback(`Invalid ${cat} interval: enter a positive integer (${lo}..${hi}).`, true);
      return;
    }
    const val = Number.parseInt(raw, 10);
    if (!Number.isInteger(val) || val < lo || val > hi) {
      _setAutoScheduleFeedback(`Out-of-range ${cat} interval ${val}: allowed ${lo}..${hi}.`, true);
      return;
    }
    intervals[cat] = val;
  }
  const extra = { selected_categories, intervals };
  if (selected_categories.includes('config')) {
    const enc = new TextEncoder();
    for (const [, slot, fieldName] of AUTO_SCHEDULE_PW_SLOTS) {
      const pwVal = pwMap[slot] || '';
      if (!pwVal) continue;
      if (/[\x00\r\n]/.test(pwVal) || enc.encode(pwVal).byteLength > 256) {
        _setAutoScheduleFeedback(`${slot.toUpperCase()} credential exceeds 256 UTF-8 bytes or contains control chars.`, true);
        return;
      }
      extra[fieldName] = pwVal;
    }
  }
  const result = await postAutoScheduleAction('auto_schedule_apply', extra);
  if (result?.confirmed) {
    _autoDraftDirty.clear();
    const dlg = document.getElementById('auto-schedule-dialog');
    if (dlg?.open) dlg.close();
  }
}

async function stopAutoScheduleSelected() {
  clearAutoSchedulePasswordInputs();
  const selected_categories = AUTO_SCHEDULE_CATEGORIES.filter(
    cat => Boolean(document.getElementById('auto-cat-' + cat)?.checked)
  );
  if (!selected_categories.length) {
    _setAutoScheduleFeedback('Select at least one category before clicking Stop.', true);
    return;
  }
  await postAutoScheduleAction('auto_schedule_stop', { selected_categories });
}

async function requestAutoScheduleClearPasswords(platform = '') {
  if (platform) {
    const target = AUTO_SCHEDULE_PW_SLOTS.find(([, slot]) => slot === platform);
    if (!target) return;
    const input = document.getElementById(target[0]);
    if (input) input.value = '';
  } else {
    clearAutoSchedulePasswordInputs();
  }
  await postAutoScheduleAction('auto_schedule_clear_passwords', {
    platforms: platform ? [platform] : AUTO_SCHEDULE_PW_SLOTS.map(([,slot]) => slot),
  });
}

const MANUAL_ZTP_PREVIEW_STATES = new Set([
  'preview_queued', 'previewing', 'cancel_queued'
]);
const MANUAL_ZTP_OPERATION_STATES = new Set([
  'confirm_queued', 'queued', 'running', 'ztp_running'
]);
const TIME_SYNC_BUSY_STATES = new Set([
  'time_sync_queued', 'time_sync_running'
]);
const CONFIG_SYNC_BUSY_STATES = new Set([
  'config_sync_queued', 'config_sync_running'
]);
const MANUAL_ZTP_BUSY_STATES = new Set([
  ...MANUAL_ZTP_PREVIEW_STATES, ...MANUAL_ZTP_OPERATION_STATES,
  ...TIME_SYNC_BUSY_STATES, ...CONFIG_SYNC_BUSY_STATES
]);
const manualPreviewPromptKeys = new Set();

function loadManualZtpIntents() {
  try {
    const value = JSON.parse(storageGet(MANUAL_ZTP_INTENTS_KEY) || '{}');
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch (_error) { return {}; }
}

function saveManualZtpIntents() {
  storageSet(MANUAL_ZTP_INTENTS_KEY, JSON.stringify(manualZtpIntents));
}

function manualZtpIntent(hostname) {
  if (manualZtpIntents[hostname]) return manualZtpIntents[hostname];
  const wanted = hostname.toLowerCase();
  const key = Object.keys(manualZtpIntents)
    .find(item => item.toLowerCase() === wanted);
  return key ? manualZtpIntents[key] : null;
}

function setManualZtpIntent(hostname, intent) {
  Object.keys(manualZtpIntents).forEach(key => {
    if (key.toLowerCase() === hostname.toLowerCase()) delete manualZtpIntents[key];
  });
  if (intent) manualZtpIntents[hostname] = {hostname, ...intent};
  saveManualZtpIntents();
}

function manualZtpStatusIsCurrent(device, intent) {
  const expectedOperationId = String(intent?.operation_id || '');
  const expectedTriggerId = String(intent?.trigger_id || '');
  if (expectedOperationId && expectedTriggerId
      && device?.operation_id && device?.trigger_id)
    return String(device.operation_id) === expectedOperationId
      && String(device.trigger_id) === expectedTriggerId;
  if (MANUAL_ZTP_BUSY_STATES.has(device?.state)) return true;
  const previousStatusTime = String(intent?.prior_status_updated_at || '');
  const currentStatusTime = String(device?.updated_at || '');
  if (previousStatusTime && currentStatusTime)
    return previousStatusTime !== currentStatusTime;
  const statusTime = Date.parse(device?.updated_at || device?.requested_at || '');
  const requestTime = Date.parse(intent?.requested_at || '');
  return Number.isFinite(statusTime) && Number.isFinite(requestTime)
    && statusTime >= requestTime - 2000;
}

function manualZtpDeviceState(hostname) {
  if (manualZtpStates[hostname]) return manualZtpStates[hostname];
  const wanted = hostname.toLowerCase();
  const key = Object.keys(manualZtpStates).find(item => item.toLowerCase() === wanted);
  return key ? manualZtpStates[key] : {state: 'idle', hostname};
}

function manualTriggerSourceLabel(deviceState = {}, isReset = false) {
  const source = String(deviceState?.trigger_source || 'manual_web');
  if (source.endsWith('_cli')) return isReset ? 'CLI Reset' : 'CLI Manual';
  return isReset ? 'Web Reset' : 'Web Manual';
}

function resetReportMatchesIntent(row, deviceState = {}) {
  if (String(deviceState?.operation || '') !== 'reset') return false;
  if (String(row?.dataset?.manualOperation || '') !== 'reset') return false;
  if (!String(row?.dataset?.triggerSource || '').startsWith('manual_reset_')) return false;

  // CLI operations expose a durable operation/trigger id.  Web-triggered
  // resets currently meet at their server timestamps, so use the accepted
  // cycle marker and the worker's command boundary as the fallback.
  const reportTriggerId = String(row?.dataset?.triggerId || '');
  const expectedTriggerId = String(
    deviceState?.trigger_id || deviceState?.operation_id || ''
  );
  if (reportTriggerId && expectedTriggerId)
    return reportTriggerId === expectedTriggerId;

  const reportMarkerText = String(
    row?.dataset?.manualCycleMarker || row?.dataset?.cycleStartedAt || ''
  );
  const priorMarker = String(deviceState?.prior_manual_cycle_marker || '');
  const reportMarker = Date.parse(reportMarkerText);
  const priorMarkerTime = Date.parse(priorMarker);
  if (Number.isFinite(reportMarker) && Number.isFinite(priorMarkerTime))
    return reportMarker > priorMarkerTime;

  const boundaryText = String(
    deviceState?.command_finished_at || deviceState?.started_at
      || deviceState?.requested_at || ''
  );
  const boundary = Date.parse(boundaryText);
  return Number.isFinite(reportMarker) && Number.isFinite(boundary)
    && reportMarker >= boundary - 5000;
}

function resetManualZtpRow(hostname, deviceState = {}, force = false) {
  const row = Array.from(document.querySelectorAll('.ztp-row[data-hostname]'))
    .find(item => item.dataset.hostname.toLowerCase() === hostname.toLowerCase());
  if (!row) return;
  const renderedRound = Number(row.dataset.ztpRound || 0);
  const baselineRound = Number(deviceState?.baseline_round ?? renderedRound);
  const currentRound = Number(deviceState?.current_round || 0);
  const isReset = String(deviceState?.operation || '') === 'reset';
  const deviceType = String(
    row.querySelector('.manual-ztp-button')?.dataset?.deviceType || ''
  ).toLowerCase();
  const directCumulusBootstrap = !isReset
    && ['', 'eth', 'eth_spx', 'spx', 'spx_leaf', 'spx_spine', 'air'].includes(deviceType);
  // A reset intentionally uses baseline=0/expected=1.  Therefore the old
  // report's round 1 does not prove progress.  Keep the waiting overlay until
  // the rendered report carries this reset's accepted cycle marker; from that
  // point onward the report is authoritative and may reveal stages gradually.
  if (!force && isReset && resetReportMatchesIntent(row, deviceState)) return;
  if (!force && !isReset && renderedRound > baselineRound) return;
  const pending = '<span class="ztp-state ztp-pending">Pending</span>'
    + '<span class="ztp-event-time">-</span>';
  row.querySelectorAll('[data-ztp-stage]').forEach(cell => {
    const stage = cell.dataset.ztpStage;
    const expected = Number(deviceState?.expected_round || (isReset ? 1 : baselineRound + 1));
    const sourceLabel = manualTriggerSourceLabel(deviceState, isReset);
    if (stage === 'dhcp') {
      cell.innerHTML = directCumulusBootstrap
        ? `<span class="ztp-state ztp-skipped">Skipped${expected}</span><span class="ztp-event-time">-</span>`
        : `<span class="ztp-state ztp-pending">Pending${expected}</span><span class="ztp-event-time">-</span>`;
    } else if (stage === 'progress') {
      cell.innerHTML = '<strong>0%</strong><div class="ztp-progress"><i style="width:0%"></i></div>';
    } else if (stage === 'overall') {
      cell.innerHTML = '<div class="ztp-overall-meta">'
        + `<div class="ztp-meta-row ztp-overall-result"><span class="ztp-state ztp-running">${isReset ? 'Resetting' : 'Running'}${expected}</span><span class="ztp-write-time">Source: ${sourceLabel}</span></div>`
        + `<div class="ztp-meta-row"><span class="ztp-write-time">Checked: Waiting for update</span><span class="ztp-diagnosis">Reason: ${isReset ? 'Manual Reset: waiting for reboot and ZTP re-entry' : 'Manual ZTP: waiting for next round'}</span></div>`
        + '</div>';
    } else {
      cell.innerHTML = `<span class="ztp-state ztp-pending">Pending${expected}</span><span class="ztp-event-time">-</span>`;
    }
  });
}

function renderManualZtpFailureRow(hostname, deviceState) {
  const row = Array.from(document.querySelectorAll('.ztp-row[data-hostname]'))
    .find(item => item.dataset.hostname.toLowerCase() === hostname.toLowerCase());
  if (!row) return;
  const renderedRound = Number(row.dataset.ztpRound || 0);
  const expectedRound = Number(deviceState?.expected_round || 0);
  const isReset = String(deviceState?.operation || '') === 'reset';
  const sourceLabel = manualTriggerSourceLabel(deviceState, isReset);
  if (!expectedRound || (!isReset && expectedRound <= renderedRound)) return;
  const pending = '<span class="ztp-state ztp-pending">Pending</span>'
    + '<span class="ztp-event-time">-</span>';
  row.querySelectorAll('[data-ztp-stage]').forEach(cell => {
    const stage = cell.dataset.ztpStage;
    if (stage === 'dhcp') return;
    if (stage === 'bootstrap') {
      cell.innerHTML = '<span class="ztp-state ztp-failed">Failed</span>'
        + `<span class="ztp-event-time">${deviceState?.updated_at || '-'}</span>`;
    } else if (stage === 'progress') {
      cell.innerHTML = '<strong>0%</strong><div class="ztp-progress"><i style="width:0%"></i></div>';
    } else if (stage === 'overall') {
      cell.innerHTML = '<div class="ztp-overall-meta">'
        + `<div class="ztp-meta-row ztp-overall-result"><span class="ztp-state ztp-failed">Failed${expectedRound}</span><span class="ztp-write-time">Source: ${sourceLabel}</span></div>`
        + `<div class="ztp-meta-row"><span class="ztp-write-time">Checked: ${deviceState?.updated_at || '-'}</span><span class="ztp-diagnosis"></span></div>`
        + '</div>';
      const diagnosis = cell.querySelector('.ztp-diagnosis');
      if (diagnosis) {
        diagnosis.textContent = 'Reason: ' + (
          deviceState?.reason || (isReset ? 'Manual Reset trigger failed' : 'Manual ZTP trigger failed')
        );
        diagnosis.title = diagnosis.textContent;
      }
      convertDisplayedTimes(cell);
    } else {
      cell.innerHTML = pending;
    }
  });
}

function renderManualZtpControl(payload) {
  const label = document.getElementById('manual-ztp-state');
  const buttons = Array.from(document.querySelectorAll('.manual-ztp-button'));
  const alive = payload?.process_alive === true;
  manualZtpStates = alive && payload?.devices ? payload.devices : {};
  const activeDevices = [];
  const timeSyncDevices = [];
  const configSyncDevices = [];
  const previewDevices = [];
  const cancellingDevices = [];
  buttons.forEach(button => {
    const hostname = button.dataset.hostname || '';
    const manualEligible = button.dataset.manualEligible !== 'false';
    const managedDiscovery = button.dataset.managedDiscovery === 'true';
    const row = button.closest('.ztp-row');
    const resetButton = row?.querySelector('.manual-reset-button');
    const timeSyncButton = row?.querySelector('.time-sync-button');
    const configSyncButton = row?.querySelector('.config-sync-button');
    const configSyncCell = row?.querySelector('[data-config-sync="status"]');
    const renderedRound = Number(row?.dataset.ztpRound || 0);
    const device = manualZtpDeviceState(hostname);
    const workerBusy = MANUAL_ZTP_BUSY_STATES.has(device?.state);
    const previewBusy = MANUAL_ZTP_PREVIEW_STATES.has(device?.state);
    const operationBusy = MANUAL_ZTP_OPERATION_STATES.has(device?.state);
    const timeSyncBusy = TIME_SYNC_BUSY_STATES.has(device?.state);
    const configSyncBusy = CONFIG_SYNC_BUSY_STATES.has(device?.state);
    const previewReady = device?.state === 'preview_ready';
    const canceling = device?.state === 'cancel_queued';
    let intent = manualZtpIntent(hostname);
    const timeSyncOperation = timeSyncBusy
      || String(device?.operation || '') === 'time-sync'
      || String(device?.requested_operation || '') === 'time-sync';
    const configSyncOperation = configSyncBusy
      || String(device?.operation || '') === 'replace-config'
      || String(device?.requested_operation || '') === 'replace-config';
    // Time synchronization is an independent maintenance action: it must not
    // create or retain a manual-ZTP intent, otherwise resetManualZtpRow() will
    // incorrectly blank the completed round and render every stage as the next
    // round's "waiting" state.  Clearing here also repairs stale browser
    // storage created by older pages after their next status refresh.
    if (timeSyncOperation && intent) {
      setManualZtpIntent(hostname, null);
      intent = null;
    }
    if ((previewBusy || operationBusy || previewReady) && !intent) {
      const workerReset = String(device?.operation || '') === 'reset';
      intent = {
        hostname,
        baseline_round: Number(device?.baseline_round ?? (workerReset ? 0 : renderedRound)),
        expected_round: Number(device?.expected_round || (workerReset ? 1 : renderedRound + 1)),
        trigger_source: device?.trigger_source || 'manual_web',
        operation: device?.operation || 'ztp',
        requested_operation: device?.requested_operation || 'trigger',
        operation_id: device?.operation_id || '',
        trigger_id: device?.trigger_id || '',
        phase: canceling ? 'cancel'
          : ((previewBusy || previewReady) ? 'preview' : 'confirm'),
        requested_at: device?.requested_at || device?.started_at
          || device?.updated_at || new Date().toISOString(),
        prior_manual_cycle_marker: String(row?.dataset?.manualCycleMarker || ''),
        prior_trigger_id: String(row?.dataset?.triggerId || ''),
      };
      setManualZtpIntent(hostname, intent);
    }
    if (intent && manualZtpStatusIsCurrent(device, intent)) {
      const expected = Number(intent.expected_round || 0);
      const completed = Number(device?.completed_round || 0);
      const statusExpected = Number(device?.expected_round || 0);
      if (((device?.state === 'success' && completed >= expected)
          || device?.state === 'config_sync_success')
          || ['failed', 'cancelled'].includes(device?.state)) {
        setManualZtpIntent(hostname, null);
        intent = null;
      }
    }
    const intentIsConfigSync = String(intent?.operation || '') === 'replace-config'
      || String(intent?.requested_operation || '') === 'replace-config';
    const intentConfirmed = String(intent?.phase || '') === 'confirm'
      && !intentIsConfigSync;
    const active = operationBusy || intentConfirmed;
    const previewing = previewBusy
      || (String(intent?.phase || '') === 'preview' && !previewReady);
    button.disabled = !alive || !manualEligible || active || previewing
      || timeSyncBusy || configSyncBusy;
    button.classList.toggle('running', active);
    if (resetButton) {
      resetButton.disabled = !alive || active || previewing || previewReady || timeSyncBusy;
      resetButton.classList.toggle('running', active && String((intent || device)?.operation || '') === 'reset');
    }
    if (timeSyncButton) {
      timeSyncButton.disabled = !alive || !manualEligible || workerBusy;
      timeSyncButton.classList.toggle('running', timeSyncBusy);
      timeSyncButton.textContent = timeSyncBusy ? 'Syncing...'
        : (device?.state === 'time_sync_success' ? 'Sync Again'
          : (device?.state === 'failed' && device?.operation === 'time-sync'
            ? 'Retry Time Sync' : 'Time Sync'));
    }
    if (configSyncButton) {
      configSyncButton.disabled = !alive || !manualEligible || workerBusy
        || previewReady;
      configSyncButton.classList.toggle('running', configSyncBusy);
      configSyncButton.textContent = configSyncBusy ? 'Syncing...'
        : (device?.state === 'config_sync_success' ? 'Sync Again'
          : (device?.state === 'failed' && configSyncOperation
            ? 'Retry Config Sync' : 'Config Sync'));
    }
    if (configSyncCell) {
      const label = !manualEligible ? 'Unknown (Unbound)'
        : configSyncBusy ? 'Syncing'
        : device?.state === 'config_sync_success' ? 'Synced'
        : (device?.state === 'failed' && configSyncOperation) ? 'Failed'
        : 'Unsynced';
      const badge = !manualEligible ? 'unknown'
        : configSyncBusy ? 'running'
        : device?.state === 'config_sync_success' ? 'success'
        : (device?.state === 'failed' && configSyncOperation) ? 'failed'
        : 'pending';
      configSyncCell.innerHTML = `<span class="ztp-state ztp-${badge}">${label}</span>`;
      configSyncCell.dataset.sortStatus = badge;
      configSyncCell.dataset.sortKind = 'status';
      configSyncCell.dataset.sortValue = String(ZTP_SORT_STATUS_RANK[badge]);
      configSyncCell.dataset.sortMissing = 'false';
    }
    const failedAttempt = (
      device?.state === 'failed'
      && (String(device?.operation || '') === 'reset'
          || Number(device?.expected_round || 0) > renderedRound)
    );
    const activeSource = String((intent || device)?.trigger_source || 'manual_web');
    const activeOperation = String((intent || device)?.operation || 'ztp');
    const idleLabel = button.dataset.defaultAction === 'renew'
      ? 'Renew DHCP/ZTP' : 'Manual ZTP';
    if (!manualEligible) {
      button.textContent = managedDiscovery
        ? 'Renew DHCP (Bind First)' : 'Manual ID Required';
    } else {
      button.textContent = previewing
        ? (canceling ? 'Cancelling Preview...' : 'Generating Diff...')
        : previewReady ? 'Review Diff & Confirm'
        : active
        ? (activeOperation === 'reset' ? 'ZTP Unavailable' : (activeSource === 'manual_cli' ? 'CLI Running...' : 'ZTP Running...'))
        : failedAttempt ? `Retry ${idleLabel}` : idleLabel;
    }
    if (resetButton) resetButton.textContent = active
      ? (activeOperation === 'reset' ? 'Resetting...' : 'Reset Unavailable')
      : (failedAttempt && activeOperation === 'reset' ? 'Retry Manual Reset' : 'Manual Reset');
    if (active) {
      const view = {...(intent || {}), ...(operationBusy ? device : {})};
      resetManualZtpRow(hostname, view);
      activeDevices.push({...view, hostname});
    } else if (timeSyncBusy) {
      timeSyncDevices.push({...device, hostname});
    } else if (configSyncBusy) {
      configSyncDevices.push({...device, hostname});
    } else if (failedAttempt) renderManualZtpFailureRow(hostname, device);
    if (previewReady) {
      previewDevices.push({button, device, intent});
    }
    if (canceling) cancellingDevices.push({button, device, intent});
  });
  if (!label) return;
  if (!alive) label.textContent = 'Manual ZTP: Recover via backend';
  else if (activeDevices.length) {
    const names = activeDevices.map(device => device.hostname).filter(Boolean);
      const resetting = activeDevices.filter(device => String(device.operation || '') === 'reset').length;
      label.textContent = `${resetting ? 'Reset/ZTP' : 'ZTP'} Running: ${activeDevices.length} (${names.join(', ')})`;
  } else if (timeSyncDevices.length) {
    label.textContent = `Switch Time Sync Running: ${timeSyncDevices.map(item => item.hostname).join(', ')}`;
  } else if (configSyncDevices.length) {
    label.textContent = `Switch Config Sync Running: ${configSyncDevices.map(item => item.hostname).join(', ')}`;
  } else if (cancellingDevices.length) {
    label.textContent = `Cancelling config diff preview: ${cancellingDevices.length}`;
  } else if (previewDevices.length) {
    label.textContent = `Config diff preview ready, awaiting confirmation: ${previewDevices.length}`;
  } else {
    const terminal = Object.values(manualZtpStates)
      .filter(device => ['success', 'failed'].includes(device?.state))
      .sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')))[0];
    if (terminal?.state === 'success')
      label.textContent = terminal.operation === 'reset'
        ? `Post-Reset ZTP Completed: ${terminal.hostname || ''} (Round ${terminal.completed_round || terminal.expected_round || '?'})`
        : `ZTP Completed: ${terminal.hostname || ''} (Round ${terminal.completed_round || terminal.expected_round || '?'})`;
    else if (terminal?.state === 'failed')
      label.textContent = `Manual ${terminal.operation === 'reset' ? 'Reset' : 'ZTP'} Failed: ${terminal.hostname || ''}: ${terminal.reason || 'unknown reason'}`;
    else label.textContent = 'Manual ZTP: Ready';
  }
  convertDisplayedTimes(label);
  if (activeDevices.length && manualZtpPollTimer === null)
    scheduleManualZtpPoll(2000);
  previewDevices.forEach(item => {
    if (!item.intent) return;
    const key = `${item.device.operation_id || ''}|${item.device.trigger_id || ''}`;
    if (!key || manualPreviewPromptKeys.has(key)) return;
    window.setTimeout(() => confirmManualPreview(item.button, item.device), 0);
  });
}

async function refreshManualZtpControl() {
  try {
    const response = await fetch(MANUAL_ZTP_URL, {
      credentials: 'same-origin', cache: 'no-store',
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderManualZtpControl(await response.json());
    return true;
  } catch (error) {
    manualZtpStates = {};
    renderManualZtpControl({process_alive:false, devices:{}});
    const label = document.getElementById('manual-ztp-state');
    if (label) label.textContent = `Manual ZTP Unavailable: ${error.message || error}`;
    return false;
  }
}

async function requestManualZtp(button) {
  return requestManualOperation(button, 'trigger');
}

async function requestManualReset(button) {
  return requestManualOperation(button, 'reset');
}

async function requestManualRenew(button) {
  return requestManualOperation(button, 'renew');
}

async function requestTimeSync(button) {
  if (!button || button.disabled) return;
  const hostname = button.dataset.hostname || '';
  if (!window.confirm(
      `Run the fixed read-HTTP-Date time-sync helper over identity-verified SSH on ${hostname} `
      + 'and re-verify clock offset afterwards. Continue?'
  )) return;
  button.disabled = true;
  try {
    const payload = await postManualZtpControl(
      `action=time-sync&hostname=${encodeURIComponent(hostname)}`
    );
    renderManualZtpControl(payload);
    scheduleManualZtpPoll(1000);
  } catch (error) {
    window.alert(`Time Sync request result: ${formatControlError(error)}`);
    await refreshManualZtpControl();
  }
}

async function postManualZtpControl(body) {
  const response = await fetch(MANUAL_ZTP_URL, {
    credentials: 'same-origin',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'X-Requested-With': 'ManualZTPControl',
    },
    body,
    cache: 'no-store',
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

async function confirmManualPreview(button, suppliedDevice = null, force = false) {
  if (!button) return;
  const hostname = button.dataset.hostname || '';
  const device = suppliedDevice || manualZtpDeviceState(hostname);
  if (device?.state !== 'preview_ready') return;
  const operationId = String(device.operation_id || '');
  const triggerId = String(device.trigger_id || '');
  if (!operationId || !triggerId) {
    window.alert('Preview result is missing operation_id/trigger_id; refusing confirmation. Run preview again.');
    return;
  }
  const promptKey = `${operationId}|${triggerId}`;
  if (!force && manualPreviewPromptKeys.has(promptKey)) return;
  manualPreviewPromptKeys.add(promptKey);
  const summary = device.diff_summary || {};
  const paths = Array.isArray(summary.changed_paths) ? summary.changed_paths : [];
  const warnings = Array.isArray(summary.warnings) ? summary.warnings : [];
  const pathText = paths.length
    ? paths.slice(0, 80).map(path => `  - ${path}`).join('\n')
      + (summary.truncated ? '\n  - ... (remaining paths omitted)' : '')
    : '  - No structural differences';
  const runtimeMatch = summary.runtime_matches_latest;
  const runtimeMatchText = runtimeMatch === true ? 'Yes'
    : (runtimeMatch === false ? 'No' : 'Unknown');
  const reasonText = String(summary.comparison_reason || device.comparison_reason || '');
  const warningText = warnings.length
    ? `\nWarnings:\n${warnings.map(item => `  - ${item}`).join('\n')}`
    : '';
  const effective = String(device.effective_operation || device.operation || 'ztp');
  const requested = String(device.requested_operation || 'trigger');
  const effectText = effective === 'reset'
    ? 'Effective action: nv action reset system factory-default force; clears config/logs and reboots.'
    : effective === 'replace-config'
    ? 'Effective action: full nv config replace; local manual settings absent from rendered YAML will be removed.'
    : (['ib', 'nvl'].includes(String(button.dataset.deviceType || '').toLowerCase())
      ? 'Effective action: NVOS ZTP force; re-runs DHCP/NVOS bootstrap.'
      : 'Effective action: Cumulus manual bootstrap; preserves true DHCP stage state.');
  const accepted = window.confirm(
    `Read-only preview complete: ${hostname}
`
    + `Requested: ${requested}; ${effectText}
`
    + 'Comparison source: normalized NVUE output from device nv config show\n'
    + `Running config matches latest rendered YAML: ${runtimeMatchText}
`
    + (reasonText ? `Reason: ${reasonText}
` : '')
    + `Added lines: ${summary.added_lines || 0}, Removed lines: ${summary.removed_lines || 0}${warningText}

`
    + `Changed config paths (values redacted):
${pathText}

`
    + 'On confirmation, the backend re-verifies with the same ID and server digest; any drift in live config, receipt, release, or identity aborts execution. Continue?'
  );
  if (!accepted) {
    button.disabled = true;
    try {
      const payload = await postManualZtpControl(
        `action=cancel&hostname=${encodeURIComponent(hostname)}`
        + `&operation_id=${encodeURIComponent(operationId)}`
        + `&trigger_id=${encodeURIComponent(triggerId)}`
      );
      setManualZtpIntent(hostname, null);
      manualPreviewPromptKeys.delete(promptKey);
      renderManualZtpControl(payload);
      scheduleManualZtpPoll(500);
    } catch (error) {
      manualPreviewPromptKeys.delete(promptKey);
      window.alert(`Cancel preview result: ${formatControlError(error)}`);
      await refreshManualZtpControl();
    }
    return;
  }
  button.disabled = true;
  try {
    const payload = await postManualZtpControl(
      `action=confirm&hostname=${encodeURIComponent(hostname)}`
      + `&operation_id=${encodeURIComponent(operationId)}`
      + `&trigger_id=${encodeURIComponent(triggerId)}`
    );
    const row = button.closest('.ztp-row');
    const isReset = effective === 'reset';
    const renderedRound = Number(row?.dataset.ztpRound || 0);
    const configSync = effective === 'replace-config';
    const intent = {
      state: configSync ? 'config_sync_queued' : 'confirm_queued',
      phase: configSync ? 'config_sync' : 'confirm',
      baseline_round: isReset ? 0 : renderedRound,
      expected_round: isReset ? 1 : renderedRound + 1,
      trigger_source: isReset ? 'manual_reset_web'
        : configSync ? 'manual_config_sync_web' : 'manual_web',
      operation: effective, requested_operation: requested,
      operation_id: operationId, trigger_id: triggerId,
      requested_at: device.requested_at || new Date().toISOString(),
      prior_status_updated_at: String(device.updated_at || ''),
      prior_manual_cycle_marker: String(row?.dataset?.manualCycleMarker || ''),
      prior_trigger_id: String(row?.dataset?.triggerId || ''),
    };
    setManualZtpIntent(hostname, intent);
    if (!configSync) resetManualZtpRow(hostname, intent, true);
    renderManualZtpControl(payload);
    scheduleManualZtpPoll(1000);
  } catch (error) {
    manualPreviewPromptKeys.delete(promptKey);
    window.alert(`Confirm request result: ${formatControlError(error)}`);
    await refreshManualZtpControl();
  }
}

async function requestManualOperation(button, action) {
  if (!button || button.disabled) return;
  const hostname = button.dataset.hostname || '';
  const type = button.dataset.deviceType || '';
  const existing = manualZtpDeviceState(hostname);
  if (existing?.state === 'preview_ready')
    return confirmManualPreview(button, existing, true);
  const approximateEffective = (
    action === 'reset'
    || (action === 'renew' && button.dataset.renewEffective === 'reset')
  ) ? 'reset' : action === 'replace-config' ? 'replace-config' : 'ztp';
  const isReset = approximateEffective === 'reset';
  const row = button.closest('.ztp-row');
  const priorStatusUpdatedAt = String(
    manualZtpDeviceState(hostname)?.updated_at || ''
  );
  const priorManualCycleMarker = String(row?.dataset?.manualCycleMarker || '');
  const priorTriggerId = String(row?.dataset?.triggerId || '');
  const operationLabel = action === 'renew' ? 'Renew DHCP/ZTP'
    : action === 'reset' ? 'Manual Reset'
    : action === 'replace-config' ? 'Config Sync' : 'Manual ZTP';
  if (!window.confirm(
      `Start read-only precheck on ${hostname} (${operationLabel})?
`
      + 'This phase only verifies release/MAC/SSH and compares nv config show without modifying or rebooting the switch.'
  )) return;
  button.disabled = true;
  try {
    const body = action === 'replace-config'
      ? `action=replace-config&hostname=${encodeURIComponent(hostname)}`
      : `action=preview&operation=${action}&hostname=${encodeURIComponent(hostname)}`;
    const payload = await postManualZtpControl(body);
    const request = payload.request || {};
    const renderedRound = Number(row?.dataset.ztpRound || 0);
    const baselineRound = isReset ? 0 : renderedRound;
    const intent = {
      state: 'preview_queued', phase: 'preview', baseline_round: baselineRound,
      expected_round: isReset ? 1 : baselineRound + 1,
      trigger_source: isReset ? 'manual_reset_web'
        : action === 'replace-config' ? 'manual_config_sync_web' : 'manual_web',
      operation: approximateEffective, requested_operation: action,
      operation_id: String(request.operation_id || ''),
      trigger_id: String(request.trigger_id || ''),
      requested_at: new Date().toISOString(),
      prior_status_updated_at: priorStatusUpdatedAt,
      prior_manual_cycle_marker: priorManualCycleMarker,
      prior_trigger_id: priorTriggerId,
    };
    setManualZtpIntent(hostname, intent);
    renderManualZtpControl(payload);
    scheduleManualZtpPoll(1000);
  } catch (error) {
    window.alert(`${operationLabel} preview request result: ${formatControlError(error)}`);
    await refreshManualZtpControl();
  }
}

async function requestConfigSync(button) {
  return requestManualOperation(button, 'replace-config');
}

async function pollManualZtp() {
  if (!await refreshManualZtpControl()) return;
  const busy = Object.values(manualZtpStates)
    .some(device => MANUAL_ZTP_BUSY_STATES.has(device?.state))
    || Object.keys(manualZtpIntents).length > 0;
  if (RefreshCoordinator.isAuthHalted()) return;
  if (busy) scheduleManualZtpPoll(2000);
  else reloadActiveTab(true);
}

function scheduleManualZtpPoll(delay) {
  if (RefreshCoordinator.isAuthHalted()) return;
  if (manualZtpPollTimer !== null) window.clearTimeout(manualZtpPollTimer);
  manualZtpPollTimer = window.setTimeout(() => {
    manualZtpPollTimer = null;
    pollManualZtp();
  }, delay);
}

const _initializedPanels = new Set();

// -- Tab switching --
// Virtual rows are unmounted on tab changes. Remember the viewport before hiding its panel.
const panelScroll = new Map();
function panelScroller(tab) {
  return document.querySelector('#panel-' + tab + ' .link-wrap, #panel-' + tab + ' .topo-table-wrap, #panel-' + tab + ' #list-view');
}

function switchTab(name, persist = true) {
  const prior = activeTabName();
  const old = panelScroller(prior);
  if (prior !== name && old) panelScroll.set(prior, [old.scrollTop, old.scrollLeft]);
  document.querySelectorAll('.tab').forEach((b, i) =>
    b.classList.toggle('active', TAB_NAMES[i] === name));
  document.querySelectorAll('.panel').forEach(p =>
    p.classList.toggle('active', p.id === 'panel-' + name));
  if (typeof _unmountInactivePanelTables === 'function') {
    _unmountInactivePanelTables(name);
  }
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.hydrateTabSyncIfEmbedded === 'function') {
    RefreshCoordinator.hydrateTabSyncIfEmbedded(name);
  }
  ensurePanelReady(name);
  if (typeof _remountActivePanelTable === 'function') {
    _remountActivePanelTable(name);
    const wrap = panelScroller(name);
    if (prior !== name && wrap && panelScroll.has(name)) {
      const [top, left] = panelScroll.get(name);
      wrap.scrollTop = top;
      wrap.scrollLeft = left;
    }
  }
  if (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.ensureActiveTabHydrated === 'function') {
    RefreshCoordinator.ensureActiveTabHydrated().then(ok => {
      if (ok && activeTabName() === name && typeof _remountActivePanelTable === 'function') {
        _remountActivePanelTable(name);
      }
    }).catch(() => {});
  }
  if (persist) {
    storageSet(ACTIVE_TAB_KEY, name);
    window.history.replaceState(
      null, '', window.location.pathname + window.location.search + '#' + (TAB_HASHES[name] || name)
        + (name === 'eth' ? switchHashSuffix() : name === 'ztp' ? ztpHashSuffix() : '')
    );
  }
  scheduleAutoRefresh();
}

// -- ZTP Status header status-tag filtering (R-045 V6) --
const ZTP_HASH_KEYS = __TPL_ZTP_HASH_KEYS__;
const ZTP_FILTER_STATUSES = __TPL_ZTP_FILTER_STATUSES__;
let ztpStatusTags = [];
let ztpShowGood = false;
function toggleZtpGood() {
  ztpShowGood = !ztpShowGood;
  filterZtpStatus();
}

function ztpStatusButton(tag) {
  const [scope, status] = String(tag).split('|');
  return Array.from(document.querySelectorAll('#panel-ztp button.ztp-chip'))
    .find(button => button.dataset.scope === scope && button.dataset.status === status) || null;
}

function filterZtpStatus() {
  const q = (document.getElementById('ztp-search')?.value || '').trim().toLowerCase();
  const searchHit = row => !q || (row.dataset.search || '').includes(q);
  let visible = 0;
  const rows = Array.from(document.querySelectorAll('#panel-ztp .ztp-row'));
  const good = rows.filter(row => row.dataset.overall === 'success' && searchHit(row)).length;
  const toggle = document.getElementById('ztp-show-good-btn');
  if (toggle) {
    toggle.hidden = !good || !!ztpStatusTags.length;
    toggle.setAttribute('aria-pressed', String(ztpShowGood));
    toggle.textContent = `${ztpShowGood ? 'Hide' : 'Show'} Good (${good})`;
  }
  rows.forEach(row => {
    const show = searchHit(row) && (!ztpStatusTags.length ? (ztpShowGood || row.dataset.overall !== 'success') : ztpStatusTags.some(tag => {
      const [scope, status] = tag.split('|');
      return (row.dataset.environment === scope || row.dataset.group === scope)
        && row.dataset.overall === status;
    }));
    row.classList.toggle('hidden', !show);
    if (show) visible++;
  });
  // Search-only empty groups hide; status-tag filtering keeps group headers visible.
  document.querySelectorAll('#panel-ztp .ztp-group').forEach(group => {
    const hasVisible = !q || Array.from(document.querySelectorAll(
      `#panel-ztp .ztp-row[data-group="${group.dataset.group}"]`
    )).some(searchHit);
    group.classList.toggle('hidden', !hasVisible);
  });
  document.querySelectorAll('#panel-ztp .ztp-environment').forEach(environment => {
    const hasVisible = !q || Array.from(document.querySelectorAll(
      `#panel-ztp .ztp-row[data-environment="${environment.dataset.environment}"]`
    )).some(searchHit);
    environment.classList.toggle('hidden', !hasVisible);
  });
  document.getElementById('ztp-no-match')?.classList.toggle('hidden', visible !== 0);
  document.querySelectorAll('#panel-ztp button.ztp-chip').forEach(button => {
    const active = ztpStatusTags.includes(button.dataset.scope + '|' + button.dataset.status);
    button.classList.toggle('ztp-chip-active', active);
    button.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  renderZtpStatusTags();
}

function renderZtpStatusTags() {
  const bar = document.getElementById('ztp-status-tags');
  if (!bar) return;
  bar.textContent = '';
  ztpStatusTags.forEach(tag => {
    const button = ztpStatusButton(tag);
    const chip = document.createElement('span');
    chip.className = 'switch-tag';
    chip.textContent = button.dataset.scopeLabel + ' | ' + button.textContent + ' ';
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'switch-tag-remove';
    remove.textContent = 'x';
    remove.onclick = () => removeZtpStatusTag(tag);
    chip.appendChild(remove);
    bar.appendChild(chip);
  });
  if (ztpStatusTags.length) {
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.textContent = 'Clear All';
    clear.onclick = clearZtpStatusTags;
    bar.appendChild(clear);
  }
}

function toggleZtpStatusTag(event, button) {
  event.stopPropagation();
  if (button.disabled) return;
  const tag = button.dataset.scope + '|' + button.dataset.status;
  ztpStatusTags = ztpStatusTags.includes(tag)
    ? ztpStatusTags.filter(item => item !== tag) : [...ztpStatusTags, tag];
  filterZtpStatus();
  writeZtpHash();
}

function removeZtpStatusTag(tag) {
  ztpStatusTags = ztpStatusTags.filter(item => item !== tag);
  filterZtpStatus();
  writeZtpHash();
}

function clearZtpStatusTags() {
  ztpStatusTags = [];
  filterZtpStatus();
  writeZtpHash();
}

function parseZtpHash(hash) {
  const state = {q: '', st: []};
  const query = String(hash || '').replace(/^#/, '').split('?').slice(1).join('?');
  new URLSearchParams(query).forEach((value, key) => {
    if (!ZTP_HASH_KEYS.includes(key)) return;
    if (key === 'q') state.q = value;
    else if (key === 'st') value.split(',').forEach(tag => {
      const button = ztpStatusButton(tag);
      if (button && !button.disabled && ZTP_FILTER_STATUSES.includes(button.dataset.status)
          && !state.st.includes(tag)) state.st.push(tag);
    });
  });
  return state;
}

function ztpHashSuffix() {
  const params = new URLSearchParams();
  if (ztpStatusTags.length) params.set('st', ztpStatusTags.join(','));
  const q = document.getElementById('ztp-search')?.value || '';
  if (q) params.set('q', q);
  const text = params.toString();
  return text ? '?' + text : '';
}

function writeZtpHash() {
  if (activeTabName() !== 'ztp') return;
  const target = '#ztp' + ztpHashSuffix();
  if (window.location.hash !== target)
    window.history.replaceState(null, '', window.location.pathname + window.location.search + target);
}

function initZtpStatusFilter() {
  if (tabFromLocation() !== 'ztp') return;
  const state = parseZtpHash(window.location.hash);
  if (!state.q && !state.st.length) return;
  const search = document.getElementById('ztp-search');
  if (search) search.value = state.q;
  ztpStatusTags = state.st;
  filterZtpStatus();
}

function toggleZtpEnvironment(header) {
  const environment = header.dataset.environment;
  const collapsed = !header.classList.contains('collapsed');
  header.classList.toggle('collapsed', collapsed);
  header.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  document.querySelectorAll(
    `#panel-ztp .ztp-group[data-environment="${environment}"],` +
    `#panel-ztp .ztp-row[data-environment="${environment}"]`
  ).forEach(element =>
    element.classList.toggle('ztp-collapsed-by-environment', collapsed));
}

function toggleZtpGroup(header) {
  const group = header.dataset.group;
  const collapsed = !header.classList.contains('collapsed');
  header.classList.toggle('collapsed', collapsed);
  header.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  document.querySelectorAll(
    `#panel-ztp .ztp-row[data-group="${group}"]`
  ).forEach(row => row.classList.toggle('ztp-collapsed-by-group', collapsed));
}

function handleZtpToggleKey(event, header, level) {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  event.preventDefault();
  if (level === 'environment') toggleZtpEnvironment(header);
  else toggleZtpGroup(header);
}

function naturalCompare(left, right) {
  return String(left).localeCompare(String(right), undefined, {
    numeric: true, sensitivity: 'base',
  });
}

function cellSortValue(cell, fallbackKind = 'text') {
  if (!cell) return {kind: fallbackKind, value: '', missing: true};
  const kind = cell.dataset.sortKind || fallbackKind;
  const raw = cell.dataset.sortValue !== undefined
    ? cell.dataset.sortValue : cell.textContent.trim();
  let missing = cell.dataset.sortMissing === 'true'
    || raw === '' || raw === '-' || raw === '\u2014' || raw.toLowerCase() === 'n/a';
  if (kind === 'number' || kind === 'ip' || kind === 'status') {
    const numeric = Number(raw);
    if (!Number.isFinite(numeric)) missing = true;
    return {kind, value: numeric, missing};
  }
  return {kind, value: raw, missing};
}

function compareSortValues(left, right, direction) {
  if (left.missing !== right.missing)
    return left.missing ? 1 : -1;
  if (left.missing) return 0;
  const result = (left.kind === 'number' || left.kind === 'ip' || left.kind === 'status')
    ? left.value - right.value
    : naturalCompare(left.value, right.value);
  return result * direction;
}

function readSortState() {
  try {
    const parsed = JSON.parse(storageGet(SORT_STATE_KEY) || '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch (_error) { return {}; }
}

function saveSortState(tableName, column, kind, direction) {
  const state = readSortState();
  state[tableName] = {column, kind, direction};
  storageSet(SORT_STATE_KEY, JSON.stringify(state));
}

function sortZtpStatus(column, type, requestedDirection = null, persist = true) {
  const table = document.getElementById('ztp-tbl');
  if (!table) return;
  const header = table.tHead?.rows[0]?.cells[column];
  if (!header || !header.classList.contains('ztp-sortable')) return;
  const directionName = requestedDirection === 'ascending' || requestedDirection === 'descending'
    ? requestedDirection
    : header.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
  const direction = directionName === 'ascending' ? 1 : -1;
  table.querySelectorAll('thead th.ztp-sortable')
    .forEach(th => th.setAttribute('aria-sort', 'none'));
  header.setAttribute('aria-sort', directionName);

  const body = table.tBodies[0];
  const groups = Array.from(body.querySelectorAll('.ztp-group'));
  groups.forEach(group => {
    const rows = Array.from(body.querySelectorAll(
      `.ztp-row[data-group="${group.dataset.group}"]`
    ));
    rows.forEach((row, index) => row.dataset.sortIndex ??= String(index));
    rows.sort((left, right) => {
      const result = compareSortValues(
        cellSortValue(left.cells[column], type),
        cellSortValue(right.cells[column], type),
        direction,
      );
      if (result) return result;
      const hostnameResult = naturalCompare(
        left.dataset.hostname || '', right.dataset.hostname || '',
      );
      if (hostnameResult) return hostnameResult;
      return Number(left.dataset.sortIndex) - Number(right.dataset.sortIndex);
    });
    let cursor = group;
    rows.forEach(row => { cursor.after(row); cursor = row; });
  });
  const empty = document.getElementById('ztp-no-match');
  if (empty) body.appendChild(empty);
  if (persist) saveSortState('ztp', column, type, directionName);
}

function hydrateDeferredTbody(tbody) {
  if (!tbody) return false;
  const holder = tbody.querySelector(':scope > script.deferred-rows');
  if (!holder) return false;
  tbody.innerHTML = String(holder.textContent || '').replace(/<\\\/script/gi, '</script');
  convertDisplayedTimes(tbody);
  return true;
}

function toggleTopologySection(header) {
  const section = header.closest('.topo-section');
  if (!section) return;
  const collapsed = section.classList.toggle('collapsed');
  header.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  if (!collapsed) hydrateDeferredTbody(section.querySelector('tbody'));
}

function handleTopologySectionKey(event, header) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    toggleTopologySection(header);
  }
}

function matchesTopologyFilter(actual, rawFilter, requestedMode = 'contains', input = null) {
  const filter = (rawFilter || '').trim();
  if (input) input.classList.remove('filter-invalid');
  if (!filter) return true;
  const shorthandExclude = filter.startsWith('!') || filter.startsWith('\uFF01');
  const wanted = (shorthandExclude ? filter.slice(1) : filter).trim();
  if (!wanted) return true;
  const mode = shorthandExclude ? 'not_contains' : requestedMode;
  const actualText = actual || '';
  const actualFolded = actualText.toLowerCase();
  const wantedFolded = wanted.toLowerCase();
  switch (mode) {
    case 'not_contains': return !actualFolded.includes(wantedFolded);
    case 'equals':       return actualFolded === wantedFolded;
    case 'not_equals':   return actualFolded !== wantedFolded;
    case 'starts_with':  return actualFolded.startsWith(wantedFolded);
    case 'ends_with':    return actualFolded.endsWith(wantedFolded);
    case 'regex':
      try { return new RegExp(wanted, 'i').test(actualText); }
      catch (_) { if (input) input.classList.add('filter-invalid'); return false; }
    default:             return actualFolded.includes(wantedFolded);
  }
}

function hasTopologyFilterTerm(rawFilter) {
  const filter = (rawFilter || '').trim();
  return filter.replace(/^[!\uFF01]/, '').trim() !== '';
}

function resetTopologyFilters(prefix) {
  const panelName = prefix.split('-')[0];
  const panel = document.getElementById('panel-' + panelName);
  if (!panel) return;
  const search = document.getElementById(prefix + '-search');
  if (search) search.value = '';
  const searchMode = document.getElementById(prefix + '-search-mode');
  if (searchMode) searchMode.value = 'contains';
  for (const suffix of ['category', 'status']) {
    const select = document.getElementById(prefix + '-' + suffix);
    if (select) select.value = 'all';
  }
  panel.querySelectorAll('.topo-col-filter').forEach(input => {
    input.value = '';
    input.classList.remove('filter-active', 'filter-invalid');
  });
  panel.querySelectorAll('.topo-col-mode').forEach(select => {
    select.value = 'contains';
  });
  if (typeof _resetTopologyViewState === 'function') {
    _resetTopologyViewState(prefix);
  }
  filterTopology(prefix);
}

function toggleTopologyCategory(catRow) {
  if (!catRow) return;
  const panel = catRow.closest('.panel');
  const pfx = (panel?.id || 'panel-etop').slice(6) + '-topo';
  if (typeof _toggleTopologyCategoryV25 === 'function' && _toggleTopologyCategoryV25(pfx, catRow)) {
    return;
  }
  const slug = catRow.dataset.category || '';
  const collapsed = catRow.classList.toggle('collapsed');
  catRow.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  const tbody = catRow.parentNode;
  if (tbody) {
    tbody.querySelectorAll(`tr.topo-row[data-category="${slug}"]`).forEach(r => {
      r.classList.toggle('cat-hidden', collapsed);
    });
  }
}
if (typeof window !== 'undefined') window.toggleTopologyCategory = toggleTopologyCategory;

function filterTopology(prefix) {
  const wrap = document.getElementById('panel-' + prefix.split('-')[0])?.querySelector?.('.topo-table-wrap');
  if (wrap) wrap.scrollTop = 0;
  if (typeof _filterTopologyWithBundleV25 === 'function' && _filterTopologyWithBundleV25(prefix)) {
    return;
  }
  const panel = document.getElementById('panel-' + prefix.split('-')[0]);
  if (!panel) return;
  const searchInput = document.getElementById(prefix + '-search');
  const search = searchInput?.value || '';
  const searchMode = document.getElementById(prefix + '-search-mode')?.value || 'contains';
  const category = document.getElementById(prefix + '-category')?.value || 'all';
  const status = document.getElementById(prefix + '-status')?.value || 'all';
  const searchActive = hasTopologyFilterTerm(search);
  if (searchInput) searchInput.classList.toggle('filter-active', searchActive);
  let visible = 0, total = 0;
  panel.querySelectorAll('.topo-section').forEach(section => {
    const isUnified = section.dataset.unifiedTable === '1';
    const sectionCategory = section.dataset.category || '';
    const categoryOk = isUnified || category === 'all' || category === sectionCategory;
    let sectionVisible = 0;
    const columnFilters = Array.from(section.querySelectorAll('.topo-col-filter'));
    const hasColumnFilter = columnFilters.some(input => hasTopologyFilterTerm(input.value));
    columnFilters.forEach(input =>
      input.classList.toggle('filter-active', hasTopologyFilterTerm(input.value)));
    const tbody = section.querySelector('tbody');
    const deferredScript = tbody?.querySelector?.(':scope > .deferred-rows');
    if (deferredScript && (searchActive || status !== 'all' || hasColumnFilter || category === sectionCategory)) {
      hydrateDeferredTbody(tbody);
    } else if (deferredScript) {
      const defTotal = Number(deferredScript.dataset.rowCount || section.querySelector('.topo-section-count')?.dataset.total || 0);
      total += defTotal;
      if (categoryOk) visible += defTotal;
      section.classList.toggle('hidden', !categoryOk);
      return;
    }
    const dataRows = section.querySelectorAll('tr.topo-row');
    dataRows.forEach(row => {
      const rowCat = row.dataset.category || sectionCategory;
      const rowCatOk = category === 'all' || category === rowCat;
      const statusOk = status === 'all' || status === (row.dataset.status || '');
      const searchOk = matchesTopologyFilter(
        row.dataset.search || '', search, searchMode, searchInput
      );
      const columnsOk = columnFilters.every(input => {
        const index = Number(input.dataset.col);
        const actual = row.cells[index]?.textContent || '';
        const mode = section.querySelector(
          `.topo-col-mode[data-col="${index}"]`
        )?.value || 'contains';
        return matchesTopologyFilter(actual, input.value, mode, input);
      });
      const show = categoryOk && rowCatOk && statusOk && searchOk && columnsOk;
      row.classList.toggle('hidden', !show);
      total++;
      if (show && !row.classList.contains('cat-hidden')) { visible++; sectionVisible++; }
    });
    const noMatch = section.querySelector('.topo-no-match');
    if (noMatch) noMatch.classList.toggle('hidden', !(hasColumnFilter && sectionVisible === 0));
    const showEmpty = categoryOk && dataRows.length === 0 && !hasTopologyFilterTerm(search)
      && status === 'all' && !hasColumnFilter;
    section.classList.toggle(
      'hidden', !categoryOk || (!isUnified && sectionVisible === 0 && !showEmpty && !hasColumnFilter)
    );
    const count = section.querySelector('.topo-section-count');
    if (count && !isUnified) {
      const filtered = searchActive || hasColumnFilter || status !== 'all';
      count.textContent = filtered ? `${sectionVisible} / ${dataRows.length}` : dataRows.length;
    }
  });
  const anyColumnFilter = Array.from(panel.querySelectorAll('.topo-col-filter'))
    .some(input => hasTopologyFilterTerm(input.value));
  const anyModeChanged = Array.from(panel.querySelectorAll('.topo-col-mode'))
    .some(select => select.value !== 'contains');
  const clear = document.getElementById(prefix + '-clear');
  if (clear) clear.disabled = !(
    searchActive || searchMode !== 'contains' || category !== 'all' || status !== 'all'
    || anyColumnFilter || anyModeChanged
  );
  const info = document.getElementById(prefix + '-row-info');
  if (info) info.textContent = `${visible} / ${total} rows`;
}

function toggleListEnvironment(header) {
  const target = typeof _masterSwitchTr === 'function' ? (_masterSwitchTr(header) || header) : header;
  const collapsed = target.classList.toggle('collapsed');
  target.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  let sibling = target.nextElementSibling;
  while (sibling && !sibling.classList.contains('lst-env')) {
    sibling.classList.toggle('lst-env-hidden', collapsed);
    sibling = sibling.nextElementSibling;
  }
  if (typeof _syncSwitchViewportToDom === 'function') _syncSwitchViewportToDom();
}

function handleListEnvironmentKey(event, header) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    toggleListEnvironment(header);
  }
}

function toggleListSwitchType(header) {
  const target = typeof _masterSwitchTr === 'function' ? (_masterSwitchTr(header) || header) : header;
  const collapsed = target.classList.toggle('collapsed');
  target.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  let sibling = target.nextElementSibling;
  while (sibling && !sibling.classList.contains('lst-sec') &&
         !sibling.classList.contains('lst-env')) {
    sibling.classList.toggle('lst-switch-hidden', collapsed);
    sibling = sibling.nextElementSibling;
  }
  if (typeof _syncSwitchViewportToDom === 'function') _syncSwitchViewportToDom();
}

function handleListSwitchTypeKey(event, header) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    toggleListSwitchType(header);
  }
}

// -- Tab1: Subcategory collapse --
function _syncNestedCatCollapsedVisibility() {
  const stack = [];
  const root = typeof _getSwitchMasterBody === 'function' ? _getSwitchMasterBody() : document.getElementById('lst-body');
  Array.from(root?.children || []).forEach(row => {
    if (row.classList.contains('lst-env') || row.classList.contains('lst-sec')) {
      stack.length = 0;
      return;
    }
    if (row.classList.contains('lst-cat')) {
      const depth = Number(row.dataset.locDepth || 0);
      while (stack.length && stack[stack.length - 1].depth >= depth) stack.pop();
      const parentClosed = stack.some(item => item.collapsed);
      row.classList.toggle('cat-hidden', parentClosed);
      stack.push({depth, collapsed: parentClosed || row.classList.contains('collapsed')});
      return;
    }
    if (row.classList.contains('lst-row') || row.classList.contains('lst-role')) {
      const hiddenByCat = stack.some(item => item.collapsed);
      row.classList.toggle('cat-hidden', hiddenByCat);
    }
  });
}

function toggleCat(tr) {
  const target = typeof _masterSwitchTr === 'function' ? (_masterSwitchTr(tr) || tr) : tr;
  target.classList.toggle('collapsed');
  _syncNestedCatCollapsedVisibility();
  if (typeof syncGroupLeafCollapseButtons === 'function') syncGroupLeafCollapseButtons();
  if (typeof _syncSwitchViewportToDom === 'function') _syncSwitchViewportToDom();
}


// -- Tab1: Switch Status pie / list, group buttons, pie tags & URL hash --
const SWITCH_HASH_KEYS = __SWITCH_HASH_KEYS__;
const SWITCH_VIEWS = __SWITCH_VIEWS__;
const SWITCH_GROUP_BUTTONS = __SWITCH_GROUP_BUTTONS__;
const SWITCH_BUCKETS = __SWITCH_BUCKETS__;
const SWITCH_BUCKET_LABELS = __SWITCH_BUCKET_LABELS__;
const SWITCH_FAMILY_COLUMNS = __SWITCH_FAMILY_COLUMNS__;
const SWITCH_RECLASS_META = __SWITCH_RECLASS_META__;
const SWITCH_COLS_KEY_PREFIX = 'network-monitor:switch-cols:';
const SWITCH_MANUAL_RECLASS_KEY = 'network-monitor:manual-reclass:'
  + (typeof MANUAL_ZTP_INTENTS_KEY === 'string' ? MANUAL_ZTP_INTENTS_KEY.slice(27) : '');
const SWITCH_CHECKS = [
  ['access', 'Access Check', 'NO DATA or Offline in the current collection'],
  ['health', 'Health Check', 'Online switches with Health other than OK'],
  ['upgrade', 'Upgrade Check', 'At least one component needs an upgrade'],
  ['config', 'Config Check', 'NTP, Interfaces, BGP, HA or ASIC LID alerts'],
  ['good', 'All Good', 'Online with no alerts in any device column'],
];
let switchState = {view: 'pie', q: '', pie: '', btn: {}};

let _switchShadowBody = null;
let _switchShadowUnsupported = false;
let _switchMasterByIdx = new Map();
let _switchScrollBound = false;
let _switchSyncingScroll = false;

// Only format temperature cells and their sensor titles. Keep the underlying sort and export values.
function displayTemperature(text) {
  return String(text ?? '').replace(/(^|[\s/])([+-]?\d+(?:\.\d+)?)C\b/g, '$1$2\u00b0C');
}

function _swEsc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const _SW_TH_CLS_MAP = {
  hostname: 'th-sw-id', serial: 'th-sw-id', model: 'th-sw-id',
  sw_version: 'th-sw-ver', bios_version: 'th-sw-ver', ssd_version: 'th-sw-ver', cpld_version: 'th-sw-ver',
  bmc_version: 'th-sw-ver', fpga_version: 'th-sw-ver', erot_version: 'th-sw-ver', asic_version: 'th-sw-ver',
  asic_temp: 'th-sw-env', psu_temp: 'th-sw-env', psu: 'th-sw-env', fan: 'th-sw-env', leaking: 'th-sw-env',
  cpu_use: 'th-sw-res', disk_use: 'th-sw-res', mem_use: 'th-sw-res',
  asic_lid: 'th-sw-net', ntp_sync: 'th-sw-net', interfaces: 'th-sw-net', bgp: 'th-sw-net', bond: 'th-sw-net',
  upgrade: 'th-sw-hlth', health: 'th-sw-hlth', uptime: 'th-sw-ops', collect: 'th-sw-ops',
};

function _resolveSwCatSlug(family, group, catLabel, pieCatMap) {
  const mapHit = pieCatMap.get(`${group}|${String(catLabel || '').trim().toLowerCase()}`);
  if (mapHit) return mapHit;
  const low = String(catLabel || '').trim().toLowerCase();
  if (family === 'eth') {
    if (low.includes('oobofoob')) return 'oob2';
    if (low.startsWith('oob') || low.includes('border')) return 'oob';
    if (low.startsWith('tan')) return 'tan';
    if (low.includes('spx')) return 'spx';
  } else if (family === 'ib') {
    if (low.includes('ufm')) return 'ib-ufm';
    if (low.includes('spine')) return 'ib-spine';
    if (low.includes('leaf')) return 'ib-leaf';
  } else if (family === 'nvl') {
    const slug = low.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    return slug ? `nv-group-${slug}` : 'nv-group-default';
  }
  return low.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'default';
}

function _renderSwColPickerHtml(family, group) {
  const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[family]) ? SWITCH_FAMILY_COLUMNS[family] : [];
  if (!specs.length) return '';
  const famEsc = _swEsc(family);
  const grpEsc = _swEsc(group);
  const opts = specs.map(c => {
    const fixed = Boolean(c.fixed);
    const defOn = fixed || c.default !== false;
    return `<label class="${fixed ? 'sw-col-opt sw-col-fixed' : 'sw-col-opt'}">` +
      `<input type="checkbox" data-col="${_swEsc(c.key)}"${defOn ? ' checked' : ''}${fixed ? ' disabled' : ''} onchange="toggleSwitchColumn(this)">` +
      `<span>${_swEsc(c.label)}</span></label>`;
  }).join('');
  return `<details class="sw-col-picker" data-family="${famEsc}" data-group="${grpEsc}"><summary class="sw-col-picker-btn">Columns v</summary>` +
    `<div class="sw-col-picker-menu"><div class="sw-col-picker-hdr"><span>Columns (${famEsc.toUpperCase()})</span>` +
    `<button type="button" class="sw-col-reset" onclick="resetSwitchColumns(this)">Reset</button></div>${opts}</div></details>`;
}

function _renderSwFamilyHeadersHtml(family) {
  const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[family]) && SWITCH_FAMILY_COLUMNS[family].length
    ? SWITCH_FAMILY_COLUMNS[family]
    : [{ key: 'hostname', label: 'Hostname', fixed: true, default: true }];
  return specs.map(c => {
    const cls = [_SW_TH_CLS_MAP[c.key] || '', (!c.fixed && c.default === false) ? 'sw-col-hidden' : ''].filter(Boolean).join(' ');
    return `<th data-col="${_swEsc(c.key)}"${cls ? ` class="${cls}"` : ''}>${_swEsc(c.label)}</th>`;
  }).join('');
}

function _populateSwitchShadowFromBundle(bObj, shadow) {
  if (!bObj || !shadow) return false;
  const s = idx => bObj.strings?.[idx] ?? '';
  const devs = bObj.devices || { count: 0 };
  const devQueueByHost = new Map();
  for (let i = 0; i < (devs.count || 0); i++) {
    const hn = String(s(devs.hostname_s?.[i]) || '').trim();
    const hKey = hn.toLowerCase();
    const rec = {
      hostname: hn,
      verdict: Number(devs.verdict?.[i] ?? 0),
      disposition: String(s(devs.disposition_s?.[i]) || 'ok'),
      priorityRule: String(s(devs.priority_rule_s?.[i]) || ''),
      bucket: String(s(devs.bucket_s?.[i]) || 'ok'),
      isGood: devs.is_switch_all_good
        ? (devs.is_switch_all_good[i] ? 1 : 0)
        : (Number(devs.verdict?.[i] ?? 0) === 0 ? 1 : 0),
    };
    const q = devQueueByHost.get(hKey) || [];
    q.push(rec);
    devQueueByHost.set(hKey, q);
  }

  let hdrs = Array.isArray(bObj.xlsx_headers) && bObj.xlsx_headers.length
    ? bObj.xlsx_headers.map(String)
    : [];
  let rawRows = Array.isArray(bObj.table_rows_s) && bObj.table_rows_s.length
    ? bObj.table_rows_s.map(r => Array.from(r || [], ix => String(s(ix))))
    : [];
  if (!rawRows.length && (devs.count || 0) > 0 && Array.isArray(SWITCH_XLSX_PAYLOAD?.rows) && SWITCH_XLSX_PAYLOAD.rows.length) {
    hdrs = Array.isArray(SWITCH_XLSX_PAYLOAD.headers) ? SWITCH_XLSX_PAYLOAD.headers.map(String) : hdrs;
    rawRows = SWITCH_XLSX_PAYLOAD.rows.map(r => Array.from(r || [], v => String(v ?? '')));
  }
  if (!rawRows.length && (devs.count || 0) > 0) {
    hdrs = ['Category', 'Hostname', 'Health', 'Collection'];
    for (let i = 0; i < devs.count; i++) {
      const hn = String(s(devs.hostname_s?.[i]) || '');
      const bkt = String(s(devs.bucket_s?.[i]) || 'ok');
      const disp = String(s(devs.disposition_s?.[i]) || 'ok');
      rawRows.push([
        'Production / Ethernet / OOB / Border',
        hn,
        bkt === 'ok' ? 'OK' : 'NOT OK',
        disp === 'due_but_missing' ? 'Failed | - (MISSING: uncollected)' : 'OK | -',
      ]);
    }
  }
  if (!rawRows.length) return false;

  const colIdx = {};
  hdrs.forEach((h, i) => { colIdx[h] = i; });
  const cellAt = (vals, name, fallback = '-') => {
    const ix = colIdx[name];
    return ix !== undefined && vals[ix] !== undefined && vals[ix] !== '' ? String(vals[ix]) : fallback;
  };

  const pieCatMap = new Map();
  document.querySelectorAll('figure.pie').forEach(fig => {
    const grp = fig.getAttribute?.('data-group') || fig.dataset?.group || '';
    const cat = fig.getAttribute?.('data-cat') || fig.dataset?.cat || '';
    const lbl = fig.getAttribute?.('data-label') || fig.dataset?.label || '';
    const sub = lbl.includes('|') ? lbl.split('|').slice(1).join('|').trim() : lbl.trim();
    if (grp && cat && sub) pieCatMap.set(`${grp}|${sub.toLowerCase()}`, cat);
  });

  const envMap = new Map();
  const seenHostOcc = new Map();

  rawRows.forEach((vals, rowOrder) => {
    const facts = bObj.row_facts?.[rowOrder] || {};
    const catFull = cellAt(vals, 'Category', 'Production / Ethernet / OOB / Border');
    const hn = cellAt(vals, 'Hostname', '-').trim();
    const hKey = hn.toLowerCase();
    const occ = seenHostOcc.get(hKey) || 0;
    seenHostOcc.set(hKey, occ + 1);
    const recs = devQueueByHost.get(hKey) || [];
    const rec = recs.length ? recs[Math.min(occ, recs.length - 1)] : null;

    const parts = catFull.split(' / ');
    const envLabel = (parts[0] || 'Production').trim();
    const envLow = envLabel.toLowerCase();
    const env = envLow === 'air' ? 'air' : (envLow === 'unknown' ? 'unknown' : 'production');
    const secPart = (parts[1] || 'Ethernet').trim();
    const isUncounted = secPart.toLowerCase().startsWith('unbound');

    let family = 'eth';
    let famLabel = 'Ethernet';
    let group = '';
    let catLabel = '';
    let cat = '';
    if (!isUncounted) {
      const famLow = secPart.toLowerCase();
      if (famLow === 'spx') {
        family = 'spx'; famLabel = 'SPX';
      } else if (famLow.includes('infiniband') || famLow === 'ib') {
        family = 'ib'; famLabel = 'InfiniBand';
      } else if (famLow.includes('nvlink') || famLow === 'nvl') {
        family = 'nvl'; famLabel = 'NVLink';
      } else {
        family = 'eth'; famLabel = 'Ethernet';
      }
      group = `${env}-${family}`;
      catLabel = parts.slice(2).join(' / ').trim() || 'Default';
      cat = facts.category || _resolveSwCatSlug(family, group, catLabel, pieCatMap);
    }

    const collTxt = cellAt(vals, 'Collection', '-');
    const healthTxt = cellAt(vals, 'Health', '-');
    const avail = collTxt.startsWith('Offline') || facts.availability === 'Offline' ? 'Offline'
      : (collTxt.includes('(MISSING:') || ['MISSING', 'Never Collected'].includes(facts.availability)
        || rec?.disposition === 'due_but_missing') ? 'MISSING' : 'Online';
    // Pie segments use the three collection/health keys. Attention uses the independent rollup.
    const bucket = facts.bucket || (SWITCH_BUCKETS.includes(rec?.bucket) ? rec.bucket : null) || (avail !== 'Online' ? 'offline' : (healthTxt.toUpperCase() === 'OK' ? 'ok' : 'notok'));
    const verdict = facts.alerts ? Math.max(0, ...Object.values(facts.alerts))
      : rec ? rec.verdict : (avail === 'MISSING' ? 3 : (bucket !== 'ok' ? 2 : 0));
    const disposition = rec?.disposition || (avail === 'MISSING' ? 'due_but_missing' : 'ok');
    const isGood = facts.alerts || !rec ? Number(verdict === 0) : rec.isGood;
    const isUpgrade = facts.comparison ? facts.comparison.diff.length > 0 : rec?.priorityRule === 'VERSION_DIFF';
    const problem = !isGood;
    const configCheck = avail === 'Online' && bucket !== 'offline' &&
      SWITCH_FAMILY_COLUMNS[family].some(c => c.config_check && facts.alerts?.[c.key]);

    if (!envMap.has(env)) {
      envMap.set(env, { env, envLabel, groups: new Map(), uncounted: [] });
    }
    const envEntry = envMap.get(env);
    const item = {
      vals, facts, rowOrder, hn, avail, bucket, verdict, disposition, isGood, isUpgrade, problem, configCheck,
      env, family, famLabel, group, cat, catLabel, isUncounted,
    };
    if (isUncounted) {
      envEntry.uncounted.push(item);
    } else {
      if (!envEntry.groups.has(group)) {
        envEntry.groups.set(group, { group, env, envLabel, family, famLabel, cats: new Map(), count: 0, hasAlerts: false, configCnt: 0, notokCnt: 0, offlineCnt: 0, upgCnt: 0 });
      }
      const gEntry = envEntry.groups.get(group);
      gEntry.count += 1;
      if (problem) gEntry.hasAlerts = true;
      if (configCheck) gEntry.configCnt++;
      if (bucket === 'notok') gEntry.notokCnt += 1;
      if (bucket === 'offline') gEntry.offlineCnt += 1;
      if (isUpgrade) gEntry.upgCnt += 1;
      if (!gEntry.cats.has(cat)) {
        gEntry.cats.set(cat, { cat, catLabel, items: [] });
      }
      gEntry.cats.get(cat).items.push(item);
    }
  });

  // Keep the clickable server and switch slices aligned with the refreshed status rows.
  document.querySelectorAll('figure.pie').forEach(fig => {
    const {group, cat, label} = fig.dataset;
    const items = envMap.get(group?.split('-')[0])?.groups.get(group)?.cats.get(cat)?.items || [];
    fig.hidden = !items.length;
    if (!items.length) return;
    const counts = {ok:0, notok:0, offline:0};
    items.forEach(item => counts[item.bucket]++);
    if (SWITCH_BUCKETS.every(k => String(counts[k]) === fig.dataset[k])) return;
    SWITCH_BUCKETS.forEach(k => { fig.dataset[k] = String(counts[k]); });
    fig.dataset.total = String(items.length);
    fig.classList.toggle('pie-alert', !!(counts.notok || counts.offline));
    const caption = fig.querySelector('figcaption'), total = fig.querySelector('.pie-total');
    if (caption) caption.textContent = label + ' (' + items.length + ')';
    if (total) total.textContent = String(items.length);
    const present = SWITCH_BUCKETS.filter(k => counts[k]);
    const segments = fig.querySelector('g'), legend = fig.querySelector('.pie-legend');
    let offset = 0;
    if (segments) segments.innerHTML = present.map(k => {
      const length = counts[k] / items.length;
      const attrs = present.length === 1 ? '' : ' pathLength="1" stroke-dasharray="' + length + ' ' +
        (1-length) + '" stroke-dashoffset="' + (-offset) + '"';
      offset += length;
      return '<circle class="pie-seg pie-' + k + '" data-bucket="' + k +
        '" cx="60" cy="60" r="42" onclick="selectPieSlice(this)"' + attrs + '><title>' +
        SWITCH_BUCKET_LABELS[k] + ' ' + counts[k] + '</title></circle>';
    }).join('');
    if (legend) legend.innerHTML = present.map(k => '<span class="pie-num pie-' + k +
      '" data-bucket="' + k + '" onclick="selectPieSlice(this)">' + counts[k] + '</span>').join('');
  });

  const renderItemRow = item => {
    const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[item.family]) && SWITCH_FAMILY_COLUMNS[item.family].length
      ? SWITCH_FAMILY_COLUMNS[item.family]
      : [{ key: 'hostname', label: 'Hostname', fixed: true, default: true }];
    const elig = Boolean(item.isUncounted && SWITCH_RECLASS_META?.eligible_devices?.[item.hn]);
    let attrs = `data-hn="${_swEsc(item.hn.toLowerCase())}" data-hostname="${_swEsc(item.hn)}" data-availability="${_swEsc(item.avail)}"`;
    if (!item.isUncounted) {
      attrs += ` data-env="${_swEsc(item.env)}" data-family="${_swEsc(item.family)}" data-group="${_swEsc(item.group)}" data-cat="${_swEsc(item.cat)}"`;
    } else if (elig) {
      const em = SWITCH_RECLASS_META.eligible_devices[item.hn];
      attrs += ` data-reclass-eligible="1" data-orig-env="${_swEsc(em.env || item.env)}" data-orig-family="${_swEsc(em.family || 'eth')}"`;
    }
    attrs += ` data-bucket="${_swEsc(item.bucket)}" data-verdict="${item.verdict}" data-disposition="${_swEsc(item.disposition)}"`;
    attrs += ` data-is-good="${item.isGood}" data-diff="${_swEsc(item.facts.comparison?.diff.join(' ') ?? (item.isUpgrade ? 'sw' : ''))}" data-upgrade="${item.isUpgrade ? 1 : 0}" data-problem="${item.problem ? 1 : 0}" data-config-check="${item.configCheck ? 1 : 0}" data-order="${item.rowOrder}"`;

    const hnCls = item.problem ? ' hn-problem' : '';
    const labels = specs.filter(c => item.facts.alerts?.[c.key]).map(c => c.label).join(', ');
    const hnTitle = labels ? ` title="${_swEsc(labels)}"` : '';
    const snTxt = _swEsc(cellAt(item.vals, 'SN', '-'));
    const upTxt = _swEsc(cellAt(item.vals, 'Uptime', '-'));
    const healthRaw = cellAt(item.vals, 'Health', '-');
    // Hostname summarizes health and upgrades independently of the active list filter.
    const healthOK = item.avail === 'Online' && healthRaw.trim().toUpperCase() === 'OK'
      && item.bucket !== 'notok' && !item.facts.alerts?.health;
    const hnStatus = item.avail !== 'Online' ? 'unverified'
      : !healthOK ? 'problem' : item.isUpgrade ? 'warning' : 'good';
    attrs += ` data-hn-status="${hnStatus}"`;
    const hBadgeCls = item.avail === 'Offline' ? 'h-miss h-offline'
      : item.avail === 'MISSING' ? 'h-miss' : healthOK ? 'h-ok' : 'h-err';
    const collRaw = cellAt(item.vals, 'Collection', '-');
    const cCls = collRaw.startsWith('OK') ? 'collect-ok' : (collRaw.startsWith('Not Started') ? 'collect-pending' : 'collect-fail');
    const f = item.facts;
    const comp = f.comparison;
    const diffs = comp?.diff || (item.isUpgrade ? ['sw'] : []);
    const text = key => cellAt(item.vals, key);
    const span = (cls, val, tip = '') => `<span class="${_swEsc(cls)}" title="${_swEsc(tip)}">${_swEsc(String(val))}</span>`;
    const tags = diffs.map(k => k.toUpperCase()).concat((comp?.unknown || []).map(k => k.toUpperCase() + ' Unknown'));
    if (comp?.missing && Object.keys(comp.targets || {}).length) tags.push('Unknown');
    const upgHtml = tags.length ? tags.map(t => span('upg-tag upg-warn', t)).join(' ')
      : (Object.values(comp?.states || {}).includes('same') ? span('upg-tag upg-ok', 'NA') : '-');
    const healthTip = item.avail !== 'Online' ? 'No current health reading: ' + collRaw
      : [f.health || healthRaw, f.reason].filter(Boolean).join(' | ');
    const badge = span('h-badge ' + hBadgeCls, healthOK ? 'OK' : 'NOT OK', healthTip);
    const version = (key, value) => {
      if (!value || value === '-') return '-';
      if (diffs.includes(key)) return span('ver-diff', value, 'Target: ' + (comp?.targets?.[key] || '-'));
      if (comp?.states?.[key] === 'same') return span('ver-ok', value);
      if (comp?.states?.[key] === 'unknown') return span('ver-unknown', value);
      return _swEsc(value);
    };
    const slots = (key, values, fallback) => {
      if (!values?.length) return `<td class="lst-num">${_swEsc(fallback || '-')}</td>`;
      const full = values.map(v => v.name + ': ' + v.actual);
      const diverged = key === 'erot' && f.erot_diverged;
      const label = diverged ? `Diverged (${values.length})` : fallback || values.map(v => v.actual).join(' / ');
      const detail = full.map(v => `<div class="cpld-slot">${_swEsc(v)}</div>`).join('');
      return `<td class="lst-num" data-cpld-full="${_swEsc(full.join('\n'))}"><button type="button" class="cpld-toggle ${key}-toggle" onclick="toggleCpldDetail(this)">${diverged ? span("i-warn", label) : version(key, label)} &#9662;</button>` +
        `<div ${diverged ? "" : "hidden"} class="cpld-detail ${key}-detail">${detail}<button type="button" class="cpld-copy" onclick="copyCpld(this)">Copy</button></div></td>`;
    };
    const sensors = (items, col) => items?.length
      ? items.map(([temp, cls, title]) => span(cls, displayTemperature(temp), displayTemperature(title))).join(' ')
      : _swEsc(displayTemperature(text(col)));
    const usage = (pair, col, path = '') => pair ? span(pair[1], pair[0], path) : _swEsc(text(col));
    const ratio = (col, tip = '') => {
      const value = text(col);
      if (col === 'BGP' && f.server === 'bcm') return span('managed-nodes', value, f.managed_tip);
      if (col === 'HA') {
        if (f.server && f.ha_ok == null) return span('na', value, tip);
        if (value === '-' || value === 'N/A' || value === 'Not Ready') return span('na', value);
        const bonds = Array.from(value.matchAll(/(EVPN|MLAG)\s+(\d+)\/(\d+)/gi));
        if (bonds.length) return bonds.map(([label, , up, total]) =>
          span(up === total ? 'i-ok' : 'i-warn', label, tip)).join('<br>');
        return span(f.ha_ok === false ? 'i-warn' : 'i-ok', value, tip);
      }
      const m = value.match(/^(\d+)\/(\d+|-)(?:\/(\d+))?(.*)$/);
      const down = value.match(/\(\d+ down\)/i);
      const less = m && m[2] !== '-' && +m[1] !== +m[2];
      const warn = down || (less && col !== 'Interfaces');
      const cls = warn ? 'i-warn' : less ? 'i-mid' : 'i-ok';
      if (!m && !warn) return _swEsc(value);
      const main = (col === 'Interfaces' && m)
        ? span('if-a ' + cls, m[1], tip) + span('if-pt', '/' + m[2] + (m[3] ? '/' + m[3] : ''), tip)
        : span(cls, down ? value.slice(0, down.index).trim() : value, tip);
      return main + (down ? ' ' + span('i-down', down[0], tip) + span('component-failures', value.slice(down.index + down[0].length), tip) : '');
    };
    const lids = (f.lids || []).map(([name, lid]) => span(lid != null && Number(lid) === 0 ? 'i-down' : 'i-ok', lid ?? '-', name));
    const lidHtml = lids.length
      ? `<button type="button" class="cpld-toggle asic-lid-toggle" onclick="toggleCpldDetail(this)">${lids.join(' / ')} &#9662;</button>` +
        `<div class="cpld-detail asic-lid-detail" hidden>${f.lids.map(([name, lid]) => _swEsc(name + ': ' + (lid ?? '-'))).join('<br>')}</div>`
      : '-';
    const leak = {ok: ['leak-no', 'NO'], leak: ['h-badge h-err leak-yes', 'YES'], na: ['na', 'N/A']}[f.leak] || ['na', 'Uncollected'];
    const haTip = [f.ha_tip, ...(f.ha_members || []).map(([name, up]) => name + (up ? ': up' : ': down'))].filter(Boolean).join('\n');
    const ifTip = [f.plan, ...(f.ufm_interfaces || []), ...(f.down || [])].filter(Boolean).join('\n');


    if (item.avail === 'MISSING') {
      const defVis = specs.filter(c => c.fixed || c.default !== false).length;
      const missSpan = Math.max(1, defVis - 6);
      return `<tr class="lst-row lst-row-miss" ${attrs}>` +
        `<td class="lst-hn${hnCls}"${hnTitle}>${_swEsc(item.hn)}</td>` +
        `<td class="lst-num">${snTxt}</td>` +
        `<td class="lst-miss-summary" colspan="${missSpan}" style="color:#9b2335;font-style:italic">No data collected (MISSING)</td>` +
        `<td class="lst-num upg-cell">${upgHtml}</td>` +
        `<td>${badge}</td>` +
        `<td class="lst-num">${upTxt}</td>` +
        `<td class="collect-cell"><span class="collect-result ${cCls}">${_swEsc(collRaw)}</span></td>` +
        `</tr>`;
    }

    const rowCls = item.avail === 'Offline' ? 'lst-row lst-row-offline' : 'lst-row';
    const byKey = {
      hostname: `<td class="lst-hn${hnCls}"${hnTitle}>${_swEsc(item.hn)}</td>`,
      serial: `<td class="lst-num">${snTxt}</td>`,
      model: `<td class="lst-model">${_swEsc(cellAt(item.vals, 'Model', '-'))}${f.kernel ? '<br><small>Kernel ' + _swEsc(f.kernel) + '</small>' : ''}</td>`,
      sw_version: `<td class="lst-num">${f.server ? span('server-version', text('SW Version'), f.version_tip).replace('\n','<br>') : version('sw', text('SW Version'))}</td>`,
      bios_version: `<td class="lst-num">${version('bios', text('BIOS Version'))}</td>`,
      ssd_version: `<td class="lst-num">${version('ssd', text('SSD Version'))}</td>`,
      cpld_version: slots('cpld', f.cpld),
      bmc_version: `<td class="lst-num">${_swEsc(f.bmc || '-')}</td>`,
      fpga_version: `<td class="lst-num">${_swEsc(f.fpga || '-')}</td>`,
      erot_version: slots('erot', f.erot_slots, f.erot),
      asic_version: `<td class="lst-num">${_swEsc(cellAt(item.vals, 'ASIC Version', '-'))}</td>`,
      asic_lid: `<td class="lst-num">${lidHtml}</td>`,
      asic_temp: `<td class="lst-num">${sensors(f.asic_temp, 'ASIC Temp')}</td>`,
      psu_temp: `<td class="lst-num${item.family === 'nvl' ? ' sw-col-hidden' : ''}">${sensors(text('PSU Temp') === '-' ? null : f.psu_temp, 'PSU Temp')}</td>`,
      psu: `<td class="lst-num${item.family === 'nvl' ? ' sw-col-hidden' : ''}" data-health-input>${ratio('PSU')}</td>`,
      fan: `<td class="lst-num${item.family === 'nvl' ? ' sw-col-hidden' : ''}" data-health-input>${ratio('FAN')}</td>`,
      leaking: `<td class="lst-num">${span(...leak, (f.leak_sensors || []).map(s => s.join(': ')).join(' | '))}</td>`,
      cpu_use: `<td class="lst-num">${usage(f.cpu, 'CPU Use')}</td>`,
      disk_use: `<td class="lst-num">${f.disk?.map(([path, u]) => usage(u, 'Disk Use', path)).join(' ') || _swEsc(text('Disk Use'))}</td>`,
      mem_use: `<td class="lst-num">${usage(f.memory, 'Mem Use')}</td>`,
      ntp_sync: `<td class="lst-num">${span(/^no$/i.test(text('NTP Sync')) ? 'i-warn' : /^yes$/i.test(text('NTP Sync')) ? 'i-ok' : 'na', text('NTP Sync'))}</td>`,
      interfaces: `<td class="lst-num if-cell">${ratio('Interfaces', ifTip)}</td>`,
      bgp: `<td class="lst-num">${ratio('BGP')}</td>`,
      bond: `<td class="lst-num">${ratio('HA', haTip)}</td>`,
      upgrade: `<td class="lst-num upg-cell">${upgHtml}</td>`,
      health: `<td class="lst-num">${badge}</td>`,
      uptime: `<td class="lst-num">${upTxt}</td>`,
      collect: `<td class="collect-cell"><span class="collect-result ${cCls}">${_swEsc(collRaw)}</span></td>`,
    };
    const tds = specs.map(c => byKey[c.key] || '<td class="lst-num">-</td>').join('');
    return `<tr class="${rowCls}" ${attrs}>${tds}</tr>`;
  };

  const htmlParts = [];
  for (const envKey of ['air', 'production', 'unknown']) {
    const envEntry = envMap.get(envKey);
    if (!envEntry) continue;
    let envTotal = envEntry.uncounted.length;
    envEntry.groups.forEach(g => { envTotal += g.count; });
    htmlParts.push(
      `<tr class="lst-env" data-environment="${_swEsc(envEntry.env)}" role="button" tabindex="0" aria-expanded="true" onclick="toggleListEnvironment(this)" onkeydown="handleListEnvironmentKey(event, this)"><td colspan="27">${_swEsc(envEntry.envLabel)} (${envTotal})</td></tr>`
    );
    envEntry.groups.forEach(g => {
      const deviceCnt = g.offlineCnt + g.notokCnt;
      const warnAll = g.hasAlerts || g.upgCnt ? 'grp-warn' : 'grp-ok';
      const comparisons = Array.from(g.cats.values()).flatMap(c => c.items.map(i => i.facts.comparison));
      const button = (key, label, n, {enabled = true, suffix = '', cls} = {}) => {
        const state = cls || (!enabled ? 'grp-off' : n ? 'grp-warn' : 'grp-ok');
        return `<button type="button" class="grp-btn ${state}" data-group="${_swEsc(g.group)}" data-button="${key}" onclick="selectGroupButton(this)"${enabled ? '' : ' disabled'}>${label} <span class="grp-num">${n}</span>${suffix}</button>`;
      };
      const components = ['sw', 'bios', 'ssd', 'cpld'];
      const hasTarget = k => comparisons.some(c => c?.targets?.[k]);
      const diffButtons = components.map(k => button(k, k.toUpperCase() + ' Diff',
        comparisons.filter(c => c?.diff.includes(k)).length, {enabled: hasTarget(k)})).join('');
      const btnsHtml =
        button('all', 'All', g.count, {cls: warnAll}) + diffButtons +
        button('upgrade', 'Upgrade Check', g.upgCnt, {enabled: g.upgCnt > 0 || components.some(hasTarget)}) +
        button('device', 'Device Check', deviceCnt, {
          suffix: ` (NO DATA <span class="grp-nodata">${g.offlineCnt}</span>, NOT OK <span class="grp-notok">${g.notokCnt}</span>)`
        }) +
        button('config', 'Config Check', g.configCnt) +
        `<button type="button" class="sw-cat-collapse-btn" data-group="${_swEsc(g.group)}" onclick="toggleGroupLeafCategories(this)">Collapse All</button>` +
        _renderSwColPickerHtml(g.family, g.group);
      htmlParts.push(
        `<tr class="lst-sec lst-grp lst-sec-${_swEsc(g.family)}" data-group="${_swEsc(g.group)}" data-family="${_swEsc(g.family)}" role="button" tabindex="0" aria-expanded="true" onclick="toggleListSwitchType(this)" onkeydown="handleListSwitchTypeKey(event, this)"><td colspan="27">${_swEsc(`${g.envLabel} / ${g.famLabel} (${g.count})`)}</td></tr>`,
        `<tr class="lst-btns" data-group="${_swEsc(g.group)}"><td colspan="27">${btnsHtml}</td></tr>`,
        `<tr class="lst-repeat-head" data-group="${_swEsc(g.group)}" data-family="${_swEsc(g.family)}">${_renderSwFamilyHeadersHtml(g.family)}</tr>`
      );
      g.cats.forEach(cEntry => {
        htmlParts.push(
          `<tr class="lst-cat" data-group="${_swEsc(g.group)}" data-cat="${_swEsc(cEntry.cat)}" data-loc-depth="0" onclick="toggleCat(this)"><td colspan="27">${_swEsc(cEntry.catLabel)} (${cEntry.items.length})</td></tr>`
        );
        cEntry.items.forEach(it => htmlParts.push(renderItemRow(it)));
      });
    });
    if (envEntry.uncounted.length) {
      htmlParts.push(
        `<tr class="lst-sec lst-uncounted" role="button" tabindex="0" aria-expanded="true" onclick="toggleListSwitchType(this)" onkeydown="handleListSwitchTypeKey(event, this)"><td colspan="27">Unbound / Unclassified Devices (Excluded from Pies) (${envEntry.uncounted.length})</td></tr>`,
        `<tr class="lst-repeat-head" data-family="eth">${_renderSwFamilyHeadersHtml('eth')}</tr>`
      );
      envEntry.uncounted.forEach(it => htmlParts.push(renderItemRow(it)));
    }
  }

  shadow.innerHTML = htmlParts.join('');
  _switchMasterByIdx = new Map();
  Array.from(shadow.children || []).forEach((tr, idx) => {
    const mKey = String(idx);
    if (typeof tr.setAttribute === 'function') tr.setAttribute('data-sw-midx', mKey);
    else if (tr.dataset) tr.dataset.swMidx = mKey;
    _switchMasterByIdx.set(mKey, tr);
  });
  shadow._builtFromBundle = true;
  shadow._bundleRef = bObj;
  return _switchMasterByIdx.size > 0;
}

function _bindSwitchScrollOnce() {
  if (_switchScrollBound) return;
  _switchScrollBound = true;
  const onScroll = () => {
    if (_switchSyncingScroll) return;
    if (activeTabName() === 'eth' && switchState.view === 'list') _syncSwitchViewportToDom('eth');
  };
  const listView = document.getElementById('list-view');
  if (listView && typeof listView.addEventListener === 'function') listView.addEventListener('scroll', onScroll);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') window.addEventListener('scroll', onScroll);
}

function _ensureSwitchShadowBody() {
  if (_switchShadowBody) return _switchShadowBody;
  if (_switchShadowUnsupported) return null;
  if (typeof RefreshCoordinator === 'undefined' || typeof document.createElement !== 'function') {
    _switchShadowUnsupported = true;
    return null;
  }
  const lstBody = document.getElementById('lst-body');
  if (!lstBody || !lstBody.children) return null;
  const probeShadow = document.createElement('tbody');
  const probeTr = document.createElement('tr');
  if (!probeShadow || typeof probeShadow.querySelectorAll !== 'function' || !probeTr) {
    _switchShadowUnsupported = true;
    return null;
  }
  probeShadow.appendChild(probeTr);
  if (probeShadow.querySelectorAll('tr').length !== 1) {
    _switchShadowUnsupported = true;
    return null;
  }

  const hasStaticRows = lstBody.querySelectorAll('tr.lst-row').length > 0;
  if (hasStaticRows) {
    const shadow = document.createElement('tbody');
    _switchMasterByIdx = new Map();
    const initialRows = Array.from(lstBody.children);
    initialRows.forEach((tr, idx) => {
      const mKey = String(idx);
      if (typeof tr.setAttribute === 'function') tr.setAttribute('data-sw-midx', mKey);
      else if (tr.dataset) tr.dataset.swMidx = mKey;
      _switchMasterByIdx.set(mKey, tr);
      shadow.appendChild(tr);
    });
    lstBody.innerHTML = '';
    shadow._builtFromBundle = false;
    _switchShadowBody = shadow;
    _bindSwitchScrollOnce();
    return _switchShadowBody;
  }

  if (typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return null;
  let swBundle = RefreshCoordinator.getBundle('switch_status');
  if (!swBundle && typeof RefreshCoordinator.hydrateTabSyncIfEmbedded === 'function') {
    RefreshCoordinator.hydrateTabSyncIfEmbedded('eth');
    swBundle = RefreshCoordinator.getBundle('switch_status');
  }
  if (!swBundle) return null;

  const shadow = document.createElement('tbody');
  if (!_populateSwitchShadowFromBundle(swBundle, shadow)) return null;
  lstBody.innerHTML = '';
  _switchShadowBody = shadow;
  _bindSwitchScrollOnce();
  ['eth', 'spx', 'ib', 'nvl'].forEach(fam => applyFamilyColumns(fam));
  return _switchShadowBody;
}

function _clearSwitchShadowBody() {
  if (_switchShadowBody) {
    _switchShadowBody.innerHTML = '';
    _switchMasterByIdx.clear();
    _switchShadowBody = null;
  }
}

function _getSwitchMasterBody() {
  return _ensureSwitchShadowBody() || document.getElementById('lst-body');
}

function _switchQueryAll(selector) {
  if (_ensureSwitchShadowBody()) {
    const scoped = selector.replace(/^#lst-body\s+/, '');
    return Array.from(_switchShadowBody.querySelectorAll(scoped));
  }
  return Array.from(document.querySelectorAll(selector));
}

function _masterSwitchTr(el) {
  if (!_switchShadowBody || !el) return el;
  const tr = el.tagName === 'TR' ? el : (typeof el.closest === 'function' ? el.closest('tr') : null);
  const midx = tr?.dataset?.swMidx ?? (typeof tr?.getAttribute === 'function' ? tr.getAttribute('data-sw-midx') : null);
  return (midx !== null && midx !== undefined && _switchMasterByIdx.has(String(midx)))
    ? _switchMasterByIdx.get(String(midx))
    : tr;
}

function _serializeSwitchTr(tr) {
  if (typeof tr.outerHTML === 'string' && tr.outerHTML) return tr.outerHTML;
  const attrs = [];
  const rawAttrs = tr.attributes || {};
  for (const [k, v] of Object.entries(rawAttrs)) {
    if (k === 'class') continue;
    attrs.push(`${k}="${escapeHtml(String(v))}"`);
  }
  const cls = tr.className || '';
  if (cls) attrs.unshift(`class="${escapeHtml(cls)}"`);
  const cellsHtml = (tr.cells || tr.children || []).map(c => {
    const cCls = c.className ? ` class="${escapeHtml(c.className)}"` : '';
    const cSpan = c.colSpan ? ` colspan="${c.colSpan}"` : '';
    return `<${(c.tagName || 'td').toLowerCase()}${cCls}${cSpan}>${c.innerHTML || escapeHtml(c.textContent || '')}</${(c.tagName || 'td').toLowerCase()}>`;
  }).join('');
  return `<tr${attrs.length ? ' ' + attrs.join(' ') : ''}>${cellsHtml}</tr>`;
}

function _isSwitchRowHidden(tr) {
  const cl = tr.classList;
  return cl.contains('hidden') || cl.contains('cat-hidden') || cl.contains('sec-hidden')
    || cl.contains('lst-switch-hidden') || cl.contains('lst-env-hidden');
}

function getSwitchMatchedRows() {
  return _switchQueryAll('#lst-body tr.lst-row').filter(r => !_isSwitchRowHidden(r));
}

function _syncSwitchViewportToDom(forcedTab) {
  if (!_ensureSwitchShadowBody()) return;
  const lstBody = document.getElementById('lst-body');
  if (!lstBody) return;
  const curTab = forcedTab || activeTabName();
  if (curTab !== 'eth' || switchState.view !== 'list') {
    lstBody.innerHTML = '';
    return;
  }
  const listView = document.getElementById('list-view');
  const savedScrollTop = Math.max(
    0,
    Number(listView?.scrollTop || 0),
    Number(typeof window !== 'undefined' ? (window.scrollY || 0) : 0)
  );
  const prevClientH = Number(listView?.clientHeight || 0);
  const prevScrollH = Number(listView?.scrollHeight || 0);
  const pinnedToBottom = savedScrollTop > 0 && prevClientH > 0 && prevScrollH > prevClientH
    && (savedScrollTop + prevClientH >= prevScrollH - 4);

  const allChildren = Array.from(_switchShadowBody.children || []);
  const visItems = [];
  for (const tr of allChildren) {
    if (_isSwitchRowHidden(tr)) continue;
    const cellLen = (tr.cells ? tr.cells.length : (tr.children ? tr.children.length : 1)) || 1;
    visItems.push({ tr, tdCost: Math.max(1, cellLen) });
  }

  const maxCols = 27;
  const budgetCap = typeof MAX_TOTAL_PAGE_TDS === 'number' ? MAX_TOTAL_PAGE_TDS : 8000;
  const totalPageTds = pageTdCountWithPendingSchedule();
  const ownTableTds = lstBody.querySelectorAll('td').length;
  const otherTds = Math.max(0, totalPageTds - ownTableTds);
  const maxAvailable = Math.max(0, budgetCap - otherTds);
  const rowBudget = Math.max(0, maxAvailable - 2);
  const rowHeight = 30;
  const totalFlat = visItems.length;

  let startIdx = 0;
  let endIdx = 0;
  let usedTds = 0;
  if (pinnedToBottom) {
    endIdx = totalFlat;
    startIdx = totalFlat;
    while (startIdx > 0 && usedTds + visItems[startIdx - 1].tdCost <= rowBudget) {
      startIdx--;
      usedTds += visItems[startIdx].tdCost;
    }
  } else {
    const anchorIdx = Math.min(totalFlat, Math.max(0, Math.floor(savedScrollTop / rowHeight)));
    startIdx = Math.max(0, anchorIdx - 20);
    endIdx = startIdx;
    while (endIdx < totalFlat && usedTds + visItems[endIdx].tdCost <= rowBudget) {
      usedTds += visItems[endIdx].tdCost;
      endIdx++;
    }
    // Keep the leading spacer stable. Backfilling variable-height rows above
    // the anchor would move the group buttons away from the pointer on filter.
  }

  const htmlParts = [];
  if (startIdx > 0 && usedTds + 1 <= maxAvailable) {
    htmlParts.push(`<tr class="virtual-spacer-top virt-spacer-top"><td colspan="${maxCols}" style="height:${startIdx * rowHeight}px;padding:0;border:0"></td></tr>`);
    usedTds += 1;
  }
  for (let i = startIdx; i < endIdx; i++) {
    htmlParts.push(_serializeSwitchTr(visItems[i].tr));
  }
  if (endIdx < totalFlat && usedTds + 1 <= maxAvailable) {
    htmlParts.push(`<tr class="virtual-spacer-bottom virt-spacer-bottom"><td colspan="${maxCols}" style="height:${(totalFlat - endIdx) * rowHeight}px;padding:0;border:0"></td></tr>`);
  }
  _switchSyncingScroll = true;
  try {
    lstBody.innerHTML = htmlParts.join('');
    if (listView) {
      listView.scrollTop = pinnedToBottom ? (listView.scrollHeight || savedScrollTop) : savedScrollTop;
    }
  } finally {
    _switchSyncingScroll = false;
  }
}

function switchGroupExists(group) {
  return !!group && _switchQueryAll('#lst-body tr.lst-grp')
    .some(row => row.dataset.group === group);
}

function switchPieFigure(group, cat) {
  return Array.from(document.querySelectorAll('figure.pie'))
    .find(figure => figure.dataset.group === group && figure.dataset.cat === cat) || null;
}

function parseSwitchHash(hash) {
  const state = {view: '', q: '', pie: '', btn: {}};
  const query = String(hash || '').replace(/^#/, '').split('?').slice(1).join('?');
  new URLSearchParams(query).forEach((value, key) => {
    if (!SWITCH_HASH_KEYS.includes(key)) return;
    if (key === 'view') {
      if (SWITCH_VIEWS.includes(value)) state.view = value;
    } else if (key === 'q') {
      state.q = value;
    } else if (key === 'pie') {
      const [group, cat, bucket] = value.split('|');
      if (SWITCH_BUCKETS.includes(bucket) && switchPieFigure(group, cat)) state.pie = value;
    } else if (key === 'btn') {
      value.split(',').forEach(item => {
        const [group, button] = item.split(':');
        if (group === 'global') {
          if (!SWITCH_CHECKS.some(([key]) => key === button)) return;
        } else if (!switchGroupExists(group) || !SWITCH_GROUP_BUTTONS.includes(button)) return;
        const selected = state.btn[group] || (state.btn[group] = []);
        if (!selected.includes(button)) selected.push(button);
      });
    }
  });
  return state;
}

function switchHashSuffix() {
  const params = new URLSearchParams();
  if (switchState.view && switchState.view !== 'pie') params.set('view', switchState.view);
  if (switchState.q) params.set('q', switchState.q);
  if (switchState.pie) params.set('pie', switchState.pie);
  const buttons = Object.entries(switchState.btn).flatMap(([group, selected]) =>
    selected.map(key => group + ':' + key));
  if (buttons.length) params.set('btn', buttons.join(','));
  const text = params.toString();
  return text ? '?' + text : '';
}

function writeSwitchHash() {
  if (activeTabName() !== 'eth') return;
  const target = '#eth' + switchHashSuffix();
  if (window.location.hash !== target)
    window.history.replaceState(null, '', window.location.pathname + window.location.search + target);
}

function setView(view, persist = true) {
  const chosen = SWITCH_VIEWS.includes(view) ? view : 'pie';
  switchState.view = chosen;
  const pieEl = document.getElementById('pie-view');
  const listEl = document.getElementById('list-view');
  if (pieEl) pieEl.style.display = chosen === 'pie' ? '' : 'none';
  if (listEl) listEl.style.display = chosen === 'list' ? '' : 'none';
  document.getElementById('btn-pie')?.classList.toggle('active', chosen === 'pie');
  document.getElementById('btn-list')?.classList.toggle('active', chosen === 'list');
  if (persist) {
    storageSet(SWITCH_VIEW_KEY, chosen);
    writeSwitchHash();
  }
  applySwitchFilters(chosen === 'list' && !!switchState.btn.global);
}

function switchRowMatchesButton(row, button) {
  if (!button) return row.dataset.isGood !== '1';
  if (button === 'access') return row.dataset.bucket === 'offline';
  if (button === 'health') return row.dataset.bucket === 'notok';
  if (button === 'good') return row.dataset.isGood === '1';
  if (button === 'all') return true;
  if (button === 'device') return row.dataset.bucket === 'offline' || row.dataset.bucket === 'notok';
  if (button === 'config') return row.dataset.configCheck === '1';
  if (button === 'upgrade') return row.dataset.bucket !== 'offline' && row.dataset.upgrade === '1';
  return (row.dataset.diff || '').split(' ').includes(button);
}

function switchSectionHasVisibleRow(header, stopClasses) {
  let sibling = header.nextElementSibling;
  while (sibling && !stopClasses.some(name => sibling.classList.contains(name))) {
    if (sibling.classList.contains('lst-row') && !sibling.classList.contains('hidden')) return true;
    sibling = sibling.nextElementSibling;
  }
  return false;
}

function switchCatHasVisibleRow(cat) {
  const myDepth = Number(cat.dataset.locDepth || 0);
  let sibling = cat.nextElementSibling;
  while (sibling && !sibling.classList.contains('lst-sec') && !sibling.classList.contains('lst-env')) {
    if (sibling.classList.contains('lst-cat')) {
      const sibDepth = Number(sibling.dataset.locDepth || 0);
      if (sibDepth <= myDepth) break;
    } else if (sibling.classList.contains('lst-row') && !sibling.classList.contains('hidden')) {
      return true;
    }
    sibling = sibling.nextElementSibling;
  }
  return false;
}

function _groupVisibleLeafCats(groupId) {
  if (!groupId) return [];
  return _switchQueryAll('#lst-body tr.lst-cat').filter(cat => {
    if ((cat.dataset.group || '') !== groupId) return false;
    if (cat.classList.contains('hidden') || cat.classList.contains('cat-hidden')) return false;
    let sib = cat.nextElementSibling;
    while (sib && (sib.classList.contains('lst-row') || sib.classList.contains('lst-role'))) {
      if (sib.classList.contains('lst-row') && !sib.classList.contains('hidden')) return true;
      sib = sib.nextElementSibling;
    }
    return false;
  });
}

function syncGroupLeafCollapseButtons() {
  const updateBtns = btns => btns.forEach(btn => {
    const grp = btn.dataset.group || '';
    const leafCats = _groupVisibleLeafCats(grp);
    const allCollapsed = leafCats.length > 0 && leafCats.every(c => c.classList.contains('collapsed'));
    btn.classList.toggle('collapsed-all', allCollapsed);
    btn.setAttribute('aria-pressed', allCollapsed ? 'true' : 'false');
    btn.textContent = allCollapsed ? 'Expand All' : 'Collapse All';
  });
  updateBtns(_switchQueryAll('#lst-body button.sw-cat-collapse-btn'));
  updateBtns(Array.from(document.querySelectorAll('button.sw-cat-collapse-btn')));
}

function toggleGroupLeafCategories(button) {
  const grp = button?.dataset?.group || '';
  const leafCats = _groupVisibleLeafCats(grp);
  if (!leafCats.length) {
    syncGroupLeafCollapseButtons();
    return;
  }
  const shouldCollapse = !leafCats.every(c => c.classList.contains('collapsed'));
  leafCats.forEach(cat => {
    cat.classList.toggle('collapsed', shouldCollapse);
    saveCollapseElement(cat);
  });
  _syncNestedCatCollapsedVisibility();
  syncGroupLeafCollapseButtons();
  _syncSwitchViewportToDom();
}

function toggleSwitchCheck(button) {
  const key = button.dataset.check;
  const current = switchState.btn.global || [];
  const next = current.includes(key) ? current.filter(k => k !== key) : [...current, key];
  if (next.length) switchState.btn.global = next;
  else delete switchState.btn.global;
  switchState.pie = '';
  applySwitchFilters(true);
  writeSwitchHash();
}

// Reveal matched groups on an explicit filter change, not on background redraws.
function expandSwitchMatches() {
  const body = _getSwitchMasterBody();
  for (const row of Array.from(body?.children || [])) {
    if (row.classList.contains('hidden')) continue;
    if (row.classList.contains('collapsed')) {
      row.classList.remove('collapsed');
      row.setAttribute('aria-expanded', 'true');
      saveCollapseElement(row);
    }
    row.classList.remove('cat-hidden', 'lst-switch-hidden', 'sec-hidden', 'lst-env-hidden');
  }
  const listView = document.getElementById('list-view');
  if (listView) listView.scrollTop = 0;
}

function _renderSwitchChecks(allRows, matchedRows) {
  if (typeof RefreshCoordinator === 'undefined' || typeof document.createElement !== 'function') return;
  const listView = document.getElementById('list-view');
  if (!listView) return;
  const hasGoodAttr = allRows.some(r => r.dataset.isGood !== undefined);
  if (!hasGoodAttr) return;
  let bar = document.getElementById('switch-good-bar');
  if (!bar) {
    bar = document.createElement('div');
    bar.setAttribute('id', 'switch-good-bar');
    bar.className = 'switch-good-bar';
    const pieTag = document.getElementById('switch-pie-tag');
    if (pieTag && pieTag.parentNode === listView && pieTag.nextSibling) {
      listView.insertBefore(bar, pieTag.nextSibling);
    } else if (pieTag && pieTag.parentNode === listView) {
      listView.appendChild(bar);
    } else {
      listView.insertBefore(bar, listView.firstChild);
    }
  }
  // Global counts always use the complete inventory, including off-screen rows.
  const focusId = bar.contains?.(document.activeElement) ? document.activeElement.id : '';
  const controls = SWITCH_CHECKS.map(([key, label, title]) => {
    const n = allRows.filter(r => switchRowMatchesButton(r, key)).length;
    const pressed = !switchState.pie && !!switchState.btn.global?.includes(key);
    return `<button type="button" id="switch-${key}-btn" class="switch-check" data-check="${key}" title="${title}" aria-pressed="${pressed}" onclick="toggleSwitchCheck(this)">${label} <strong>${n}</strong></button>`;
  });
  bar.innerHTML = `<span id="switch-vis-summary" aria-live="polite">Showing <strong>${matchedRows.length}</strong> of <strong>${allRows.length}</strong> switches</span>` +
    `<div class="switch-checks" role="group" aria-label="Filter all switches">${controls.join('')}</div>`;
  if (focusId) document.getElementById(focusId)?.focus({preventScroll: true});
}

function applySwitchFilters(expand = false) {
  const checks = switchState.btn.global || [];
  const q = switchState.q.trim().toLowerCase();
  const search = document.getElementById('eth-search');
  if (search && search.value !== switchState.q) search.value = switchState.q;
  const [pieGroup, pieCat, pieBucket] = switchState.pie ? switchState.pie.split('|') : ['', '', ''];
  const allMasterRows = _switchQueryAll('#lst-body tr.lst-row');
  const hasV25Good = allMasterRows.some(r => r.dataset.isGood !== undefined);
  allMasterRows.forEach(row => {
    let visible = !q || (row.dataset.hn || '').includes(q);
    const group = row.dataset.group || '';
    if (visible) {
      if (pieGroup) {
        visible = group === pieGroup && row.dataset.cat === pieCat && row.dataset.bucket === pieBucket;
      } else {
        const selected = switchState.btn[group];
        // Explicit checks and local filters are additive. With no global check,
        // unfiltered groups keep their normal attention list.
        visible = checks.length || selected?.length
          ? checks.some(key => switchRowMatchesButton(row, key)) ||
            !!selected?.some(key => switchRowMatchesButton(row, key))
          : switchRowMatchesButton(row, '');
      }
    }
    row.classList.toggle('hidden', !visible);
  });
  const filtering = !!(q || switchState.pie || Object.keys(switchState.btn).length || hasV25Good);
  _switchQueryAll('#lst-body tr.lst-cat').forEach(cat => {
    cat.classList.toggle('hidden', filtering && !switchCatHasVisibleRow(cat));
  });
  _switchQueryAll('#lst-body tr.lst-sec').forEach(section => {
    const group = section.dataset.group || '';
    const own = group && (pieGroup ? pieGroup === group : Boolean(switchState.btn[group]));
    const hide = filtering && !own && !switchSectionHasVisibleRow(section, ['lst-sec', 'lst-env']);
    section.classList.toggle('hidden', hide);
    let sibling = section.nextElementSibling;
    while (sibling && (sibling.classList.contains('lst-btns')
                       || sibling.classList.contains('lst-repeat-head'))) {
      sibling.classList.toggle('hidden', hide);
      sibling = sibling.nextElementSibling;
    }
  });
  _switchQueryAll('#lst-body tr.lst-env').forEach(envRow => {
    const envName = envRow.dataset.environment || '';
    const hasVisible = switchSectionHasVisibleRow(envRow, ['lst-env'])
      || Boolean(pieGroup && envName && pieGroup.startsWith(envName + '-'));
    envRow.classList.toggle('hidden', filtering && !hasVisible);
  });
  const syncGrpBtns = btns => btns.forEach(button => {
    const group = button.dataset.group;
    // The default attention list also contains resource and sensor alerts.
    const selected = switchState.btn[group];
    const active = pieGroup !== group && (selected?.length
      ? selected.includes(button.dataset.button)
      : button.dataset.button === 'all' && !hasV25Good && !checks.length);
    button.classList.toggle('grp-active', active);
    button.setAttribute('aria-pressed', String(active));
  });
  // The short static table and the virtual table share the same selection predicate.
  _switchQueryAll('#lst-body button.grp-btn').forEach(button => {
    if (button.disabled) return;
    const selected = allMasterRows.filter(r => r.dataset.group === button.dataset.group &&
      switchRowMatchesButton(r, button.dataset.button));
    const n = button.querySelector('.grp-num');
    if (n) n.textContent = String(selected.length);
    if (button.dataset.button === 'device') {
      const missing = selected.filter(r => r.dataset.bucket === 'offline').length;
      const noData = button.querySelector('.grp-nodata'), notOk = button.querySelector('.grp-notok');
      if (noData) noData.textContent = String(missing);
      if (notOk) notOk.textContent = String(selected.length - missing);
    }
    button.classList.toggle('grp-warn', button.dataset.button === 'all' ? selected.some(r => r.dataset.problem === '1') : selected.length > 0);
    button.classList.toggle('grp-ok', !button.classList.contains('grp-warn'));
  });
  syncGrpBtns(_switchQueryAll('#lst-body button.grp-btn'));
  syncGrpBtns(Array.from(document.querySelectorAll('button.grp-btn')));
  const tag = document.getElementById('switch-pie-tag');
  if (tag) {
    tag.textContent = '';
    if (switchState.pie) {
      const figure = switchPieFigure(pieGroup, pieCat);
      const chip = document.createElement('span');
      chip.className = 'switch-tag';
      chip.textContent = 'Pie: ' + (figure?.dataset.label || pieCat) + ' | '
        + (SWITCH_BUCKET_LABELS[pieBucket] || pieBucket) + ' ';
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'switch-tag-remove';
      remove.textContent = 'x';
      remove.onclick = removeSwitchPieTag;
      chip.appendChild(remove);
      tag.appendChild(chip);
    }
  }
  if (expand) expandSwitchMatches();
  syncGroupLeafCollapseButtons();
  const matchedNow = allMasterRows.filter(r => !_isSwitchRowHidden(r));
  _renderSwitchChecks(allMasterRows, matchedNow);
  _syncSwitchViewportToDom();
}

function selectPieSlice(element) {
  const figure = element.closest('figure.pie');
  if (!figure || !SWITCH_BUCKETS.includes(element.dataset.bucket)) return;
  const targetGroup = figure.dataset.group || '';
  const targetCat = figure.dataset.cat || '';
  const targetBucket = element.dataset.bucket || '';
  switchState.q = '';
  switchState.pie = [targetGroup, targetCat, targetBucket].join('|');
  delete switchState.btn.global;
  delete switchState.btn[targetGroup];
  setView('list');

  // Auto-expand collapsed ancestor env, section, and location/category rows for matched slice (#30)
  _switchQueryAll('#lst-body tr.lst-sec').forEach(sec => {
    if ((sec.dataset.group || '') !== targetGroup) return;
    let prev = sec.previousElementSibling;
    while (prev && !prev.classList.contains('lst-env')) prev = prev.previousElementSibling;
    if (prev && prev.classList.contains('collapsed')) {
      prev.classList.remove('collapsed');
      prev.setAttribute('aria-expanded', 'true');
      let sib = prev.nextElementSibling;
      while (sib && !sib.classList.contains('lst-env')) {
        sib.classList.remove('lst-env-hidden');
        sib = sib.nextElementSibling;
      }
      saveCollapseElement(prev);
    }
    if (sec.classList.contains('collapsed')) {
      sec.classList.remove('collapsed');
      sec.setAttribute('aria-expanded', 'true');
      saveCollapseElement(sec);
    }
    let sib = sec.nextElementSibling;
    while (sib && !sib.classList.contains('lst-sec') && !sib.classList.contains('lst-env')) {
      sib.classList.remove('lst-switch-hidden', 'sec-hidden', 'lst-env-hidden');
      sib = sib.nextElementSibling;
    }
  });

  _switchQueryAll('#lst-body tr.lst-cat').forEach(cat => {
    if ((cat.dataset.group || '') !== targetGroup) return;
    if (!cat.classList.contains('hidden') || cat.dataset.cat === targetCat) {
      if (cat.classList.contains('collapsed')) {
        cat.classList.remove('collapsed');
        saveCollapseElement(cat);
      }
      cat.classList.remove('cat-hidden', 'sec-hidden', 'lst-switch-hidden', 'lst-env-hidden');
    }
  });
  _syncNestedCatCollapsedVisibility();
  _switchQueryAll('#lst-body tr.lst-row').forEach(row => {
    if ((row.dataset.group || '') === targetGroup && row.dataset.cat === targetCat && row.dataset.bucket === targetBucket) {
      row.classList.remove('cat-hidden', 'sec-hidden', 'lst-switch-hidden', 'lst-env-hidden');
    }
  });
  syncGroupLeafCollapseButtons();
  const listView = document.getElementById('list-view');
  if (listView) listView.scrollTop = 0;
  _syncSwitchViewportToDom();
}

function selectGroupButton(button) {
  if (button.disabled) return;
  const group = button.dataset.group;
  if (switchState.pie.split('|')[0] === group) switchState.pie = '';
  const hasV25Good = _switchQueryAll('#lst-body tr.lst-row').some(r => r.dataset.isGood !== undefined);
  const key = button.dataset.button;
  const current = switchState.btn[group] || [];
  // All overrides this group. Diff and Check buttons are independent, additive filters.
  if (key === 'all') {
    if (hasV25Good && !current.includes('all')) switchState.btn[group] = ['all'];
    else delete switchState.btn[group];
  } else {
    const next = current.filter(item => item !== 'all' && item !== key);
    if (!current.includes(key)) next.push(key);
    if (next.length) switchState.btn[group] = next;
    else delete switchState.btn[group];
  }
  applySwitchFilters();
  writeSwitchHash();
}

function removeSwitchPieTag() {
  switchState.pie = '';
  applySwitchFilters();
  writeSwitchHash();
}

function searchSwitches(input) {
  switchState.q = input.value;
  applySwitchFilters();
  writeSwitchHash();
}

function clearSwitchFilters() {
  switchState.q = '';
  switchState.pie = '';
  switchState.btn = {};
  applySwitchFilters(true);
  writeSwitchHash();
}

function toggleProblemsFirst(checkbox) {
  _switchQueryAll('#lst-body tr.lst-cat').forEach(cat => {
    const rows = [];
    let sibling = cat.nextElementSibling;
    while (sibling && sibling.classList.contains('lst-row')) {
      rows.push(sibling);
      sibling = sibling.nextElementSibling;
    }
    rows.sort((left, right) => {
      if (checkbox.checked && left.dataset.problem !== right.dataset.problem)
        return left.dataset.problem === '1' ? -1 : 1;
      return Number(left.dataset.order) - Number(right.dataset.order);
    });
    rows.forEach(row => cat.parentNode.insertBefore(row, sibling));
  });
  _syncSwitchViewportToDom();
}

function copySwitchText(text) {
  const fallback = () => {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); } finally { area.remove(); }
  };
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).catch(fallback);
  else fallback();
}

function copyVisibleHostnames() {
  const names = (_ensureSwitchShadowBody()
    ? getSwitchMatchedRows()
    : Array.from(document.querySelectorAll('#lst-body tr.lst-row')).filter(row => !row.classList.contains('hidden') && row.offsetParent !== null)
  ).map(row => row.dataset.hostname);
  copySwitchText(names.join(' '));
}

function toggleCpldDetail(button) {
  const detail = button.parentElement.querySelector('.cpld-detail');
  if (detail) detail.hidden = !detail.hidden;
}

function copyCpld(button) {
  copySwitchText(button.closest('td')?.dataset.cpldFull || '');
}

function toggleUnhealthyDetail(button) {
  const detail = button?.parentElement?.querySelector?.('.unh-detail');
  if (!detail) return;
  detail.hidden = !detail.hidden;
  button.setAttribute('aria-expanded', detail.hidden ? 'false' : 'true');
}

// -- P7-1: Per-family visible column picker (7 fixed columns, localStorage persisted) --
function defaultFamilyVisibleSet(family) {
  const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[family]) ? SWITCH_FAMILY_COLUMNS[family] : [];
  return new Set(
    specs.filter(col => col.fixed || col.default !== false).map(col => col.key)
  );
}

function loadFamilyVisibleColumns(family) {
  const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[family]) ? SWITCH_FAMILY_COLUMNS[family] : [];
  const defaults = defaultFamilyVisibleSet(family);
  const raw = storageGet(SWITCH_COLS_KEY_PREFIX + family);
  if (!raw) return defaults;
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return defaults;
    const validKeys = new Set(specs.map(col => col.key));
    const chosen = new Set(parsed.filter(k => validKeys.has(k)));
    specs.forEach(col => { if (col.fixed) chosen.add(col.key); });
    return chosen;
  } catch (_error) {
    return defaults;
  }
}

function saveFamilyVisibleColumns(family, visibleSet) {
  storageSet(SWITCH_COLS_KEY_PREFIX + family, JSON.stringify(Array.from(visibleSet)));
}

function applyFamilyColumns(family) {
  const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[family]) ? SWITCH_FAMILY_COLUMNS[family] : [];
  if (!specs.length) return;
  const visible = loadFamilyVisibleColumns(family);
  const middleKeys = [];
  let inMiddle = false;
  specs.forEach(col => {
    if (col.key === 'serial') { inMiddle = true; return; }
    if (col.key === 'upgrade') { inMiddle = false; return; }
    if (inMiddle) middleKeys.push(col.key);
  });
  const visibleMiddleCount = Math.max(1, middleKeys.filter(k => visible.has(k)).length);

  const qAll = sel => (typeof _switchQueryAll === 'function' ? _switchQueryAll(sel) : Array.from(document.querySelectorAll(sel)));
  qAll(`#lst-body tr.lst-repeat-head[data-family="${family}"] th[data-col]`).forEach(th => {
    th.classList.toggle('sw-col-hidden', !visible.has(th.dataset.col));
  });
  qAll(`#lst-body tr.lst-row[data-family="${family}"]`).forEach(row => {
    const missCell = row.querySelector('td.lst-miss-summary');
    if (missCell) {
      missCell.colSpan = visibleMiddleCount;
      return;
    }
    const tds = row.children || row.querySelectorAll('td');
    specs.forEach((col, idx) => {
      if (tds[idx]) tds[idx].classList.toggle('sw-col-hidden', !visible.has(col.key));
    });
  });
  qAll(`#lst-body .sw-col-picker[data-family="${family}"] input[data-col]`).forEach(inp => {
    const colSpec = specs.find(c => c.key === inp.dataset.col);
    inp.checked = colSpec?.fixed ? true : visible.has(inp.dataset.col);
  });
  document.querySelectorAll(`.sw-col-picker[data-family="${family}"] input[data-col]`).forEach(inp => {
    const colSpec = specs.find(c => c.key === inp.dataset.col);
    inp.checked = colSpec?.fixed ? true : visible.has(inp.dataset.col);
  });
  if (typeof _syncSwitchViewportToDom === 'function') _syncSwitchViewportToDom();
}

function toggleSwitchColumn(checkbox) {
  const picker = checkbox?.closest?.('.sw-col-picker');
  const family = picker?.dataset?.family;
  const colKey = checkbox?.dataset?.col;
  if (!family || !colKey) return;
  const specs = Array.isArray(SWITCH_FAMILY_COLUMNS?.[family]) ? SWITCH_FAMILY_COLUMNS[family] : [];
  const spec = specs.find(c => c.key === colKey);
  if (!spec || spec.fixed) {
    checkbox.checked = true;
    return;
  }
  const visible = loadFamilyVisibleColumns(family);
  if (checkbox.checked) visible.add(colKey);
  else visible.delete(colKey);
  specs.forEach(c => { if (c.fixed) visible.add(c.key); });
  saveFamilyVisibleColumns(family, visible);
  applyFamilyColumns(family);
}

function resetSwitchColumns(button) {
  const picker = button?.closest?.('.sw-col-picker');
  const family = picker?.dataset?.family;
  if (!family) return;
  try { window.localStorage.removeItem(SWITCH_COLS_KEY_PREFIX + family); } catch (_error) { /* ignore */ }
  applyFamilyColumns(family);
}

function initSwitchColumnPickers() {
  ['eth', 'spx', 'ib', 'nvl'].forEach(family => applyFamilyColumns(family));
  document.addEventListener('click', event => {
    document.querySelectorAll('details.sw-col-picker[open]').forEach(picker => {
      if (!picker.contains(event.target)) picker.removeAttribute('open');
    });
  });
}

// -- P7-4: Browser-local manual reclassification for unclassified CSV switches --
function loadManualReclassMap() {
  const raw = storageGet(SWITCH_MANUAL_RECLASS_KEY);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch (_error) {
    return {};
  }
}

function saveManualReclassMap(map) {
  storageSet(SWITCH_MANUAL_RECLASS_KEY, JSON.stringify(map));
}

function isValidManualReclass(hostname, group, cat) {
  const devMeta = SWITCH_RECLASS_META?.eligible_devices?.[hostname];
  if (!devMeta) return false;
  const expectedGroup = `${devMeta.env}-${devMeta.family}`;
  if (group !== expectedGroup) return false;
  const allowed = Array.isArray(SWITCH_RECLASS_META?.allowed_subclasses?.[group])
    ? SWITCH_RECLASS_META.allowed_subclasses[group]
    : [];
  return allowed.some(item => item.cat === cat);
}

function setManualReclassification(hostname, cat) {
  const devMeta = SWITCH_RECLASS_META?.eligible_devices?.[hostname];
  if (!devMeta) return;
  const group = `${devMeta.env}-${devMeta.family}`;
  const map = loadManualReclassMap();
  if (!cat) {
    delete map[hostname];
  } else if (isValidManualReclass(hostname, group, cat)) {
    map[hostname] = {group, cat};
  } else {
    return;
  }
  saveManualReclassMap(map);
  applyManualReclassifications();
  applySwitchFilters();
}

function resetManualReclassification(hostname) {
  setManualReclassification(hostname, '');
}

function _ensureManualTargetCatRow(tbody, env, family, group, cat, catLabel) {
  let existingCat = Array.from(tbody.querySelectorAll('tr.lst-cat')).find(
    r => r.dataset.group === group && r.dataset.cat === cat
  );
  if (existingCat) return existingCat;

  let groupSec = Array.from(tbody.querySelectorAll('tr.lst-sec.lst-grp')).find(
    r => r.dataset.group === group
  );
  if (!groupSec) return null;
  let insertBeforeNode = groupSec.nextElementSibling;
  while (
    insertBeforeNode
    && !insertBeforeNode.classList.contains('lst-sec')
    && !insertBeforeNode.classList.contains('lst-env')
  ) {
    insertBeforeNode = insertBeforeNode.nextElementSibling;
  }
  const catTr = document.createElement('tr');
  catTr.className = 'lst-cat lst-manual-cat';
  catTr.dataset.group = group;
  catTr.dataset.cat = cat;
  catTr.dataset.manualCat = '1';
  catTr.onclick = () => toggleCat(catTr);
  const td = document.createElement('td');
  td.colSpan = Number(groupSec.cells?.[0]?.colSpan || 27);
  td.textContent = `${catLabel} (Manual)`;
  catTr.appendChild(td);
  tbody.insertBefore(catTr, insertBeforeNode);
  return catTr;
}

function applyManualReclassifications() {
  const tbody = _getSwitchMasterBody();
  if (!tbody || !SWITCH_RECLASS_META?.eligible_devices) return;
  const map = loadManualReclassMap();

  _switchQueryAll('#lst-body tr.lst-row[data-reclass-eligible="1"]').forEach(row => {
    const host = row.dataset.hostname || '';
    const devMeta = SWITCH_RECLASS_META.eligible_devices[host];
    if (!devMeta) return;
    const group = `${devMeta.env}-${devMeta.family}`;
    const options = SWITCH_RECLASS_META.allowed_subclasses?.[group] || [];
    if (!options.length) return;

    row._origNextSibling ??= row.nextElementSibling;
    row._origParent ??= row.parentNode;

    const entry = map[host];
    const validAssigned = entry && isValidManualReclass(host, entry.group, entry.cat) ? entry : null;

    if (validAssigned) {
      const optObj = options.find(o => o.cat === validAssigned.cat);
      const targetCatRow = _ensureManualTargetCatRow(
        tbody, devMeta.env, devMeta.family, group, validAssigned.cat, optObj?.label || validAssigned.cat
      );
      if (targetCatRow) {
        let afterCat = targetCatRow.nextElementSibling;
        while (afterCat && afterCat.classList.contains('lst-row')) {
          afterCat = afterCat.nextElementSibling;
        }
        tbody.insertBefore(row, afterCat);
        row.dataset.env = devMeta.env;
        row.dataset.family = devMeta.family;
        row.dataset.group = group;
        row.dataset.cat = validAssigned.cat;
        row.dataset.manualReclass = '1';
      }
    } else if (row.dataset.manualReclass === '1') {
      if (row._origParent) {
        row._origParent.insertBefore(row, row._origNextSibling || null);
      }
      delete row.dataset.env;
      delete row.dataset.family;
      delete row.dataset.group;
      delete row.dataset.cat;
      delete row.dataset.manualReclass;
    }

    const hnCell = row.querySelector('td.lst-hn');
    if (hnCell) {
      let ctrl = hnCell.querySelector('.sw-reclass-ctrl');
      if (!ctrl) {
        ctrl = document.createElement('span');
        ctrl.className = 'sw-reclass-ctrl';
        hnCell.appendChild(ctrl);
      }
      ctrl.textContent = '';
      if (validAssigned) {
        const badge = document.createElement('span');
        badge.className = 'sw-manual-badge';
        badge.textContent = 'Manual';
        ctrl.appendChild(badge);
      }
      const sel = document.createElement('select');
      sel.className = 'sw-reclass-select';
      sel.title = 'Browser-local manual classification (does not modify backend or pie counts)';
      const defOpt = document.createElement('option');
      defOpt.value = '';
      defOpt.textContent = validAssigned ? 'Change Subclass...' : 'Classify...';
      sel.appendChild(defOpt);
      options.forEach(opt => {
        const o = document.createElement('option');
        o.value = opt.cat;
        o.textContent = opt.label;
        if (validAssigned?.cat === opt.cat) o.selected = true;
        sel.appendChild(o);
      });
      sel.onchange = () => setManualReclassification(host, sel.value);
      ctrl.appendChild(sel);
      if (validAssigned) {
        const rst = document.createElement('button');
        rst.type = 'button';
        rst.className = 'sw-reclass-reset';
        rst.textContent = 'Reset';
        rst.onclick = () => resetManualReclassification(host);
        ctrl.appendChild(rst);
      }
    }
  });

  // Clean up empty dynamically created manual cat rows
  _switchQueryAll('#lst-body tr.lst-manual-cat').forEach(catRow => {
    const next = catRow.nextElementSibling;
    if (!next || !next.classList.contains('lst-row')) catRow.remove();
  });
  ['eth', 'spx', 'ib', 'nvl'].forEach(family => applyFamilyColumns(family));
}

function initSwitchStatus() {
  _ensureSwitchShadowBody();
  _switchQueryAll('#lst-body tr.lst-row').forEach((row, index) => {
    row.dataset.order = String(index);
  });
  const ethSearch = document.getElementById('eth-search');
  if (ethSearch && !ethSearch._swInputBound && !ethSearch.getAttribute?.('oninput')) {
    ethSearch._swInputBound = true;
    if (typeof ethSearch.addEventListener === 'function') {
      ethSearch.addEventListener('input', () => searchSwitches(ethSearch));
    }
  }
  initSwitchColumnPickers();
  applyManualReclassifications();
  const fromHash = tabFromLocation() === 'eth' ? parseSwitchHash(window.location.hash) : null;
  const stored = storageGet(SWITCH_VIEW_KEY);
  // An old 'card' preference (R-027 removed the card view) falls back to the pie view.
  const view = fromHash?.view || (stored === 'list' ? 'list' : 'pie');
  if (stored === 'card') storageSet(SWITCH_VIEW_KEY, 'pie');
  switchState = {view, q: fromHash?.q || '', pie: fromHash?.pie || '', btn: fromHash?.btn || {}};
  setView(view, false);
}


// -- Tab2/3/4: Shared Link Monitor Controller Factory --
const MONITOR_LINK_META = __MONITOR_LINK_META__;
const SWITCH_XLSX_PAYLOAD = __SWITCH_XLSX_PAYLOAD__;
const BRINGUP_PROGRESS = __BRINGUP_PROGRESS__;

// -- Switch Status XLSX Export --
const _XLSX_CRC_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function _crc32Bytes(bytes) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) {
    c = _XLSX_CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  }
  return (c ^ 0xFFFFFFFF) >>> 0;
}

function _xlsxColLetters(idx) {
  let out = '', n = idx + 1;
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
}

function _xlsxSanitizeText(val) {
  if (val === null || val === undefined) return '';
  return String(val).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uD800-\uDFFF\uFFFE\uFFFF]/g, '');
}

function _xlsxNeedsQuotePrefix(text) {
  if (!text) return false;
  const trimmed = text.replace(/^ +/, '');
  if (!trimmed) return false;
  return ['=', '+', '-', '@', '\t', '\r', '\n'].includes(text[0])
    || ['=', '+', '-', '@', '\t', '\r', '\n'].includes(trimmed[0]);
}

function _xlsxXmlEscape(text) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function _storeZipArchive(entries) {
  const enc = new TextEncoder();
  const files = entries.map(([name, body]) => {
    const nameBytes = enc.encode(name);
    const dataBytes = typeof body === 'string' ? enc.encode(body) : body;
    return {nameBytes, dataBytes, crc: _crc32Bytes(dataBytes)};
  });
  let localSize = 0, centralSize = 0;
  files.forEach(f => {
    localSize += 30 + f.nameBytes.length + f.dataBytes.length;
    centralSize += 46 + f.nameBytes.length;
  });
  const out = new Uint8Array(localSize + centralSize + 22);
  const view = new DataView(out.buffer);
  let pos = 0;
  files.forEach(f => {
    f.offset = pos;
    view.setUint32(pos, 0x04034B50, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 0, true);
    view.setUint16(pos + 8, 0, true);
    view.setUint16(pos + 10, 0, true);
    view.setUint16(pos + 12, 0x5C21, true);
    view.setUint32(pos + 14, f.crc, true);
    view.setUint32(pos + 18, f.dataBytes.length, true);
    view.setUint32(pos + 22, f.dataBytes.length, true);
    view.setUint16(pos + 26, f.nameBytes.length, true);
    view.setUint16(pos + 28, 0, true);
    pos += 30;
    out.set(f.nameBytes, pos); pos += f.nameBytes.length;
    out.set(f.dataBytes, pos); pos += f.dataBytes.length;
  });
  const centralStart = pos;
  files.forEach(f => {
    view.setUint32(pos, 0x02014B50, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 20, true);
    view.setUint16(pos + 8, 0, true);
    view.setUint16(pos + 10, 0, true);
    view.setUint16(pos + 12, 0, true);
    view.setUint16(pos + 14, 0x5C21, true);
    view.setUint32(pos + 16, f.crc, true);
    view.setUint32(pos + 20, f.dataBytes.length, true);
    view.setUint32(pos + 24, f.dataBytes.length, true);
    view.setUint16(pos + 28, f.nameBytes.length, true);
    view.setUint16(pos + 30, 0, true);
    view.setUint16(pos + 32, 0, true);
    view.setUint16(pos + 34, 0, true);
    view.setUint16(pos + 36, 0, true);
    view.setUint32(pos + 38, 0, true);
    view.setUint32(pos + 42, f.offset, true);
    pos += 46;
    out.set(f.nameBytes, pos); pos += f.nameBytes.length;
  });
  view.setUint32(pos, 0x06054B50, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, files.length, true);
  view.setUint16(pos + 10, files.length, true);
  view.setUint32(pos + 12, centralSize, true);
  view.setUint32(pos + 16, centralStart, true);
  view.setUint16(pos + 20, 0, true);
  return out;
}

function buildSwitchXlsxBytes(xlsxPayload) {
  const hdrs = (xlsxPayload?.headers || []).map(_xlsxSanitizeText);
  const dataRows = (xlsxPayload?.rows || []).map(row => {
    const arr = Array.from(row || [], _xlsxSanitizeText);
    while (arr.length < hdrs.length) arr.push('-');
    return arr.slice(0, hdrs.length);
  });
  const allRows = [hdrs, ...dataRows];
  const lastCol = _xlsxColLetters(Math.max(0, hdrs.length - 1));
  const dimRef = `A1:${lastCol}${allRows.length}`;
  const rowXml = allRows.map((cells, rIdx) => {
    const rowNum = rIdx + 1;
    const isHdr = rowNum === 1;
    const cellXml = cells.map((rawVal, cIdx) => {
      const txt = rawVal !== '' ? rawVal : (isHdr ? '' : '-');
      const styleIdx = isHdr ? 0 : (_xlsxNeedsQuotePrefix(txt) ? 2 : 1);
      const ref = `${_xlsxColLetters(cIdx)}${rowNum}`;
      return `<c r="${ref}" s="${styleIdx}" t="inlineStr"><is><t xml:space="preserve">${_xlsxXmlEscape(txt)}</t></is></c>`;
    }).join('');
    return `    <row r="${rowNum}">${cellXml}</row>`;
  }).join('\n');

  const stylesXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    + '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
    + '  <fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>\n'
    + '  <fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>\n'
    + '  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>\n'
    + '  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>\n'
    + '  <cellXfs count="3">\n'
    + '    <xf numFmtId="49" fontId="1" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1"/>\n'
    + '    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>\n'
    + '    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" quotePrefix="1"/>\n'
    + '  </cellXfs>\n'
    + '  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>\n'
    + '</styleSheet>\n';
  const sheetXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    + '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
    + `  <dimension ref="${dimRef}"/>\n`
    + '  <sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>\n'
    + `  <sheetData>\n${rowXml}\n  </sheetData>\n`
    + `  <autoFilter ref="${dimRef}"/>\n`
    + '</worksheet>\n';
  const contentTypes = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
    + '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
    + '  <Default Extension="xml" ContentType="application/xml"/>\n'
    + '  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>\n'
    + '  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>\n'
    + '  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\n'
    + '</Types>\n';
  const rootRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
    + '</Relationships>\n';
  const workbookXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    + '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
    + '<sheets><sheet name="Switch Status" sheetId="1" r:id="rId1"/></sheets>'
    + '</workbook>\n';
  const wbRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
    + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    + '</Relationships>\n';
  return _storeZipArchive([
    ['[Content_Types].xml', contentTypes],
    ['_rels/.rels', rootRels],
    ['xl/workbook.xml', workbookXml],
    ['xl/_rels/workbook.xml.rels', wbRels],
    ['xl/styles.xml', stylesXml],
    ['xl/worksheets/sheet1.xml', sheetXml],
  ]);
}
// -- END Switch Status XLSX Export --

function _resolveSwitchStatusXlsxExportData(scope = 'all') {
  if (typeof RefreshCoordinator !== 'undefined') {
    if (typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) {
      return null;
    }
    if (typeof RefreshCoordinator.isDomainEmptyOrNa === 'function' && RefreshCoordinator.isDomainEmptyOrNa('switch_status')) {
      return null;
    }
    if (!RefreshCoordinator.getBundle('switch_status') && typeof RefreshCoordinator.hydrateTabSyncIfEmbedded === 'function') {
      RefreshCoordinator.hydrateTabSyncIfEmbedded('eth');
    }
  }
  const swBundle = typeof RefreshCoordinator !== 'undefined' ? RefreshCoordinator.getBundle('switch_status') : null;
  const s = idx => swBundle?.strings?.[idx] ?? '';
  let headers = [];
  let allRows = [];
  if (swBundle && Array.isArray(swBundle.table_rows_s) && swBundle.table_rows_s.length > 0) {
    headers = Array.isArray(swBundle.xlsx_headers) && swBundle.xlsx_headers.length
      ? swBundle.xlsx_headers.map(String)
      : (Array.isArray(SWITCH_XLSX_PAYLOAD?.headers) ? SWITCH_XLSX_PAYLOAD.headers.map(String) : []);
    allRows = swBundle.table_rows_s.map(r => Array.from(r || [], ix => String(s(ix))));
  } else if (Array.isArray(SWITCH_XLSX_PAYLOAD?.rows) && SWITCH_XLSX_PAYLOAD.rows.length > 0) {
    headers = Array.isArray(SWITCH_XLSX_PAYLOAD.headers) ? SWITCH_XLSX_PAYLOAD.headers.map(String) : [];
    allRows = SWITCH_XLSX_PAYLOAD.rows.map(r => Array.from(r || [], v => String(v ?? '')));
  }
  if (!headers.length || !allRows.length) return null;

  const normScope = scope === 'attention' || scope === 'filtered' ? scope : 'all';
  const hnColIdx = Math.max(0, headers.indexOf('Hostname'));

  let filteredRows = allRows;
  if (normScope === 'attention') {
    const attHosts = new Set();
    const devs = swBundle?.devices;
    if (devs && Number.isInteger(devs.count) && devs.count > 0) {
      for (let i = 0; i < devs.count; i++) {
        const hn = String(s(devs.hostname_s?.[i]) || '').trim().toLowerCase();
        const isGood = devs.is_switch_all_good
          ? Boolean(devs.is_switch_all_good[i])
          : Number(devs.verdict?.[i] ?? 0) === 0;
        if (hn && !isGood) attHosts.add(hn);
      }
    } else {
      _switchQueryAll('#lst-body tr.lst-row').forEach(r => {
        if (r.dataset.isGood !== '1') {
          const hn = String(r.dataset.hostname || r.dataset.hn || '').trim().toLowerCase();
          if (hn) attHosts.add(hn);
        }
      });
    }
    filteredRows = allRows.filter(r => attHosts.has(String(r[hnColIdx] ?? '').trim().toLowerCase()));
  } else if (normScope === 'filtered') {
    const searchEl = document.getElementById('eth-search')
      || document.getElementById('switch-search')
      || document.getElementById('lst-search');
    if (searchEl && searchEl.value !== switchState.q) {
      switchState.q = searchEl.value;
      if (typeof applySwitchFilters === 'function') applySwitchFilters();
    } else if (_ensureSwitchShadowBody() && typeof applySwitchFilters === 'function') {
      applySwitchFilters();
    }
    const domRows = _switchQueryAll('#lst-body tr.lst-row');
    if (domRows.length > 0) {
      const visHosts = new Set(
        getSwitchMatchedRows()
          .map(r => String(r.dataset.hostname || r.dataset.hn || '').trim().toLowerCase())
          .filter(Boolean)
      );
      filteredRows = allRows.filter(r => visHosts.has(String(r[hnColIdx] ?? '').trim().toLowerCase()));
    } else if (swBundle?.devices?.count) {
      const q = String(switchState.q || '').trim().toLowerCase();
      const fltHosts = new Set();
      const devs = swBundle.devices;
      for (let i = 0; i < devs.count; i++) {
        const hn = String(s(devs.hostname_s?.[i]) || '').trim().toLowerCase();
        const isGood = devs.is_switch_all_good
          ? Boolean(devs.is_switch_all_good[i])
          : Number(devs.verdict?.[i] ?? 0) === 0;
        const checks = switchState.btn.global;
        if (checks?.length) {
          const bucket = s(devs.bucket_s?.[i]);
          const upgrade = s(devs.priority_rule_s?.[i]) === 'VERSION_DIFF' ? '1' : '0';
          const dataset = {bucket, upgrade, isGood: isGood ? '1' : '0'};
          if (!checks.some(k => switchRowMatchesButton({dataset}, k))) continue;
        } else if (isGood) continue;
        if (q && !hn.includes(q)) continue;
        if (hn) fltHosts.add(hn);
      }
      filteredRows = allRows.filter(r => fltHosts.has(String(r[hnColIdx] ?? '').trim().toLowerCase()));
    }
  }

  const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const filename = `switch-status-${normScope}-${ts}.xlsx`;
  return { headers, rows: filteredRows, filename };
}

function downloadSwitchStatusXlsx(scope = 'all') {
  const payload = _resolveSwitchStatusXlsxExportData(scope);
  if (!payload) return;
  const bytes = buildSwitchXlsxBytes(payload);
  const blob = new Blob([bytes], {
    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  });
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(blob),
    download: payload.filename,
  });
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

function makeCtx(pfx) {
  const sessionKey = 'network-monitor:link-ui:' + pfx;
  const allProbs = pfx === 'nvl'
    ? ['down', 'ber', 'signal', 'flap']
    : pfx === 'ibl'
      ? ['down', 'ber', 'signal', 'flap', 'temp', 'unhealthy']
      : ['down', 'ber', 'signal', 'flap', 'temp'];
  let badge = null;
  let activeProbs = new Set(allProbs);
  let showUnused = false;
  let showGoodDevices = false;
  let showMode = 'problems';
  let scol = -1, sdir = 1;
  const collapsedDevs = new Set();
  let _scrollBound = false;

  function _activeBundle() {
    return typeof RefreshCoordinator !== 'undefined' ? RefreshCoordinator.getBundle(pfx) : null;
  }

  function _effSessionKey() {
    return typeof RefreshCoordinator !== 'undefined'
      ? RefreshCoordinator.viewStorageKey(pfx, sessionKey)
      : sessionKey;
  }

  function syncGoodDevicesButton(good, total) {
    const goodBtn = document.getElementById(`${pfx}-good-dev-btn`);
    if (!goodBtn) return;
    // Keep network-wide counts on the button when only the view or search changes.
    if (good != null) goodBtn.dataset.goodCount = String(good);
    if (total != null) goodBtn.dataset.totalCount = String(total);
    const { goodCount = '0', totalCount = '0' } = goodBtn.dataset;
    goodBtn.classList.toggle('showing', showGoodDevices);
    goodBtn.setAttribute('aria-pressed', showGoodDevices ? 'true' : 'false');
    goodBtn.textContent = `${showGoodDevices ? 'Hide Good' : 'Show Good'} (${goodCount}/${totalCount})`;
  }

  function _visibleExpandableGroups() {
    const tbody = document.getElementById(pfx + '-tbody');
    if (!tbody) return [];
    const portRows = Array.from(tbody.querySelectorAll('tr:not(.grp):not(.link-env)'));
    const devsWithVisPorts = new Set(
      portRows
        .filter(r => !r.classList?.contains('link-scope-warn') && !r.classList.contains('hidden'))
        .map(r => r.dataset.dev || '')
    );
    return Array.from(tbody.querySelectorAll('tr.grp')).filter(
      g => !g.classList.contains('hidden') && devsWithVisPorts.has(g.dataset.dev || '')
    );
  }

  function syncCollapseDevicesButton() {
    const btn = document.getElementById(`${pfx}-collapse-dev-btn`);
    if (!btn) return;
    const bObj = _activeBundle();
    if (bObj && typeof deriveDisplayPlan === 'function') {
      const plan = deriveDisplayPlan(bObj, _currentViewSpec());
      const measDevs = (plan.visibleGroups || []).map(g => g.dev?.hostname || '').filter(Boolean);
      const allCollapsed = measDevs.length > 0 && measDevs.every(hn => collapsedDevs.has(hn));
      btn.classList.toggle('collapsed-all', allCollapsed);
      btn.setAttribute('aria-pressed', allCollapsed ? 'true' : 'false');
      btn.textContent = allCollapsed ? 'Expand Devices' : 'Collapse Devices';
      return;
    }
    const grps = _visibleExpandableGroups();
    const allCollapsed = grps.length > 0 && grps.every(g => g.classList.contains('collapsed'));
    btn.classList.toggle('collapsed-all', allCollapsed);
    btn.setAttribute('aria-pressed', allCollapsed ? 'true' : 'false');
    btn.textContent = allCollapsed ? 'Expand Devices' : 'Collapse Devices';
  }

  function syncToolbarUi() {
    allProbs.forEach(probKey => {
      const btn = document.getElementById(`${pfx}-prob-${probKey}`);
      if (!btn) return;
      const on = activeProbs.has(probKey);
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    const unusedBtn = document.getElementById(`${pfx}-unused-btn`);
    if (unusedBtn) {
      unusedBtn.classList.toggle('active', showUnused);
      unusedBtn.setAttribute('aria-pressed', showUnused ? 'true' : 'false');
    }
    syncGoodDevicesButton();
    const showSel = document.getElementById(pfx + '-show-sel');
    if (showSel) {
      if (activeProbs.size > 0 || (showUnused && showMode === 'problems')) showSel.value = 'problems';
      else showSel.value = showMode === 'changes' ? 'changes' : 'all';
    }
    document.querySelectorAll('#' + pfx + '-topbar .bdg')
      .forEach(b => b.classList.remove('active'));
    if (badge)
      document.querySelector('#' + pfx + '-topbar .bdg-' + badge)?.classList.add('active');
  }

  function saveSessionState() {
    sessionSet(_effSessionKey(), JSON.stringify({
      probs: Array.from(activeProbs),
      showUnused,
      showGoodDevices,
      showMode,
      badge,
    }));
  }

  function restoreSessionState() {
    const raw = sessionGet(_effSessionKey());
    if (!raw) {
      activeProbs = new Set(allProbs);
      showUnused = false;
      showGoodDevices = false;
      showMode = 'problems';
      badge = null;
      syncToolbarUi();
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.probs)) {
        throw new Error('invalid link state');
      }
      const validProbs = parsed.probs.filter(k => allProbs.includes(k));
      activeProbs = new Set(validProbs);
      showUnused = Boolean(parsed.showUnused);
      showGoodDevices = Boolean(parsed.showGoodDevices);
      showMode = activeProbs.size > 0
        ? 'problems'
        : (parsed.showMode === 'changes' ? 'changes' : (parsed.showMode === 'problems' && showUnused ? 'problems' : 'all'));
      badge = ['chg', 'new', 'rm', 'same'].includes(parsed.badge) ? parsed.badge : null;
    } catch (_error) {
      activeProbs = new Set(allProbs);
      showUnused = false;
      showGoodDevices = false;
      showMode = 'problems';
      badge = null;
    }
    syncToolbarUi();
  }

  function filterBadge(cls) {
    badge = (badge === cls) ? null : cls;
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function toggleProblem(probKey) {
    if (!allProbs.includes(probKey)) return;
    if (activeProbs.has(probKey)) activeProbs.delete(probKey);
    else activeProbs.add(probKey);
    showMode = (activeProbs.size > 0 || showUnused) ? 'problems' : 'all';
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function toggleUnused() {
    showUnused = !showUnused;
    if (activeProbs.size > 0 || showUnused) {
      if (showMode !== 'changes') showMode = 'problems';
    } else if (showMode === 'problems') {
      showMode = 'all';
    }
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function foldHealthySummaries(fold) {
    const bundle = _activeBundle();
    for (const i of bundle?.good_dev_indices || []) {
      const hostname = bundle.strings[bundle.devices.hostname_s[i]];
      if (fold) collapsedDevs.add(hostname);
      else collapsedDevs.delete(hostname);
    }
  }

  function toggleGoodDevices() {
    showGoodDevices = !showGoodDevices;
    // Attention view adds one green summary per healthy device, keeping faults in sight.
    foldHealthySummaries(showGoodDevices && showMode === 'problems' && !badge);
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function toggleCollapseDevices() {
    const bObj = _activeBundle();
    if (bObj && typeof deriveDisplayPlan === 'function') {
      const plan = deriveDisplayPlan(bObj, _currentViewSpec());
      const measDevs = (plan.visibleGroups || []).map(g => g.dev?.hostname || '').filter(Boolean);
      if (!measDevs.length) {
        syncCollapseDevicesButton();
        return;
      }
      const shouldCollapse = !measDevs.every(hn => collapsedDevs.has(hn));
      if (shouldCollapse) {
        measDevs.forEach(hn => collapsedDevs.add(hn));
      } else {
        measDevs.forEach(hn => collapsedDevs.delete(hn));
      }
      applyFilters();
      syncCollapseDevicesButton();
      return;
    }
    const tbody = document.getElementById(pfx + '-tbody');
    if (!tbody) return;
    const grps = _visibleExpandableGroups();
    if (!grps.length) {
      syncCollapseDevicesButton();
      return;
    }
    const shouldCollapse = !grps.every(g => g.classList.contains('collapsed'));
    const targetDevs = new Set(grps.map(g => g.dataset.dev || ''));
    grps.forEach(g => {
      g.classList.toggle('collapsed', shouldCollapse);
      saveCollapseElement(g);
    });
    tbody.querySelectorAll('tr:not(.grp):not(.link-env)').forEach(r => {
      if (targetDevs.has(r.dataset.dev || '')) {
        r.classList.toggle('grp-hidden', shouldCollapse);
      }
    });
    syncCollapseDevicesButton();
  }

  function toggleSingleDevice(devName) {
    const hn = String(devName || '').trim();
    if (!hn) return;
    if (collapsedDevs.has(hn)) collapsedDevs.delete(hn);
    else collapsedDevs.add(hn);
    applyFilters();
    syncCollapseDevicesButton();
  }

  function onShowSelectChange(mode) {
    badge = null;
    if (showGoodDevices) foldHealthySummaries(mode === 'problems');
    if (mode === 'problems') {
      activeProbs = new Set(allProbs);
      showUnused = false;
      showMode = 'problems';
    } else if (mode === 'changes') {
      activeProbs.clear();
      showUnused = false;
      showMode = 'changes';
    } else {
      activeProbs.clear();
      showUnused = true;
      showMode = 'all';
    }
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function applyFilters() {
    if (typeof RefreshCoordinator !== 'undefined') {
      if ((typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted())
          || (typeof RefreshCoordinator.isDomainEmptyOrNa === 'function' && RefreshCoordinator.isDomainEmptyOrNa(pfx))) {
        const tb = document.getElementById(pfx + '-tbody');
        if (tb) tb.innerHTML = '';
        syncGoodDevicesButton(0, 0);
        const ri = document.getElementById(pfx + '-row-info');
        if (ri) ri.innerHTML = '<span class="row-vis">0</span> / <span class="row-total">0</span> ports';
        document.querySelectorAll('#panel-' + pfx + ' .dl-btn').forEach(b => { b.disabled = true; });
        return;
      }
      if (!RefreshCoordinator.getBundle(pfx) && typeof RefreshCoordinator.hydrateTabSyncIfEmbedded === 'function') {
        RefreshCoordinator.hydrateTabSyncIfEmbedded(pfx);
      }
    }
    const bObj = _activeBundle();
    if (bObj && typeof _v25ApplyLinkBundleFilters === 'function') {
      if (!_scrollBound) {
        const wrapEl = document.getElementById(pfx + '-wrap');
        if (wrapEl) {
          _scrollBound = true;
          wrapEl.addEventListener('scroll', () => {
            if (wrapEl._syncingLinkScroll) return;
            if (_activeBundle()) _v25ApplyLinkBundleFilters(pfx, _currentViewSpec(), syncGoodDevicesButton);
          });
        }
      }
      _v25ApplyLinkBundleFilters(pfx, _currentViewSpec(), syncGoodDevicesButton);
      syncCollapseDevicesButton();
      return;
    }
    const q     = (document.getElementById(pfx + '-search')?.value || '').toLowerCase();
    const tbody = document.getElementById(pfx + '-tbody');
    if (!tbody) return;
    const rows  = tbody.querySelectorAll('tr:not(.grp):not(.link-env)');
    let vis = 0, total = 0;
    const devSearchBadgeHits = {};
    const devMatchingPorts = {};
    const devActualProbCount = {};
    const hasProbFilter = activeProbs.size > 0 || (showUnused && showMode === 'problems');

    rows.forEach(tr => {
      if (tr.classList?.contains('link-scope-warn')) return;
      const dev = tr.dataset.dev || '', port = tr.dataset.port || '';
      const isUnused = tr.dataset.unused === '1';
      const rowProbs = (tr.dataset.problems || '').split(' ').filter(Boolean);
      if (pfx === 'ibl' && tr.dataset.unhealthy === '1' && !rowProbs.includes('unhealthy')) {
        rowProbs.push('unhealthy');
      }
      if (!isUnused && (tr.dataset.hasProblem === '1' || rowProbs.length > 0)) {
        devActualProbCount[dev] = (devActualProbCount[dev] || 0) + 1;
      }
      if (isUnused && !showUnused) {
        tr.classList.add('hidden');
        return;
      }
      const cls = tr.className;
      const matchQ    = !q || dev.toLowerCase().includes(q) || port.toLowerCase().includes(q);
      const matchShow = showMode !== 'changes' ||
        cls.includes('r-chg') || cls.includes('r-new') || cls.includes('r-rm');
      let matchBadge = true;
      if (badge === 'chg')  matchBadge = cls.includes('r-chg');
      if (badge === 'new')  matchBadge = cls.includes('r-new');
      if (badge === 'rm')   matchBadge = cls.includes('r-rm');
      if (badge === 'same') matchBadge =
        !cls.includes('r-chg') && !cls.includes('r-new') && !cls.includes('r-rm');

      const baseOk = matchQ && matchShow && matchBadge;
      if (baseOk) devSearchBadgeHits[dev] = (devSearchBadgeHits[dev] || 0) + 1;

      const matchProb = !hasProbFilter || (isUnused ? showUnused : rowProbs.some(k => activeProbs.has(k)));
      const ok = baseOk && matchProb;

      total++;
      // Filtering strictly controls .hidden, decoupled from collapse .grp-hidden.
      tr.classList.toggle('hidden', !ok);
      if (ok) {
        vis++;
        devMatchingPorts[dev] = (devMatchingPorts[dev] || 0) + 1;
      }
    });

    // B4 + R9 + #41: Healthy 0-problem device summary rows hidden by default unless showGoodDevices is toggled ON!
    let goodDevCount = 0;
    tbody.querySelectorAll('tr.grp').forEach(g => {
      const dev = g.dataset.dev || '';
      const baseHits = devSearchBadgeHits[dev] || 0;
      const probHits = devMatchingPorts[dev] || 0;
      const actualProbs = devActualProbCount[dev] || 0;
      const noIssueBadge = g.querySelector('.grp-no-issue-badge');
      const isGoodDev = baseHits > 0 && actualProbs === 0;
      if (isGoodDev) goodDevCount += 1;
      if (probHits > 0) {
        g.classList.remove('hidden', 'grp-no-issue');
        noIssueBadge?.classList.add('hidden');
      } else if (activeProbs.size > 0 && isGoodDev && showGoodDevices) {
        g.classList.remove('hidden');
        g.classList.add('grp-no-issue');
        noIssueBadge?.classList.remove('hidden');
      } else {
        g.classList.add('hidden');
        g.classList.remove('grp-no-issue');
        noIssueBadge?.classList.add('hidden');
      }
    });
    const button = document.getElementById(`${pfx}-good-dev-btn`);
    if (button && button.dataset.totalCount == null) {
      syncGoodDevicesButton(goodDevCount, tbody.querySelectorAll('tr.grp').length);
    } else {
      syncGoodDevicesButton();
    }
    syncCollapseDevicesButton();

    tbody.querySelectorAll('tr.link-env').forEach(env => {
      const name = env.dataset.environment || '';
      const hasVisible = Array.from(tbody.querySelectorAll('tr.grp')).some(
        group => group.dataset.environment === name && !group.classList.contains('hidden')
      );
      const filtering = !!q || showMode !== 'all' || hasProbFilter || badge !== null;
      env.classList.toggle('hidden', !hasVisible && filtering);
    });
    const rowInfo = document.getElementById(pfx + '-row-info');
    if (rowInfo) {
      rowInfo.innerHTML =
        `<span class="row-vis">${vis}</span> / <span class="row-total">${total}</span> ports`;
    }
  }

  function doSort(th, col, requestedDirection = null, persist = true) {
    const directionName = requestedDirection === 'ascending' || requestedDirection === 'descending'
      ? requestedDirection
      : scol === col && sdir === 1 ? 'descending' : 'ascending';
    sdir = directionName === 'ascending' ? 1 : -1;
    scol = col;
    document.getElementById(pfx + '-tbl').querySelectorAll('thead th.sc')
      .forEach(t => {
        t.classList.remove('sa','sd');
        t.setAttribute('aria-sort', 'none');
      });
    th.classList.add(sdir === 1 ? 'sa' : 'sd');
    th.setAttribute('aria-sort', directionName);
    if (_activeBundle() && typeof _v25ApplyLinkBundleFilters === 'function') {
      _v25ApplyLinkBundleFilters(pfx, _currentViewSpec(), syncGoodDevicesButton);
      if (persist) saveSortState(pfx, col, th.dataset.sortKind || 'text', directionName);
      return;
    }
    const tbody = document.getElementById(pfx + '-tbody');
    const environments = [];
    let currentEnvironment = null, cur = null;
    Array.from(tbody.children).forEach(tr => {
      if (tr.classList.contains('link-env')) {
        currentEnvironment = {header:tr, groups:[]};
        environments.push(currentEnvironment);
        cur = null;
      } else if (tr.classList.contains('grp')) {
        if (!currentEnvironment) {
          currentEnvironment = {header:null, groups:[]};
          environments.push(currentEnvironment);
        }
        cur = {grp:tr, rows:[], originalIndex:currentEnvironment.groups.length};
        currentEnvironment.groups.push(cur);
      }
      else if (cur) cur.rows.push(tr);
    });
    environments.forEach(environment => {
      if (col === 0) {
        environment.groups.sort((left, right) => {
          const result = compareSortValues(
            {kind:'text', value:left.grp.dataset.sortValue || '', missing:false},
            {kind:'text', value:right.grp.dataset.sortValue || '', missing:false},
            sdir,
          );
          return result || left.originalIndex - right.originalIndex;
        });
      } else {
        environment.groups.forEach(group => {
          group.rows.forEach((row, index) => row.dataset.sortIndex ??= String(index));
          group.rows.sort((left, right) => {
            const result = compareSortValues(
              cellSortValue(left.querySelectorAll('td')[col], th.dataset.sortKind || 'text'),
              cellSortValue(right.querySelectorAll('td')[col], th.dataset.sortKind || 'text'),
              sdir,
            );
            if (result) return result;
            const portResult = naturalCompare(left.dataset.port || '', right.dataset.port || '');
            if (portResult) return portResult;
            return Number(left.dataset.sortIndex) - Number(right.dataset.sortIndex);
          });
        });
      }
    });
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    environments.forEach(environment => {
      if (environment.header) tbody.appendChild(environment.header);
      environment.groups.forEach(g => {
        tbody.appendChild(g.grp);
        g.rows.forEach(r => tbody.appendChild(r));
      });
    });
    if (persist)
      saveSortState(pfx, col, th.dataset.sortKind || 'text', directionName);
  }

  function restoreSort(state) {
    if (!state || !Number.isInteger(state.column)) return;
    const th = Array.from(document.querySelectorAll('#' + pfx + '-tbl thead th.sc'))
      .find(item => item.getAttribute('onclick') === `srt(this,${state.column})`);
    if (!th || th.dataset.sortKind !== state.kind
        || !['ascending', 'descending'].includes(state.direction)) return;
    doSort(th, state.column, state.direction, false);
  }

  function _quoteCsvCells(cells) {
    return cells.map(val => '"' + String(val ?? '')
      .replace(/\r?\n/g, ' ').replace(/"/g, '""').trim() + '"').join(',');
  }

  function _emitCsvDownload(csvBody, suffix) {
    if (!csvBody) return;
    const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const name = `${pfx}-${suffix}-${ts}.csv`;
    const a = Object.assign(document.createElement('a'), {
      href: URL.createObjectURL(new Blob([csvBody], { type: 'text/csv;charset=utf-8;' })),
      download: name,
    });
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  }

  function _resolveBundleForExport() {
    if (typeof RefreshCoordinator === 'undefined') return null;
    if (typeof RefreshCoordinator.isAuthHalted === 'function' && RefreshCoordinator.isAuthHalted()) return null;
    if (typeof RefreshCoordinator.isDomainEmptyOrNa === 'function' && RefreshCoordinator.isDomainEmptyOrNa(pfx)) return null;
    let bObj = RefreshCoordinator.getBundle(pfx);
    if (!bObj && typeof RefreshCoordinator.hydrateTabSyncIfEmbedded === 'function') {
      RefreshCoordinator.hydrateTabSyncIfEmbedded(pfx);
      bObj = RefreshCoordinator.getBundle(pfx);
    }
    return bObj || null;
  }

  function downloadAttentionCsv() {
    const bObj = _resolveBundleForExport();
    if (!bObj || typeof _v25BuildLinkAttentionCsv !== 'function') return;
    _emitCsvDownload(_v25BuildLinkAttentionCsv(bObj), 'attention');
  }

  function downloadFilteredCsv() {
    const bObj = _resolveBundleForExport();
    if (!bObj || typeof _v25BuildLinkExportCsv !== 'function') return;
    _emitCsvDownload(_v25BuildLinkExportCsv(bObj, 'current', _currentViewSpec()), 'filtered');
  }

  function downloadCsv(problemsOnly) {
    if (problemsOnly === 'current' || problemsOnly === 'filtered') {
      downloadFilteredCsv();
      return;
    }
    if (typeof RefreshCoordinator !== 'undefined') {
      const bObj = _resolveBundleForExport();
      if (!bObj || typeof _v25BuildLinkExportCsv !== 'function') return;
      const mode = problemsOnly ? 'problems' : 'all';
      _emitCsvDownload(
        _v25BuildLinkExportCsv(bObj, mode, _currentViewSpec()),
        problemsOnly ? 'problems' : 'export'
      );
      return;
    }
    const meta = MONITOR_LINK_META?.[pfx];
    const hdrs = Array.isArray(meta?.export_headers) ? meta.export_headers : [];
    const rows = Array.isArray(meta?.export_rows)
      ? [...meta.export_rows].sort((a, b) => Number(a.orig_idx) - Number(b.orig_idx))
      : [];
    const lines = [];
    if (hdrs.length) {
      lines.push(_quoteCsvCells(hdrs));
      rows.forEach(item => {
        if (problemsOnly && !item.has_problem) return;
        lines.push(_quoteCsvCells(item.cells || []));
      });
    }
    const ts   = new Date().toISOString().replace(/[:.]/g,'-').slice(0,19);
    const name = (problemsOnly ? pfx + '-problems-' : pfx + '-export-') + ts + '.csv';
    const a = Object.assign(document.createElement('a'), {
      href: URL.createObjectURL(
        new Blob([lines.join('\r\n')], {type:'text/csv;charset=utf-8;'})),
      download: name,
    });
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
  }

  function initCollapse() {
    document.querySelectorAll('#' + pfx + '-tbody tr.grp').forEach(g => {
      if (g.dataset.collapseBound === '1') return;
      g.dataset.collapseBound = '1';
      g.addEventListener('click', () => {
        const dev = g.dataset.dev;
        const col = g.classList.toggle('collapsed');
        // Collapse strictly toggles grp-hidden, decoupled from filter hidden.
        document.querySelectorAll(
          '#' + pfx + '-tbody tr[data-dev="' + CSS.escape(dev) + '"]:not(.grp)'
        ).forEach(r => {
          r.classList.toggle('grp-hidden', col);
        });
        syncCollapseDevicesButton();
      });
    });
  }

  function _currentViewSpec() {
    const qVal = (document.getElementById(pfx + '-search')?.value || '').trim();
    return {
      domain: pfx,
      allProbs,
      activeProbs: new Set(activeProbs),
      showUnused,
      showGoodDevices,
      showMode,
      badge,
      query: qVal,
      scol,
      sdir,
      collapsedDevs,
    };
  }

  function resetToAttention() {
    activeProbs = new Set(allProbs);
    showUnused = false;
    showGoodDevices = false;
    showMode = 'problems';
    badge = null;
    collapsedDevs.clear();
    const wrapEl = document.getElementById(pfx + '-wrap');
    if (wrapEl) wrapEl.scrollTop = 0;
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function expandAllGroups() {
    collapsedDevs.clear();
    const tbody = document.getElementById(pfx + '-tbody');
    if (tbody) {
      Array.from(tbody.querySelectorAll('tr.grp')).forEach(g => g.classList.remove('collapsed'));
      Array.from(tbody.querySelectorAll('tr:not(.grp):not(.link-env)')).forEach(r => r.classList.remove('grp-hidden'));
    }
    applyFilters();
  }

  function collapseAllGroups() {
    const bObj = _activeBundle();
    if (bObj && bObj.devices && Array.isArray(bObj.devices.hostname_s)) {
      bObj.devices.hostname_s.forEach(idx => {
        const hn = bObj.strings[idx] || '';
        if (hn) collapsedDevs.add(hn);
      });
    }
    applyFilters();
  }

  function revealMatchedGood() {
    showGoodDevices = true;
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function getDisplayPlan() {
    const bObj = _activeBundle();
    if (bObj && typeof deriveDisplayPlan === 'function') {
      return deriveDisplayPlan(bObj, _currentViewSpec());
    }
    return { matchedPorts: [], hiddenGoodHitCount: 0, hiddenAttentionCount: 0, totalPorts: 0 };
  }

  function buildExportCsvText(mode = 'all') {
    const bObj = _activeBundle();
    if (bObj && typeof _v25BuildLinkExportCsv === 'function') {
      return _v25BuildLinkExportCsv(bObj, mode, _currentViewSpec());
    }
    return '';
  }

  function buildAttentionCsvText() {
    const bObj = _activeBundle();
    if (bObj && typeof _v25BuildLinkAttentionCsv === 'function') {
      return _v25BuildLinkAttentionCsv(bObj);
    }
    return '';
  }

  function _clearInternalState() {
    collapsedDevs.clear();
  }

  return {
    filterBadge, toggleProblem, toggleUnused, toggleGoodDevices, toggleCollapseDevices,
    toggleSingleDevice, syncCollapseDevicesButton, onShowSelectChange, applyFilters, srt: doSort,
    downloadCsv, downloadAttentionCsv, downloadFilteredCsv, downloadCurrentCsv: downloadFilteredCsv,
    initCollapse, restoreSort, restoreSessionState,
    resetToAttention, expandAllGroups, collapseAllGroups, revealMatchedGood,
    getDisplayPlan, buildExportCsvText, buildAttentionCsvText, _clearInternalState,
  };
}

// -- v3.1.25 Pure-ASCII MDB1 Engine, VirtualTableController & RefreshCoordinator --
const MAX_TOTAL_PAGE_TDS = 8000;

// The three Auto rows can arrive after a virtual table mounted on any tab.
function pageTdCountWithPendingSchedule() {
  const schedule = document.getElementById('auto-schedule-state');
  const reserved = schedule ? Math.max(0, 3 * 3 - schedule.querySelectorAll('td').length) : 0;
  return document.querySelectorAll('td').length + reserved;
}

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const _CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function crc32Uint8(u8) {
  let crc = 0xffffffff;
  for (let i = 0; i < u8.length; i++) {
    crc = _CRC32_TABLE[(crc ^ u8[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const _SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexSync(u8) {
  const len = u8.length;
  const bitHi = Math.floor((len * 8) / 0x100000000) >>> 0;
  const bitLo = (len * 8) >>> 0;
  const padLen = ((len + 9 + 63) & ~63);
  const msg = new Uint8Array(padLen);
  msg.set(u8);
  msg[len] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(padLen - 8, bitHi, false);
  dv.setUint32(padLen - 4, bitLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + _SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
}

const _DEFLATE_LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const _DEFLATE_LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const _DEFLATE_DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
  257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const _DEFLATE_DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
  7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const _DEFLATE_CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

function _buildHuffmanTree(lengths) {
  const maxBits = 15;
  const count = new Int32Array(maxBits + 1);
  let maxLen = 0;
  for (let i = 0; i < lengths.length; i++) {
    const l = lengths[i];
    if (l > 0) {
      if (l > maxBits) throw new Error('Invalid Huffman bit length');
      count[l]++;
      if (l > maxLen) maxLen = l;
    }
  }
  if (maxLen === 0) return { count, firstCode: new Int32Array(maxBits + 1), firstSym: new Int32Array(maxBits + 1), symbols: new Int32Array(0), maxLen: 0 };
  const firstCode = new Int32Array(maxBits + 1);
  const firstSym = new Int32Array(maxBits + 1);
  const offsets = new Int32Array(maxBits + 1);
  let code = 0, symIdx = 0;
  for (let bits = 1; bits <= maxLen; bits++) {
    code = (code + count[bits - 1]) << 1;
    if (code + count[bits] > (1 << bits)) throw new Error('Oversubscribed Huffman tree');
    firstCode[bits] = code;
    firstSym[bits] = symIdx;
    offsets[bits] = symIdx;
    symIdx += count[bits];
  }
  const symbols = new Int32Array(symIdx);
  for (let sym = 0; sym < lengths.length; sym++) {
    const l = lengths[sym];
    if (l > 0) symbols[offsets[l]++] = sym;
  }
  return { count, firstCode, firstSym, symbols, maxLen };
}

const _FIXED_LIT_TREE = (() => {
  const lens = new Int32Array(288);
  for (let i = 0; i <= 143; i++) lens[i] = 8;
  for (let i = 144; i <= 255; i++) lens[i] = 9;
  for (let i = 256; i <= 279; i++) lens[i] = 7;
  for (let i = 280; i <= 287; i++) lens[i] = 8;
  return _buildHuffmanTree(lens);
})();

const _FIXED_DIST_TREE = (() => {
  const lens = new Int32Array(32);
  lens.fill(5);
  return _buildHuffmanTree(lens);
})();

function inflateRaw(compressedUint8, expectedLen) {
  if (!(compressedUint8 instanceof Uint8Array)) throw new Error('inflateRaw expects Uint8Array');
  if (!Number.isInteger(expectedLen) || expectedLen <= 0 || expectedLen > 134217728) {
    throw new Error('Invalid expected raw length');
  }
  const out = new Uint8Array(expectedLen);
  let outPos = 0;
  let bytePos = 0;
  let bitPos = 0;

  function readBit() {
    if (bytePos >= compressedUint8.length) throw new Error('Unexpected EOF in deflate stream');
    const b = (compressedUint8[bytePos] >>> bitPos) & 1;
    bitPos++;
    if (bitPos === 8) { bitPos = 0; bytePos++; }
    return b;
  }

  function readBits(n) {
    let val = 0;
    for (let i = 0; i < n; i++) val |= (readBit() << i);
    return val >>> 0;
  }

  function decodeSym(tree) {
    if (tree.maxLen === 0) throw new Error('Empty Huffman tree');
    let code = 0;
    for (let bits = 1; bits <= tree.maxLen; bits++) {
      code = (code << 1) | readBit();
      const first = tree.firstCode[bits];
      const cnt = tree.count[bits];
      if (cnt > 0 && code >= first && code - first < cnt) {
        return tree.symbols[tree.firstSym[bits] + (code - first)];
      }
    }
    throw new Error('Invalid Huffman code');
  }

  let bfinal = 0;
  while (!bfinal) {
    bfinal = readBit();
    const btype = readBits(2);
    if (btype === 3) throw new Error('Invalid deflate block type 3');
    if (btype === 0) {
      if (bitPos !== 0) { bitPos = 0; bytePos++; }
      if (bytePos + 4 > compressedUint8.length) throw new Error('Truncated stored block header');
      const len = compressedUint8[bytePos] | (compressedUint8[bytePos + 1] << 8);
      const nlen = compressedUint8[bytePos + 2] | (compressedUint8[bytePos + 3] << 8);
      bytePos += 4;
      if ((len ^ nlen) !== 0xffff) throw new Error('Stored block LEN/NLEN mismatch');
      if (bytePos + len > compressedUint8.length) throw new Error('Truncated stored block data');
      if (outPos + len > expectedLen) throw new Error('Inflated output exceeds expectedLen');
      out.set(compressedUint8.subarray(bytePos, bytePos + len), outPos);
      bytePos += len;
      outPos += len;
    } else {
      let litTree = _FIXED_LIT_TREE;
      let distTree = _FIXED_DIST_TREE;
      if (btype === 2) {
        const hlit = readBits(5) + 257;
        const hdist = readBits(5) + 1;
        const hclen = readBits(4) + 4;
        const clLens = new Int32Array(19);
        for (let i = 0; i < hclen; i++) clLens[_DEFLATE_CL_ORDER[i]] = readBits(3);
        const clTree = _buildHuffmanTree(clLens);
        const allLens = new Int32Array(hlit + hdist);
        let idx = 0;
        while (idx < hlit + hdist) {
          const s = decodeSym(clTree);
          if (s < 16) {
            allLens[idx++] = s;
          } else if (s === 16) {
            if (idx === 0) throw new Error('Repeat code 16 at start');
            const rep = 3 + readBits(2);
            const prev = allLens[idx - 1];
            if (idx + rep > allLens.length) throw new Error('Code length overflow');
            for (let k = 0; k < rep; k++) allLens[idx++] = prev;
          } else if (s === 17) {
            const rep = 3 + readBits(3);
            if (idx + rep > allLens.length) throw new Error('Code length overflow');
            idx += rep;
          } else {
            const rep = 11 + readBits(7);
            if (idx + rep > allLens.length) throw new Error('Code length overflow');
            idx += rep;
          }
        }
        litTree = _buildHuffmanTree(allLens.subarray(0, hlit));
        distTree = _buildHuffmanTree(allLens.subarray(hlit));
      }
      while (true) {
        const sym = decodeSym(litTree);
        if (sym < 256) {
          if (outPos >= expectedLen) throw new Error('Inflated output exceeds expectedLen');
          out[outPos++] = sym;
        } else if (sym === 256) {
          break;
        } else {
          const lIdx = sym - 257;
          if (lIdx < 0 || lIdx >= _DEFLATE_LEN_BASE.length) throw new Error('Invalid length symbol');
          const matchLen = _DEFLATE_LEN_BASE[lIdx] + readBits(_DEFLATE_LEN_EXTRA[lIdx]);
          const dSym = decodeSym(distTree);
          if (dSym < 0 || dSym >= _DEFLATE_DIST_BASE.length) throw new Error('Invalid distance symbol');
          const dist = _DEFLATE_DIST_BASE[dSym] + readBits(_DEFLATE_DIST_EXTRA[dSym]);
          if (dist > outPos) throw new Error('Distance before start of buffer');
          if (outPos + matchLen > expectedLen) throw new Error('Inflated match exceeds expectedLen');
          for (let k = 0; k < matchLen; k++) {
            out[outPos] = out[outPos - dist];
            outPos++;
          }
        }
      }
    }
  }
  if (outPos !== expectedLen) throw new Error('Inflated length mismatch');
  if (bitPos !== 0) {
    if ((compressedUint8[bytePos] >>> bitPos) !== 0) throw new Error('Non-zero trailing bits');
    bytePos++;
  }
  if (bytePos !== compressedUint8.length) throw new Error('Trailing bytes after deflate stream');
  return out;
}

function _parseMdb1Header(u8) {
  if (!(u8 instanceof Uint8Array) || u8.byteLength <= 16) throw new Error('MDB1 buffer too short');
  if (u8[0] !== 0x4d || u8[1] !== 0x44 || u8[2] !== 0x42 || u8[3] !== 0x31) {
    throw new Error('Invalid MDB1 magic');
  }
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const ver = dv.getUint8(4);
  const flags = dv.getUint8(5);
  const res = dv.getUint16(6, false);
  const rawLen = dv.getUint32(8, false);
  const rawCrc = dv.getUint32(12, false);
  if (ver !== 1 || flags !== 0 || res !== 0) throw new Error('Unsupported MDB1 header fields');
  if (rawLen <= 0 || rawLen > 134217728) throw new Error('MDB1 raw length out of bounds');
  return { rawLen, rawCrc };
}

function _finalizeMdb1Raw(rawBytes, rawLen, rawCrc, expectedSha) {
  if (rawBytes.byteLength !== rawLen) throw new Error('MDB1 raw length mismatch');
  if (crc32Uint8(rawBytes) !== rawCrc) throw new Error('MDB1 CRC32 mismatch');
  if (expectedSha) {
    const gotSha = sha256HexSync(rawBytes);
    if (gotSha !== String(expectedSha).toLowerCase()) throw new Error('MDB1 SHA-256 mismatch');
  }
  const txt = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes);
  const obj = JSON.parse(txt);
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('MDB1 JSON root must be object');
  return obj;
}

function decodeMdb1BytesSync(u8, expectedSha = null) {
  const { rawLen, rawCrc } = _parseMdb1Header(u8);
  const rawBytes = inflateRaw(u8.subarray(16), rawLen);
  return _finalizeMdb1Raw(rawBytes, rawLen, rawCrc, expectedSha);
}

async function decodeMdb1Bytes(u8, expectedSha = null, opts = {}) {
  const { rawLen, rawCrc } = _parseMdb1Header(u8);
  const payload = u8.subarray(16);
  if (!opts?.forcePureJs && typeof DecompressionStream === 'function') {
    const pureVerified = inflateRaw(payload, rawLen);
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();
    const writePromise = (async () => {
      await writer.write(payload);
      await writer.close();
    })();
    writePromise.catch(() => {});
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > rawLen) {
          await reader.cancel().catch(() => {});
          throw new Error('DecompressionStream output exceeded declared length');
        }
        chunks.push(value);
      }
      await writePromise;
    } catch (err) {
      await reader.cancel().catch(() => {});
      throw err;
    }
    const streamOut = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) { streamOut.set(c, pos); pos += c.byteLength; }
    if (streamOut.byteLength !== pureVerified.byteLength) throw new Error('Dual decoder length mismatch');
    return _finalizeMdb1Raw(streamOut, rawLen, rawCrc, expectedSha);
  }
  const rawBytes = inflateRaw(payload, rawLen);
  return _finalizeMdb1Raw(rawBytes, rawLen, rawCrc, expectedSha);
}

function _base64ToUint8(b64) {
  const clean = String(b64 || '').replace(/\s+/g, '');
  if (typeof Buffer !== 'undefined') {
    const b = Buffer.from(clean, 'base64');
    return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const _REASON_CODE_BITS = [
  [1 << 0, 'DOWN'],
  [1 << 1, 'BER_HIGH'],
  [1 << 2, 'FLAP'],
  [1 << 3, 'SIGNAL_BAD'],
  [1 << 4, 'TEMP_HIGH'],
  [1 << 5, 'UFM_UNHEALTHY'],
  [1 << 6, 'NATIVE_OPTICAL_ALARM'],
  [1 << 8, 'BER_WARN'],
  [1 << 9, 'ERR_DELTA'],
  [1 << 10, 'ERR_NONZERO'],
  [1 << 11, 'UNPLANNED_UP'],
  [1 << 12, 'NATIVE_OPTICAL_WARNING'],
  [1 << 13, 'INVALID_BER'],
  [1 << 14, 'COUNTER_UNCOMPARABLE'],
  [1 << 15, 'UNPLANNED_UNKNOWN'],
  [1 << 16, 'BER_MISSING_ONLINE'],
];

function _formatReasonCodesV25(rb) {
  const out = [];
  for (const [bit, code] of _REASON_CODE_BITS) {
    if ((rb & bit) !== 0) out.push(code);
  }
  return out.join(';');
}

function sanitizeCsvCell(val) {
  const s = String(val ?? '');
  const trimmed = s.replace(/^[\s]+/, '');
  let safe = s;
  const isNegativeNumericOrTemp = /^-\d+(?:\.\d+)?(?:\s*[Cc])?$/.test(trimmed);
  if (s !== '-' && !isNegativeNumericOrTemp && trimmed.length > 0 && ('=+-@\t\r'.includes(trimmed[0]) || s[0] === '\t' || s[0] === '\r')) {
    safe = "'" + s;
  }
  return '"' + safe.replace(/\r?\n/g, ' ').replace(/"/g, '""') + '"';
}

// Bit positions follow health_classifier.encode_tone_bits. Only mark the affected values.
function linkCellTone(header, tone, delta, value) {
  if (!tone) return '';
  if (delta) return (tone & (1 << 9)) && parseFloat(value) > 0 ? 'cell-warn' : '';
  const pair = (warn, bad) => tone & bad ? 'sig-bad' : tone & warn ? 'cell-warn' : '';
  switch (header) {
    case 'Transceiver Temp': return pair(0, 1);
    case 'Oper-Status': case 'State': return pair(2, 4);
    case 'UFM_Unhealthy': case 'UFM_Condition': return pair(0, 8);
    case 'Signal': return pair(16, 32);
    case 'Effective-BER': return pair(64, 128);
    case 'Effective-Error': return pair(256, 0);
    case 'Carrier-Transitions': case 'Carrier-Down-Count': case 'Link-Downed': return pair(0, 1024);
    default: return '';
  }
}

function _buildPortCellsFromBundle(bObj, pIdx) {
  const s = idx => bObj.strings[idx] || '';
  const devs = bObj.devices;
  const ports = bObj.ports;
  const dIdx = ports.dev_idx[pIdx];
  const hn = s(devs.hostname_s[dIdx]);
  const frontHdrs = bObj.headers?.front_headers || [];
  const congHdrs = bObj.headers?.cong_headers || [];
  const exportHdrs = bObj.headers?.export_headers || frontHdrs;
  const congMap = new Map();
  const congVals = ports.cong_cols_s[pIdx] || [];
  congHdrs.forEach((ch, ci) => congMap.set(ch, s(congVals[ci] || 0)));
  const deltaVals = (ports.delta_cols_s[pIdx] || []).map(x => s(x));

  function valForHeader(h) {
    if (h === 'Hostname') return hn;
    if (h === 'Transceiver Temp') return s(ports.temp_s[pIdx]) || '-';
    if (h === 'PN') return (ports.pn_s ? s(ports.pn_s[pIdx]) : '') || '-';
    if (h === 'FW') return (ports.fw_s ? s(ports.fw_s[pIdx]) : '') || '-';
    if (h === 'Interface') return s(ports.port_s[pIdx]);
    if (h === 'Oper-Status' || h === 'State') return s(ports.oper_s[pIdx]);
    if (h === 'Signal') return s(ports.signal_s[pIdx]);
    if (h === 'Effective-BER') return s(ports.ber_s[pIdx]);
    if (h === 'Effective-Error') return s(ports.err_s[pIdx]);
    if (h === 'Carrier-Transitions' || h === 'Carrier-Down-Count' || h === 'Link-Downed') return s(ports.flap_s[pIdx]);
    if (h === 'UFM_Unhealthy') return ports.ufm_unhealthy[pIdx] ? 'Yes' : 'No';
    if (h === 'UFM_Condition') return s(ports.ufm_cond_s[pIdx]);
    if (congMap.has(h)) return congMap.get(h);
    return '-';
  }

  const frontCells = frontHdrs.map(h => {
    const value = valForHeader(h);
    return h === 'Time' ? value.replace(/^(\d\d:\d\d:\d\d)\.\d+$/, '$1') : value;
  });
  const displayCells = frontCells.concat(deltaVals);
  let dCursor = 0;
  const exportCells = exportHdrs.map(h => {
    if (h === 'Hostname' || h === 'Transceiver Temp' || h === 'PN' || h === 'FW'
        || h === 'Interface' || h === 'Oper-Status'
        || h === 'State' || h === 'Signal' || h === 'Effective-BER' || h === 'Effective-Error'
        || h === 'Carrier-Transitions' || h === 'Carrier-Down-Count' || h === 'Link-Downed'
        || h === 'UFM_Unhealthy' || h === 'UFM_Condition' || congMap.has(h)) {
      return valForHeader(h);
    }
    return deltaVals[dCursor++] ?? '-';
  });
  return { hn, frontCells, displayCells, exportCells };
}

// BER_HIGH and BER_WARN both require a valid reading above 15E-255.
const LINK_BER_MASK = (1 << 1) | (1 << 8);
function _portReasonChipTags(rb, ufmUnh) {
  const tags = [];
  if (rb & 1) tags.push('down');
  if (rb & LINK_BER_MASK) tags.push('ber');
  if (rb & (1 << 2)) tags.push('flap');
  if (rb & ((1 << 3) | (1 << 6) | (1 << 12))) tags.push('signal');
  if (rb & (1 << 4)) tags.push('temp');
  if ((rb & (1 << 5)) || ufmUnh) tags.push('unhealthy');
  return tags;
}

function deriveDisplayPlan(bObj, spec) {
  if (!bObj || !bObj.devices || !bObj.ports) {
    return { matchedPorts: [], visibleGroups: [], unverifiedDevices: [], orderedEntities: [], hiddenGoodHitCount: 0, hiddenAttentionCount: 0, totalPorts: 0 };
  }
  const s = idx => bObj.strings[idx] || '';
  const devs = bObj.devices;
  const ports = bObj.ports;
  const q = String(spec.query || '').trim().toLowerCase();
  const activeProbs = spec.activeProbs || new Set();
  const allProbs = spec.allProbs || [];
  const isDefaultProbs = activeProbs.size === allProbs.length;
  const onlyBer = activeProbs.size === 1 && activeProbs.has('ber');
  const showUnused = Boolean(spec.showUnused);
  const showGoodDevices = Boolean(spec.showGoodDevices);
  const showMode = spec.showMode || 'problems';
  const badge = spec.badge || null;
  const scol = Number.isInteger(spec.scol) ? spec.scol : -1;
  const sdir = spec.sdir === -1 ? -1 : 1;

  const frontHdrs = bObj.headers?.front_headers || [];
  const diffHdrs = bObj.headers?.diff_headers || [];
  const sortHdrName = scol >= 0 ? (scol < frontHdrs.length ? frontHdrs[scol] : (diffHdrs[scol - frontHdrs.length] || '')) : '';
  const isNumericSortCol = scol > 0 && (
    sortHdrName === 'Transceiver Temp'
    || sortHdrName === 'Effective-BER'
    || sortHdrName === 'Effective-Error'
    || sortHdrName === 'Carrier-Transitions'
    || sortHdrName === 'Carrier-Down-Count'
    || sortHdrName === 'Link-Downed'
    || sortHdrName === 'ECN-Marked'
    || sortHdrName === 'PFC-Receive'
    || sortHdrName === 'PFC-Send'
    || sortHdrName === 'QP1-Drops'
    || sortHdrName === 'QP1-Drops-Receive'
    || sortHdrName === 'QP1-Drops-Transmit'
    || /^\d+[hd]\s+/.test(sortHdrName)
  );

  const devOrder = [];
  for (let d = 0; d < devs.count; d++) {
    devOrder.push({
      dIdx: d,
      hostname: s(devs.hostname_s[d]),
      env: (s(devs.env_s[d]) || 'production').toLowerCase(),
      verdict: devs.verdict[d],
      portOffset: devs.port_offset[d],
      portCount: devs.port_count[d],
      probCnt: devs.prob_cnt[d],
      warnCnt: devs.warn_cnt[d],
      isAllGood: devs.verdict[d] === 0 && devs.prob_cnt[d] === 0 && devs.warn_cnt[d] === 0 && devs.port_count[d] > 0,
      isUnverified: devs.verdict[d] === 3 && devs.port_count[d] === 0,
    });
  }
  devOrder.sort((a, b) => {
    const envRankA = a.env === 'air' ? 0 : 1;
    const envRankB = b.env === 'air' ? 0 : 1;
    if (envRankA !== envRankB) return envRankA - envRankB;
    const cmp = naturalCompare(a.hostname, b.hostname);
    return (scol === 0 ? sdir * cmp : cmp) || (a.dIdx - b.dIdx);
  });

  const matchedPorts = [];
  const visibleGroups = [];
  const unverifiedDevices = [];
  const orderedEntities = [];
  let hiddenGoodDevs = 0;
  let hiddenAttentionCount = 0;
  let highBerCount = 0;

  for (const dev of devOrder) {
    if (dev.isUnverified) {
      if (!q || dev.hostname.toLowerCase().includes(q)) {
        unverifiedDevices.push(dev);
        orderedEntities.push({ kind: 'unverified', dev });
      }
      continue;
    }
    const devPortsMatched = [];
    let devGoodSearchHit = false;

    for (let k = 0; k < dev.portCount; k++) {
      const pIdx = dev.portOffset + k;
      const portName = s(ports.port_s[pIdx]);
      const sev = ports.severity[pIdx];
      const rb = ports.reason_bits[pIdx];
      if (rb & LINK_BER_MASK) highBerCount++;
      const isUnused = ports.is_unused[pIdx] === 1;
      const isNew = ports.is_new[pIdx] === 1;
      const ufmUnh = ports.ufm_unhealthy[pIdx] === 1;
      const isAttention = (sev === 1 || sev === 2);

      const matchQ = !q || dev.hostname.toLowerCase().includes(q) || portName.toLowerCase().includes(q);
      if (!matchQ) continue;

      if (badge || showMode === 'changes') {
        const changed = !!ports.is_changed?.[pIdx];
        const state = isNew ? 'new' : changed ? 'chg' : 'same';
        if (badge ? state === badge : state !== 'same') devPortsMatched.push(pIdx);
        continue;
      }

      if (showMode === 'all' && activeProbs.size === 0) {
        if (isUnused && !showUnused) continue;
        if (dev.isAllGood && !showGoodDevices && !isAttention) {
          devGoodSearchHit = true;
          continue;
        }
        devPortsMatched.push(pIdx);
        continue;
      }

      if (isAttention) {
        let passProb = false;
        if (isDefaultProbs) {
          passProb = true;
        } else {
          const chipTags = _portReasonChipTags(rb, ufmUnh);
          const nonChipWarn = (rb & ((1 << 9) | (1 << 10) | (1 << 11) | (1 << 14) | (1 << 15))) !== 0;
          if (isUnused) {
            passProb = showUnused || chipTags.some(t => activeProbs.has(t));
          } else if (chipTags.length > 0) {
            passProb = chipTags.some(t => activeProbs.has(t));
          } else if (nonChipWarn && !onlyBer) {
            passProb = activeProbs.size > 0;
          }
        }
        if (passProb) {
          devPortsMatched.push(pIdx);
        } else {
          hiddenAttentionCount++;
        }
      } else {
        if (isUnused) {
          if (showUnused) {
            if (dev.isAllGood && !showGoodDevices) devGoodSearchHit = true;
            else devPortsMatched.push(pIdx);
          }
        } else if (dev.isAllGood) {
          if (showGoodDevices) devPortsMatched.push(pIdx);
          else devGoodSearchHit = true;
        }
      }
    }

    if (devGoodSearchHit && devPortsMatched.length === 0) hiddenGoodDevs++;

    if (devPortsMatched.length > 0 || (!badge && showMode !== 'changes' && dev.isAllGood && showGoodDevices && (!q || dev.hostname.toLowerCase().includes(q)))) {
      const sortMeta = scol > 0 ? new Map() : null;
      if (sortMeta) {
        for (const pIdx of devPortsMatched) {
          const rawVal = String(_buildPortCellsFromBundle(bObj, pIdx).displayCells[scol] ?? '').trim();
          const low = rawVal.toLowerCase();
          const missing = rawVal === '' || rawVal === '-' || low === 'n/a' || low === 'na';
          let numVal = NaN;
          if (!missing && isNumericSortCol) {
            const stripped = sortHdrName === 'Transceiver Temp'
              ? rawVal.replace(/[\sCc]+$/g, '')
              : rawVal;
            numVal = Number(stripped);
          }
          sortMeta.set(pIdx, { rawVal, missing, numVal });
        }
      }
      devPortsMatched.sort((ia, ib) => {
        if (sortMeta) {
          const ma = sortMeta.get(ia);
          const mb = sortMeta.get(ib);
          if (ma.missing !== mb.missing) return ma.missing ? 1 : -1;
          if (!ma.missing) {
            if (isNumericSortCol && Number.isFinite(ma.numVal) && Number.isFinite(mb.numVal)) {
              const diff = (ma.numVal - mb.numVal) * sdir;
              if (diff) return diff;
            } else {
              const cmp = ma.rawVal.localeCompare(mb.rawVal, undefined, { numeric: true }) * sdir;
              if (cmp) return cmp;
            }
          }
        }
        const pa = s(ports.port_s[ia]), pb = s(ports.port_s[ib]);
        const nc = naturalCompare(pa, pb);
        if (nc) return nc;
        return ports.orig_idx[ia] - ports.orig_idx[ib];
      });
      const grpEntry = { dev, portIndices: devPortsMatched };
      visibleGroups.push(grpEntry);
      orderedEntities.push({ kind: 'grp', grp: grpEntry });
      for (const pIdx of devPortsMatched) {
        const portName = s(ports.port_s[pIdx]);
        matchedPorts.push({
          pIdx,
          dIdx: dev.dIdx,
          hostname: dev.hostname,
          environment: dev.env,
          port: portName,
          entityKey: `${dev.env}|${dev.hostname}|${portName}`,
        });
      }
    }
  }

  return {
    matchedPorts,
    visibleGroups,
    unverifiedDevices,
    orderedEntities,
    hiddenGoodHitCount: hiddenGoodDevs,
    hiddenAttentionCount,
    highBerCount,
    totalPorts: ports.count,
  };
}

function _ensurePanelBanner(panelEl, bannerId, extraClass = '') {
  let el = document.getElementById(bannerId);
  if (!el && panelEl) {
    el = document.createElement('div');
    el.setAttribute('id', bannerId);
    el.className = `v25-filter-banner ${extraClass} hidden`.replace(/\s+/g, ' ').trim();
    panelEl.appendChild(el);
  } else if (el && extraClass) {
    extraClass.split(/\s+/).filter(Boolean).forEach(cls => el.classList.add(cls));
  }
  return el;
}

function _v25ApplyLinkBundleFilters(pfx, spec, syncGoodBtnFn) {
  const bObj = RefreshCoordinator.getBundle(pfx);
  if (!bObj) return;
  const tbody = document.getElementById(pfx + '-tbody');
  const tbl = document.getElementById(pfx + '-tbl');
  const panel = document.getElementById('panel-' + pfx);
  if (!tbody || !tbl) return;

  if (panel && panel._linkSnapshot !== bObj && bObj.snapshot_stats) {
    panel._linkSnapshot = bObj;
    const top = document.getElementById(pfx + '-topbar');
    const stamp = top?.querySelector('.link-meta strong');
    if (stamp) {
      stamp.textContent = bObj.snapshot_at;
      convertDisplayedTimes(stamp);
    }
    const count = top?.querySelector('.snap-count');
    if (count) count.textContent = String(bObj.snapshot_count);
    const note = document.getElementById(pfx + '-snap-note');
    if (note) {
      const span = bObj.flap_span_text ? ' | Flapping span ' + bObj.flap_span_text : '';
      note.textContent = 'Snapshot: ' + bObj.snapshot_at + ' (' + bObj.snapshot_count + ' total' + span + ')';
      convertDisplayedTimes(note);
    }
    for (const [cls, field, label] of [['chg','changed','Changed'], ['new','new','New'], ['rm','removed','Removed'], ['same','same','Unchanged']]) {
      const badge = top?.querySelector('.bdg-' + cls);
      if (badge) badge.textContent = String(bObj.snapshot_stats[field] || 0) + ' ' + label;
    }
    for (const [key, n] of Object.entries(bObj.problem_counts || {})) {
      const btn = document.getElementById(pfx + '-prob-' + key);
      if (btn) btn.textContent = btn.textContent.replace(/\(\d+\)$/, '(' + n + ')');
    }
    const notice = document.getElementById(pfx + '-notice');
    if (notice && pfx === 'spx_link') {
      notice.textContent = !bObj.devices.count ? 'SPX not configured' : bObj.snapshot_count ? '' : 'Awaiting SPX link collection';
    }
  }
  const frontHdrs = bObj.headers?.front_headers || [];
  const diffHdrs = bObj.headers?.diff_headers || [];
  const colCount = Math.max(1, frontHdrs.length + diffHdrs.length);
  if (tbl.tHead && frontHdrs.length > 0) {
    const firstTr = tbl.tHead.rows?.[0] || tbl.tHead.querySelector('tr');
    const curFrontNames = firstTr
      ? Array.from(firstTr.querySelectorAll('th.sc')).map(th => (th.textContent || '').trim())
      : [];
    if (diffHdrs.length === 0) {
      const curThs = tbl.tHead.querySelectorAll('th').length;
      if (curThs !== colCount || curFrontNames.join('|') !== frontHdrs.join('|')) {
        tbl.tHead.innerHTML = '<tr>' + frontHdrs.map((h, idx) => {
          const isSorted = spec.scol === idx;
          const sortCls = isSorted ? (spec.sdir === 1 ? ' sa' : ' sd') : '';
          const ariaSort = isSorted ? (spec.sdir === 1 ? 'ascending' : 'descending') : 'none';
          return `<th class="sc th-lm-basic${sortCls}" data-sort-kind="text" aria-sort="${ariaSort}" onclick="srt(this,${idx})">${escapeHtml(h)}</th>`;
        }).join('') + '</tr>';
      }
    } else if (curFrontNames.join('|') !== frontHdrs.join('|')) {
      const existingDiffGroupHtml = firstTr
        ? Array.from(firstTr.querySelectorAll('th.diff-th')).map(th => th.outerHTML || `<th class="diff-th th-lm-hist">${escapeHtml(th.textContent || '')}</th>`).join('')
        : '';
      const secondTr = tbl.tHead.rows?.[1];
      const subRowHtml = secondTr
        ? (secondTr.outerHTML || `<tr>${diffHdrs.map(dh => `<th class="diff-sub">${escapeHtml(dh)}</th>`).join('')}</tr>`)
        : `<tr>${diffHdrs.map(dh => `<th class="diff-sub">${escapeHtml(dh)}</th>`).join('')}</tr>`;
      const frontRowHtml = frontHdrs.map((h, idx) => {
        const isSorted = spec.scol === idx;
        const sortCls = isSorted ? (spec.sdir === 1 ? ' sa' : ' sd') : '';
        const ariaSort = isSorted ? (spec.sdir === 1 ? 'ascending' : 'descending') : 'none';
        return `<th rowspan="2" class="sc th-lm-basic${sortCls}" data-sort-kind="text" aria-sort="${ariaSort}" onclick="srt(this,${idx})">${escapeHtml(h)}</th>`;
      }).join('');
      const fallbackDiffGroup = existingDiffGroupHtml || `<th class="diff-th th-lm-hist" colspan="${diffHdrs.length}">History Deltas</th>`;
      tbl.tHead.innerHTML = `<tr>${frontRowHtml}${fallbackDiffGroup}</tr>${subRowHtml}`;
    }
  }

  const shaPart = bObj._bundleSha || '';
  const cacheKey = `${pfx}|${shaPart}|${spec.query}|${Array.from(spec.activeProbs).sort().join(',')}|${spec.showUnused}|${spec.showGoodDevices}|${spec.showMode}|${spec.badge}|${spec.scol}|${spec.sdir}`;
  let plan = RefreshCoordinator._getSearchCache(cacheKey);
  if (!plan) {
    plan = deriveDisplayPlan(bObj, spec);
    RefreshCoordinator._setSearchCache(cacheKey, plan);
  }

  if (typeof syncGoodBtnFn === 'function') {
    syncGoodBtnFn(Number(bObj.summary?.good_devices || 0), bObj.devices.count);
  }
  const unusedBtn = document.getElementById(pfx + '-unused-btn');
  if (unusedBtn && pfx !== 'nvl') {
    const count = bObj.plan_available ? bObj.ports.is_unused.reduce((n,bit) => n + Number(bit === 1), 0) : 'Unknown';
    unusedBtn.textContent = 'Unused (' + count + ')';
  }
  const berBtn = document.getElementById(`${pfx}-prob-ber`);
  if (berBtn) berBtn.textContent = `High BER (${plan.highBerCount})`;

  const customBanner = _ensurePanelBanner(panel, pfx + '-custom-filter-banner', 'custom-filter-banner');
  if (customBanner) {
    if (plan.hiddenAttentionCount > 0) {
      customBanner.classList.remove('hidden');
      customBanner.innerHTML =
        `<span>Custom filter active - Hiding ${plan.hiddenAttentionCount} attention items - </span>` +
        `<button type="button" class="v25-banner-btn" onclick="${pfx}.resetToAttention()">Reset to Default Attention</button>`;
    } else {
      customBanner.classList.add('hidden');
      customBanner.textContent = '';
    }
  }

  const hiddenGoodBanner = _ensurePanelBanner(panel, pfx + '-hidden-good-banner', 'hidden-good-banner');
  if (hiddenGoodBanner) {
    if (spec.query && plan.matchedPorts.length === 0 && plan.hiddenGoodHitCount > 0) {
      hiddenGoodBanner.classList.remove('hidden');
      hiddenGoodBanner.innerHTML =
        `<span>0 attention items matched "${escapeHtml(spec.query)}" - ${plan.hiddenGoodHitCount} healthy device(s) matched in hidden Good - </span>` +
        `<button type="button" class="v25-banner-btn" onclick="${pfx}.revealMatchedGood()">Reveal Matched Good</button>`;
    } else {
      hiddenGoodBanner.classList.add('hidden');
      hiddenGoodBanner.textContent = '';
    }
  }

  const flatItems = [];
  let prevEnv = null;
  const entities = plan.orderedEntities || [
    ...plan.visibleGroups.map(grp => ({ kind: 'grp', grp })),
    ...plan.unverifiedDevices.map(dev => ({ kind: 'unverified', dev })),
  ];
  for (const ent of entities) {
    const dev = ent.kind === 'unverified' ? ent.dev : ent.grp.dev;
    if (dev.env !== prevEnv) {
      flatItems.push({ kind: 'env', env: dev.env, tdCost: 1 });
      prevEnv = dev.env;
    }
    if (ent.kind === 'unverified') {
      flatItems.push({ kind: 'unverified', dev, tdCost: 1 });
    } else {
      const isCollapsed = Boolean(spec.collapsedDevs?.has(dev.hostname));
      flatItems.push({ kind: 'grp', dev, collapsed: isCollapsed, tdCost: 1 });
      if (!isCollapsed) {
        for (const pIdx of ent.grp.portIndices) {
          flatItems.push({ kind: 'port', dev, pIdx, tdCost: colCount });
        }
      }
    }
  }

  const wrapEl = document.getElementById(pfx + '-wrap');
  const savedScrollTop = Math.max(0, Number(wrapEl?.scrollTop || 0));
  const prevClientH = Number(wrapEl?.clientHeight || 0);
  const prevScrollH = Number(wrapEl?.scrollHeight || 0);
  const pinnedToBottom = savedScrollTop > 0 && prevClientH > 0 && prevScrollH > prevClientH
    && (savedScrollTop + prevClientH >= prevScrollH - 4);

  const totalPageTds = pageTdCountWithPendingSchedule();
  const ownTableTds = tbody.querySelectorAll('td').length;
  const otherTds = Math.max(0, totalPageTds - ownTableTds);
  const maxAvailable = Math.max(0, MAX_TOTAL_PAGE_TDS - otherTds);
  const reserveSpacerTds = 2;
  const rowBudget = Math.max(0, maxAvailable - reserveSpacerTds);
  const rowHeight = 28;
  const totalFlat = flatItems.length;

  let startIdx = 0;
  let endIdx = 0;
  let usedTds = 0;
  if (pinnedToBottom) {
    endIdx = totalFlat;
    startIdx = totalFlat;
    while (startIdx > 0 && usedTds + flatItems[startIdx - 1].tdCost <= rowBudget) {
      startIdx--;
      usedTds += flatItems[startIdx].tdCost;
    }
  } else {
    const anchorIdx = Math.min(totalFlat, Math.max(0, Math.floor(savedScrollTop / rowHeight)));
    startIdx = Math.max(0, anchorIdx - 20);
    endIdx = startIdx;
    while (endIdx < totalFlat && usedTds + flatItems[endIdx].tdCost <= rowBudget) {
      usedTds += flatItems[endIdx].tdCost;
      endIdx++;
    }
    while (startIdx > 0 && usedTds + flatItems[startIdx - 1].tdCost <= rowBudget) {
      startIdx--;
      usedTds += flatItems[startIdx].tdCost;
    }
  }

  const htmlRows = [];
  if (startIdx > 0 && usedTds + 1 <= maxAvailable) {
    htmlRows.push(`<tr class="virtual-spacer-top virt-spacer-top"><td colspan="${colCount}" style="height:${startIdx * rowHeight}px;padding:0;border:0"></td></tr>`);
    usedTds += 1;
  }
  for (let i = startIdx; i < endIdx; i++) {
    const it = flatItems[i];
    if (it.kind === 'env') {
      const label = it.env === 'air' ? 'AIR' : 'Production';
      htmlRows.push(`<tr class="link-env" data-environment="${escapeHtml(it.env)}"><td colspan="${colCount}">${label}</td></tr>`);
    } else if (it.kind === 'unverified') {
      htmlRows.push(
        `<tr class="grp grp-unverified" data-verdict="3" data-environment="${escapeHtml(it.dev.env)}" data-dev="${escapeHtml(it.dev.hostname)}">` +
        `<td colspan="${colCount}"><span class="grp-title">${escapeHtml(it.dev.hostname)}</span> ` +
        `<span class="badge-stale">UNVERIFIED / Collection Missing (0 measured ports)</span></td></tr>`
      );
    } else if (it.kind === 'grp') {
      // Health belongs to the whole device, including ports outside the current filter.
      const { isAllGood, portCount, probCnt, warnCnt, verdict } = it.dev;
      const cls = 'grp' + (it.collapsed ? ' collapsed' : '') + (isAllGood ? ' grp-no-issue' : '');
      const summary = isAllGood
        ? `<span class="grp-no-issue-badge">No problem ports (${portCount} ${portCount === 1 ? 'port' : 'ports'})</span>`
        : `<span class="grp-pill">Problems: ${probCnt} | Warnings: ${warnCnt}</span>`;
      htmlRows.push(
        `<tr class="${cls}" data-verdict="${Number(verdict)}" data-environment="${escapeHtml(it.dev.env)}" data-dev="${escapeHtml(it.dev.hostname)}" data-port-count="${portCount}" data-sort-value="${escapeHtml(it.dev.hostname)}" onclick="${pfx}.toggleSingleDevice(this.dataset.dev)">` +
        `<td colspan="${colCount}"><span class="grp-title">${escapeHtml(it.dev.hostname)}</span> ${summary}</td></tr>`
      );
    } else {
      const built = _buildPortCellsFromBundle(bObj, it.pIdx);
      const sev = bObj.ports.severity[it.pIdx];
      const portStr = bObj.strings[bObj.ports.port_s[it.pIdx]] || '';
      const rowCls = sev === 2 ? 'r-prob' : (sev === 1 ? 'r-warn' : 'r-good');
      const tone = bObj.ports.tone_bits?.[it.pIdx] || 0;
      const front = bObj.headers.front_headers;
      // Decorate only the rendered interface. Sorting, search and CSV use the raw port name.
      const unused = bObj.ports.is_unused[it.pIdx] === 1;
      const unusedTag = unused
        ? ` <span class="unused-port-tag${tone & 2 ? ' cell-warn' : ''}" title="Port is absent from P2P topology table">(Unused)</span>`
        : '';
      const tds = built.displayCells.map((v, i) => {
        const cls = linkCellTone(front[i], tone, i >= front.length, v);
        if (front[i] === 'Signal') {
          // Keep power readings off the label so filters, sorting and CSV retain H/L/N.
          const tip = bObj.strings[bObj.ports.signal_tip_s?.[it.pIdx]] || '';
          const evidence = bObj.strings[bObj.ports.optical_ev_s?.[it.pIdx]] || '';
          const text = [tip, evidence].filter(Boolean).join('\n');
          const title = text ? ` title="${escapeHtml(text)}"` : '';
          return `<td class="c-sig${cls ? ' ' + cls : ''}"${title}>${escapeHtml(v)}</td>`;
        }
        const value = front[i] === 'Transceiver Temp' ? displayTemperature(v) : v;
        const tag = front[i] === 'Interface' ? unusedTag : '';
        return `<td${cls ? ' class="' + cls + '"' : ''}>${escapeHtml(value)}${tag}</td>`;
      }).join('');
      htmlRows.push(
        `<tr class="${rowCls}"${unused ? ' data-unused="1"' : ''} data-environment="${escapeHtml(it.dev.env)}" data-dev="${escapeHtml(it.dev.hostname)}" data-port="${escapeHtml(portStr)}">${tds}</tr>`
      );
    }
  }
  if (endIdx < totalFlat && usedTds + 1 <= maxAvailable) {
    htmlRows.push(`<tr class="virtual-spacer-bottom virt-spacer-bottom"><td colspan="${colCount}" style="height:${(totalFlat - endIdx) * rowHeight}px;padding:0;border:0"></td></tr>`);
  }
  if (wrapEl) wrapEl._syncingLinkScroll = true;
  try {
    tbody.innerHTML = htmlRows.join('');
    if (wrapEl) {
      wrapEl.scrollTop = pinnedToBottom ? (wrapEl.scrollHeight || savedScrollTop) : savedScrollTop;
    }
  } finally {
    if (wrapEl) wrapEl._syncingLinkScroll = false;
  }

  const rowInfo = document.getElementById(pfx + '-row-info');
  if (rowInfo) {
    rowInfo.innerHTML = `<span class="row-vis">${plan.matchedPorts.length}</span> / <span class="row-total">${plan.totalPorts}</span> ports`;
  }
  document.querySelectorAll('#panel-' + pfx + ' .dl-btn').forEach(b => { b.disabled = false; });
}

function _v25BuildLinkAttentionCsv(bObj) {
  const shaKey = bObj._bundleSha || (typeof RefreshCoordinator !== 'undefined' && typeof RefreshCoordinator.getDomainSha === 'function' ? (RefreshCoordinator.getDomainSha(bObj.domain) || '') : '');
  const cacheKey = `attn:${bObj.domain}:${shaKey}:${bObj.ports?.count || 0}:${bObj.devices?.count || 0}`;
  const cached = RefreshCoordinator._getExportCache(cacheKey);
  if (cached) return cached;

  const s = idx => bObj.strings[idx] || '';
  const exportHdrs = bObj.headers?.export_headers || bObj.headers?.front_headers || [];
  const fullHdrs = ['Record_Type', 'Severity', 'Port_Plan', 'Attention_Reasons', 'Optical_Evidence', ...exportHdrs];
  const lines = [fullHdrs.map(sanitizeCsvCell).join(',')];

  const devs = bObj.devices;
  const ports = bObj.ports;
  const orderedDevs = [];
  for (let d = 0; d < devs.count; d++) {
    orderedDevs.push({
      dIdx: d,
      hostname: s(devs.hostname_s[d]),
      env: (s(devs.env_s[d]) || 'production').toLowerCase(),
      verdict: devs.verdict[d],
      portOffset: devs.port_offset[d],
      portCount: devs.port_count[d],
    });
  }
  orderedDevs.sort((a, b) => {
    const ea = a.env === 'air' ? 0 : 1;
    const eb = b.env === 'air' ? 0 : 1;
    if (ea !== eb) return ea - eb;
    return naturalCompare(a.hostname, b.hostname) || (a.dIdx - b.dIdx);
  });

  for (const dev of orderedDevs) {
    if (dev.portCount === 0) continue;
    const attnIndices = [];
    for (let k = 0; k < dev.portCount; k++) {
      const pIdx = dev.portOffset + k;
      const sev = ports.severity[pIdx];
      if (sev === 1 || sev === 2) attnIndices.push(pIdx);
    }
    attnIndices.sort((ia, ib) => {
      const nc = naturalCompare(s(ports.port_s[ia]), s(ports.port_s[ib]));
      return nc || (ports.orig_idx[ia] - ports.orig_idx[ib]);
    });
    for (const pIdx of attnIndices) {
      const sev = ports.severity[pIdx];
      const rb = ports.reason_bits[pIdx];
      const isUnused = ports.is_unused[pIdx] === 1;
      const optEv = s(ports.optical_ev_s[pIdx]) || '-';
      const built = _buildPortCellsFromBundle(bObj, pIdx);
      const row = [
        'port_attention',
        sev === 2 ? 'Problem' : 'Warning',
        isUnused ? 'Unused' : 'Planned',
        _formatReasonCodesV25(rb),
        optEv,
        ...built.exportCells,
      ];
      lines.push(row.map(sanitizeCsvCell).join(','));
    }
  }

  for (const dev of orderedDevs) {
    if (dev.verdict === 3 && dev.portCount === 0) {
      const bizCells = exportHdrs.map(h => {
        if (h === 'Hostname') return dev.hostname;
        return '-';
      });
      const row = ['device_unverified', 'Unverified', '-', 'UNVERIFIED_ZERO_PORT', '-', ...bizCells];
      lines.push(row.map(sanitizeCsvCell).join(','));
    }
  }

  const out = '\ufeff' + lines.join('\r\n');
  RefreshCoordinator._setExportCache(cacheKey, out);
  return out;
}

function _v25BuildLinkExportCsv(bObj, mode, viewSpec) {
  const exportHdrs = bObj.headers?.export_headers || bObj.headers?.front_headers || [];
  const lines = [exportHdrs.map(sanitizeCsvCell).join(',')];
  const s = idx => bObj.strings[idx] || '';
  const devs = bObj.devices;
  const ports = bObj.ports;

  if (mode === 'current' && viewSpec) {
    const plan = deriveDisplayPlan(bObj, viewSpec);
    for (const mp of plan.matchedPorts) {
      lines.push(_buildPortCellsFromBundle(bObj, mp.pIdx).exportCells.map(sanitizeCsvCell).join(','));
    }
    return '\ufeff' + lines.join('\r\n');
  }

  for (let pIdx = 0; pIdx < ports.count; pIdx++) {
    const sev = ports.severity[pIdx];
    if (mode === 'problems' && sev !== 2) continue;
    lines.push(_buildPortCellsFromBundle(bObj, pIdx).exportCells.map(sanitizeCsvCell).join(','));
  }
  void s; void devs;
  return '\ufeff' + lines.join('\r\n');
}

// -- Link Validation v3.1.25 Bundle Engine --
const _TOPO_ATTENTION = ['miswired', 'down', 'unconfirmed', 'undefined', 'unchecked'];
const _topoExpandedCategories = {
  'etop-topo': new Set(_TOPO_ATTENTION),
  'spx_val-topo': new Set(_TOPO_ATTENTION),
  'itop-topo': new Set(_TOPO_ATTENTION),
};

function _topoSlug(cat) {
  const c = String(cat || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (c === 'down_links' || c === 'missing' || c === 'missing_links') return 'down';
  if (c === 'loose_matching_links' || c === 'loose_match') return 'loose_matching';
  if (c === 'matching_links') return 'matching';
  if (c === 'miswired_links') return 'miswired';
  if (c === 'unconfirmed_links') return 'unconfirmed';
  if (c === 'undefined_links') return 'undefined';
  if (c === 'unchecked_links') return 'unchecked';
  return c;
}

const _TOPO_CAT_ORDER = ['matching', 'loose_matching', ..._TOPO_ATTENTION];

function getTopologyDisplayPlan(prefix) {
  const dom = _TAB_TO_BUNDLE_DOMAIN[prefix.split('-')[0]];
  const bObj = RefreshCoordinator.getBundle(dom);
  if (!bObj || !bObj.rows) {
    return { matchedRows: [], hiddenLooseHitCount: 0, hiddenMatchingHitCount: 0, headers: [] };
  }
  const s = idx => bObj.strings[idx] || '';
  const expanded = _topoExpandedCategories[prefix] || new Set(_TOPO_ATTENTION);
  const searchInput = document.getElementById(prefix + '-search');
  const q = String(searchInput?.value || '').trim();
  const panel = document.getElementById('panel-' + prefix.split('-')[0]);
  const mode = document.getElementById(prefix + '-search-mode')?.value || 'contains';
  const columns = Array.from(panel?.querySelectorAll('.topo-col-filter') || []).map(input => {
    const index = Number(input.dataset.col);
    const op = panel.querySelector(`.topo-col-mode[data-col="${index}"]`)?.value || 'contains';
    input.classList.toggle('filter-active', hasTopologyFilterTerm(input.value));
    input.classList.remove('filter-invalid');
    return {input, index, op};
  });
  const catFilter = document.getElementById(prefix + '-category')?.value || 'all';
  const statusFilter = document.getElementById(prefix + '-status')?.value || 'all';

  const clear = document.getElementById(prefix + '-clear');
  if (clear) clear.disabled = !(q || mode !== 'contains' || catFilter !== 'all' || statusFilter !== 'all'
    || columns.some(c => c.input.value || c.op !== 'contains'));
  const filters = columns.filter(c => hasTopologyFilterTerm(c.input.value));
  if (searchInput) {
    searchInput.classList.toggle('filter-active', hasTopologyFilterTerm(q));
    searchInput.classList.remove('filter-invalid');
  }
  const allItems = [];
  const detailCol = (bObj.headers || []).indexOf('Detail');
  const totals = {};
  for (let i = 0; i < bObj.rows.count; i++) {
    const cat = s(bObj.rows.category_s[i]);
    const slug = _topoSlug(cat);
    totals[slug] = (totals[slug] || 0) + 1;
    const env = s(bObj.rows.env_s[i]) || 'production';
    const st = s(bObj.rows.status_s[i]);
    const cells = (bObj.rows.cells_s[i] || []).map(x => s(x));
    if (slug === 'down' && (/^(?:UNVERIFIED_)?MISSING_(?:DEVICE|INTERFACE)$/i.test(st)
        || /^NO DATA - /.test(cells[detailCol] || ''))) {
      totals.noData = (totals.noData || 0) + 1;
    }
    allItems.push({ idx: i, category: cat, categorySlug: slug, environment: env, status: st, cells, searchBlob: cells.join(' ').toLowerCase() });
  }
  allItems.sort((a, b) => {
    const ea = a.environment === 'air' ? 0 : 1;
    const eb = b.environment === 'air' ? 0 : 1;
    if (ea !== eb) return ea - eb;
    const ca = _TOPO_CAT_ORDER.indexOf(a.categorySlug);
    const cb = _TOPO_CAT_ORDER.indexOf(b.categorySlug);
    if (ca !== cb) return (ca < 0 ? 99 : ca) - (cb < 0 ? 99 : cb);
    return a.idx - b.idx;
  });

  const matchedRows = [];
  let hiddenLooseHitCount = 0;
  let hiddenMatchingHitCount = 0;

  const sections = [];
  for (const row of allItems) {
    if (catFilter !== 'all' && _topoSlug(catFilter) !== row.categorySlug) continue;
    if (statusFilter !== 'all' && statusFilter.toLowerCase() !== row.status.toLowerCase()) continue;
    if (q && !matchesTopologyFilter(row.searchBlob, q, mode, searchInput)) continue;
    if (!filters.every(c => matchesTopologyFilter(row.cells[c.index], c.input.value, c.op, c.input))) continue;
    let group = sections[sections.length - 1];
    if (!group || group.slug !== row.categorySlug || group.env !== row.environment) {
      group = {slug: row.categorySlug, label: row.category, env: row.environment, count: 0, rows: [],
               open: catFilter !== 'all' || expanded.has(row.categorySlug)};
      sections.push(group);
    }
    group.count++;
    if (!group.open) {
      if (row.categorySlug === 'loose_matching') hiddenLooseHitCount++;
      else if (row.categorySlug === 'matching') hiddenMatchingHitCount++;
      continue;
    }
    group.rows.push(row);
    matchedRows.push(row);
  }
  return { matchedRows, sections, totals, totalRows: bObj.rows.count, hiddenLooseHitCount, hiddenMatchingHitCount, headers: bObj.headers || [] };
}

function _revealTopologyMatchedGood(prefix) {
  const set = _topoExpandedCategories[prefix] || (_topoExpandedCategories[prefix] = new Set(_TOPO_ATTENTION));
  set.add('loose_matching');
  set.add('matching');
  _filterTopologyWithBundleV25(prefix);
}

function _filterTopologyWithBundleV25(prefix) {
  const dom = _TAB_TO_BUNDLE_DOMAIN[prefix.split('-')[0]];
  if (typeof RefreshCoordinator !== 'undefined' && (RefreshCoordinator.isAuthHalted() || RefreshCoordinator.isDomainEmptyOrNa(dom))) {
    const panelEmpty = document.getElementById('panel-' + prefix.split('-')[0]);
    if (panelEmpty) panelEmpty.querySelectorAll('tbody').forEach(tb => { tb.innerHTML = ''; });
    const oldBatch = document.getElementById(prefix.split('-')[0] + '-device-lldp');
    if (oldBatch) oldBatch.textContent = 'Unavailable';
    return true;
  }
  const bObj = RefreshCoordinator.getBundle(dom);
  if (!bObj || !bObj.rows) return false;
  const panel = document.getElementById('panel-' + prefix.split('-')[0]);
  if (!panel) return false;

  const tab = prefix.split('-')[0];
  const report = document.getElementById(tab + '-report');
  const generated = document.getElementById(tab + '-generated');
  const collection = document.getElementById(tab + '-collection');
  const downloads = document.getElementById(tab + '-downloads');
  if (report) report.textContent = bObj.source || '(No Data)';
  if (generated) {
    generated.textContent = bObj.generated || '-';
    convertDisplayedTimes(generated);
  }
  if (collection) {
    collection.textContent = bObj.collection ? ' | Collection: ' + bObj.collection : '';
    convertDisplayedTimes(collection);
  }
  if (downloads) {
    downloads.replaceChildren();
    for (const file of bObj.downloads || []) {
      if (!/^99-output-p2p\/[^/]+\.xlsx$/i.test(file.href)) continue;
      const link = document.createElement('a');
      link.className = 'dl-btn topo-download';
      link.setAttribute('href', file.href);
      link.setAttribute('download','');
      link.textContent = 'Download ' + (file.label ? file.label + ' ' : '') + 'XLSX';
      downloads.appendChild(link);
    }
  }
  const batch = document.getElementById(prefix.split('-')[0] + '-device-lldp');
  if (batch) {
    batch.textContent = bObj.eth_device_observed_at || 'Unavailable';
    convertDisplayedTimes(batch);
  }
  // A fresh report can introduce the sixth sheet without reloading the shell.
  if (panel._validationReport !== bObj) {
    panel._validationReport = bObj;
    const content = panel.querySelector('.topo-content');
    if (content) {
      const pending = content.querySelector('.topo-no-data');
      if (pending) {
        pending.hidden = !!bObj.rows.count;
        if (bObj.notice) pending.textContent = bObj.notice;
      } else if (bObj.notice) {
        const note = document.createElement('div');
        note.className = 'topo-no-data';
        note.textContent = bObj.notice;
        content.appendChild(note);
      }
      if (bObj.rows.count && !content.querySelector('tbody')) {
        const modes = document.getElementById(prefix + '-search-mode')?.innerHTML || '';
        const cols = bObj.headers.map((h, i) => '<th><div class="topo-col-filter-wrap">' +
          '<select class="topo-col-mode" data-col="' + i + '" aria-label="Filter mode">' + modes + '</select>' +
          '<input class="topo-col-filter" data-col="' + i + '" placeholder="Filter; !exclude..." aria-label="Filter ' +
          escapeHtml(h) + '"></div></th>').join('');
        content.innerHTML = '<div class="topo-table-wrap"><table class="topo-tbl"><thead><tr>' +
          bObj.headers.map(h => '<th>' + escapeHtml(h) + '</th>').join('') + '</tr><tr class="topo-filter-row">' +
          cols + '</tr></thead><tbody></tbody></table></div>';
        content.querySelectorAll('input,select').forEach(el =>
          el.addEventListener(el.tagName === 'INPUT' ? 'input' : 'change', () => filterTopology(prefix)));
      }
    }
    const category = document.getElementById(prefix + '-category');
    const hasPending = Object.hasOwn(bObj.counts || {}, 'Unconfirmed');
    for (const [root, key, tag] of [[panel, 'data-total', 'span'], [category, 'value', 'option']]) {
      const old = root?.querySelector('[' + key + '="unconfirmed"]');
      const before = root?.querySelector('[' + key + '="undefined"]');
      if (!hasPending && old) {
        if (root === category && category.value === 'unconfirmed') category.value = 'all';
        old.remove();
      } else if (hasPending && !old && before) {
        const item = document.createElement(tag);
        if (tag === 'span') item.className = 'topo-count topo-unconfirmed';
        item.setAttribute(key, 'unconfirmed');
        item.textContent = 'Unconfirmed';
        before.parentNode.insertBefore(item, before);
      }
    }
    const status = document.getElementById(prefix + '-status');
    if (status && bObj.rows.status_s) {
      const previous = status.value;
      const statuses = [...new Set(bObj.rows.status_s.map(i => bObj.strings[i]).filter(Boolean))].sort();
      status.innerHTML = '<option value="all">All</option>' + statuses.map(st =>
        '<option value="' + escapeHtml(st.toLowerCase()) + '">' + escapeHtml(st) + '</option>').join('');
      status.value = statuses.some(st => st.toLowerCase() === previous) ? previous : 'all';
    }
    const result = panel.querySelector('.topo-result');
    if (result) {
      result.textContent = bObj.result || 'NO DATA';
      result.className = 'topo-result ' + (bObj.result === 'FAIL' ? 'topo-fail' : bObj.result === 'PASS' ? 'topo-pass' : 'topo-unknown');
    }
  }
  const plan = getTopologyDisplayPlan(prefix);
  // Report totals include collapsed and filtered-out rows.
  panel.querySelectorAll('.topo-count[data-total]').forEach(el => {
    const slug = el.dataset.total;
    const label = slug === 'loose_matching' ? 'Loose Match' : slug[0].toUpperCase() + slug.slice(1);
    const suffix = slug === 'down' && plan.totals.noData ? ` (${plan.totals.noData} No Data)` : '';
    const text = `${label} ${plan.totals[slug] || 0}${suffix}`;
    if (el.textContent !== text) el.textContent = text;
  });
  if (dom === 'ib_val') {
    const toggle = panel.querySelector('.topo-plane-toggle');
    if (toggle && toggle._planeSource !== bObj) {
      const rows = bObj.plane_faulty?.rows_s || [];
      toggle._planeSource = bObj;
      toggle.disabled = !rows.length;
      toggle.setAttribute('aria-expanded', 'false');
      const list = panel.querySelector('.plane-detail') || document.createElement('ul');
      list.className = 'plane-detail';
      list.id = prefix + '-plane-detail';
      list.hidden = true;
      list.innerHTML = rows.map(r => `<li>${r.map(i => escapeHtml(bObj.strings[i])).join(' | ')}</li>`).join('');
      if (!list.parentNode) panel.insertBefore(list, panel.querySelector('.topo-content'));
      toggle.onclick = () => {
        list.hidden = !list.hidden;
        toggle.setAttribute('aria-expanded', String(!list.hidden));
      };
    }
  }
  const banner = _ensurePanelBanner(panel, prefix + '-hidden-hit-banner', 'hidden-good-banner v25-hidden-good-banner');
  const q = String(document.getElementById(prefix + '-search')?.value || '').trim();
  if (banner) {
    const hiddenTotal = plan.hiddenLooseHitCount + plan.hiddenMatchingHitCount;
    if (q && hiddenTotal > 0) {
      banner.classList.remove('hidden');
      banner.innerHTML =
        `<span>${hiddenTotal} verified link(s) matched "${escapeHtml(q)}" in collapsed categories - </span>` +
        `<button type="button" class="v25-banner-btn" onclick="_revealTopologyMatchedGood('${prefix}')">Reveal Matched Good</button>`;
    } else {
      banner.classList.add('hidden');
      banner.textContent = '';
    }
  }

  const tbodies = Array.from(panel.querySelectorAll('tbody')).filter(
    tb => !tb.dataset.bundleDomain || tb.dataset.bundleDomain === dom
  );
  const hdrs = plan.headers;
  const colCount = Math.max(1, hdrs.length);
  panel.querySelectorAll('table.topo-tbl').forEach(tbl => {
    if (tbl.tHead && hdrs.length > 0 && tbl.tHead.querySelector('tr')?.querySelectorAll('th').length !== colCount) {
      tbl.tHead.innerHTML = '<tr>' + hdrs.map(h => `<th class="th-val-src">${escapeHtml(h)}</th>`).join('') + '</tr>';
    }
  });

  if (tbodies.length === 0) return true;
  const targetTb = tbodies[0];
  const wrapEl = targetTb.closest?.('.topo-table-wrap') || panel.querySelector?.('.topo-table-wrap') || null;
  if (wrapEl && !wrapEl._v25TopoScrollBound && typeof wrapEl.addEventListener === 'function') {
    wrapEl._v25TopoScrollBound = true;
    wrapEl.addEventListener('scroll', () => {
      if (wrapEl._syncingTopoScroll) return;
      _filterTopologyWithBundleV25(prefix);
    });
  }

  const savedScrollTop = Math.max(0, Number(wrapEl?.scrollTop || 0));
  const prevClientH = Number(wrapEl?.clientHeight || 0);
  const prevScrollH = Number(wrapEl?.scrollHeight || 0);
  const pinnedToBottom = savedScrollTop > 0 && prevClientH > 0 && prevScrollH > prevClientH
    && (savedScrollTop + prevClientH >= prevScrollH - 4);

  const totalPageTds = pageTdCountWithPendingSchedule();
  const ownTableTds = tbodies.reduce((acc, tb) => acc + tb.querySelectorAll('td').length, 0);
  const otherTds = Math.max(0, totalPageTds - ownTableTds);
  const maxAvailable = Math.max(0, MAX_TOTAL_PAGE_TDS - otherTds);
  const reserveSpacerTds = 2;
  const rowBudget = Math.max(0, maxAvailable - reserveSpacerTds);

  const flatItems = [];
  for (const section of plan.sections) {
    flatItems.push({kind: 'cat', section, tdCost: 1});
    for (const row of section.rows) flatItems.push({kind: 'row', row, tdCost: colCount});
  }

  const rowHeight = 28;
  const totalFlat = flatItems.length;
  let startIdx = 0;
  let endIdx = 0;
  let usedTds = 0;
  if (pinnedToBottom) {
    endIdx = totalFlat;
    startIdx = totalFlat;
    while (startIdx > 0 && usedTds + flatItems[startIdx - 1].tdCost <= rowBudget) {
      startIdx--;
      usedTds += flatItems[startIdx].tdCost;
    }
  } else {
    const anchorIdx = Math.min(totalFlat, Math.max(0, Math.floor(savedScrollTop / rowHeight)));
    startIdx = Math.max(0, anchorIdx - 20);
    endIdx = startIdx;
    while (endIdx < totalFlat && usedTds + flatItems[endIdx].tdCost <= rowBudget) {
      usedTds += flatItems[endIdx].tdCost;
      endIdx++;
    }
    while (startIdx > 0 && usedTds + flatItems[startIdx - 1].tdCost <= rowBudget) {
      startIdx--;
      usedTds += flatItems[startIdx].tdCost;
    }
  }

  const htmlRows = [];
  if (startIdx > 0 && usedTds + 1 <= maxAvailable) {
    htmlRows.push(`<tr class="virtual-spacer-top virt-spacer-top"><td colspan="${colCount}" style="height:${startIdx * rowHeight}px;padding:0;border:0"></td></tr>`);
    usedTds += 1;
  }
  for (let i = startIdx; i < endIdx; i++) {
    const it = flatItems[i];
    if (it.kind === 'cat') {
      const g = it.section;
      htmlRows.push(`<tr class="lst-cat${g.open ? '' : ' collapsed'}" data-category="${escapeHtml(g.slug)}" role="button" tabindex="0" aria-expanded="${g.open}" onclick="toggleTopologyCategory(this)" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();this.click()}">` +
        `<td colspan="${colCount}"><span class="topo-collapse-icon">&#9662;</span> <span class="topo-section-title">${escapeHtml(g.label)}</span> (${g.count})</td></tr>`);
    } else {
      const r = it.row;
      htmlRows.push(
        `<tr class="topo-row" data-category="${escapeHtml(r.categorySlug)}" data-status="${escapeHtml(r.status)}">` +
        r.cells.map(c => `<td>${escapeHtml(c)}</td>`).join('') +
        `</tr>`
      );
    }
  }
  if (endIdx < totalFlat && usedTds + 1 <= maxAvailable) {
    htmlRows.push(`<tr class="virtual-spacer-bottom virt-spacer-bottom"><td colspan="${colCount}" style="height:${(totalFlat - endIdx) * rowHeight}px;padding:0;border:0"></td></tr>`);
  }
  if (wrapEl) wrapEl._syncingTopoScroll = true;
  try {
    for (let k = 1; k < tbodies.length; k++) tbodies[k].innerHTML = '';
    targetTb.innerHTML = htmlRows.join('');
    if (wrapEl) {
      wrapEl.scrollTop = pinnedToBottom ? (wrapEl.scrollHeight || savedScrollTop) : savedScrollTop;
    }
  } finally {
    if (wrapEl) wrapEl._syncingTopoScroll = false;
  }
  const infoEl = document.getElementById(prefix + '-row-info');
  if (infoEl) infoEl.textContent = `${plan.matchedRows.length} / ${plan.totalRows ?? plan.matchedRows.length} rows`;
  return true;
}

function _toggleTopologyCategoryV25(prefix, catRow) {
  const dom = _TAB_TO_BUNDLE_DOMAIN[prefix.split('-')[0]];
  if (!RefreshCoordinator.getBundle(dom)) return false;
  const slug = _topoSlug(catRow?.dataset?.category || '');
  const set = _topoExpandedCategories[prefix] || (_topoExpandedCategories[prefix] = new Set(_TOPO_ATTENTION));
  const select = document.getElementById(prefix + '-category');
  if (select && select.value !== 'all') select.value = 'all';
  if (catRow.getAttribute('aria-expanded') === 'true') set.delete(slug); else set.add(slug);
  _filterTopologyWithBundleV25(prefix);
  return true;
}

function _resetTopologyViewState(prefix) {
  _topoExpandedCategories[prefix] = new Set(_TOPO_ATTENTION);
}

function buildTopologyCsvText(prefix, mode = 'attention') {
  const dom = _TAB_TO_BUNDLE_DOMAIN[prefix.split('-')[0]];
  const bObj = RefreshCoordinator.getBundle(dom);
  if (!bObj || !bObj.rows) return '';
  const s = idx => bObj.strings[idx] || '';
  const hdrs = bObj.headers || [];
  const lines = [hdrs.map(sanitizeCsvCell).join(',')];
  if (mode === 'current') {
    for (const row of getTopologyDisplayPlan(prefix).matchedRows) lines.push(row.cells.map(sanitizeCsvCell).join(','));
    return '\ufeff' + lines.join('\r\n');
  }
  for (let i = 0; i < bObj.rows.count; i++) {
    const slug = _topoSlug(s(bObj.rows.category_s[i]));
    if (mode === 'loose' && slug !== 'loose_matching') continue;
    if (mode === 'attention' && !_TOPO_ATTENTION.includes(slug)) continue;
    const cells = (bObj.rows.cells_s[i] || []).map(x => s(x));
    lines.push(cells.map(sanitizeCsvCell).join(','));
  }
  return '\ufeff' + lines.join('\r\n');
}

function downloadTopologyCsv(prefix, mode = 'attention') {
  const csv = buildTopologyCsvText(prefix, mode);
  if (!csv) return;
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' })),
    download: `${prefix}-${mode}.csv`,
  });
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

const _TAB_TO_BUNDLE_DOMAIN = {
  ztp: 'ztp',
  eth: 'switch_status',
  etop: 'eth_val',
  spx: 'spx',
  spx_val: 'spx_val',
  spx_link: 'spx_link',
  itop: 'ib_val',
  ibl: 'ibl',
  nvl: 'nvl',
  p2p: 'topology',
  air: 'topology',
};

function _unmountInactivePanelTables(activeTab) {
  if (activeTab !== 'eth' && typeof _syncSwitchViewportToDom === 'function') {
    _syncSwitchViewportToDom(activeTab);
  }
  for (const dom of ['spx', 'spx_link', 'ibl', 'nvl']) {
    if (dom !== activeTab && RefreshCoordinator.getBundle(dom)) {
      const tb = document.getElementById(dom + '-tbody');
      if (tb) tb.innerHTML = '';
    }
  }
  for (const [tab, dom] of [['etop', 'eth_val'], ['spx_val', 'spx_val'], ['itop', 'ib_val']]) {
    if (tab !== activeTab && RefreshCoordinator.getBundle(dom)) {
      const p = document.getElementById('panel-' + tab);
      if (p) p.querySelectorAll('tbody').forEach(tb => { tb.innerHTML = ''; });
    }
  }
}

function _applySwitchStatusBundleToDom(bObj) {
  if (!bObj || !bObj.devices || typeof _getSwitchMasterBody !== 'function') return;
  const s = idx => bObj.strings[idx] || '';
  const devs = bObj.devices;
  const byHost = new Map();
  for (let i = 0; i < devs.count; i++) {
    const hn = s(devs.hostname_s[i]).toLowerCase();
    const rec = {
      verdict: devs.verdict[i],
      disposition: s(devs.disposition_s[i]),
      isGood: devs.is_switch_all_good ? (devs.is_switch_all_good[i] ? 1 : 0) : (devs.verdict[i] === 0 ? 1 : 0),
    };
    const list = byHost.get(hn) || [];
    list.push(rec);
    byHost.set(hn, list);
  }
  const seenCount = new Map();
  const root = _getSwitchMasterBody();
  if (root) {
    Array.from(root.querySelectorAll('tr.lst-row')).forEach(row => {
      const hn = (row.dataset.hn || row.dataset.hostname || '').toLowerCase();
      const hits = byHost.get(hn);
      if (hits && hits.length) {
        const occ = seenCount.get(hn) || 0;
        seenCount.set(hn, occ + 1);
        const rec = hits[Math.min(occ, hits.length - 1)];
        row.setAttribute('data-verdict', String(rec.verdict));
        row.setAttribute('data-disposition', String(rec.disposition));
        row.setAttribute('data-is-good', String(rec.isGood));
        row.setAttribute('data-problem', rec.isGood ? '0' : '1');
      }
    });
  }
  if (typeof applySwitchFilters === 'function') applySwitchFilters();
}

function syncDiagram(tab) {
  const frame = document.querySelector('#panel-' + tab + ' iframe.p2p-frame');
  if (!frame) return;
  const apply = () => {
    const data = RefreshCoordinator.getBundle('topology');
    if (!data || RefreshCoordinator.isAuthHalted()) return;
    const target = frame.contentWindow;
    if (!frame.contentDocument || !target || typeof target.applyMonitorTopologyAnomalies !== 'function') return;
    const names = indices => (indices || []).map(i => data.strings[i]);
    target.applyMonitorTopologyAnomalies({
      anomalyNodes: names(data.anomaly_nodes_s), unverifiedNodes: names(data.unverified_nodes_s)
    });
  };
  frame.onload = apply;
  apply();
}

function _remountActivePanelTable(activeTab) {
  if (activeTab === 'p2p' || activeTab === 'air') syncDiagram(activeTab);
  if (activeTab === 'eth') {
    const swBundle = RefreshCoordinator.getBundle('switch_status');
    if (swBundle) _applySwitchStatusBundleToDom(swBundle);
    else if (typeof _syncSwitchViewportToDom === 'function') _syncSwitchViewportToDom('eth');
  } else if (LINK_REFRESH_TABS.has(activeTab)) {
    if (RefreshCoordinator.getBundle(activeTab)) {
      const ctx = linkContexts[activeTab];
      ctx.applyFilters();
    }
  } else if (['etop', 'spx_val', 'itop'].includes(activeTab)) {
    if (RefreshCoordinator.getBundle(_TAB_TO_BUNDLE_DOMAIN[activeTab])) _filterTopologyWithBundleV25(activeTab + '-topo');
  } else if (activeTab === 'ztp') {
    if (typeof filterZtpStatus === 'function') filterZtpStatus();
  }
}

function _setMonitorRefreshBanner(text, isWarning = false) {
  const banner = document.getElementById('monitor-refresh-banner');
  if (!banner) return;
  if (!text) {
    banner.textContent = '';
    banner.classList.add('hidden');
    banner.classList.remove('stale-warn');
  } else {
    banner.textContent = text;
    banner.classList.remove('hidden');
    banner.classList.toggle('stale-warn', Boolean(isWarning));
  }
}

const RefreshCoordinator = (() => {
  let currentSummary = null;
  let currentIdentity = null;
  let currentPrincipal = null;
  let authHalted = false;
  let sessionEpoch = 0, pollSeq = 0;
  const installSeq = new Map();
  const decodedBundles = new Map();
  const domainShaMap = new Map();
  const staleDomains = new Set();
  const searchCache = new Map();
  const exportCache = new Map();
  const inFlightControllers = new Set();

  function _idSignature(sumDoc) {
    if (!sumDoc || typeof sumDoc !== 'object') return '';
    return `${sumDoc.state || 'active'}|${sumDoc.project ?? ''}|${sumDoc.scope ?? ''}|${sumDoc.activation_epoch ?? 0}`;
  }

  function bootstrapFromDom() {
    const manifestEl = document.getElementById('monitor-summary-manifest');
    if (manifestEl && manifestEl.textContent.trim()) {
      try {
        currentSummary = JSON.parse(manifestEl.textContent);
        currentIdentity = _idSignature(currentSummary);
      } catch (_e) {
        currentSummary = null;
      }
    }
    if (window.location?.protocol === 'file:') {
      const topbar = document.getElementById('topbar');
      if (topbar && !document.getElementById('monitor-offline-badge')) {
        const badge = document.createElement('span');
        badge.setAttribute('id', 'monitor-offline-badge');
        badge.className = 'offline-snapshot-badge';
        badge.textContent = 'Offline Snapshot';
        topbar.appendChild(badge);
      }
    }
    if (typeof _ensureSwitchShadowBody === 'function') {
      _ensureSwitchShadowBody();
      if (typeof _syncSwitchViewportToDom === 'function') _syncSwitchViewportToDom(activeTabName());
    }
    const initDom = _TAB_TO_BUNDLE_DOMAIN[activeTabName()];
    if (initDom) _hydrateFromEmbeddedSync(initDom);
  }

  function _hydrateFromEmbeddedSync(dom) {
    if (isDomainEmptyOrNa(dom)) return false;
    if (decodedBundles.has(dom) && !staleDomains.has(dom)) return true;
    const tag = document.getElementById('bundle-' + dom);
    if (!tag || !tag.textContent.trim()) return false;
    const tagSha = tag.getAttribute('data-content-sha256') || '';
    const sumSha = currentSummary?.domains?.[dom]?.content_sha256;
    if (sumSha && tagSha && sumSha !== tagSha) return false;
    try {
      const u8 = _base64ToUint8(tag.textContent);
      const obj = decodeMdb1BytesSync(u8, tagSha || null);
      decodedBundles.set(dom, obj);
      if (tagSha) domainShaMap.set(dom, tagSha);
      staleDomains.delete(dom);
      syncExportControls(dom, true);
      return true;
    } catch (_e) {
      return false;
    }
  }

  function hydrateTabSyncIfEmbedded(tabName) {
    const dom = _TAB_TO_BUNDLE_DOMAIN[tabName];
    if (!dom) return false;
    return _hydrateFromEmbeddedSync(dom);
  }

  function isDomainEmptyOrNa(dom) {
    const info = currentSummary?.domains?.[dom];
    return authHalted || info?.state === 'empty' || info?.state === 'not_applicable';
  }

  function syncExportControls(dom, enabled) {
    const tab = Object.keys(_TAB_TO_BUNDLE_DOMAIN).find(k => _TAB_TO_BUNDLE_DOMAIN[k] === dom) || dom;
    document.querySelectorAll('#panel-' + tab + ' .dl-btn').forEach(btn => {
      btn.disabled = !enabled || authHalted;
    });
  }

  function clearPlaneDetails() {
    const toggle = document.querySelector('#panel-itop .topo-plane-toggle');
    if (toggle) {
      toggle._planeSource = null;
      toggle.disabled = true;
      toggle.onclick = null;
      toggle.setAttribute('aria-expanded', 'false');
    }
    const list = document.querySelector('#panel-itop .plane-detail');
    if (list) { list.textContent = ''; list.hidden = true; }
  }

  function discardDomain(dom) {
    if (dom === 'ib_val') clearPlaneDetails();
    decodedBundles.delete(dom);
    domainShaMap.delete(dom);
    staleDomains.add(dom);
    installSeq.set(dom, (installSeq.get(dom) || 0) + 1);
    syncExportControls(dom, false);
    if (dom === 'switch_status') {
      _clearSwitchShadowBody();
      SWITCH_XLSX_PAYLOAD.rows = [];
      const body = document.getElementById('lst-body');
      if (body) body.innerHTML = '';
    }
    const tab = Object.keys(_TAB_TO_BUNDLE_DOMAIN).find(key => _TAB_TO_BUNDLE_DOMAIN[key] === dom);
    if (tab) document.querySelectorAll('#panel-' + tab + ' tbody').forEach(tb => { tb.innerHTML = ''; });
    if (['spx', 'spx_link', 'ibl', 'nvl'].includes(dom)) {
      const body = document.getElementById(dom + '-tbody');
      if (body) body.innerHTML = '';
      delete MONITOR_LINK_META[dom];
    }
  }

  function purgeAllState() {
    clearPlaneDetails();
    panelScroll.clear();
    document.querySelectorAll('iframe.p2p-frame').forEach(frame => { frame.onload = null; frame.remove(); });
    for (const ctrl of inFlightControllers) ctrl.abort();
    inFlightControllers.clear();
    decodedBundles.clear();
    domainShaMap.clear();
    staleDomains.clear();
    installSeq.clear();
    searchCache.clear();
    exportCache.clear();
    _clearSwitchShadowBody();
    SWITCH_XLSX_PAYLOAD.rows = [];
    Object.keys(MONITOR_LINK_META).forEach(k => { delete MONITOR_LINK_META[k]; });
    document.querySelectorAll('script[type="application/x-mdb1-base64"]').forEach(el => {
      el.textContent = '';
    });
    document.querySelectorAll('tbody').forEach(tb => { tb.innerHTML = ''; });
    document.querySelectorAll('td').forEach(td => td.parentNode?.removeChild(td));
    document.querySelectorAll('.dl-btn').forEach(b => { b.disabled = true; });
    document.querySelectorAll('dialog').forEach(d => { if (d.open) d.close(); });
    document.querySelectorAll('input[type="password"]').forEach(i => { i.value = ''; });
    for (const id of ['pie-view', 'switch-pie-tag', 'monitor-summary-manifest']) {
      const el = document.getElementById(id);
      if (el) el.textContent = '';
    }
  }

  function revokeOnlineSession(reason) {
    authHalted = true;
    sessionEpoch++;
    clearAllControlPollTimers();
    currentSummary = currentPrincipal = currentIdentity = null;
    purgeAllState();
    _setMonitorRefreshBanner(reason + ' - reload to continue', true);
    return false;
  }

  function validResponse(resp, epoch) {
    if (authHalted || sessionEpoch !== epoch) return false;
    if (resp.status === 401 || resp.status === 403) return revokeOnlineSession('Access denied');
    const principal = resp.headers?.get?.('x-authenticated-principal');
    if (principal && currentPrincipal && principal !== currentPrincipal)
      return revokeOnlineSession('Authenticated user changed');
    if (principal) currentPrincipal = principal;
    return true;
  }

  function _updateObservedMetaInPlace(sumDoc) {
    const active = _TAB_TO_BUNDLE_DOMAIN[activeTabName()];
    const adopted = sumDoc?.domains?.[active];
    if (adopted?.content_sha256 && domainShaMap.get(active) === adopted.content_sha256 &&
        !staleDomains.has(active) && decodedBundles.has(active)) {
      const header = document.getElementById('monitor-generated');
      if (header && sumDoc.published_at) {
        header.textContent = 'Generated: ' + sumDoc.published_at;
        convertDisplayedTimes(header);
      }
      if (active === 'eth_val' || active === 'spx_val' || active === 'ib_val') {
        const stamp = document.getElementById(activeTabName() + '-generated');
        if (stamp && adopted.observed_at) {
          stamp.textContent = adopted.observed_at;
          convertDisplayedTimes(stamp);
        }
      }
    }
    for (const dom of ['spx', 'spx_link', 'ibl', 'nvl']) {
      const info = sumDoc?.domains?.[dom];
      if (!info?.observed_at || domainShaMap.get(dom) !== info.content_sha256 || staleDomains.has(dom)) continue;
      const el = document.querySelector(`#${dom}-topbar .link-meta`);
      const stamp = el?.querySelector('strong');
      if (el && !stamp) {
        el.textContent = `Latest Snapshot: ${info.observed_at}`;
        continue;
      }
      if (stamp && stamp.dataset.observed !== info.observed_at) {
        stamp.dataset.observed = info.observed_at;
        stamp.textContent = info.observed_at.replace(/(\d\d:\d\d):00$/, '$1');
        convertDisplayedTimes(stamp);
      }
    }
  }

  async function _fetchAndInstallDomainBin(dom, info, allow404Retry = true) {
    if (!info?.bundle || !info.content_sha256 || authHalted) return false;
    const epoch = sessionEpoch, request = (installSeq.get(dom) || 0) + 1;
    const poll = pollSeq;
    installSeq.set(dom, request);
    const wanted = () => !authHalted && epoch === sessionEpoch && request === installSeq.get(dom)
      && currentSummary?.domains?.[dom]?.content_sha256 === info.content_sha256;
    const ctrl = new AbortController();
    inFlightControllers.add(ctrl);
    try {
      const resp = await fetch(info.bundle, {
        credentials: 'same-origin', cache: 'no-store', signal: ctrl.signal,
      });
      if (!validResponse(resp, epoch) || !wanted()) return false;
      // A rotated manifest can evict a referenced file. Re-enter the same identity checks once.
      if (resp.status === 404 && allow404Retry && poll === pollSeq) return pollSummaryNow(false);
      if (!resp.ok) return false;
      const ab = await resp.arrayBuffer();
      if (!wanted()) return false;
      const obj = await decodeMdb1Bytes(new Uint8Array(ab), info.content_sha256);
      if (!wanted()) return false;
      if (dom === 'switch_status') {
        _clearSwitchShadowBody();
        const body = document.getElementById('lst-body');
        if (body) body.innerHTML = '';
        if (obj.table_rows_s) SWITCH_XLSX_PAYLOAD.rows = obj.table_rows_s.map(r => r.map(i => obj.strings[i]));
      }
      if (dom === 'ib_val') {
        const planes = document.querySelector('#panel-itop .topo-plane-faulty');
        if (planes && info.plane_faulty_links != null) {
          planes.textContent = `Plane Faulty ${info.plane_faulty_links} (${info.plane_faulty_rows} rows)`;
        }
      }
      decodedBundles.set(dom, obj);
      domainShaMap.set(dom, info.content_sha256);
      staleDomains.delete(dom);
      searchCache.clear();
      exportCache.clear();
      syncExportControls(dom, true);
      if (_TAB_TO_BUNDLE_DOMAIN[activeTabName()] === dom) _remountActivePanelTable(activeTabName());
      _updateObservedMetaInPlace(currentSummary);
      return true;
    } catch (_err) {
      return false;
    } finally {
      inFlightControllers.delete(ctrl);
    }
  }

  async function ensureActiveTabHydrated() {
    const tab = activeTabName(), dom = _TAB_TO_BUNDLE_DOMAIN[tab];
    if (!dom || isDomainEmptyOrNa(dom)) return false;
    if (_hydrateFromEmbeddedSync(dom)) {
      _remountActivePanelTable(tab);
      _updateObservedMetaInPlace(currentSummary);
      return true;
    }
    const info = currentSummary?.domains?.[dom];
    if (window.location?.protocol === 'file:' || info?.state !== 'ready') return false;
    const ok = await _fetchAndInstallDomainBin(dom, info);
    if (!authHalted && currentSummary?.domains?.[dom] === info && activeTabName() === tab)
      _setMonitorRefreshBanner(ok ? '' : `Refresh failed for ${dom} (showing last valid snapshot)`, !ok);
    return ok;
  }

  async function pollSummaryNow(allow404Retry = true) {
    if (window.location?.protocol === 'file:') return false;
    if (authHalted) { purgeAllState(); return false; }
    const epoch = sessionEpoch, poll = ++pollSeq;
    const isCurrent = () => epoch === sessionEpoch && !authHalted && poll === pollSeq;
    const ctrl = new AbortController();
    inFlightControllers.add(ctrl);
    let nextSum;
    try {
      const resp = await fetch('data/summary.json', {
        credentials: 'same-origin', cache: 'no-store', signal: ctrl.signal,
      });
      if (!validResponse(resp, epoch) || !isCurrent()) return false;
      if (!resp.ok) {
        _setMonitorRefreshBanner(`Summary check failed (HTTP ${resp.status}; retaining last valid snapshot)`, true);
        return false;
      }
      nextSum = await resp.json();
      if (!isCurrent()) return false;
    } catch (_err) {
      if (isCurrent()) _setMonitorRefreshBanner('Summary check failed (retaining last valid snapshot)', true);
      return false;
    } finally {
      inFlightControllers.delete(ctrl);
    }
    const nextSig = _idSignature(nextSum);
    if (nextSum?.state === 'unbound' || !nextSum?.project || (currentIdentity && nextSig !== currentIdentity))
      return revokeOnlineSession('Project binding changed');
    const previous = currentSummary;
    currentSummary = nextSum;
    currentIdentity = nextSig;
    const activeDom = _TAB_TO_BUNDLE_DOMAIN[activeTabName()];
    for (const dom of new Set([...Object.keys(previous?.domains || {}), ...domainShaMap.keys()])) {
      const info = nextSum.domains?.[dom];
      if (!info || isDomainEmptyOrNa(dom)) {
        discardDomain(dom);
      } else if (info.state === 'ready' && dom !== activeDom && domainShaMap.has(dom) && domainShaMap.get(dom) !== info.content_sha256) {
        discardDomain(dom);
      }
    }
    _updateObservedMetaInPlace(nextSum);
    if (!activeDom || isDomainEmptyOrNa(activeDom)) {
      _setMonitorRefreshBanner('', false);
      return true;
    }
    const info = nextSum.domains?.[activeDom];
    if (info?.state !== 'ready' || !info.content_sha256) {
      _setMonitorRefreshBanner(`Domain ${activeDom} unavailable; retaining last valid snapshot`, true);
      return false;
    }
    if (domainShaMap.get(activeDom) === info.content_sha256 && decodedBundles.has(activeDom)) {
      _setMonitorRefreshBanner('', false);
      return true;
    }
    staleDomains.add(activeDom);
    if (_hydrateFromEmbeddedSync(activeDom)) {
      _remountActivePanelTable(activeTabName());
      _updateObservedMetaInPlace(nextSum);
      _setMonitorRefreshBanner('', false);
      return true;
    }
    const ok = await _fetchAndInstallDomainBin(activeDom, info, allow404Retry);
    if (isCurrent() && activeDom === _TAB_TO_BUNDLE_DOMAIN[activeTabName()])
      _setMonitorRefreshBanner(ok ? '' : `Failed to fetch updated ${activeDom} data; retaining last valid snapshot`, !ok);
    return ok;
  }


  function injectDecodedBundleForTest(dom, sha, obj) {
    decodedBundles.set(dom, obj);
    domainShaMap.set(dom, sha);
    staleDomains.delete(dom);
    searchCache.clear();
    exportCache.clear();
  }

  function registerInFlightControllerForTest() {
    const c = new AbortController();
    inFlightControllers.add(c);
    return c;
  }

  function viewStorageKey(tab, fallback) {
    if (currentSummary?.project && currentSummary?.scope) {
      return `monitor_view_v25:${currentSummary.project}:${currentSummary.scope}:${tab}`;
    }
    const anyBundle = decodedBundles.get(tab) || decodedBundles.values().next().value;
    if (anyBundle?.project && anyBundle?.scope) {
      return `monitor_view_v25:${anyBundle.project}:${anyBundle.scope}:${tab}`;
    }
    return fallback;
  }

  return {
    bootstrapFromDom,
    hydrateTabSyncIfEmbedded,
    ensureActiveTabHydrated,
    pollSummaryNow,
    purgeAllState,
    isAuthHalted: () => authHalted,
    isDomainEmptyOrNa,
    isManagedOnline: () => Boolean(window.location?.protocol !== 'file:' && currentSummary),
    activeIdentity: () => currentSummary
      ? { project: currentSummary.project, scope: currentSummary.scope, activation_epoch: currentSummary.activation_epoch }
      : null,
    getBundle: dom => decodedBundles.get(dom) || null,
    isDomainStale: dom => staleDomains.has(dom),
    viewStorageKey,
    injectDecodedBundleForTest,
    registerInFlightControllerForTest,
    _getSearchCache: k => searchCache.get(k) || null,
    _setSearchCache: (k, v) => searchCache.set(k, v),
    _getExportCache: k => exportCache.get(k) || null,
    _setExportCache: (k, v) => exportCache.set(k, v),
    debugState: () => ({
      cachedDomains: Array.from(decodedBundles.keys()),
      staleDomains: Array.from(staleDomains),
      searchCacheSize: searchCache.size,
      exportCacheSize: exportCache.size,
      authHalted,
      identity: currentIdentity,
    }),
  };
})();

const spx = makeCtx('spx');
const ibl = makeCtx('ibl');
const nvl = makeCtx('nvl');
const spx_link = makeCtx('spx_link');
const linkContexts = {spx, spx_link, ibl, nvl};

function restoreSortState() {
  const state = readSortState();
  const ztp = state.ztp;
  if (ztp && Number.isInteger(ztp.column)
      && ztp.column >= 0
      && ['text', 'ip', 'status', 'number'].includes(ztp.kind)
      && ['ascending', 'descending'].includes(ztp.direction)) {
    const header = document.getElementById('ztp-tbl')?.tHead?.rows[0]?.cells[ztp.column];
    if (header?.dataset.sortKind === ztp.kind)
      sortZtpStatus(ztp.column, ztp.kind, ztp.direction, false);
  }
  spx.restoreSort(state.spx);
  spx_link.restoreSort(state.spx_link);
  ibl.restoreSort(state.ibl);
  nvl.restoreSort(state.nvl);
}

// -- Column sort entry (called by thead onclick="srt(this,N)") --
function srt(th, col) {
  const panel = th.closest('.panel');
  if (panel && panel.id === 'panel-ibl') ibl.srt(th, col);
  else if (panel && panel.id === 'panel-nvl') nvl.srt(th, col);
  else if (panel && panel.id === 'panel-spx_link') spx_link.srt(th, col);
  else spx.srt(th, col);
}

// -- Drag-to-resize column headers across all tables --
function initColumnResize(scopeRoot = document) {
  scopeRoot.querySelectorAll(
    '.lst-tbl tr.lst-repeat-head th, .link-tbl thead th, .topo-tbl thead tr:first-child th'
  ).forEach(th => {
    if (th.querySelector(':scope > .col-resizer')) return;
    const handle = document.createElement('span');
    handle.className = 'col-resizer';
    handle.title = 'Drag to resize column; double-click to reset auto width';
    th.appendChild(handle);

    handle.addEventListener('mousedown', event => {
      event.preventDefault();
      event.stopPropagation();
      const startX = event.clientX;
      const startWidth = th.getBoundingClientRect().width;
      document.body.classList.add('col-resizing');

      const move = e => {
        const width = Math.max(48, startWidth + e.clientX - startX);
        th.style.width = width + 'px';
        th.style.minWidth = width + 'px';
        th.style.maxWidth = width + 'px';
      };
      const stop = () => {
        document.removeEventListener('mousemove', move);
        document.removeEventListener('mouseup', stop);
        document.body.classList.remove('col-resizing');
      };
      document.addEventListener('mousemove', move);
      document.addEventListener('mouseup', stop);
    });

    handle.addEventListener('click', event => {
      event.preventDefault();
      event.stopPropagation();
    });
    handle.addEventListener('dblclick', event => {
      event.preventDefault();
      event.stopPropagation();
      th.style.removeProperty('width');
      th.style.removeProperty('min-width');
      th.style.removeProperty('max-width');
    });
  });
}

function ensurePanelReady(name) {
  if (_initializedPanels.has(name)) return;
  _initializedPanels.add(name);
  const panel = document.getElementById('panel-' + name);
  if (!panel) return;
  convertDisplayedTimes(panel);
  initColumnResize(panel);
  if (name === 'eth') {
    initSwitchStatus();
  } else if (name === 'ztp') {
    initZtpStatusFilter();
    const sortSt = readSortState().ztp;
    if (sortSt && Number.isInteger(sortSt.column) && sortSt.column >= 0
        && ['text', 'ip', 'status', 'number'].includes(sortSt.kind)
        && ['ascending', 'descending'].includes(sortSt.direction)) {
      const hdr = document.getElementById('ztp-tbl')?.tHead?.rows[0]?.cells[sortSt.column];
      if (hdr?.dataset.sortKind === sortSt.kind) sortZtpStatus(sortSt.column, sortSt.kind, sortSt.direction, false);
    }
  } else if (LINK_REFRESH_TABS.has(name)) {
    if (typeof RefreshCoordinator === 'undefined' || !RefreshCoordinator.isDomainEmptyOrNa(name)) {
      hydrateDeferredTbody(document.getElementById(name + '-tbody'));
    }
    const ctx = linkContexts[name];
    ctx.initCollapse();
    ctx.restoreSort(readSortState()[name]);
    ctx.restoreSessionState();
    ctx.applyFilters();
  } else if (['etop','spx_val','itop'].includes(name)) {
    filterTopology(name + '-topo');
  }
  const savedCollapse = loadCollapseState();
  panel.querySelectorAll(COLLAPSE_TOGGLE_SELECTOR).forEach(el => {
    const key = collapseStateKey(el);
    if (key && savedCollapse[key] && !isCollapseElementClosed(el)) el.click();
  });
  if (name === 'eth') syncGroupLeafCollapseButtons();
  if (LINK_REFRESH_TABS.has(name)) {
    const ctx = linkContexts[name];
    ctx.syncCollapseDevicesButton();
  }
}

let _collapseListenersBound = false;
function bindGlobalCollapseListeners() {
  if (_collapseListenersBound) return;
  _collapseListenersBound = true;
  const remember = event => {
    const element = event.target.closest?.(COLLAPSE_TOGGLE_SELECTOR);
    if (element) window.setTimeout(() => saveCollapseElement(element), 0);
  };
  document.addEventListener('click', remember);
  document.addEventListener('keydown', event => {
    if (event.key === 'Enter' || event.key === ' ') remember(event);
  });
}

// -- Initialization --
RefreshCoordinator.bootstrapFromDom();
convertDisplayedTimes();
bindGlobalCollapseListeners();
initAutoRefresh();
ensurePanelReady(activeTabName());
restoreSortState();
if (window.location?.protocol !== 'file:') {
  _fetchPageHeadSig().then(sig => { _initialPageHeadSig = sig; });
  refreshZtpMonitorControl();
  refreshSwitchCollectionControl();
  refreshYamlBackupControl();
  refreshContinuousCollectionControl();
  refreshContinuousBackupControl();
  refreshManualZtpControl();
  if (typeof refreshAutoScheduleControl === 'function') refreshAutoScheduleControl();
}
document.querySelectorAll('iframe').forEach(frame => {
  frame.addEventListener('load', () => {
    try { convertDisplayedTimes(frame.contentDocument?.body); }
    catch (_error) { /* a future cross-origin diagram remains isolated */ }
  });
});
