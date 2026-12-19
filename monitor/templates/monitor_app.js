// ── Auto-Refresh（两个 Status + 三个 Monitor 页面）──────────────────────────
const TAB_NAMES = ['ztp','eth','etop','spx','itop','ibl','nvl','p2p','air'];
const AUTO_REFRESH_TABS = new Set(['ztp','eth','spx','ibl','nvl']);
const LINK_REFRESH_TABS = new Set(['spx', 'ibl', 'nvl']);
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
    'HTTP 响应未完整到达，提交结果未知；先查看控制状态，确认没有进行中的请求后再决定是否重试。'
  );
  if (originDenied
      && ['127.0.0.1', 'localhost', '[::1]'].includes(hostname)) messages.push(
    '同源安全校验拒绝了这次请求。普通 SSH -L 支持字面 127.0.0.1 和任意合法本机端口，'
    + '但 Host/Origin 必须是同一个本机地址/端口，后端服务端口和认证仍须有效。'
    + 'localhost、IPv6 或其它 127 地址不在该入口范围；请检查实际访问地址，'
    + '也可使用原受管本机代理或管理服务器服务 IPv4 入口。'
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
const PAGE_SOURCE_TIME_ZONE = __TPL_PAGE_SOURCE_TIME_ZONE__;

function sourceWallTimeToDate(dateText, timeText) {
  const dateParts = dateText.replaceAll('/', '-').split('-').map(Number);
  const timeParts = timeText.split(':').map(Number);
  const target = Date.UTC(
    dateParts[0], dateParts[1] - 1, dateParts[2],
    timeParts[0], timeParts[1], timeParts[2] || 0
  );
  let guess = target;
  const formatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: PAGE_SOURCE_TIME_ZONE, year: 'numeric', month: '2-digit',
    day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    hourCycle: 'h23',
  });
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const parts = Object.fromEntries(
      formatter.formatToParts(new Date(guess))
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
  const convert = text => String(text).replace(pattern, (match, dateText, timeText, offset, zulu) => {
    const isoDate = dateText.replaceAll('/', '-');
    const date = offset || zulu
      ? new Date(`${isoDate}T${timeText}${zulu ? 'Z' : offset}`)
      : sourceWallTimeToDate(isoDate, timeText);
    return Number.isNaN(date.valueOf()) ? match : localTimeText(date, timeText.length === 8);
  });
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      const parent = node.parentElement;
      if (!parent || ['SCRIPT', 'STYLE', 'TEXTAREA'].includes(parent.tagName))
        return NodeFilter.FILTER_REJECT;
      pattern.lastIndex = 0;
      const matched = pattern.test(node.nodeValue || '');
      pattern.lastIndex = 0;
      return matched
        ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
    },
  });
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  nodes.forEach(node => { node.nodeValue = convert(node.nodeValue); });
  root.querySelectorAll('[title]').forEach(element => {
    element.title = convert(element.title);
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
  return raw.replace(/[（(]\s*\d+(?:\s*\/\s*\d+)?(?:\s*台)?\s*[）)]\s*$/, '')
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

function tabFromLocation() {
  // The Switch Status filters follow the tab name after '?' (R-027 V2).
  const value = window.location.hash.replace(/^#/, '').split('?')[0].trim().toLowerCase();
  return TAB_NAMES.includes(value) ? value : '';
}

function reloadActiveTab() {
  const tab = activeTabName();
  storageSet(ACTIVE_TAB_KEY, tab);
  // Keep the Switch Status view, buttons, pie tag and search, and the ZTP Status
  // tags and search (R-045), across the reload.
  const target = '#' + tab
    + (tab === 'eth' ? switchHashSuffix() : tab === 'ztp' ? ztpHashSuffix() : '');
  if (window.location.hash !== target)
    window.history.replaceState(null, '', window.location.pathname + window.location.search + target);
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
  setRefreshStatus(tab, `${remaining}s`);
}

function scheduleAutoRefresh() {
  clearRefreshTimers();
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
    if (button) { button.textContent = '结束 ZTP 监控'; button.classList.add('running'); button.disabled = false; }
    if (label) label.textContent = '运行中';
  } else if (ztpMonitorState === 'paused') {
    if (button) { button.textContent = '开始 ZTP 监控'; button.classList.add('paused'); button.disabled = false; }
    if (label) label.textContent = '已暂停';
  } else {
    if (button) { button.textContent = '监控未运行'; button.disabled = true; }
    if (label) label.textContent = '需按当前后端恢复';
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
    if (button) { button.textContent = '控制不可用'; button.disabled = true; }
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
    window.alert(`ZTP 监控控制结果：${formatControlError(error)}`);
    await refreshZtpMonitorControl();
  }
}

async function requestSwitchCollection() {
  const button = document.getElementById('switch-collect-button');
  if (!button || continuousCollectionEnabled || switchCollectionCooling
      || ['queued', 'collecting', 'stopped'].includes(switchCollectionState)) return;
  const action = 'collect';
  button.disabled = true;
  button.textContent = '提交中…';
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
    window.setTimeout(pollSwitchCollection, 1000);
  } catch (error) {
    window.alert(`信息收集请求结果：${formatControlError(error)}`);
    await refreshSwitchCollectionControl();
  }
}

function failedDeviceSummary(payload) {
  const failures = Array.isArray(payload?.failed_devices)
    ? payload.failed_devices : [];
  const names = failures.map(item => String(item?.hostname || '').trim())
    .filter(Boolean);
  const count = Number.isInteger(payload?.failed_count)
    ? payload.failed_count : names.length;
  return `${count} 台失败${names.length ? `：${names.join('、')}` : ''}`;
}

function renderSwitchCollectionControl(payload) {
  const button = document.getElementById('switch-collect-button');
  const label = document.getElementById('switch-collect-state');
  if (!button || !label) return;
  const alive = payload?.process_alive === true;
  switchCollectionState = alive ? (payload?.state || 'idle') : 'stopped';
  const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
  switchCollectionCooling = remaining > 0;
  if (['queued', 'collecting'].includes(switchCollectionState)) {
    button.textContent = '信息收集中…';
    button.disabled = true;
    label.textContent = '收集中';
  } else if (switchCollectionState === 'stopped') {
    button.textContent = '收集服务未运行';
    button.disabled = true;
    label.textContent = '需按当前后端恢复';
  } else if (switchCollectionCooling) {
    button.textContent = '信息收集冷却中';
    button.disabled = true;
    label.textContent = switchCollectionState === 'partial'
      ? `完成但有警告（${failedDeviceSummary(payload)}）；10 分钟冷却中，约 ${Math.ceil(remaining / 60)} 分钟后可用`
      : `Switch：10 分钟冷却中，约 ${Math.ceil(remaining / 60)} 分钟后可用`;
    window.setTimeout(refreshSwitchCollectionControl, Math.min(remaining, 60) * 1000);
  } else {
    button.textContent = '信息收集';
    button.disabled = false;
    if (switchCollectionState === 'success') {
      if (payload?.cooldown_skipped) {
        label.textContent = `10 分钟冷却中：复用 ${payload?.last_success_at || '最近成功结果'}；`
          + `下次允许 ${payload?.next_allowed_at || '—'}`;
      } else {
        label.textContent = `上次成功：${payload?.finished_at || payload?.updated_at || '—'}`;
      }
    } else if (switchCollectionState === 'partial') {
      label.textContent = `完成但有警告：${failedDeviceSummary(payload)}`;
    } else if (switchCollectionState === 'failed') {
      const detail = payload?.failed_count ? failedDeviceSummary(payload)
        : (payload?.reason || '未知原因');
      label.textContent = `上次失败：${detail}`;
    } else {
      label.textContent = '可手工采集';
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
    renderSwitchCollectionControl(await response.json());
    return true;
  } catch (error) {
    const button = document.getElementById('switch-collect-button');
    const label = document.getElementById('switch-collect-state');
    switchCollectionState = 'stopped';
    if (button) { button.textContent = '收集控制不可用'; button.disabled = true; }
    if (label) label.textContent = String(error.message || error);
    return false;
  }
}

async function pollSwitchCollection() {
  if (!await refreshSwitchCollectionControl()) return;
  if (['queued', 'collecting'].includes(switchCollectionState)) {
    window.setTimeout(pollSwitchCollection, 2000);
  } else if (['success', 'partial'].includes(switchCollectionState)) {
    reloadActiveTab();
  }
}

function openYamlBackupDialog(mode = 'manual') {
  if (continuousBackupEnabled && mode === 'manual') return;
  yamlBackupDialogMode = mode;
  const dialog = document.getElementById('yaml-backup-dialog');
  const input = document.getElementById('yaml-backup-password');
  const title = document.getElementById('yaml-backup-dialog-title');
  if (!dialog || !input) return;
  input.value = '';
  if (title) title.textContent = mode === 'continuous'
    ? '启动持续备份' : '配置备份';
  dialog.showModal();
  input.focus();
}

function closeYamlBackupDialog() {
  const dialog = document.getElementById('yaml-backup-dialog');
  const input = document.getElementById('yaml-backup-password');
  if (input) input.value = '';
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

async function submitYamlBackupDialog(event) {
  event.preventDefault();
  const input = document.getElementById('yaml-backup-password');
  const password = input?.value || '';
  if (input) input.value = '';
  const dialog = document.getElementById('yaml-backup-dialog');
  if (dialog?.open) dialog.close();
  if (yamlBackupDialogMode === 'continuous') await requestContinuousBackupStart(password);
  else await requestYamlBackup(password);
}

async function requestYamlBackup(password) {
  const button = document.getElementById('yaml-backup-button');
  if (!button || continuousBackupEnabled || yamlBackupCooling
      || ['queued', 'collecting'].includes(yamlBackupState)) return;
  button.disabled = true;
  button.textContent = '提交中…';
  try {
    const body = new URLSearchParams({action: 'yaml_backup'});
    body.set('password', password);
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
    window.setTimeout(pollYamlBackup, 1000);
  } catch (error) {
    window.alert(`配置备份请求结果：${formatControlError(error)}`);
    await refreshYamlBackupControl();
  }
}

function renderYamlBackupControl(payload) {
  const button = document.getElementById('yaml-backup-button');
  const label = document.getElementById('yaml-backup-state');
  if (!button || !label) return;
  const alive = payload?.process_alive === true;
  yamlBackupState = alive ? (payload?.state || 'idle') : 'stopped';
  const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
  yamlBackupCooling = remaining > 0;
  if (['queued', 'collecting'].includes(yamlBackupState)) {
    button.textContent = '配置备份运行中…';
    label.textContent = 'YAML：收集中';
  } else if (yamlBackupState === 'stopped') {
    button.textContent = '配置备份不可用';
    label.textContent = 'YAML：服务未运行';
  } else if (yamlBackupCooling) {
    button.textContent = '配置备份冷却中';
    label.textContent = yamlBackupState === 'partial'
      ? `YAML：完成但有警告（${failedDeviceSummary(payload)}）；10 分钟冷却中，约 ${Math.ceil(remaining / 60)} 分钟后可用`
      : `YAML：10 分钟冷却中，约 ${Math.ceil(remaining / 60)} 分钟后可用`;
    window.setTimeout(refreshYamlBackupControl, Math.min(remaining, 60) * 1000);
  } else {
    button.textContent = '配置备份';
    label.textContent = yamlBackupState === 'partial'
      ? `YAML：完成但有警告（${failedDeviceSummary(payload)}）`
      : (yamlBackupState === 'failed'
        ? `YAML：上次失败（${payload?.failed_count ? failedDeviceSummary(payload) : (payload?.reason || '未知原因')}）`
        : `YAML：${yamlBackupState === 'success' ? '上次成功' : '可手工备份'}`);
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
    renderYamlBackupControl(await response.json());
    return true;
  } catch (error) {
    yamlBackupState = 'stopped';
    const label = document.getElementById('yaml-backup-state');
    if (label) label.textContent = `YAML：${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

async function pollYamlBackup() {
  if (!await refreshYamlBackupControl()) return;
  if (['queued', 'collecting'].includes(yamlBackupState))
    window.setTimeout(pollYamlBackup, 2000);
  else if (['success', 'partial'].includes(yamlBackupState))
    reloadActiveTab();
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
        label.textContent = '持续收集：本轮运行中';
      } else if (continuousCollectionState === 'stopping') {
        label.textContent = '持续收集：停止中，等待当前信息收集完成';
      } else if (continuousCollectionState === 'waiting') {
        const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
        label.textContent = remaining > 0
          ? `持续收集：等待收集冷却结束（约 ${Math.ceil(remaining / 60)} 分钟）`
          : '持续收集：已排队，等待信息收集完成';
      } else {
      label.textContent = `持续收集：已启用（${payload?.interval_minutes || __TPL_MIN_CONT_INTERVAL_MINUTES__} 分钟）`;
      }
    } else {
      label.textContent = '持续收集：未启用';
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
        label.textContent = '持续备份：本轮运行中';
      } else if (continuousBackupState === 'stopping') {
        label.textContent = '持续备份：停止中，等待当前配置备份完成';
      } else if (continuousBackupState === 'waiting') {
        const remaining = Math.max(0, Number(payload?.remaining_seconds) || 0);
        label.textContent = remaining > 0
          ? `持续备份：等待备份冷却结束（约 ${Math.ceil(remaining / 60)} 分钟）`
          : '持续备份：已排队，等待配置备份完成';
      } else {
      label.textContent = `持续备份：已启用（${payload?.interval_minutes || __TPL_MIN_CONT_BACKUP_INTERVAL_MINUTES__} 分钟）`;
      }
    } else {
      label.textContent = '持续备份：未启用';
    }
  }
  renderCollectionControls();
  convertDisplayedTimes(label);
}

function renderCollectionControls() {
  const collectButton = document.getElementById('switch-collect-button');
  const backupButton = document.getElementById('yaml-backup-button');
  const continuousCollectionButton = document.getElementById('continuous-collection-button');
  const continuousBackupButton = document.getElementById('continuous-backup-button');
  const collectionInterval = document.getElementById('continuous-collection-interval');
  const backupInterval = document.getElementById('continuous-backup-interval');
  const collectionBusy = ['queued', 'collecting', 'stopping'].includes(switchCollectionState);
  const backupBusy = ['queued', 'collecting'].includes(yamlBackupState);
  if (collectButton) {
    collectButton.disabled = continuousCollectionEnabled || collectionBusy
      || switchCollectionCooling || switchCollectionState === 'stopped';
  }
  if (backupButton) backupButton.disabled = continuousBackupEnabled
    || yamlBackupCooling || backupBusy || yamlBackupState === 'stopped';
  if (continuousCollectionButton) {
    continuousCollectionButton.textContent = continuousCollectionState === 'stopping'
      ? '停止中…' : (continuousCollectionEnabled ? '停止后续持续收集' : '持续收集');
    continuousCollectionButton.disabled = continuousCollectionState === 'unknown'
      || continuousCollectionState === 'stopping'
      || (!continuousCollectionEnabled && collectionBusy);
  }
  if (continuousBackupButton) {
    continuousBackupButton.textContent = continuousBackupState === 'stopping'
      ? '停止中…' : (continuousBackupEnabled ? '停止后续持续备份' : '持续备份');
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
    window.alert(`循环间隔必须是 ${minimum} 到 ${maximum} 分钟的整数`);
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
    window.setTimeout(pollContinuousCollection, 1000);
  } catch (error) {
    window.alert(`持续收集启动请求结果：${formatControlError(error)}`);
    await refreshContinuousCollectionControl();
  }
}

async function requestContinuousBackupStart(password) {
  const interval = continuousInterval('continuous-backup-interval');
  if (interval === null) return;
  const body = new URLSearchParams({
    action: 'continuous_backup_start', interval_minutes: String(interval),
  });
  body.set('password', password);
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
    window.setTimeout(pollContinuousBackup, 1000);
  } catch (error) {
    window.alert(`持续备份启动请求结果：${formatControlError(error)}`);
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
    window.setTimeout(pollContinuousCollection, 1000);
  } catch (error) {
    window.alert(`持续收集停止请求结果：${formatControlError(error)}`);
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
    if (label) label.textContent = `持续收集：${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

async function pollContinuousCollection() {
  if (!await refreshContinuousCollectionControl()) return;
  if (continuousCollectionEnabled || continuousCollectionState === 'stopping')
    window.setTimeout(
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
    window.setTimeout(pollContinuousBackup, 1000);
  } catch (error) {
    window.alert(`持续备份停止请求结果：${formatControlError(error)}`);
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
    if (label) label.textContent = `持续备份：${error.message || error}`;
    renderCollectionControls();
    return false;
  }
}

async function pollContinuousBackup() {
  if (!await refreshContinuousBackupControl()) return;
  if (continuousBackupEnabled || continuousBackupState === 'stopping')
    window.setTimeout(
      pollContinuousBackup,
      continuousBackupState === 'running' ? 2000 : 30000,
    );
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
  if (source.endsWith('_cli')) return isReset ? 'CLI 重置' : 'CLI 手工';
  return isReset ? '页面重置' : '页面手工';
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
    && ['', 'eth', 'eth_spx', 'spx', 'air'].includes(deviceType);
  // A reset intentionally uses baseline=0/expected=1.  Therefore the old
  // report's round 1 does not prove progress.  Keep the waiting overlay until
  // the rendered report carries this reset's accepted cycle marker; from that
  // point onward the report is authoritative and may reveal stages gradually.
  if (!force && isReset && resetReportMatchesIntent(row, deviceState)) return;
  if (!force && !isReset && renderedRound > baselineRound) return;
  const pending = '<span class="ztp-state ztp-pending">等待</span>'
    + '<span class="ztp-event-time">—</span>';
  row.querySelectorAll('[data-ztp-stage]').forEach(cell => {
    const stage = cell.dataset.ztpStage;
    const expected = Number(deviceState?.expected_round || (isReset ? 1 : baselineRound + 1));
    const sourceLabel = manualTriggerSourceLabel(deviceState, isReset);
    if (stage === 'dhcp') {
      cell.innerHTML = directCumulusBootstrap
        ? `<span class="ztp-state ztp-skipped">跳过${expected}</span><span class="ztp-event-time">—</span>`
        : `<span class="ztp-state ztp-pending">等待${expected}</span><span class="ztp-event-time">—</span>`;
    } else if (stage === 'progress') {
      cell.innerHTML = '<strong>0%</strong><div class="ztp-progress"><i style="width:0%"></i></div>';
    } else if (stage === 'overall') {
      cell.innerHTML = '<div class="ztp-overall-meta">'
        + `<div class="ztp-meta-row ztp-overall-result"><span class="ztp-state ztp-running">${isReset ? '重置中' : '进行中'}${expected}</span><span class="ztp-write-time">来源：${sourceLabel}</span></div>`
        + `<div class="ztp-meta-row"><span class="ztp-write-time">检查：等待状态刷新</span><span class="ztp-diagnosis">原因：${isReset ? '手工重置：等待系统重启并重新进入 ZTP' : '手工 ZTP：等待新一轮状态'}</span></div>`
        + '</div>';
    } else {
      cell.innerHTML = `<span class="ztp-state ztp-pending">等待${expected}</span><span class="ztp-event-time">—</span>`;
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
  const pending = '<span class="ztp-state ztp-pending">等待</span>'
    + '<span class="ztp-event-time">—</span>';
  row.querySelectorAll('[data-ztp-stage]').forEach(cell => {
    const stage = cell.dataset.ztpStage;
    if (stage === 'dhcp') return;
    if (stage === 'bootstrap') {
      cell.innerHTML = '<span class="ztp-state ztp-failed">失败</span>'
        + `<span class="ztp-event-time">${deviceState?.updated_at || '—'}</span>`;
    } else if (stage === 'progress') {
      cell.innerHTML = '<strong>0%</strong><div class="ztp-progress"><i style="width:0%"></i></div>';
    } else if (stage === 'overall') {
      cell.innerHTML = '<div class="ztp-overall-meta">'
        + `<div class="ztp-meta-row ztp-overall-result"><span class="ztp-state ztp-failed">失败${expectedRound}</span><span class="ztp-write-time">来源：${sourceLabel}</span></div>`
        + `<div class="ztp-meta-row"><span class="ztp-write-time">检查：${deviceState?.updated_at || '—'}</span><span class="ztp-diagnosis"></span></div>`
        + '</div>';
      const diagnosis = cell.querySelector('.ztp-diagnosis');
      if (diagnosis) {
        diagnosis.textContent = '原因：' + (
          deviceState?.reason || (isReset ? '手工重置触发失败' : '手工 ZTP 触发失败')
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
      timeSyncButton.textContent = timeSyncBusy ? '同步中…'
        : (device?.state === 'time_sync_success' ? '再次同步'
          : (device?.state === 'failed' && device?.operation === 'time-sync'
            ? '重试时间同步' : '时间同步'));
    }
    if (configSyncButton) {
      configSyncButton.disabled = !alive || !manualEligible || workerBusy
        || previewReady;
      configSyncButton.classList.toggle('running', configSyncBusy);
      configSyncButton.textContent = configSyncBusy ? '同步中…'
        : (device?.state === 'config_sync_success' ? '再次同步'
          : (device?.state === 'failed' && configSyncOperation
            ? '重试配置同步' : '配置同步'));
    }
    if (configSyncCell) {
      const label = !manualEligible ? '未知（未绑定身份）'
        : configSyncBusy ? '同步中'
        : device?.state === 'config_sync_success' ? '已同步'
        : (device?.state === 'failed' && configSyncOperation) ? '失败'
        : '未同步';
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
      ? '重新获取 DHCP/ZTP' : '手工 ZTP';
    if (!manualEligible) {
      button.textContent = managedDiscovery
        ? 'DHCP 重新获取（先绑定）' : '需要人工识别';
    } else {
      button.textContent = previewing
        ? (canceling ? '正在取消预检…' : '正在生成差异…')
        : previewReady ? '查看差异并确认'
        : active
        ? (activeOperation === 'reset' ? 'ZTP不可用' : (activeSource === 'manual_cli' ? 'CLI执行中…' : 'ZTP执行中…'))
        : failedAttempt ? `重试${idleLabel}` : idleLabel;
    }
    if (resetButton) resetButton.textContent = active
      ? (activeOperation === 'reset' ? '重置执行中…' : '重置不可用')
      : (failedAttempt && activeOperation === 'reset' ? '重试手工重置' : '手工重置');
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
  if (!alive) label.textContent = '手工 ZTP：需按当前后端恢复';
  else if (activeDevices.length) {
    const names = activeDevices.map(device => device.hostname).filter(Boolean);
      const resetting = activeDevices.filter(device => String(device.operation || '') === 'reset').length;
      label.textContent = `${resetting ? '重置/ZTP' : 'ZTP'} 执行中：${activeDevices.length} 台（${names.join('、')}）`;
  } else if (timeSyncDevices.length) {
    label.textContent = `交换机时间同步中：${timeSyncDevices.map(item => item.hostname).join('、')}`;
  } else if (configSyncDevices.length) {
    label.textContent = `交换机配置同步中：${configSyncDevices.map(item => item.hostname).join('、')}`;
  } else if (cancellingDevices.length) {
    label.textContent = `正在取消配置差异预检：${cancellingDevices.length} 台`;
  } else if (previewDevices.length) {
    label.textContent = `配置差异预检完成，等待确认：${previewDevices.length} 台`;
  } else {
    const terminal = Object.values(manualZtpStates)
      .filter(device => ['success', 'failed'].includes(device?.state))
      .sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')))[0];
    if (terminal?.state === 'success')
      label.textContent = terminal.operation === 'reset'
        ? `重置后 ZTP 已完成：${terminal.hostname || ''}（第 ${terminal.completed_round || terminal.expected_round || '?'} 轮）`
        : `ZTP 已完成：${terminal.hostname || ''}（第 ${terminal.completed_round || terminal.expected_round || '?'} 轮）`;
    else if (terminal?.state === 'failed')
      label.textContent = `手工${terminal.operation === 'reset' ? '重置' : ' ZTP'}失败：${terminal.hostname || ''}：${terminal.reason || '未知原因'}`;
    else label.textContent = '手工 ZTP：可用';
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
    if (label) label.textContent = `手工 ZTP 控制不可用：${error.message || error}`;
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
      `将通过身份校验后的 SSH，在 ${hostname} 上执行固定无参数 helper，`
      + '从已渲染的管理服务器 ZTP URL 读取 HTTP Date 并设置系统时间；完成后会独立复测。继续？'
  )) return;
  button.disabled = true;
  try {
    const payload = await postManualZtpControl(
      `action=time-sync&hostname=${encodeURIComponent(hostname)}`
    );
    renderManualZtpControl(payload);
    scheduleManualZtpPoll(1000);
  } catch (error) {
    window.alert(`时间同步提交结果：${formatControlError(error)}`);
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
    window.alert('预检结果缺少 operation_id/trigger_id，拒绝确认，请重新预检。');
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
      + (summary.truncated ? '\n  - …（其余路径已省略）' : '')
    : '  - 无结构差异';
  const runtimeMatch = summary.runtime_matches_latest;
  const runtimeMatchText = runtimeMatch === true ? '是'
    : (runtimeMatch === false ? '否' : '未知');
  const reasonText = String(summary.comparison_reason || device.comparison_reason || '');
  const warningText = warnings.length
    ? `\n警告：\n${warnings.map(item => `  - ${item}`).join('\n')}`
    : '';
  const effective = String(device.effective_operation || device.operation || 'ztp');
  const requested = String(device.requested_operation || 'trigger');
  const effectText = effective === 'reset'
    ? '实际操作：nv action reset system factory-default force；系统配置和日志会被清除，设备随后重启。'
    : effective === 'replace-config'
    ? '实际操作：完整 nv config replace；本机手工配置若未出现在新生成配置中，将被删除。'
    : (['ib', 'nvl'].includes(String(button.dataset.deviceType || '').toLowerCase())
      ? '实际操作：NVOS ZTP force；会重新经历 DHCP/NVOS bootstrap。'
      : '实际操作：Cumulus 手工 bootstrap；不会伪造 DHCP 阶段。');
  const accepted = window.confirm(
    `只读预检已完成：${hostname}
`
    + `请求：${requested}；${effectText}
`
    + '比较来源：设备当前 nv config show 的规范化 NVUE 配置\n'
    + `设备当前运行配置是否与 latest 一致：${runtimeMatchText}
`
    + (reasonText ? `原因：${reasonText}
` : '')
    + `当前运行态新增行 ${summary.added_lines || 0}，删除行 ${summary.removed_lines || 0}${warningText}

`
    + `当前运行配置变化路径（不显示配置值）：
${pathText}

`
    + '确认后后台会用同一 ID 和服务端指纹重新预检；任何运行态配置、applied receipt、发布或身份变化都会拒绝执行。继续？'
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
      window.alert(`取消预检提交结果：${formatControlError(error)}`);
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
    window.alert(`确认提交结果：${formatControlError(error)}`);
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
  const operationLabel = action === 'renew' ? '重新获取 DHCP/ZTP'
    : action === 'reset' ? '手工重置'
    : action === 'replace-config' ? '配置同步' : '手工 ZTP';
  if (!window.confirm(
      `即将对 ${hostname} 开始只读预检（${operationLabel}）。
`
      + '本阶段只核验 release/MAC/SSH 并比较 nv config show，不会修改或重启设备。继续？'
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
    window.alert(`${operationLabel}预检提交结果：${formatControlError(error)}`);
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
  if (busy) scheduleManualZtpPoll(2000);
  else reloadActiveTab();
}

function scheduleManualZtpPoll(delay) {
  if (manualZtpPollTimer !== null) window.clearTimeout(manualZtpPollTimer);
  manualZtpPollTimer = window.setTimeout(() => {
    manualZtpPollTimer = null;
    pollManualZtp();
  }, delay);
}

// ── 选项卡切换 ───────────────────────────────────────────────────────────────
function switchTab(name, persist = true) {
  document.querySelectorAll('.tab').forEach((b, i) =>
    b.classList.toggle('active', TAB_NAMES[i] === name));
  document.querySelectorAll('.panel').forEach(p =>
    p.classList.toggle('active', p.id === 'panel-' + name));
  if (persist) {
    storageSet(ACTIVE_TAB_KEY, name);
    window.history.replaceState(
      null, '', window.location.pathname + window.location.search + '#' + name
    );
  }
  scheduleAutoRefresh();
}

// ── ZTP Status 行头子状态筛选（R-045 V6，指导 8.27）────────────────────────────
// 标签键＝范围|状态（范围是环境，或 环境__wave）；行显示＝（无标签或命中任一标签）且
// 命中搜索。计数由 Python 写在 data-count，JS 只按 data-* 做并集、交集。
const ZTP_HASH_KEYS = __TPL_ZTP_HASH_KEYS__;
const ZTP_FILTER_STATUSES = __TPL_ZTP_FILTER_STATUSES__;
let ztpStatusTags = [];

function ztpStatusButton(tag) {
  const [scope, status] = String(tag).split('|');
  return Array.from(document.querySelectorAll('#panel-ztp button.ztp-chip'))
    .find(button => button.dataset.scope === scope && button.dataset.status === status) || null;
}

function filterZtpStatus() {
  const q = (document.getElementById('ztp-search')?.value || '').trim().toLowerCase();
  const searchHit = row => !q || (row.dataset.search || '').includes(q);
  let visible = 0;
  document.querySelectorAll('#panel-ztp .ztp-row').forEach(row => {
    const show = searchHit(row) && (!ztpStatusTags.length || ztpStatusTags.some(tag => {
      const [scope, status] = tag.split('|');
      return (row.dataset.environment === scope || row.dataset.group === scope)
        && row.dataset.overall === status;
    }));
    row.classList.toggle('hidden', !show);
    if (show) visible++;
  });
  // 只由搜索词造成的空分组照旧隐藏；按状态标签筛选时行头始终显示。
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
    chip.textContent = button.dataset.scopeLabel + ' · ' + button.textContent + ' ';
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'switch-tag-remove';
    remove.textContent = '×';
    remove.onclick = () => removeZtpStatusTag(tag);
    chip.appendChild(remove);
    bar.appendChild(chip);
  });
  if (ztpStatusTags.length) {
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.textContent = '清除全部';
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
    || raw === '' || raw === '—' || raw.toLowerCase() === 'n/a';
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

function toggleTopologySection(header) {
  const section = header.closest('.topo-section');
  if (!section) return;
  const collapsed = section.classList.toggle('collapsed');
  header.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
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
  const shorthandExclude = filter.startsWith('!') || filter.startsWith('！');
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
  return filter.replace(/^[!！]/, '').trim() !== '';
}

function resetTopologyFilters(prefix) {
  const panel = document.getElementById('panel-' + prefix.split('-')[0]);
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
  filterTopology(prefix);
}

function filterTopology(prefix) {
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
    const sectionCategory = section.dataset.category || '';
    const categoryOk = category === 'all' || category === sectionCategory;
    let sectionVisible = 0;
    const dataRows = section.querySelectorAll('tr.topo-row');
    const columnFilters = Array.from(section.querySelectorAll('.topo-col-filter'));
    const hasColumnFilter = columnFilters.some(input => hasTopologyFilterTerm(input.value));
    columnFilters.forEach(input =>
      input.classList.toggle('filter-active', hasTopologyFilterTerm(input.value)));
    dataRows.forEach(row => {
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
      const show = categoryOk && statusOk && searchOk && columnsOk;
      row.classList.toggle('hidden', !show);
      total++;
      if (show) { visible++; sectionVisible++; }
    });
    const noMatch = section.querySelector('.topo-no-match');
    if (noMatch) noMatch.classList.toggle('hidden', !(hasColumnFilter && sectionVisible === 0));
    const showEmpty = categoryOk && dataRows.length === 0 && !hasTopologyFilterTerm(search)
      && status === 'all' && !hasColumnFilter;
    section.classList.toggle(
      'hidden', !categoryOk || (sectionVisible === 0 && !showEmpty && !hasColumnFilter)
    );
    const count = section.querySelector('.topo-section-count');
    if (count) {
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
  if (info) info.textContent = `${visible} / ${total} 条`;
}

function toggleListEnvironment(header) {
  const collapsed = header.classList.toggle('collapsed');
  header.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  let sibling = header.nextElementSibling;
  while (sibling && !sibling.classList.contains('lst-env')) {
    sibling.classList.toggle('lst-env-hidden', collapsed);
    sibling = sibling.nextElementSibling;
  }
}

function handleListEnvironmentKey(event, header) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    toggleListEnvironment(header);
  }
}

function toggleListSwitchType(header) {
  const collapsed = header.classList.toggle('collapsed');
  header.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  let sibling = header.nextElementSibling;
  while (sibling && !sibling.classList.contains('lst-sec') &&
         !sibling.classList.contains('lst-env')) {
    sibling.classList.toggle('lst-switch-hidden', collapsed);
    sibling = sibling.nextElementSibling;
  }
}

function handleListSwitchTypeKey(event, header) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    toggleListSwitchType(header);
  }
}

// ── Tab1: 子类折叠 ───────────────────────────────────────────────────────────
function _syncNestedCatCollapsedVisibility() {
  const stack = [];
  Array.from(document.getElementById('lst-body')?.children || []).forEach(row => {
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
  tr.classList.toggle('collapsed');
  _syncNestedCatCollapsedVisibility();
}


// ── Tab1: Switch Status 饼图 / 列表、组按钮、饼图标签与地址栏 hash ─────────────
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
let switchState = {view: 'pie', q: '', pie: '', btn: {}};

function switchGroupExists(group) {
  return !!group && Array.from(document.querySelectorAll('tr.lst-grp'))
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
        if (switchGroupExists(group) && SWITCH_GROUP_BUTTONS.includes(button) && button !== 'all')
          state.btn[group] = button;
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
  const buttons = Object.entries(switchState.btn)
    .filter(([, button]) => button && button !== 'all')
    .map(([group, button]) => group + ':' + button);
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
  document.getElementById('pie-view').style.display = chosen === 'pie' ? '' : 'none';
  document.getElementById('list-view').style.display = chosen === 'list' ? '' : 'none';
  document.getElementById('btn-pie').classList.toggle('active', chosen === 'pie');
  document.getElementById('btn-list').classList.toggle('active', chosen === 'list');
  if (persist) {
    storageSet(SWITCH_VIEW_KEY, chosen);
    writeSwitchHash();
  }
  applySwitchFilters();
}

function switchRowMatchesButton(row, button) {
  if (!button || button === 'all') return true;
  if (button === 'check') return row.dataset.bucket !== 'ok';
  if (button === 'upgrade') return row.dataset.upgrade === '1';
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

function applySwitchFilters() {
  const q = switchState.q.trim().toLowerCase();
  const search = document.getElementById('eth-search');
  if (search && search.value !== switchState.q) search.value = switchState.q;
  const [pieGroup, pieCat, pieBucket] = switchState.pie ? switchState.pie.split('|') : ['', '', ''];
  document.querySelectorAll('#lst-body tr.lst-row').forEach(row => {
    let visible = !q || (row.dataset.hn || '').includes(q);
    const group = row.dataset.group || '';
    if (visible && group) {
      visible = group === pieGroup
        ? row.dataset.cat === pieCat && row.dataset.bucket === pieBucket
        : switchRowMatchesButton(row, switchState.btn[group]);
    }
    row.classList.toggle('hidden', !visible);
  });
  const filtering = !!(q || switchState.pie || Object.keys(switchState.btn).length);
  document.querySelectorAll('#lst-body tr.lst-cat').forEach(cat => {
    cat.classList.toggle('hidden', filtering && !switchCatHasVisibleRow(cat));
  });
  document.querySelectorAll('#lst-body tr.lst-sec').forEach(section => {
    const group = section.dataset.group || '';
    const own = group && (pieGroup === group || switchState.btn[group]);
    const hide = filtering && !own && !switchSectionHasVisibleRow(section, ['lst-sec', 'lst-env']);
    section.classList.toggle('hidden', hide);
    let sibling = section.nextElementSibling;
    while (sibling && (sibling.classList.contains('lst-btns')
                       || sibling.classList.contains('lst-repeat-head'))) {
      sibling.classList.toggle('hidden', hide);
      sibling = sibling.nextElementSibling;
    }
  });
  document.querySelectorAll('button.grp-btn').forEach(button => {
    const group = button.dataset.group;
    const selected = pieGroup === group ? '' : (switchState.btn[group] || 'all');
    button.classList.toggle('grp-active', button.dataset.button === selected);
  });
  const tag = document.getElementById('switch-pie-tag');
  if (tag) {
    tag.textContent = '';
    if (switchState.pie) {
      const figure = switchPieFigure(pieGroup, pieCat);
      const chip = document.createElement('span');
      chip.className = 'switch-tag';
      chip.textContent = '饼图：' + (figure?.dataset.label || pieCat) + ' · '
        + (SWITCH_BUCKET_LABELS[pieBucket] || pieBucket) + ' ';
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'switch-tag-remove';
      remove.textContent = '×';
      remove.onclick = removeSwitchPieTag;
      chip.appendChild(remove);
      tag.appendChild(chip);
    }
  }
}

function selectPieSlice(element) {
  const figure = element.closest('figure.pie');
  if (!figure || !SWITCH_BUCKETS.includes(element.dataset.bucket)) return;
  switchState.pie = [figure.dataset.group, figure.dataset.cat, element.dataset.bucket].join('|');
  delete switchState.btn[figure.dataset.group];
  setView('list');
}

function selectGroupButton(button) {
  if (button.disabled) return;
  const group = button.dataset.group;
  if (switchState.pie.split('|')[0] === group) switchState.pie = '';
  if (button.dataset.button === 'all') delete switchState.btn[group];
  else switchState.btn[group] = button.dataset.button;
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
  applySwitchFilters();
  writeSwitchHash();
}

function toggleProblemsFirst(checkbox) {
  document.querySelectorAll('#lst-body tr.lst-cat').forEach(cat => {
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
  const names = Array.from(document.querySelectorAll('#lst-body tr.lst-row'))
    .filter(row => !row.classList.contains('hidden') && row.offsetParent !== null)
    .map(row => row.dataset.hostname);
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

// ── P7-1: 分类型显示列菜单（7 个公共固定列不可隐藏，localStorage 独立持久化）────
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

  document.querySelectorAll(`#lst-body tr.lst-repeat-head[data-family="${family}"] th[data-col]`).forEach(th => {
    th.classList.toggle('sw-col-hidden', !visible.has(th.dataset.col));
  });
  document.querySelectorAll(`#lst-body tr.lst-row[data-family="${family}"]`).forEach(row => {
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
  document.querySelectorAll(`.sw-col-picker[data-family="${family}"] input[data-col]`).forEach(inp => {
    const colSpec = specs.find(c => c.key === inp.dataset.col);
    inp.checked = colSpec?.fixed ? true : visible.has(inp.dataset.col);
  });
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
  ['eth', 'ib', 'nvl'].forEach(family => applyFamilyColumns(family));
  document.addEventListener('click', event => {
    document.querySelectorAll('details.sw-col-picker[open]').forEach(picker => {
      if (!picker.contains(event.target)) picker.removeAttribute('open');
    });
  });
}

// ── P7-4: 未归类已登记设备浏览器本地手工归类（不改后端与饼图统计）────────────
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
  td.textContent = `${catLabel}（手工归类）`;
  catTr.appendChild(td);
  tbody.insertBefore(catTr, insertBeforeNode);
  return catTr;
}

function applyManualReclassifications() {
  const tbody = document.getElementById('lst-body');
  if (!tbody || !SWITCH_RECLASS_META?.eligible_devices) return;
  const map = loadManualReclassMap();

  document.querySelectorAll('#lst-body tr.lst-row[data-reclass-eligible="1"]').forEach(row => {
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
        badge.textContent = '手工';
        ctrl.appendChild(badge);
      }
      const sel = document.createElement('select');
      sel.className = 'sw-reclass-select';
      sel.title = '浏览器本地手工归类（不修改后端与饼图统计）';
      const defOpt = document.createElement('option');
      defOpt.value = '';
      defOpt.textContent = validAssigned ? '切换子类…' : '手工归类…';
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
        rst.textContent = '恢复自动';
        rst.onclick = () => resetManualReclassification(host);
        ctrl.appendChild(rst);
      }
    }
  });

  // Clean up empty dynamically created manual cat rows
  document.querySelectorAll('#lst-body tr.lst-manual-cat').forEach(catRow => {
    const next = catRow.nextElementSibling;
    if (!next || !next.classList.contains('lst-row')) catRow.remove();
  });
  ['eth', 'ib', 'nvl'].forEach(family => applyFamilyColumns(family));
}

function initSwitchStatus() {
  document.querySelectorAll('#lst-body tr.lst-row').forEach((row, index) => {
    row.dataset.order = String(index);
  });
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


// ── Tab2/3: 链路通用逻辑工厂 ─────────────────────────────────────────────────
const MONITOR_LINK_META = __MONITOR_LINK_META__;
const SWITCH_XLSX_PAYLOAD = __SWITCH_XLSX_PAYLOAD__;
const BRINGUP_PROGRESS = __BRINGUP_PROGRESS__;

// ── Switch Status XLSX 导出 ──────────────────────────────────────────────────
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
    while (arr.length < hdrs.length) arr.push('—');
    return arr.slice(0, hdrs.length);
  });
  const allRows = [hdrs, ...dataRows];
  const lastCol = _xlsxColLetters(Math.max(0, hdrs.length - 1));
  const dimRef = `A1:${lastCol}${allRows.length}`;
  const rowXml = allRows.map((cells, rIdx) => {
    const rowNum = rIdx + 1;
    const isHdr = rowNum === 1;
    const cellXml = cells.map((rawVal, cIdx) => {
      const txt = rawVal !== '' ? rawVal : (isHdr ? '' : '—');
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
// ── END Switch Status XLSX 导出 ──────────────────────────────────────────────

function downloadSwitchStatusXlsx() {
  if (!SWITCH_XLSX_PAYLOAD?.rows?.length) return;
  const bytes = buildSwitchXlsxBytes(SWITCH_XLSX_PAYLOAD);
  const blob = new Blob([bytes], {
    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  });
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(blob),
    download: SWITCH_XLSX_PAYLOAD.filename || 'switch-status.xlsx',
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
  let showMode = 'problems';
  let scol = -1, sdir = 1;

  function syncToolbarUi() {
    allProbs.forEach(probKey => {
      const btn = document.getElementById(`${pfx}-prob-${probKey}`);
      if (!btn) return;
      const on = activeProbs.has(probKey);
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    const showSel = document.getElementById(pfx + '-show-sel');
    if (showSel) {
      if (activeProbs.size > 0) showSel.value = 'problems';
      else showSel.value = showMode === 'changes' ? 'changes' : 'all';
    }
    document.querySelectorAll('#' + pfx + '-topbar .bdg')
      .forEach(b => b.classList.remove('active'));
    if (badge)
      document.querySelector('#' + pfx + '-topbar .bdg-' + badge)?.classList.add('active');
  }

  function saveSessionState() {
    sessionSet(sessionKey, JSON.stringify({
      probs: Array.from(activeProbs),
      showMode,
      badge,
    }));
  }

  function restoreSessionState() {
    const raw = sessionGet(sessionKey);
    if (!raw) {
      activeProbs = new Set(allProbs);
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
      showMode = activeProbs.size > 0
        ? 'problems'
        : (parsed.showMode === 'changes' ? 'changes' : 'all');
      badge = ['chg', 'new', 'rm', 'same'].includes(parsed.badge) ? parsed.badge : null;
    } catch (_error) {
      activeProbs = new Set(allProbs);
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
    showMode = activeProbs.size > 0 ? 'problems' : 'all';
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function onShowSelectChange(mode) {
    if (mode === 'problems') {
      activeProbs = new Set(allProbs);
      showMode = 'problems';
    } else if (mode === 'changes') {
      activeProbs.clear();
      showMode = 'changes';
    } else {
      activeProbs.clear();
      showMode = 'all';
    }
    saveSessionState();
    syncToolbarUi();
    applyFilters();
  }

  function applyFilters() {
    const q     = (document.getElementById(pfx + '-search')?.value || '').toLowerCase();
    const tbody = document.getElementById(pfx + '-tbody');
    if (!tbody) return;
    const rows  = tbody.querySelectorAll('tr:not(.grp):not(.link-env)');
    let vis = 0, total = 0;
    const devSearchBadgeHits = {};
    const devMatchingPorts = {};
    const hasProbFilter = activeProbs.size > 0;

    rows.forEach(tr => {
      const dev = tr.dataset.dev || '', port = tr.dataset.port || '';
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

      const rowProbs = (tr.dataset.problems || '').split(' ').filter(Boolean);
      if (pfx === 'ibl' && tr.dataset.unhealthy === '1' && !rowProbs.includes('unhealthy')) {
        rowProbs.push('unhealthy');
      }
      const matchProb = !hasProbFilter || rowProbs.some(k => activeProbs.has(k));
      const ok = baseOk && matchProb;

      total++;
      // 筛选严格只控制 hidden，与折叠状态 grp-hidden 完全解耦；x 统计所有匹配行。
      tr.classList.toggle('hidden', !ok);
      if (ok) {
        vis++;
        devMatchingPorts[dev] = (devMatchingPorts[dev] || 0) + 1;
      }
    });

    // B4: 通过搜索/徽章但无选中问题类别端口的设备保留绿色标题与“当前没有问题端口（共 N 个端口）”；
    // 被搜索或徽章排除的设备照常隐藏，绝不误标绿色。
    tbody.querySelectorAll('tr.grp').forEach(g => {
      const dev = g.dataset.dev || '';
      const baseHits = devSearchBadgeHits[dev] || 0;
      const probHits = devMatchingPorts[dev] || 0;
      const noIssueBadge = g.querySelector('.grp-no-issue-badge');
      if (probHits > 0) {
        g.classList.remove('hidden', 'grp-no-issue');
        noIssueBadge?.classList.add('hidden');
      } else if (hasProbFilter && baseHits > 0) {
        g.classList.remove('hidden');
        g.classList.add('grp-no-issue');
        noIssueBadge?.classList.remove('hidden');
      } else {
        g.classList.add('hidden');
        g.classList.remove('grp-no-issue');
        noIssueBadge?.classList.add('hidden');
      }
    });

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
        `<span class="row-vis">${vis}</span> / <span class="row-total">${total}</span> 端口`;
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

  function downloadCsv(problemsOnly) {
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
      g.addEventListener('click', () => {
        const dev = g.dataset.dev;
        const col = g.classList.toggle('collapsed');
        // 收起严格只控制 grp-hidden，不修改筛选 hidden，确保计数与导出完全独立。
        document.querySelectorAll(
          '#' + pfx + '-tbody tr[data-dev="' + CSS.escape(dev) + '"]:not(.grp)'
        ).forEach(r => {
          r.classList.toggle('grp-hidden', col);
        });
      });
    });
  }

  return {
    filterBadge, toggleProblem, onShowSelectChange, applyFilters, srt: doSort,
    downloadCsv, initCollapse, restoreSort, restoreSessionState,
  };
}

const spx = makeCtx('spx');
const ibl = makeCtx('ibl');
const nvl = makeCtx('nvl');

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
  ibl.restoreSort(state.ibl);
  nvl.restoreSort(state.nvl);
}

// ── 列排序入口（被 thead onclick="srt(this,N)" 调用）─────────────────────────
function srt(th, col) {
  const panel = th.closest('.panel');
  if (panel && panel.id === 'panel-ibl') ibl.srt(th, col);
  else if (panel && panel.id === 'panel-nvl') nvl.srt(th, col);
  else spx.srt(th, col);
}

// ── 所有列表表头拖拽调整列宽 ────────────────────────────────────────────────
function initColumnResize() {
  document.querySelectorAll(
    '.lst-tbl tr.lst-repeat-head th, .link-tbl thead th, .topo-tbl thead tr:first-child th'
  ).forEach(th => {
    if (th.querySelector(':scope > .col-resizer')) return;
    const handle = document.createElement('span');
    handle.className = 'col-resizer';
    handle.title = '拖动调整列宽；双击恢复自动宽度';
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

// ── 初始化 ────────────────────────────────────────────────────────────────────
initAutoRefresh();
initSwitchStatus();
initZtpStatusFilter();
refreshZtpMonitorControl();
refreshSwitchCollectionControl();
refreshYamlBackupControl();
refreshContinuousCollectionControl();
refreshContinuousBackupControl();
refreshManualZtpControl();
convertDisplayedTimes();
document.querySelectorAll('iframe').forEach(frame => {
  frame.addEventListener('load', () => {
    try { convertDisplayedTimes(frame.contentDocument?.body); }
    catch (_error) { /* a future cross-origin diagram remains isolated */ }
  });
});
initColumnResize();
spx.initCollapse();
ibl.initCollapse();
nvl.initCollapse();
initCollapsePersistence();
restoreSortState();
spx.restoreSessionState();
ibl.restoreSessionState();
nvl.restoreSessionState();
spx.applyFilters();
ibl.applyFilters();
nvl.applyFilters();
filterTopology('etop-topo');
filterTopology('itop-topo');
