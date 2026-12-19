'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const UI = window.SPXUI;
  const {t} = UI;
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  }[ch]));
  const tt = (label, values) => esc(t(label, values));
  const root = '/api/site-network';
  const jobURL = id => root + '/jobs/' + id;
  const siteURL = id => root + '/sites' + (id ? '/' + id : '');
  const revisionURL = site => siteURL(site.id) + '/revisions/' + site.revision;
  const inProgress = job => ['queued', 'running'].includes(job.status);
  const canDownload = job => job.operation === 'generate' && job.status === 'succeeded';
  const operation = job => job.operation === 'validate' ? '整站校验' : '配置生成';
  const statuses = {queued:'排队中', running:'处理中', succeeded:'生成成功', failed:'失败'};
  const labels = {
    Devices:'交换机', P2P:'接线', Interface:'物理接口', MLAG:'MLAG', VLAN:'VLAN',
    'VRF Catalog':'VRF 定义', 'Port Profiles':'端口模板', VRF:'VRF 分配', BGP:'BGP 配置',
    'BGP Peer':'BGP 邻居', 'DHCP Relays':'DHCP 中继', 'Prefix Lists':'前缀列表',
    'Route Maps':'路由映射', 'Group Vars':'设备组参数', 'Host Vars':'单设备参数', 'Group Catalog':'设备组目录',
    '@defaults':'默认值与角色模板', '@rules':'地址与 ASN 分配', '@settings':'站点设置'
  };
  let contract;
  const groups = () => contract.sections;
  const columns = sheet => contract.tables[sheet] || {};
  const info = (sheet, column) => columns(sheet).fields?.[column] ?? {};
  const editsAllowed = () => !historical() && !state.busy;
  const gridEnabled = () => !!(state.sheet && state.plan && Object.hasOwn(state.plan.tables,state.sheet));
  const preferencesKey = 'spx-control-workspace';
  const readView = () => {
    try { return JSON.parse(localStorage.getItem(preferencesKey)) ?? {}; } catch { return {}; }
  };
  function rememberView(clear = false) {
    try {
      if (clear) localStorage.removeItem(preferencesKey);
      else if (state.site) localStorage.setItem(preferencesKey, JSON.stringify({
        id:state.site.id, section:state.section, sheet:state.sheet, filters:getFilters(),
        page:state.page, allColumns:state.allColumns
      }));
    } catch { /* Browser storage is optional. */ }
  }
  const pageSize = 50;
  const state = {
    sites:[], site:null, plan:null, legacy:false, dirty:false, busy:false, section:'overview', views:new Map(), lastSheet:{}, allColumns:false,
    sheet:null, page:0, versions:[], jobs:[], selected:null, report:null, row:null, imported:null,
    selection:new Set(), templates:[], pending:null, bulkMode:'cells', resumed:false
  };
  let timer;
  const table = (headings, rows) =>
    `<table><thead><tr>${headings.map(label => `<th scope="col">${tt(label)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
  const td = (value, title = false) => `<td${title ? ` title="${esc(value)}"` : ''}>${esc(value ?? '—')}</td>`;
  const button = (label, attribute, value) =>
    `<button type="button" class="button small secondary" data-${attribute}="${esc(value)}">${tt(label)}</button>`;
  const message = label => `<p class="site-subtle">${tt(label)}</p>`;
  const historical = () => state.site?.revision !== state.site?.head_revision;
  const shown = () => !!(state.site || state.legacy);
  const jobScope = () => state.site?.id || (state.legacy ? 'legacy' : null);
  const currentTable = () => state.plan.tables[state.sheet];
  const sheetsFor = section => {
    const defined = groups();
    if (!state.plan || !Object.hasOwn(defined,section)) return [];
    const known = new Set(Object.values(defined).flat());
    const tables = state.plan.tables;
    const settings = section === 'profiles' ? ['@defaults','@rules','@settings'] : [];
    return [...settings,...defined[section].filter(name => Object.hasOwn(tables, name)),
      ...(section === 'profiles' ? Object.keys(tables).filter(name =>
        !known.has(name) && !['README','Validation'].includes(name)) : [])];
  };
  const latestValidation = () => state.jobs.find(job => job.operation === 'validate' && job.site_revision === state.site?.revision);
  function selectedValidation() {
    const job = latestValidation();
    return job?.status === 'succeeded' ? job : null;
  }
  const selectOption = (value, label) => `<option value="${esc(value)}">${esc(label)}</option>`;

  function showError(error, id = 'site-error') {
    $(id).hidden = !error;
    $(id).textContent = error ? UI.error(error.message) : '';
  }

  async function run(action, errorTarget = 'site-error') {
    if (state.busy) return;
    state.busy = true;
    showError(null, errorTarget);
    render();
    try {
      await action();
    } catch (error) {
      showError(error, errorTarget);
    } finally {
      state.busy = false;
      render();
    }
  }

  const statusLabel = job => job.status === 'succeeded' && job.operation === 'validate' ? '已通过' : statuses[job.status];
  const badge = (status,label) => `<span class="status ${esc(status)}">${tt(label)}</span>`;
  function renderDirectory() {
    const query = $('site-directory-search').value.trim().toLowerCase();
    const filter = $('site-directory-filter').value;
    const matches = state.sites.filter(site => {
      const status = ['running','queued'].includes(site.validation_status) ? 'active' : site.validation_status || 'pending';
      return (!filter || filter === status) && site.name.toLowerCase().includes(query);
    });
    $('site-site-count').textContent = UI.number(matches.length);
    $('site-directory-table').innerHTML = matches.length
      ? table(['站点名称','当前版本','交换机','接线','VLAN','VRF','校验状态','最后更新'], matches.map(site => {
        const status = site.validation_status;
        return `<tr><td><button type="button" class="text-button" data-site-open="${esc(site.id)}">${esc(site.name)}</button></td>
          ${td('v' + site.revision)}${['devices','links','vlans','vrfs'].map(key => td(site.counts?.[key])).join('')}
          <td>${badge(status || 'pending',status === 'succeeded' ? '已通过' : statuses[status] || '待校验')}</td>
          ${td(UI.date(site.updated_at))}</tr>`;
      })) : message(state.sites.length ? '没有匹配的站点。' : '暂无站点。');
  }

  const sheetLabel = sheet => labels[sheet] || sheet;
  const sheetLink = (sheet, current = false) => {
    const count = state.plan.tables[sheet]?.rows.length;
    return `<button type="button" data-site-sheet="${esc(sheet)}"${current ? ' aria-current="page"' : ''}>
      ${tt(sheetLabel(sheet))}${count === undefined ? '' : `<span class="site-count">${UI.number(count)}</span>`}</button>`;
  };
  const overviewTiles = [
    ['Devices','M3 4h18v6H3zM3 14h18v6H3zM6 7h1m3 0h1M6 17h1m3 0h1'],
    ['P2P','M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2'],
    ['VLAN','M12 3 2 8l10 5 10-5-10-5ZM2 12l10 5 10-5M2 16l10 5 10-5'],
    ['VRF Catalog','M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM12 8v4M5 16v-4h14v4']
  ];

  function renderOverview() {
    const tiles = overviewTiles.map(([sheet,path]) =>
      `<button type="button" data-site-sheet="${sheet}"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="${path}"/></svg>
        <span>${tt(sheetLabel(sheet))}</span><strong>${UI.number(state.plan.tables[sheet].rows.length)}</strong></button>`);
    const index = Object.keys(groups()).filter(key => key !== 'inventory').map(key =>
      `<div class="site-index-row"><h3>${esc($('site-sections').querySelector('[data-site-section="' + key + '"]').textContent)}</h3>
        <div>${sheetsFor(key).map(sheet => sheetLink(sheet)).join('')}</div></div>`);
    const devices = state.plan.tables.Devices.rows;
    const roles = new Map();
    for (const {data} of devices) {
      const name = data.Group || '';
      roles.set(name, (roles.get(name) || 0) + 1);
    }
    const breakdown = [...roles].sort((a,b) => b[1] - a[1]).map(([name,count]) =>
      `<button type="button" data-site-role="${esc(name)}"><span>${esc(name || t('未分组'))}</span>
        <progress aria-hidden="true" class="site-track" value="${count}" max="${devices.length}"></progress>
        <strong>${UI.number(count)}</strong></button>`);
    const recent = state.jobs.filter(job => job.site_revision === state.site.revision).slice(0,3).map(job =>
      `<button type="button" data-site-job="${esc(job.id)}"><span>${tt(operation(job))}<small>${esc(UI.date(job.created_at))}</small></span>
        ${badge(job.status,statusLabel(job))}</button>`);
    $('site-overview').innerHTML = `<div class="site-tiles">${tiles.join('')}</div>
      <div class="site-overview-panels">
        <section class="panel site-index"><h2>${tt('配置索引')}</h2>${index.join('')}</section>
        <div><section class="panel site-roles"><h2>${tt('设备角色')}</h2>
          ${breakdown.join('') || `<button type="button" data-site-sheet="Devices">${tt('添加第一台交换机')} →</button>`}</section>
        <section class="panel site-recent"><div class="site-panel-head"><h2>${tt('本版任务')}</h2>
          <button class="text-button" type="button" data-site-jump="delivery">${tt('全部任务')} →</button></div>
          ${recent.join('') || message('此版本尚未执行校验。')}</section></div>
      </div>`;
  }

  function renderControls() {
    $('site-directory').hidden = shown();
    $('site-editor').hidden = !shown();
    if (!shown()) return;
    $('site-title').textContent = state.site?.name ?? t('旧版上传任务');
    $('site-revision').hidden = !state.site;
    $('site-revision').textContent = state.site ? 'v' + state.site.revision : '';
    const validation = selectedValidation();
    const latest = latestValidation();
    const label = historical() ? '历史版本 · 只读' : state.dirty ? '未保存' :
      latest && inProgress(latest) ? '校验中' : latest?.status === 'failed' ? '校验失败' : validation ? '已通过' : '待校验';
    $('site-current').textContent = state.site ? t(label) : '';
    $('site-current').className = state.dirty || historical() ? 'pending' : latest?.status || '';
    $('site-return-latest').hidden = !historical();
    $('site-return-latest').disabled = state.busy;
    $('site-search-box').hidden = $('site-actions').hidden = $('site-sections').hidden = !state.site;
    if (state.site) {
      $('site-rename').disabled = $('site-import').disabled = !editsAllowed();
      $('site-lld').href = revisionURL(state.site) + '/lld.xlsx';
      $('site-customer-lld').href = revisionURL(state.site) + '/customer-lld.xlsx';
    }
    $('site-save').disabled = !editsAllowed() || !state.dirty;
    $('site-validate').disabled = !editsAllowed() || !!(latest && inProgress(latest));
    $('site-generate').disabled = !editsAllowed() || state.dirty || !validation ||
      state.jobs.some(job => job.site_revision === state.site?.revision && job.operation === 'generate' && inProgress(job));
    for (const tab of $('site-sections').querySelectorAll('[data-site-section]')) {
      tab.setAttribute('aria-pressed', String(tab.dataset.siteSection === state.section));
    }
    $('site-table-panel').hidden = !gridEnabled();
    $('site-overview').hidden = state.section !== 'overview';
    $('site-policy').hidden = state.sheet !== '@defaults';
    $('site-rules').hidden = state.sheet !== '@rules';
    $('site-settings-panel').hidden = state.sheet !== '@settings';
    $('site-version-card').hidden = state.section !== 'versions';
    $('site-delivery').hidden = state.section !== 'delivery';
  }

  function displayColumns(all = state.allColumns) {
    const fields = currentTable().columns;
    const first = (columns(state.sheet).primary ?? []).filter(column => fields.includes(column));
    const primary = first.length ? first : fields.slice(0, 6);
    return all ? [...primary, ...fields.filter(column => !primary.includes(column))] : primary;
  }

  const filterIds = ['site-table-filter','site-role-filter','site-subnet-filter','site-vrf-filter','site-device-filter'];
  const deviceKeys = {P2P:['A Device','Z Device'],Interface:['Managed Device'],'Host Vars':['Hostname']};
  const relatedTo = (sheet,data,name) => deviceKeys[sheet].some(key => data[key] === name);
  const getFilters = () => Object.fromEntries(filterIds.map(id => [id,$(id).value]));
  function effective(data, field) {
    const policy = state.plan.planning ?? {};
    const role = policy.roles?.[data.Group] ?? {};
    if (data[field] !== undefined && data[field] !== null && data[field] !== '') return [data[field], '设备覆盖'];
    if (Object.hasOwn(role, field)) return [role[field], '角色模板'];
    return Object.hasOwn(policy.defaults ?? {}, field) ? [policy.defaults[field], '站点默认'] : [null, null];
  }

  // Resolve policy references once per filter change, instead of scanning all peers per row.
  function vrfFilter(vrf) {
    if (state.sheet !== 'BGP Peer' && currentTable().columns.includes('VRF')) {
      return data => (data.VRF || 'default') === vrf;
    }
    const tables = state.plan.tables;
    if (currentTable().columns.includes('BGP Profile')) {
      const profiles = new Set(tables.VRF.rows.filter(row => row.data.VRF === vrf)
        .map(row => row.data['BGP Profile']).filter(Boolean));
      return data => data.VRF ? data.VRF === vrf : profiles.has(data['BGP Profile']);
    }
    const peers = tables['BGP Peer'].rows.filter(row => row.data.VRF === vrf);
    const maps = new Set(peers.flatMap(({data}) =>
      [data['Inbound Policy'], data['Outbound Policy'], data['Policy Name']]).filter(Boolean));
    if (state.sheet === 'Route Maps') return data => maps.has(data['Route Map']);
    const lists = new Set(tables['Route Maps'].rows.filter(row => maps.has(row.data['Route Map']))
      .map(row => row.data['Match Value']).filter(Boolean));
    return data => lists.has(data['Prefix List']);
  }

  const supportsVrf = () => ['networks','routing'].includes(state.section);
  const searchable = (sheet,key) => info(sheet,key).type !== 'secret' &&
    !/password|secret|token|private key|value \(yaml|json/i.test(key);

  function filteredRows() {
    const term = $('site-table-filter').value.trim().toLowerCase();
    const role = state.sheet === 'Devices' ? $('site-role-filter').value : '';
    const subnet = state.sheet === 'Devices' ? $('site-subnet-filter').value.trim() : '';
    const vrf = supportsVrf() ? $('site-vrf-filter').value : '';
    const device = deviceKeys[state.sheet] ? $('site-device-filter').value : '';
    const inVrf = vrf && vrfFilter(vrf);
    const fields = term && currentTable().columns.filter(column => searchable(state.sheet,column));
    return currentTable().rows.filter(({data}) =>
      (!device || relatedTo(state.sheet,data,device)) &&
      (!role || (role === '@ungrouped' ? !data.Group : data.Group === role)) &&
      (!subnet || addressMatches(data['Mgmt IP'], subnet) || addressMatches(data['Mgmt IPv6'], subnet)) &&
      (!vrf || inVrf(data)) &&
      (!term || fields.some(key => String(data[key] ?? '').toLowerCase().includes(term))));
  }

  function prepareFilters() {
    $('site-role-filter-label').hidden = $('site-subnet-filter-label').hidden = state.sheet !== 'Devices';
    $('site-vrf-filter-label').hidden = !supportsVrf();
    $('site-device-filter-label').hidden = !deviceKeys[state.sheet];
    if (deviceKeys[state.sheet]) setOptions('site-device-filter',
      state.plan.tables.Devices.rows.map(row => row.data.Hostname), '全部交换机');
    if (state.sheet === 'Devices') {
      const role = $('site-role-filter').value;
      setOptions('site-role-filter', [...roleNames(),...currentTable().rows.map(row => row.data.Group)], '所有角色');
      if (currentTable().rows.some(row => !row.data.Group)) {
        $('site-role-filter').add(new Option(t('未分组'), '@ungrouped'));
        if (role === '@ungrouped') $('site-role-filter').value = role;
      }
    }
    if (supportsVrf()) setOptions('site-vrf-filter',
      ['default','mgmt',...state.plan.tables['VRF Catalog'].rows.map(row => row.data.VRF)], '所有 VRF');
  }

  function renderTable() {
    $('site-grid-title').textContent = t(sheetLabel(state.sheet)) + ' · ' + UI.number(currentTable().rows.length);
    $('site-columns-toggle').hidden = displayColumns(false).length === currentTable().columns.length;
    $('site-columns-toggle').textContent = t(state.allColumns ? '仅看常用列' : '显示全部列');
    $('site-reset-filters').hidden = !filterIds.some(id => $(id).value);
    const rows = filteredRows();
    const last = Math.max(0, Math.ceil(rows.length / pageSize) - 1);
    state.page = Math.min(state.page, last);
    const from = state.page * pageSize;
    const visible = rows.slice(from, from + pageSize);
    const fields = displayColumns();
    const editable = editsAllowed();
    $('site-table').innerHTML = visible.length ? table(editable ? ['',...fields,'操作'] : [...fields,'操作'], visible.map(row =>
      `<tr data-site-key="${row.id}">${editable ? `<td><input type="checkbox" data-site-check="${row.id}" aria-label="${tt('选择记录')}"${state.selection.has(row.id) ? ' checked' : ''}></td>` : ''}
       ${fields.map((column,i) => gridCell(row, column, i, editable)).join('')}
       <td>${button(historical() ? '查看' : '详情', 'site-row', row.id)}</td></tr>`)) : message(currentTable().rows.length ? '没有匹配的记录。' : '暂无记录。');
    $('site-page-count').textContent = t('显示 {from}–{to} / {total} 条', {
      from:visible.length ? from + 1 : 0, to:from + visible.length, total:rows.length
    });
    $('site-prev').disabled = state.page === 0;
    $('site-next').disabled = state.page === last;
    $('site-paste').disabled = $('site-add-row').disabled = !editable;
    renderSelection(rows, editable);
  }

  function renderVersions() {
    $('site-version-picker').innerHTML = state.versions.map(version => selectOption(version.revision,
      `v${version.revision} · ${version.name} · ${UI.date(version.created_at)}`)).join('');
    $('site-version-picker').value = state.site.revision;
    $('site-version-picker').disabled = state.busy;
    const compare = $('site-compare-picker');
    const earlier = compare.value;
    const choices = state.versions.filter(item => item.revision !== state.site.revision);
    compare.innerHTML = choices.map(item => selectOption(item.revision, 'v' + item.revision)).join('');
    if (choices.some(item => String(item.revision) === earlier)) compare.value = earlier;
    $('site-compare').disabled = compare.disabled = !choices.length || state.busy;
    $('site-version-list').innerHTML = table(['规划版本','站点名称','保存时间','校验状态','操作'],state.versions.map(version => {
      const job = state.jobs.find(job => job.operation === 'validate' && job.site_revision === version.revision);
      const current = version.revision === state.site.revision;
      return `<tr${current ? ' aria-current="true"' : ''}>${td('v' + version.revision)}${td(version.name)}${td(UI.date(version.created_at))}
        <td>${job ? badge(job.status,statusLabel(job)) : tt('待校验')}</td>
        <td>${current ? tt('正在查看') : button('查看','site-version',version.revision)}</td></tr>`;
    }));
  }

  function selectJob(id) {
    state.selected = id;
    state.report = null;
    $('site-issue-search').value = $('site-severity').value = '';
  }

  const currentJobs = () => state.jobs.filter(job => job.site_revision === state.site?.revision);
  const airButton = job => canDownload(job) && job.site_id && job.site_revision
    ? button('AIR 模拟测试', 'air-source', job.id) : '';

  function renderHistory() {
    $('site-jobs-scope').hidden = !state.site;
    const jobs = state.site && $('site-current-jobs').checked ? currentJobs() : state.jobs;
    $('site-history').innerHTML = jobs.length
      ? table(['规划版本','任务类型','状态','提交时间','结果'], jobs.map(job => {
        const detail = button('查看', 'site-job', job.id);
        const download = canDownload(job) ? `<a href="${jobURL(job.id)}/download" download class="button small secondary">${tt('下载配置 ZIP')}</a>` : '';
        const oldGenerate = state.legacy && job.operation === 'validate' && job.status === 'succeeded'
          ? button('生成整站配置', 'site-legacy-generate', job.id) : '';
        return `<tr${job.id === state.selected ? ' aria-current="true"' : ''}>${td(job.site_revision ? 'v' + job.site_revision : job.site)}${td(t(operation(job)))}
          <td>${badge(job.status,statusLabel(job))}</td>${td(UI.date(job.created_at))}
          <td><div class="site-row-actions">${detail}${download}${airButton(job)}${oldGenerate}</div></td></tr>`;
      })) : message('暂无站点任务。');
    renderReport();
  }

  function renderReport() {
    const job = state.jobs.find(item => item.id === state.selected);
    const report = state.report;
    $('site-report').hidden = !job && state.legacy;
    $('site-report-title').textContent = job ? [job.site_revision ? 'v' + job.site_revision : job.site,
      t(operation(job)),UI.date(job.created_at)].join(' · ') : t('整站校验报告');
    $('site-report-actions').innerHTML = job ? badge(job.status,statusLabel(job)) + airButton(job) +
      (canDownload(job) ? `<a href="${jobURL(job.id)}/download" download class="button small primary">${tt('下载配置 ZIP')}</a>` : '') : '';
    $('site-metrics').innerHTML = '';
    $('site-issue-tools').hidden = !report?.issues.length;
    $('site-diagnostics').innerHTML = job?.error ? `<p class="job-error">${esc(UI.error(job.error))}</p>` : '';
    if (!report) {
      if (!job) $('site-diagnostics').innerHTML = message('此版本尚未执行校验。');
      else if (!job.error && !inProgress(job) && job.counts) $('site-diagnostics').innerHTML = message('正在加载报告…');
      return;
    }

    const errors = report.issues.filter(issue => issue.severity === 'error');
    const warnings = report.issues.filter(issue => issue.severity === 'warning');
    const devices = state.site && job?.site_revision === state.site.revision
      ? ['规划设备',state.site.plan.tables.Devices.rows.length] : ['受管设备',report.counts.devices ?? report.devices.length];
    $('site-metrics').innerHTML = [['规划版本',job?.site_revision ? 'v' + job.site_revision : job?.site],
      devices,['错误',errors.length],['提示',warnings.length]]
      .map(([label, value]) => `<span>${tt(label)}<strong>${esc(value)}</strong></span>`).join('');
    const query = $('site-issue-search').value.trim().toLowerCase();
    const severity = $('site-severity').value;
    const rows = [...errors,...warnings].filter(issue =>
      (!severity || issue.severity === severity) && (!query ||
        [issue.device,issue.sheet,issue.message,issue.field,t(sheetLabel(issue.sheet || ''))]
          .some(value => String(value ?? '').toLowerCase().includes(query)))).map(issue => {
      const location = [issue.sheet,issue.row].filter(Boolean).join(' / ') || '—';
      const row = !state.dirty && job?.site_revision === state.site?.revision &&
        issue.sheet && !['README','Validation'].includes(issue.sheet) &&
        issue.row && state.plan?.tables[issue.sheet]?.rows[issue.row - 2];
      const link = row ? button(location, 'site-issue', JSON.stringify([issue.sheet, row.id, issue.field || locateField(issue)])) : esc(location);
      return `<tr>${td(t(issue.severity === 'error' ? '错误' : '提示'))}
        ${td(issue.device === '@site' ? report.site : issue.device)}<td>${link}</td>
        <td class="site-diagnostic-message">${esc(issue.message)}</td></tr>`;
    });
    $('site-diagnostics').innerHTML += rows.length ? table(['级别','设备','工作表 / 行','说明'], rows) : message(report.issues.length ? '没有匹配的记录。' : '没有校验问题。');
  }

  function render(filters) {
    renderControls();
    if (!shown()) return renderDirectory();
    const tabs = sheetsFor(state.section);
    $('site-subnav').hidden = tabs.length < 2;
    $('site-subnav').innerHTML = tabs.length < 2 ? '' : tabs.map(sheet => sheetLink(sheet, state.sheet === sheet)).join('');
    if (state.section === 'overview') renderOverview();
    else if (state.section === 'delivery') renderHistory();
    else if (state.section === 'versions') renderVersions();
    else if (gridEnabled()) {
      prepareFilters();
      if (filters) for (const id of filterIds) $(id).value = filters[id] || '';
      renderTable();
    }
    else if (state.sheet === '@settings') {
      $('site-group-contract').value = state.plan.group_contract;
      $('site-descriptions').checked = state.plan.settings.defaults?.description_include_peer_port ?? false;
      $('site-group-contract').disabled = $('site-descriptions').disabled = !editsAllowed();
    } else renderPolicy();
  }

  async function readReport() {
    const job = state.jobs.find(item => item.id === state.selected);
    if (!job?.counts || inProgress(job) || state.report) return;
    const report = await api(jobURL(job.id) + '/report');
    if (state.selected === job.id) state.report = report;
  }

  async function refreshJobs() {
    const scope = jobScope();
    if (!scope) return;
    try {
      const jobs = await api(root + '/jobs?site_id=' + scope);
      if (scope !== jobScope()) return;
      state.jobs = jobs;
      if (!jobs.some(job => job.id === state.selected)) {
        selectJob((state.site ? currentJobs() : jobs)[0]?.id);
      }
      renderControls();
      if (state.section === 'delivery') {
        await readReport();
        if (scope === jobScope() && state.section === 'delivery') renderHistory();
      } else if (state.section === 'overview') renderOverview();
      else if (state.section === 'versions') renderVersions();
    } finally {
      if (scope === jobScope()) {
        clearTimeout(timer);
        if (state.jobs.some(inProgress) && !$('site-network-view').hidden) {
          timer = setTimeout(() => refreshJobs().catch(showError), 1500);
        }
      }
    }
  }

  async function refresh() {
    if (!contract) {
      [contract,state.templates] = await Promise.all([api(root + '/schema'), api(root + '/templates')]);
    }
    if (shown()) {
      state.templates = await api(root + '/templates');
      await refreshJobs();
      if (state.sheet === '@defaults') renderPolicy();
    }
    else {
      state.sites = await api(siteURL());
      const saved = readView();
      if (!state.resumed && state.sites.some(site => site.id === saved.id)) {
        state.resumed = true;
        await openSite(saved.id, saved);
      } else if (!shown()) renderDirectory();
      state.resumed = true;
    }
  }

  function chooseSection(section, filters, sheet) {
    $('site-row-dialog').close();
    closeSearch();
    $('site-files').open = false;
    if (gridEnabled()) state.views.set(state.sheet, {filters:getFilters(),page:state.page,allColumns:state.allColumns});
    const vrf = gridEnabled() && supportsVrf() ? $('site-vrf-filter').value : '';
    const tabs = sheetsFor(section);
    const target = sheet || state.lastSheet[section];
    state.section = section;
    state.sheet = tabs.includes(target) ? target : tabs[0] || null;
    if (state.sheet) state.lastSheet[section] = state.sheet;
    const view = state.views.get(state.sheet);
    state.page = filters ? 0 : view?.page ?? 0;
    state.allColumns = view?.allColumns ?? false;
    state.selection.clear();
    if (gridEnabled()) $('site-table').scrollTo(0,0);
    render(filters ?? view?.filters ?? (supportsVrf() ? {'site-vrf-filter':vrf} : {}));
    rememberView();
    if (state.section === 'delivery') readReport().then(renderReport).catch(showError);
    if ($('site-editor').getBoundingClientRect().top < 0) $('site-editor').scrollIntoView();
  }

  function locateRow(sheet,id,field) {
    if (state.busy) return;
    chooseSection(sectionFor(sheet),{},sheet);
    if (state.sheet !== sheet) return;
    const position = currentTable().rows.findIndex(row => row.id === id);
    if (position < 0) return;
    state.page = Math.floor(position / pageSize);
    renderTable();
    rememberView();
    const row = $('site-table').querySelectorAll('tbody tr')[position % pageSize];
    row?.setAttribute('aria-current','true');
    row?.scrollIntoView({block:'nearest'});
    showRow(id,field);
  }

  let searchTimer;
  function closeSearch() {
    clearTimeout(searchTimer);
    $('site-global-search').value = '';
    $('site-search-results').hidden = true;
    $('site-search-results').replaceChildren();
  }

  function searchSite() {
    const result = $('site-search-results');
    const term = $('site-global-search').value.trim().toLowerCase();
    result.hidden = !term || !state.site;
    if (result.hidden) return result.replaceChildren();
    const matches = [];
    for (const name of Object.values(groups()).flat()) {
      const source = state.plan.tables[name];
      if (!source) continue;
      const fields = source.columns.filter(field => searchable(name,field));
      const hits = [];
      for (const {data,id} of source.rows) {
        const field = fields.find(key => String(data[key] ?? '').toLowerCase().includes(term));
        if (!field) continue;
        const context = fields.slice(0,3).filter(key => key !== field && data[key]).map(key => data[key]);
        hits.push(`<button type="button" data-site-result="${esc(JSON.stringify([name,id,field]))}">
          <span>${tt(sheetLabel(name))}</span><span>${esc(data[field])}<small>${esc([field,...context].join(' · '))}</small></span></button>`);
        if (hits.length === 3) break;
      }
      if (hits.length) {
        matches.push(...hits, `<button type="button" class="site-more" data-site-matches="${esc(name)}">
          ${tt('在「{table}」中查看匹配项',{table:t(sheetLabel(name))})} →</button>`);
      }
    }
    result.innerHTML = matches.join('') || message('没有匹配的记录。');
  }

  function setDesign(design) {
    $('site-row-dialog').close();
    state.site = design;
    state.plan = copy(design.plan);
    const fields = state.plan.tables.Devices.columns;
    for (const column of [...contract.inheritable, ...Object.keys(contract.allocation)]) {
      if (!fields.includes(column)) fields.push(column);
    }
    state.dirty = false;
    state.legacy = false;
    state.selection.clear();
    selectJob(null);
  }

  async function openSite(id, saved = {}) {
    const [design, versions] = await Promise.all([api(siteURL(id)), api(siteURL(id) + '/revisions')]);
    setDesign(design);
    state.jobs = [];
    state.versions = versions;
    state.views.clear();
    state.lastSheet = {};
    state.sheet = null;
    $('site-current-jobs').checked = false;
    $('site-policy-role').value = '';
    if (saved.sheet && Object.hasOwn(state.plan.tables,saved.sheet)) {
      state.views.set(saved.sheet,{filters:saved.filters,page:Number.isInteger(saved.page) ? Math.max(0,saved.page) : 0,
        allColumns:!!saved.allColumns});
    }
    const section = saved.section === 'networks' && saved.sheet ? sectionFor(saved.sheet) : saved.section;
    chooseSection(Object.hasOwn(groups(),section) || ['versions','delivery'].includes(section) ? section : 'overview',
      undefined,saved.sheet);
    await refreshJobs();
  }

  function amend() {
    state.dirty = true;
    rememberView();
    if (state.sheet === '@settings') renderControls();
    else render();
  }

  async function save(name = state.site.name) {
    const {id, revision} = state.site;
    const design = await api(siteURL(id) + '/revisions', {name, plan:state.plan, base_revision:revision});
    setDesign(design);
    state.versions = await api(siteURL(id) + '/revisions');
    await refreshJobs();
  }

  async function submitJob(path) {
    const job = await api(path, {});
    state.jobs = [job, ...state.jobs.filter(old => old.id !== job.id)];
    selectJob(job.id);
    chooseSection('delivery');
    await refreshJobs();
  }

  const newId = () => [...crypto.getRandomValues(new Uint8Array(16))].map(byte => byte.toString(16).padStart(2, '0')).join('');

  const copy = value => JSON.parse(JSON.stringify(value));
  const roleNames = () => [...new Set([...state.plan.group_contract.matchAll(/^\[([^:\]\r\n]+)(?::[^\]]+)?\]/gm)]
    .map(match => match[1]))].filter(role => !['all','local','ungrouped'].includes(role));

  const {tokens} = window.SPXSiteChoices;
  const menuFor = (sheet, column, row) =>
    window.SPXSiteChoices.menu(state.plan, roleNames, info(sheet,column), sheet, column, row);

  function menuOptions(menu, value, placeholder) {
    const selected = new Set(menu.multiple ? tokens(value) : []);
    const current = menu.multiple ? '' : String(value ?? '');
    const items = new Set(menu.items);
    // An imported value may be an alias or refer to an item still being defined.
    if (current) items.add(current);
    for (const item of selected) items.add(item);
    const prompt = placeholder || t(menu.multiple ? '选择一项或多项' : '请选择');
    const options = [...items].map(item => {
      const label = item === 'true' ? t('是') : item === 'false' ? t('否') : item;
      return `<option value="${esc(item)}"${item === current ? ' selected' : ''}${selected.has(item) ? ' disabled' : ''}>${esc(label)}</option>`;
    });
    if (menu.custom) options.push(`<option value="" data-custom>${tt('手动输入…')}</option>`);
    return selectOption('', prompt) + options.join('');
  }

  function chips(items) {
    return items.map(item => `<button type="button" data-remove-value="${esc(item)}"
      aria-label="${tt('移除 {name}',{name:item})}"${historical() ? ' disabled' : ''}>${esc(item)} <span aria-hidden="true">×</span></button>`).join('');
  }

  function choiceField(menu, column, value, id, settings) {
    const name = `name="${esc(column)}"${historical() ? ' disabled' : ''}`;
    const multi = menu.multiple ? `<input type="hidden" ${name} value="${esc(value)}">
      <div class="site-choice-tags" aria-live="polite">${chips(tokens(value))}</div>` : '';
    const entry = menu.custom && !historical() ? `<div class="site-choice-entry" hidden>
      <input type="text" aria-label="${tt('手动输入 {column}',{column})}" autocomplete="off"
        placeholder="${menu.multiple ? tt('多个值用逗号分隔') : esc(column)}">
      <button type="button" data-enter-value aria-label="${tt('确认输入')}" title="${tt('确认输入')}">✓</button>
      <button type="button" data-cancel-value aria-label="${tt('返回选项')}" title="${tt('返回选项')}">×</button>
    </div>` : '';
    return `<div class="site-choice" data-column="${esc(column)}">
      <select id="${id}" ${menu.multiple ? (historical() ? 'disabled' : '') : name}>
        ${menuOptions(menu, value, settings.placeholder)}
      </select>${entry}${multi}</div>`;
  }

  function field(column, value, index, settings = {}) {
    const sheet = settings.sheet || state.sheet;
    const definition = info(sheet, column);
    const fieldId = (settings.prefix || 'site-field-') + index;
    const attributes = `id="${fieldId}" name="${esc(column)}"${historical() ? ' disabled' : ''}
      ${settings.placeholder ? `placeholder="${esc(settings.placeholder)}"` : ''}`;
    const menu = menuFor(sheet, column, settings.row);
    let input;
    if (definition.type === 'multiline' || String(value ?? '').includes('\n')) {
      input = `<textarea ${attributes} rows="3">${esc(value)}</textarea>`;
    } else if (menu) {
      input = choiceField(menu, column, value, fieldId, settings);
    } else {
      input = `<input ${attributes} type="${definition.type === 'secret' ? 'password' : 'text'}"
        value="${esc(value)}"${definition.type === 'integer' ? ' inputmode="numeric"' : ''}>`;
    }
    const source = settings.source ? `<small class="site-field-source">${tt(settings.source)}${settings.placeholder ? ' · ' + esc(settings.placeholder) : ''}</small>` : '';
    return `<div class="site-field" data-site-field="${index}"><label for="${fieldId}">${esc(column)}</label>${input}${source}</div>`;
  }

  // A list has one named field so FormData retains every selection in click order.
  function setList(choice, items) {
    // Trunk mode accepts "all" or an explicit list of VLANs.
    if (choice.dataset.column === 'VLANs') {
      items = items.at(-1) === 'all' ? ['all'] : items.filter(item => item !== 'all');
    }
    const values = new Set(items);
    choice.querySelector('input[type=hidden]').value = [...values].join(',');
    choice.querySelector('.site-choice-tags').innerHTML = chips([...values]);
    for (const option of choice.querySelector('select').options) option.disabled = values.has(option.value);
  }

  function finishEntry(choice, cancel = false) {
    const entry = choice.querySelector('.site-choice-entry');
    const input = entry.querySelector('input');
    const select = choice.querySelector('select');
    const list = choice.querySelector('input[type=hidden]');
    const value = input.value.trim();
    entry.hidden = true;
    select.hidden = false;
    input.value = '';
    if (cancel || !value) return;
    const entries = list ? tokens(value) : [value];
    const existing = new Set([...select.options].map(option => option.value));
    for (const item of new Set(entries)) {
      if (!existing.has(item)) select.add(new Option(item, item), select.options.length - 1);
    }
    if (list) setList(choice, [...tokens(list.value), ...entries]);
    else {
      select.value = value;
      select.dispatchEvent(new Event('change', {bubbles:true}));
    }
  }

  function refreshDependents(form, column) {
    const links = {
      'Scope Type':['Scope'], 'A Device':['A Port'], 'Z Device':['Z Port'],
      'Match Type':['Match Value'], Mode:['VLANs']
    };
    const updated = Object.hasOwn(links, column) ? [...links[column]] : [];
    if (state.sheet === 'DHCP Relays' && ['VRF','Scope Type','Scope'].includes(column)) {
      updated.push('Interfaces','Upstream Interfaces','GIADDR');
    }
    if (!updated.length) return;
    const row = Object.fromEntries(new FormData(form));
    for (const key of updated) {
      const wrapper = form.elements.namedItem(key)?.closest('.site-field');
      if (!wrapper) continue;
      const entry = wrapper.querySelector('.site-choice-entry:not([hidden])');
      if (entry) {
        finishEntry(entry.closest('.site-choice'));
        row[key] = form.elements.namedItem(key).value;
      }
      if (key === 'Scope' && !menuFor(state.sheet, key, row)?.items.includes(row[key])) row[key] = '';
      wrapper.outerHTML = field(key, row[key], wrapper.dataset.siteField, {row});
    }
  }

  for (const id of ['site-row-form','site-bulk-form','site-policy-form']) {
    const form = $(id);
    form.addEventListener('change', event => {
      const select = event.target;
      const choice = select.closest('.site-choice');
      if (!choice || select.tagName !== 'SELECT') return;
      if (select.selectedOptions[0]?.hasAttribute('data-custom')) {
        select.value = select.dataset.lastValue ?? select.querySelector('option[selected]')?.value ?? '';
        select.hidden = true;
        const entry = choice.querySelector('.site-choice-entry');
        entry.hidden = false;
        entry.querySelector('input').focus();
        return;
      }
      const list = choice.querySelector('input[type=hidden]');
      if (list && select.value) {
        setList(choice, [...tokens(list.value), select.value]);
        select.selectedIndex = 0;
      }
      select.dataset.lastValue = select.value;
      if (id === 'site-row-form') refreshDependents(form, choice.dataset.column);
    });
    form.addEventListener('click', event => {
      const button = event.target.closest('.site-choice button');
      if (!button) return;
      const choice = button.closest('.site-choice');
      if (button.hasAttribute('data-remove-value')) {
        const list = choice.querySelector('input[type=hidden]');
        setList(choice, tokens(list.value).filter(item => item !== button.dataset.removeValue));
      } else finishEntry(choice, button.hasAttribute('data-cancel-value'));
      choice.querySelector('select:not([hidden])')?.focus();
    });
    form.addEventListener('keydown', event => {
      if (!event.target.matches('.site-choice-entry input') || event.isComposing || !['Enter','Escape'].includes(event.key)) return;
      event.preventDefault();
      const choice = event.target.closest('.site-choice');
      finishEntry(choice, event.key === 'Escape');
      choice.querySelector('select').focus();
    });
    form.addEventListener('submit', () => {
      for (const entry of form.querySelectorAll('.site-choice-entry:not([hidden])')) {
        finishEntry(entry.closest('.site-choice'));
      }
    });
  }

  const defaults = () => columns(state.sheet).defaults ?? {};

  function showRow(id, focusField) {
    if (state.busy) return;
    const row = currentTable().rows.find(item => item.id === id);
    state.row = row?.id;
    const data = row?.data ?? defaults();
    const hostname = state.sheet === 'Devices' ? data.Hostname : null;
    const primary = displayColumns(false);
    const extra = currentTable().columns.filter(column => !primary.includes(column));
    const makeField = (column, i) => {
      const [value,source] = hostname && contract.inheritable.includes(column) ? effective(data, column) : [];
      return field(column, data[column], i, {row:data, source, placeholder:source && source !== '设备覆盖' ? value : ''});
    };
    $('site-row-title').textContent = hostname || t(row ? '编辑 {table} 记录' : '添加 {table} 记录', {table:t(labels[state.sheet] || state.sheet)});
    $('site-row-fields').innerHTML = primary.map(makeField).join('');
    $('site-row-advanced').innerHTML = extra.map((column, i) => makeField(column, i + primary.length)).join('');
    $('site-extra-fields').hidden = !extra.length;
    $('site-extra-fields').open = extra.includes(focusField);
    $('site-row-form').querySelector('[type=submit]').hidden = historical();
    $('site-remove-row').hidden = historical() || !row;
    $('site-row-related').hidden = !hostname;
    $('site-row-related').innerHTML = hostname ? Object.keys(deviceKeys).map(name => {
      const count = state.plan.tables[name].rows.filter(row => relatedTo(name,row.data,hostname)).length;
      return button(t(labels[name]) + ' · ' + UI.number(count), 'site-related', JSON.stringify([name,hostname]));
    }).join('') : '';
    showError(null, 'site-row-error');
    if (!$('site-row-dialog').open) $('site-row-dialog').show();
    if (focusField) {
      const control = $('site-row-form').elements.namedItem(focusField);
      (control?.closest('.site-choice')?.querySelector('select') || control)?.focus();
    }
  }

  function cellValue(column, value, original, sheet = state.sheet) {
    if (value === String(original ?? '')) return original;
    if (!value.trim()) return undefined;
    const definition = info(sheet,column);
    if (definition.type === 'boolean' && /^(true|false)$/i.test(value)) return value.toLowerCase() === 'true';
    if (definition.type === 'integer') {
      const number = Number(value);
      if (!/^\d+$/.test(value.trim()) || number < definition.minimum || number > definition.maximum) {
        throw new Error(t('{column} 必须为 {min}–{max} 的整数。', {column, min:definition.minimum, max:definition.maximum}));
      }
      return number;
    }
    const address = ['interface','address','prefix'].includes(definition.type) ? ipBits(value) : null;
    if (['interface','address','prefix'].includes(definition.type) &&
        (!address || definition.family && (definition.family === 4 ? 32 : 128) !== address.width)) {
      throw new Error(t('{column} 的 IP 地址或前缀无效。', {column}));
    }
    return value.trim();
  }

  function renameDevice(previous, next) {
    if (!previous || !next || previous === next) return;
    const references = {P2P:['A Device','Z Device'], Interface:['Managed Device'], 'Host Vars':['Hostname']};
    for (const [name, designTable] of Object.entries(state.plan.tables)) {
      for (const {data} of designTable.rows) {
        for (const column of references[name] || []) {
          if (data[column] === previous) data[column] = next;
        }
        if (['host','device'].includes(String(data['Scope Type']).toLowerCase()) && data.Scope === previous) data.Scope = next;
        if (name === 'MLAG' && typeof data.Devices === 'string') {
          data.Devices = data.Devices.split(/([,;\s]+)/).map(item => item === previous ? next : item).join('');
        }
      }
    }
    const validation = state.plan.settings.validation;
    for (const exceptions of [validation?.external_ports, validation?.external_interfaces]) {
      if (exceptions && Object.hasOwn(exceptions, previous) && !Object.hasOwn(exceptions, next)) {
        Object.defineProperty(exceptions, next, {value:exceptions[previous], enumerable:true, configurable:true, writable:true});
        delete exceptions[previous];
      }
    }
  }

  function addVrfLoopbacks() {
    const columns = state.plan.tables.Devices.columns;
    for (const {data} of state.plan.tables['VRF Catalog'].rows) {
      if (typeof data.VRF !== 'string' || !data.VRF || data.VRF === 'default') continue;
      const column = data.VRF + ' Loopback';
      if (!columns.includes(column)) columns.push(column);
    }
  }

  function fileBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',', 2)[1]);
      reader.onerror = () => reject(new Error('无法读取上传的 Inventory 工作簿。'));
      reader.readAsDataURL(file);
    });
  }

  function openImport() {
    if (state.busy) return;
    $('site-import-form').reset();
    $('site-import-name-field').hidden = !!state.site;
    $('site-import-name').required = !state.site;
    $('site-import-preview').innerHTML = '';
    $('site-apply-import').hidden = true;
    showError(null, 'site-import-error');
    state.imported = null;
    $('site-import-dialog').showModal();
  }

  function importSummary(imported) {
    const comparison = state.plan?.tables;
    const rows = Object.entries(imported.plan.tables).map(([name, after]) => {
      const before = comparison?.[name]?.rows ?? [];
      const byId = new Map(before.map(row => [row.id,row.data]));
      let added = 0, changed = 0;
      for (const {id,data} of after.rows) {
        const previous = byId.get(id);
        if (!previous) added++;
        else if ([...new Set([...Object.keys(previous), ...Object.keys(data)])].some(key => previous[key] !== data[key])) changed++;
        byId.delete(id);
      }
      return !before.length && !after.rows.length ? '' :
        `<tr>${td(name)}${td(after.rows.length)}${comparison ? td(added) + td(changed) + td(byId.size) : ''}</tr>`;
    });
    const rev = imported.base_revision;
    const header = rev ? (Object.keys(imported.origin).length ? '导入结果将应用到当前草稿。'
      : '此 Inventory 将替换当前草稿。') : '导入后将创建站点的第一个规划版本。';
    if (imported.diff) mountDiff($('site-import-preview'), imported.diff, message(header));
    else $('site-import-preview').innerHTML = message(header) +
      table(['工作表','记录总数', ...(comparison ? ['新增','修改','移除'] : [])], rows);
  }

  const sectionFor = sheet => Object.keys(groups()).find(key => groups()[key].includes(sheet)) || 'profiles';

  function locateField(issue) {
    if (issue.sheet === 'P2P' && issue.code === 'UNRESOLVED_INTERFACE') {
      const row = state.plan.tables.P2P.rows[issue.row - 2]?.data;
      return row?.['Z Device'] === issue.device ? 'Z Port' : 'A Port';
    }
    return (state.plan.tables[issue.sheet]?.columns ?? []).find(column => issue.message.includes(column));
  }

  function ipBits(value) {
    const [address, mask, extra] = String(value ?? '').trim().split('/');
    if (!address || extra !== undefined || mask !== undefined && !/^\d+$/.test(mask)) return null;
    let parts, bits, width;
    if (!address.includes(':')) {
      parts = address.split('.');
      if (parts.length !== 4 || parts.some(part => !/^(0|[1-9]\d{0,2})$/.test(part) || +part > 255)) return null;
      bits = 8;
      width = 32;
    } else {
      const partsOfAddress = address.split('::');
      if (partsOfAddress.length > 2) return null;
      const [left, right] = partsOfAddress.map(part => part ? part.split(':') : []);
      const length = left.length + (right?.length ?? 0);
      if (right ? length >= 8 : length !== 8) return null;
      parts = right ? [...left,...Array(8 - length).fill('0'),...right] : left;
      if (parts.some(part => !/^[a-f0-9]{1,4}$/i.test(part))) return null;
      parts = parts.map(part => parseInt(part, 16));
      bits = 16;
      width = 128;
    }
    const prefix = mask === undefined ? width : +mask;
    if (prefix > width) return null;
    return {width, prefix, key:parts.reduce((key, part) => (key << BigInt(bits)) | BigInt(part), 0n)};
  }

  function addressMatches(value, prefix) {
    const address = ipBits(value), network = ipBits(prefix);
    if (!address || !network || address.width !== network.width) return false;
    const shift = BigInt(network.width - network.prefix);
    return address.key >> shift === network.key >> shift;
  }

  function setOptions(id, values, placeholder) {
    const input = $(id);
    const value = input.value;
    input.innerHTML = selectOption('', t(placeholder)) +
      [...new Set(values.filter(Boolean))].map(item => selectOption(item, item)).join('');
    input.value = values.includes(value) ? value : '';
  }

  function checkHostname(name, key) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(name ?? '')) {
      throw new Error(t('设备名称须为 1–63 个字符，仅接受字母、数字、点、连字符和下划线。'));
    }
    if (name.toLowerCase() === 'localhost' || state.plan.tables.Devices.rows.some(row => row.id !== key &&
        String(row.data.Hostname ?? '').toLowerCase() === name.toLowerCase())) throw new Error(t('设备名称重复。'));
  }

  function gridCell(row, column, index, editable) {
    const [value,source] = state.sheet === 'Devices' && contract.inheritable.includes(column)
      ? effective(row.data,column) : [row.data[column],null];
    const sensitive = info(state.sheet,column).type === 'secret';
    const text = sensitive && value ? '••••' : value ?? '—';
    if (!editable) return td(text, true);
    const title = [column, text, source ? t(source) : ''].filter(item => item !== '').join(' / ');
    return `<td class="site-grid-cell"><button type="button" class="site-cell${source && source !== '设备覆盖' ? ' inherited' : ''}"
      data-site-cell="${index}" title="${esc(title)}" aria-label="${esc(title)}">${esc(text)}</button></td>`;
  }

  function renderSelection(rows, editable) {
    $('site-grid-tools').hidden = !editable;
    const selected = state.selection.size;
    const visible = rows.filter(row => state.selection.has(row.id)).length;
    const check = $('site-select-filtered');
    check.checked = visible > 0 && visible === rows.length;
    check.indeterminate = visible > 0 && visible < rows.length;
    check.disabled = !rows.length;
    $('site-bulk').disabled = !selected;
    $('site-clear-selected').disabled = !selected;
    $('site-allocate').hidden = state.sheet !== 'Devices';
    $('site-allocate').disabled = !(selected || rows.length);
    $('site-row-count').textContent = t('已选 {count} 行', {count:UI.number(selected)});
  }

  function cellLocation(element) {
    return [element.closest('tr').dataset.siteKey, Number(element.dataset.siteCell)];
  }

  function inlineEditor(cell) {
    if (!editsAllowed()) return;
    const [id,index] = cellLocation(cell);
    const row = currentTable().rows.find(item => item.id === id);
    const column = displayColumns()[index];
    const parent = cell.parentElement;
    const original = row.data[column];
    const menu = menuFor(state.sheet, column, row.data);
    // Keep selections that affect other fields together in the row editor.
    if (menu && (menu.multiple || column === 'Scope Type' || String(original ?? '').includes('\n'))) {
      showRow(id, column);
      return;
    }
    const input = document.createElement(menu ? 'select' : 'input');
    const placeholder = state.sheet === 'Devices' ? effective(row.data,column)[0] ?? '' : '';
    if (menu) input.innerHTML = menuOptions(menu, original, original == null ? placeholder : '');
    else {
      input.type = info(state.sheet,column).type === 'secret' ? 'password' : 'text';
      input.value = original ?? '';
      input.placeholder = placeholder;
    }
    input.className = 'site-inline-input';
    input.setAttribute('aria-label', column);
    input.dataset.siteEditor = index;
    parent.replaceChildren(input);
    input.focus();
    if (!menu) input.select();
    let finished = false;
    function apply(offset, cancel = false) {
      if (finished) return;
      try {
        const value = cancel ? original : cellValue(column,input.value,original);
        if (column === 'Hostname' && state.sheet === 'Devices' && value !== original) {
          checkHostname(value,id);
          renameDevice(original,value);
        }
        const targets = Array.from($('site-table').querySelectorAll('[data-site-cell], [data-site-editor]'));
        const next = targets[targets.indexOf(input) + offset];
        const location = next && [next.closest('tr').dataset.siteKey, Number(next.dataset.siteCell ?? index)];
        finished = true;
        if (value !== original) {
          if (value === undefined) delete row.data[column];
          else row.data[column] = value;
          state.dirty = true;
          rememberView();
          renderControls();
        }
        if (offset || cancel) renderTable();
        else parent.outerHTML = gridCell(row,column,index,editsAllowed());
        showError(null);
        if (offset || cancel) {
          const [key,position] = location || [id,index];
          const target = $('site-table').querySelector(`[data-site-key="${key}"] [data-site-cell="${position}"]`);
          if (target && location && !cancel && offset) inlineEditor(target);
          else target?.focus();
        }
      } catch (error) {
        input.setCustomValidity(error.message);
        input.reportValidity();
        showError(error);
      }
    }
    if (menu) input.addEventListener('change', () => {
      if (!input.selectedOptions[0]?.hasAttribute('data-custom')) return;
      apply(0, true);
      showRow(id, column);
      const control = $('site-row-form').elements.namedItem(column);
      control.selectedIndex = control.options.length - 1;
      control.dispatchEvent(new Event('change', {bubbles:true}));
    });
    input.addEventListener('input', () => input.setCustomValidity(''));
    input.addEventListener('keydown', event => {
      if (menu && event.key === 'Enter') return;
      if (!['Tab','Enter','Escape'].includes(event.key)) return;
      event.preventDefault();
      if (event.key === 'Escape') apply(0,true);
      else apply((event.shiftKey ? -1 : 1) * (event.key === 'Enter' ? displayColumns().length : 1));
    });
    input.addEventListener('blur', () => apply(0));
  }

  function parsePaste(value) {
    const cells = [];
    let row = [], field = '', quoted = false;
    for (let i = 0; i < value.length; i++) {
      const char = value[i];
      if (char === '"') {
        if (quoted && value[i + 1] === '"') { field += '"'; i++; }
        else if (quoted || !field) quoted = !quoted;
        else field += char;
      } else if (!quoted && (char === '\t' || char === '\n' || char === '\r')) {
        row.push(field);
        field = '';
        if (char !== '\t') {
          cells.push(row);
          row = [];
          if (char === '\r' && value[i + 1] === '\n') i++;
        }
      } else field += char;
    }
    if (quoted) throw new Error(t('粘贴的数据包含未闭合的引号。'));
    if (row.length || field) cells.push([...row,field]);
    return cells;
  }

  const printable = value => value && typeof value === 'object' ? JSON.stringify(value) : value;
  const diffPageSize = 100;
  function renderDiff(diff, page = 0) {
    const first = page * diffPageSize;
    const entries = diff.changes.slice(first,first + diffPageSize);
    const limited = diff.changes.length < diff.total ? message('差异过多，预览保留前 5000 项。') : '';
    const nav = diff.changes.length > diffPageSize
      ? `<div class="site-row-actions">
          <button type="button" class="button small secondary" data-site-diff-page="${page - 1}"${page ? '' : ' disabled'}>${tt('上一页')}</button>
          <button type="button" class="button small secondary" data-site-diff-page="${page + 1}"${first + diffPageSize < diff.changes.length ? '' : ' disabled'}>${tt('下一页')}</button>
        </div>` : '';
    const summary = `<div class="site-grid-tools">
      <span>${tt('第 {first}–{last} 项，共 {total} 项。', {
        first:UI.number(entries.length ? first + 1 : 0), last:UI.number(first + entries.length), total:UI.number(diff.total)
      })}</span>${nav}</div>`;
    const value = (entry, side) => entry.inherited?.[side] == null ? printable(entry[side])
      : t('{value}（继承）',{value:printable(entry.inherited[side])});
    const content = entries.length ? table(['配置表','记录','字段','原值','新值'], entries.map(entry =>
      `<tr>${td(t(labels[entry.sheet] || entry.sheet))}${td(entry.row,true)}${td(entry.field,true)}
      ${td(value(entry,'before'),true)}${td(value(entry,'after'),true)}</tr>`)) : message('没有变更。');
    return summary + limited + `<div class="table-scroll site-scroll">${content}</div>`;
  }

  const diffViews = new WeakMap();
  function mountDiff(container, diff, htmlBefore = '', htmlAfter = '') {
    diffViews.set(container, {diff,htmlBefore,htmlAfter});
    container.innerHTML = htmlBefore + renderDiff(diff) + htmlAfter;
  }
  for (const id of ['site-diff-content','site-import-preview']) {
    $(id).addEventListener('click', event => {
      const target = event.target.closest('[data-site-diff-page]');
      const view = diffViews.get($(id));
      if (target && view) {
        $(id).innerHTML = view.htmlBefore + renderDiff(view.diff,Number(target.dataset.siteDiffPage)) + view.htmlAfter;
      }
    });
  }

  function showDiff(result, title) {
    state.pending = result.plan;
    $('site-diff-title').textContent = t(title);
    const skipped = result.skipped?.length ? message('以下站点覆盖已保留。') +
      `<div class="table-scroll site-skipped">${table(['配置表','记录'],result.skipped.map(item =>
        `<tr>${td(t(labels[item.sheet] || item.sheet))}${td(item.row,true)}</tr>`))}</div>` : '';
    mountDiff($('site-diff-content'), result.diff, '', skipped);
    $('site-diff-apply').hidden = !result.plan || !result.diff.total;
    $('site-diff-dialog').showModal();
  }

  async function preview(payload, title) {
    const result = await api(root + '/preview', {plan:state.plan, ...payload});
    $('site-bulk-dialog').close();
    showDiff(result,title);
  }

  function openBulk(mode) {
    state.bulkMode = mode;
    $('site-bulk-title').textContent = t(mode === 'allocate' ? '按规则分配' : '批量编辑');
    $('site-bulk-mode-label').hidden = mode === 'allocate';
    const fields = mode === 'allocate' ? Object.keys(contract.allocation).filter(column => currentTable().columns.includes(column)) :
      currentTable().columns.filter(column => column !== 'Hostname');
    $('site-bulk-column').innerHTML = fields.map(column => selectOption(column,column)).join('');
    if (mode === 'cells' && fields.includes('Mgmt Gateway')) $('site-bulk-column').value = 'Mgmt Gateway';
    $('site-bulk-mode').value = 'set';
    renderBulkInput();
    showError(null,'site-bulk-error');
    $('site-bulk-dialog').showModal();
  }

  function renderBulkInput() {
    const column = $('site-bulk-column').value;
    $('site-bulk-input').innerHTML = state.bulkMode === 'allocate' ? message('只为当前选中或筛选的空白字段分配值。') :
      $('site-bulk-mode').value === 'set' ? field(column, null, 0, {prefix:'site-bulk-value-'}) : '';
  }

  function renderPolicy() {
    const policy = state.plan.planning ?? {};
    setOptions('site-policy-role', roleNames(), '站点默认');
    const role = $('site-policy-role').value;
    const values = role ? policy.roles?.[role] ?? {} : policy.defaults ?? {};
    $('site-policy-fields').innerHTML = contract.inheritable.map((column,i) =>
      field(column, values[column], i, {sheet:'Devices', prefix:'site-policy-value-',
        source:role && policy.defaults?.[column] != null ? '站点默认' : '',
        placeholder:role ? policy.defaults?.[column] : ''})).join('');
    $('site-policy-form').querySelector('.site-actions button').disabled = !editsAllowed();
    $('site-rules-form').querySelector('button').disabled = !editsAllowed();
    for (const input of $('site-rules-form').querySelectorAll('input')) {
      input.value = policy.rules?.[input.name] ?? '';
      input.disabled = !editsAllowed();
    }
    const pin = policy.template;
    const latest = state.templates.find(item => item.id === pin?.id);
    $('site-template-pin').textContent = pin ? t('模板 {name} v{version}',{name:pin.name,version:pin.revision}) : '';
    $('site-template-upgrade').hidden = !pin;
    $('site-template-upgrade').disabled = !editsAllowed() || !latest || latest.revision <= pin.revision;
    $('site-template-save').disabled = !editsAllowed() || state.dirty;
  }

  $('site-table').addEventListener('change', event => {
    const id = event.target.dataset.siteCheck;
    if (!id) return;
    if (event.target.checked) state.selection.add(id);
    else state.selection.delete(id);
    renderSelection(filteredRows(),editsAllowed());
  });

  $('site-table').addEventListener('paste', event => {
    const origin = event.target.closest('[data-site-cell], [data-site-editor]');
    if (!origin || !editsAllowed()) return;
    const value = event.clipboardData?.getData('text/plain') ?? '';
    if (!/[\r\t\n]/.test(value)) return;
    event.preventDefault();
    const index = Number(origin.dataset.siteCell ?? origin.dataset.siteEditor);
    const key = origin.closest('tr').dataset.siteKey;
    const rows = filteredRows();
    const start = rows.findIndex(row => row.id === key);
    const cols = displayColumns();
    run(async () => {
      const grid = parsePaste(value);
      if (start < 0 || grid.length > rows.length - start || grid.some(row => row.length > cols.length - index)) {
        throw new Error(t('粘贴范围超出当前记录或列。'));
      }
      const changes = grid.flatMap((row,y) => row.flatMap((text,x) => text.trim() ? [{
        sheet:state.sheet,id:rows[start + y].id,column:cols[index + x],value:text === '[[CLEAR]]' ? null : text
      }] : []));
      if (changes.length) await preview({mode:'cells',changes},'批量编辑预览');
    });
  });

  $('site-select-filtered').addEventListener('change', event => {
    for (const row of filteredRows()) {
      if (event.target.checked) state.selection.add(row.id);
      else state.selection.delete(row.id);
    }
    renderTable();
  });
  $('site-clear-selected').addEventListener('click', () => { state.selection.clear(); renderTable(); });
  $('site-bulk').addEventListener('click', () => openBulk('cells'));
  $('site-allocate').addEventListener('click', () => openBulk('allocate'));
  $('site-bulk-column').addEventListener('change', renderBulkInput);
  $('site-bulk-mode').addEventListener('change', renderBulkInput);
  $('site-bulk-form').addEventListener('submit', event => {
    event.preventDefault();
    run(async () => {
      const column = $('site-bulk-column').value;
      if (state.bulkMode === 'allocate') {
        const selection = state.selection.size ? [...state.selection] : filteredRows().map(row => row.id);
        await preview({mode:'allocate',field:column,selection},'地址与 ASN 分配预览');
        return;
      }
      const data = new FormData(event.target);
      const value = $('site-bulk-mode').value === 'clear' ? null : data.get(column);
      if (value === '') throw new Error(t('请填写要更新的值。'));
      const changes = [...state.selection].map(id => ({sheet:state.sheet,id,column,value}));
      await preview({mode:'cells',changes},'批量编辑预览');
    },'site-bulk-error');
  });
  $('site-diff-apply').addEventListener('click', () => {
    if (!state.pending || !editsAllowed()) return;
    state.plan = state.pending;
    state.pending = null;
    $('site-diff-dialog').close();
    amend();
    render();
  });
  $('site-compare').addEventListener('click', () => run(async () => {
    const version = $('site-compare-picker').value;
    const diff = await api(revisionURL(state.site) + '?compare=' + encodeURIComponent(version));
    showDiff({diff}, '版本差异');
  }));
  $('site-policy-role').addEventListener('change', renderPolicy);
  $('site-policy-form').addEventListener('submit', event => {
    event.preventDefault();
    if (!editsAllowed()) return;
    try {
      const values = Object.fromEntries([...new FormData(event.target)].map(([column,value]) =>
        [column,cellValue(column,value,undefined,'Devices')]).filter(([,value]) => value !== undefined));
      const policy = state.plan.planning ??= {};
      const role = $('site-policy-role').value;
      if (role) {
        const roles = policy.roles ??= {};
        if (Object.keys(values).length) roles[role] = values;
        else delete roles[role];
      } else policy.defaults = values;
      showError(null);
      amend();
    } catch (error) { showError(error); }
  });
  $('site-rules-form').addEventListener('submit', event => {
    event.preventDefault();
    if (!editsAllowed()) return;
    try {
      const rules = Object.fromEntries([...new FormData(event.target)].map(([field,value]) =>
        [field,value.trim()]).filter(([,value]) => value));
      for (const field of ['management_pool','management_pool6','loopback_pool']) {
        if (rules[field] && (!rules[field].includes('/') || !ipBits(rules[field]))) {
          throw new Error(t('请填写有效的管理或 Loopback 网段。'));
        }
      }
      if (rules.asn_start) rules.asn_start = cellValue('BGP ASN',rules.asn_start,undefined,'Devices');
      (state.plan.planning ??= {}).rules = rules;
      showError(null);
      amend();
    } catch (error) { showError(error); }
  });
  $('site-template-save').addEventListener('click', () => {
    $('site-template-name').value = state.plan.planning?.template?.name || '';
    if (['Denver','TaiNan'].includes($('site-template-name').value)) $('site-template-name').value = '';
    showError(null,'site-template-error');
    $('site-template-dialog').showModal();
  });
  $('site-template-form').addEventListener('submit', event => {
    event.preventDefault();
    run(async () => {
      await api(root + '/templates', {name:$('site-template-name').value.trim(),
        site_id:state.site.id, revision:state.site.revision});
      state.templates = await api(root + '/templates');
      $('site-template-dialog').close();
    },'site-template-error');
  });
  $('site-template-upgrade').addEventListener('click', () => run(() => preview({
    mode:'template',template_id:state.plan.planning?.template?.id
  },'模板升级预览')));
  $('site-row-related').addEventListener('click', event => {
    const linked = event.target.closest('[data-site-related]')?.dataset.siteRelated;
    if (!linked) return;
    const [sheet,hostname] = JSON.parse(linked);
    chooseSection(sectionFor(sheet),{'site-device-filter':hostname},sheet);
  });

  $('site-directory-table').addEventListener('click', event => {
    const id = event.target.closest('[data-site-open]')?.dataset.siteOpen;
    if (id) run(() => openSite(id));
  });
  $('site-back').addEventListener('click', () => {
    if (state.dirty && !confirm(t('离开将放弃未保存的修改。'))) return;
    $('site-row-dialog').close();
    run(async () => {
      Object.assign(state, {site:null, plan:null, legacy:false, dirty:false, jobs:[], selected:null, report:null});
      clearTimeout(timer);
      rememberView(true);
      await refresh();
    });
  });
  $('site-show-legacy').addEventListener('click', () => run(async () => {
    state.legacy = true;
    chooseSection('delivery');
    await refreshJobs();
  }));

  for (const id of ['site-new','site-rename']) {
    $(id).addEventListener('click', () => {
      $('site-name-title').textContent = t(id === 'site-new' ? '新建站点' : '重命名站点');
      $('site-name').value = state.site?.name ?? '';
      $('site-create-source-label').hidden = id !== 'site-new';
      $('site-create-source').innerHTML = selectOption('', t('空白站点')) +
        state.templates.map(item => selectOption('template:' + item.id, `${item.name} · v${item.revision}`)).join('') +
        state.sites.map(item => selectOption('site:' + item.id, t('复制 {name}', {name:item.name}))).join('');
      showError(null, 'site-name-error');
      $('site-name-dialog').showModal();
    });
  }
  $('site-name-form').addEventListener('submit', event => {
    event.preventDefault();
    const name = $('site-name').value.trim();
    run(async () => {
      if (state.site) await save(name);
      else {
        const [type,value] = $('site-create-source').value.split(':');
        const payload = {name};
        if (type === 'template') payload.template_id = value;
        if (type === 'site') payload.copy_site_id = value;
        const design = await api(siteURL(), payload);
        await openSite(design.id);
      }
      $('site-name-dialog').close();
    }, 'site-name-error');
  });
  $('site-save').addEventListener('click', () => run(() => save()));
  $('site-validate').addEventListener('click', () => run(async () => {
    if (state.dirty) await save();
    await submitJob(revisionURL(state.site) + '/validate');
  }));
  $('site-generate').addEventListener('click', () => run(async () => {
    const validation = selectedValidation();
    if (validation && !state.dirty) await submitJob(jobURL(validation.id) + '/generate');
  }));
  $('site-sections').addEventListener('click', event => {
    const group = event.target.closest('[data-site-section]')?.dataset.siteSection;
    if (group && !state.busy && group !== state.section) chooseSection(group);
  });
  $('site-directory-search').addEventListener('input', renderDirectory);
  $('site-directory-filter').addEventListener('change', renderDirectory);
  $('site-editor').addEventListener('click', event => {
    const action = event.target.closest('button')?.dataset;
    if (!action || state.busy) return;
    if (action.siteSheet) chooseSection(sectionFor(action.siteSheet),undefined,action.siteSheet);
    if (action.siteRole !== undefined) chooseSection('inventory',{'site-role-filter':action.siteRole || '@ungrouped'});
    if (action.siteJump) {
      $('site-current-jobs').checked = false;
      chooseSection(action.siteJump);
    }
    if (action.siteResult) locateRow(...JSON.parse(action.siteResult));
    if (action.siteMatches) chooseSection(sectionFor(action.siteMatches),{'site-table-filter':$('site-global-search').value},action.siteMatches);
    if (action.siteVersion) switchVersion(Number(action.siteVersion));
    if (action.siteJob) {
      selectJob(action.siteJob);
      chooseSection('delivery');
    }
  });
  $('site-global-search').addEventListener('focus', () => { $('site-files').open = false; });
  $('site-global-search').addEventListener('input', () => {
    clearTimeout(searchTimer);
    $('site-search-results').hidden = true;
    searchTimer = setTimeout(searchSite,120);
  });
  $('site-search-box').addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      closeSearch();
      $('site-global-search').focus();
    }
    if (event.key === 'Enter' && !event.isComposing && event.target === $('site-global-search')) {
      clearTimeout(searchTimer);
      searchSite();
      $('site-search-results').querySelector('button')?.click();
    }
  });
  document.addEventListener('click', event => {
    if (!shown()) return;
    if ($('site-global-search').value && !$('site-search-box').contains(event.target)) closeSearch();
    if (!$('site-files').contains(event.target) || event.target.closest('a,button')) $('site-files').open = false;
  });
  $('site-columns-toggle').addEventListener('click', () => {
    state.allColumns = !state.allColumns;
    renderTable();
    rememberView();
  });
  $('site-reset-filters').addEventListener('click', () => {
    for (const id of filterIds) $(id).value = '';
    state.page = 0;
    renderTable();
    rememberView();
  });
  $('site-issue-search').addEventListener('input', renderReport);
  $('site-severity').addEventListener('change', renderReport);
  $('site-current-jobs').addEventListener('change', () => {
    if ($('site-current-jobs').checked && !currentJobs().some(job => job.id === state.selected)) {
      selectJob(currentJobs()[0]?.id);
      readReport().then(renderReport).catch(showError);
    }
    renderHistory();
  });
  $('site-return-latest').addEventListener('click', () => switchVersion(state.site.head_revision));

  for (const id of filterIds) {
    $(id).addEventListener($(id).tagName === 'SELECT' ? 'change' : 'input', () => {
      state.page = 0;
      renderTable();
      rememberView();
    });
  }
  function changePage(offset) {
    state.page += offset;
    $('site-table').scrollTop = 0;
    renderTable();
    rememberView();
  }
  $('site-prev').addEventListener('click', () => changePage(-1));
  $('site-next').addEventListener('click', () => changePage(1));
  $('site-add-row').addEventListener('click', () => showRow());
  $('site-table').addEventListener('click', event => {
    const cell = event.target.closest('[data-site-cell]');
    if (cell) inlineEditor(cell);
    const id = event.target.closest('[data-site-row]')?.dataset.siteRow;
    if (id) showRow(id);
  });
  $('site-row-form').addEventListener('submit', event => {
    event.preventDefault();
    if (historical()) return;
    const rows = currentTable().rows;
    const previous = rows.find(row => row.id === state.row);
    const data = Object.create(null);
    try {
      for (const [column,value] of new FormData(event.target)) {
        const cell = cellValue(column, value, previous?.data[column]);
        if (cell !== undefined) data[column] = cell;
      }
      if (state.sheet === 'Devices') checkHostname(data.Hostname, state.row);
      if (previous) {
        if (state.sheet === 'Devices') renameDevice(previous.data.Hostname, data.Hostname);
        previous.data = data;
      } else if (Object.keys(data).length) rows.push({id:newId(), data});
    } catch (error) {
      showError(error, 'site-row-error');
      return;
    }
    if (state.sheet === 'VRF Catalog') addVrfLoopbacks();
    $('site-row-dialog').close();
    amend();
  });
  $('site-remove-row').addEventListener('click', () => {
    if (historical()) return;
    state.selection.delete(state.row);
    currentTable().rows = currentTable().rows.filter(row => row.id !== state.row);
    $('site-row-dialog').close();
    amend();
  });
  $('site-paste').addEventListener('click', () => {
    $('site-paste-columns').textContent = displayColumns().join(' · ');
    $('site-paste-data').value = $('site-paste-error').textContent = '';
    $('site-paste-dialog').showModal();
  });
  $('site-paste-form').addEventListener('submit', event => {
    event.preventDefault();
    if (historical()) return;
    const columns = displayColumns();
    const lines = $('site-paste-data').value.split(/\r?\n/).filter(line => line.trim()).map(line => line.split('\t'));
    if (!lines.length || lines.length > 500 || lines.some(line => line.length > columns.length)) {
      $('site-paste-error').textContent = t('每次可粘贴 1–500 行，请按页面显示的列顺序填写。');
      return;
    }
    try {
      const additions = lines.map(values => {
        const data = {...defaults()};
        for (const [i,value] of values.entries()) {
          const cell = cellValue(columns[i], value);
          if (cell !== undefined) data[columns[i]] = cell;
        }
        return {id:newId(),data};
      });
      currentTable().rows.push(...additions);
    } catch (error) {
      $('site-paste-error').textContent = UI.error(error.message);
      return;
    }
    if (state.sheet === 'VRF Catalog') addVrfLoopbacks();
    $('site-paste-dialog').close();
    amend();
  });
  $('site-version-picker').addEventListener('change', event => switchVersion(Number(event.target.value)));
  function switchVersion(revision) {
    if (state.dirty && !confirm(t('切换版本将放弃未保存的修改。'))) {
      $('site-version-picker').value = state.site.revision;
      return;
    }
    run(async () => {
      const id = state.site.id;
      const [design,versions] = await Promise.all([
        api(siteURL(id) + '/revisions/' + revision), api(siteURL(id) + '/revisions')
      ]);
      setDesign(design);
      state.versions = versions;
      closeSearch();
      if (state.sheet && !sheetsFor(state.section).includes(state.sheet)) chooseSection('overview');
      await refreshJobs();
    });
  }
  $('site-group-contract').addEventListener('input', event => {
    state.plan.group_contract = event.target.value;
    amend();
  });
  $('site-descriptions').addEventListener('change', event => {
    state.plan.settings.defaults ??= {};
    state.plan.settings.defaults.description_include_peer_port = event.target.checked;
    amend();
  });
  $('site-history').addEventListener('click', event => {
    const generate = event.target.closest('[data-site-legacy-generate]')?.dataset.siteLegacyGenerate;
    if (generate) run(() => submitJob(jobURL(generate) + '/generate'));
  });
  $('site-diagnostics').addEventListener('click', event => {
    const target = event.target.closest('[data-site-issue]');
    if (!target) return;
    locateRow(...JSON.parse(target.dataset.siteIssue));
  });
  $('site-import-new').addEventListener('click', openImport);
  $('site-import').addEventListener('click', openImport);
  $('site-import-form').addEventListener('input', () => {
    state.imported = null;
    $('site-import-preview').innerHTML = '';
    $('site-apply-import').hidden = true;
  });
  $('site-import-form').addEventListener('submit', event => {
    event.preventDefault();
    run(async () => {
      const file = $('site-import-file').files[0];
      const extras = [$('site-import-contract').files[0], $('site-import-settings').files[0]];
      if (!file?.size || file.size > 20 * 1024 * 1024) throw new Error('Excel 文件需为不超过 20 MiB 的 .xlsx。');
      if (extras.some(item => item && item.size > 128 * 1024)) throw new Error('站点文件需为不超过 128 KiB 的文本。');
      const name = state.site?.name ?? $('site-import-name').value.trim();
      try {
        $('site-preview-import').disabled = true;
        $('site-import-preview').innerHTML = message('正在读取并校验工作簿…');
        const [workbook, group_contract, settings] = await Promise.all([fileBase64(file), ...extras.map(item => item?.text() ?? '')]);
        const payload = {site:name, filename:file.name, workbook, group_contract, settings};
        if (state.site) {
          payload.site_id = state.site.id;
          if (state.dirty) {
            payload.draft = state.plan;
            payload.base_revision = state.site.revision;
          }
        }
        const imported = await api(root + '/import', payload);
        if (state.site && imported.base_revision !== state.site.revision) throw new Error('站点已有更新，请重新打开后再保存。');
        state.imported = {name,...imported};
        importSummary(state.imported);
        $('site-apply-import').hidden = false;
      } catch (error) {
        $('site-import-preview').innerHTML = '';
        throw error;
      } finally {
        $('site-preview-import').disabled = false;
      }
    }, 'site-import-error');
  });
  $('site-apply-import').addEventListener('click', () => run(async () => {
    if (!state.imported) return;
    if (state.site) {
      if (state.dirty && !Object.keys(state.imported.origin).length && !confirm(t('导入将替换未保存的修改。'))) return;
      state.plan = state.imported.plan;
      state.dirty = true;
      chooseSection('inventory',{});
    } else {
      const {name,plan} = state.imported;
      const design = await api(siteURL(), {name,plan});
      await openSite(design.id);
    }
    $('site-import-dialog').close();
  }, 'site-import-error'));
  for (const close of $('site-network-view').querySelectorAll('[data-site-close]')) {
    close.addEventListener('click', () => $(close.dataset.siteClose).close());
  }

  window.addEventListener('spx-language-change', () => render());
  window.SPXSiteNetwork = {refresh};
})();
