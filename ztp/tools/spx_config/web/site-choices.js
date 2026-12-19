'use strict';

// Derive suggestions from the open draft, including edits that have not been saved yet.
window.SPXSiteChoices = (() => {
  const tokens = value => String(value ?? '').split(',').map(v => v.trim()).filter(Boolean);
  const unique = values => [...new Set(values.map(v => String(v ?? '').trim()).filter(Boolean))];
  const rows = (plan, sheet) => plan.tables[sheet]?.rows ?? [];

  // Both Interface columns accept compact ranges, e.g. swp1-4 and 1/1/1-4.
  function ports(expression) {
    const result = [];
    for (const token of tokens(String(expression ?? '').replace(/[\r\n]/g, ','))) {
      const range = token.match(/^(.*?)(\d+)-(.*?)(\d+)$/);
      if (!range) result.push(token);
      else if ((!range[3] || range[3] === range[1]) && Number(range[4]) - Number(range[2]) < 4096) {
        const count = Number(range[4]) - Number(range[2]) + 1;
        for (let i = 0; i < count; i++) result.push(range[1] + (Number(range[2]) + i));
      }
    }
    return result;
  }

  function scopeFilter(plan, row) {
    const type = String(row['Scope Type'] ?? '').toLowerCase();
    if (!row.Scope || !type || row.Scope === 'all') return () => true;
    if (type !== 'group') return name => name === row.Scope;
    const children = new Map();
    let group;
    for (const line of plan.group_contract.split(/\r?\n/).map(s => s.trim())) {
      if (line.startsWith('[')) group = line.match(/^\[([^:]+):children\]$/)?.[1];
      else if (group && line && !/^[#;]/.test(line)) {
        if (!children.has(group)) children.set(group, []);
        children.get(group).push(line);
      }
    }
    const groups = new Set([row.Scope]);
    for (const parent of groups) for (const child of children.get(parent) ?? []) groups.add(child);
    const hosts = new Set(rows(plan, 'Devices').filter(({data}) => groups.has(data.Group)).map(({data}) => data.Hostname));
    return name => hosts.has(name);
  }

  function interfaces(plan, row) {
    const available = new Set();
    const inScope = scopeFilter(plan, row);
    const inVrf = data => !row.VRF || (data.VRF || 'default') === row.VRF;
    for (const {data} of rows(plan, 'VLAN')) {
      if (inVrf(data) && data['VLAN ID']) available.add('vlan' + data['VLAN ID']);
    }
    for (const {data} of rows(plan, 'VRF Catalog')) {
      if (inVrf(data) && data['VXLAN Interface']) available.add('vlan' + data['VXLAN Interface'] + '_l3');
    }
    for (const {data} of rows(plan, 'DHCP Relays')) {
      if (!inVrf(data)) continue;
      for (const key of ['Interfaces','Upstream Interfaces','GIADDR']) {
        for (const name of tokens(data[key])) available.add(name);
      }
    }
    available.add('lo');
    available.add('eth0');
    for (const {data} of rows(plan, 'Interface')) {
      if (!inScope(data['Managed Device'])) continue;
      const breakout = [data.Breakout, data['Suggested Breakout']].map(v => String(v).trim())
        .find(value => /^(x[24]|[24]x)$/i.test(value));
      const count = Number(breakout?.replace(/x/i, ''));
      for (const name of ports(data['Cumulus Parent Interface'])) {
        if (!count) available.add(name);
        else for (let lane = 0; lane < count; lane++) available.add(name + 's' + lane);
      }
    }
    for (const {data} of rows(plan, 'P2P')) {
      for (const end of ['A', 'Z']) {
        if (data[end+' Bond'] && inScope(data[end+' Device'])) available.add(data[end+' Bond']);
      }
    }
    for (const [host, extra] of Object.entries(plan.settings?.validation?.external_interfaces ?? {})) {
      if (inScope(host)) for (const name of Object.keys(extra)) available.add(name);
    }
    return [...available];
  }

  function menu(plan, roles, definition, sheet, column, row = {}) {
    const values = (table, key) => rows(plan, table).map(({data}) => data[key]);
    const make = (items, custom = false, multiple = false) => ({items:unique(items), custom, multiple});
    const repeat = () => values(sheet, column);
    const many = (items, custom = true) => make(items, custom, true);
    if (definition.type === 'boolean') return make(['true','false']);
    if (definition.group) return make(sheet === 'Devices' ? roles() : ['all', ...roles()]);
    if (column === 'Scope' && sheet !== 'VLAN') {
      const type = String(row['Scope Type'] ?? '').toLowerCase();
      const groups = ['all', ...roles()];
      if (type === 'group' || ['Route Maps','Prefix Lists'].includes(sheet)) return make(groups);
      const devices = values('Devices','Hostname');
      if (type === 'device' || type === 'host') return make(devices);
      return make([...groups,...devices]);
    }
    if (sheet === 'DHCP Relays') {
      if (['Interfaces','Upstream Interfaces','GIADDR'].includes(column)) {
        return make(interfaces(plan, row), true, column !== 'GIADDR');
      }
      if (column === 'Servers') return many(repeat().flatMap(tokens));
      if (column === 'Server Group') return make(['servers',...repeat()], true);
    }
    if (sheet === 'P2P' && ['A Port','Z Port'].includes(column)) {
      const host = row[column[0]+' Device'];
      const mapped = rows(plan, 'Interface').filter(({data}) => data['Managed Device'] === host);
      if (mapped.length) return make(mapped.flatMap(({data}) => ports(data['Member Source Ports'])), true);
    }
    if (sheet === 'Route Maps' && column === 'Match Value') {
      if (row['Match Type'] === 'ip-prefix-list') return make(values('Prefix Lists','Prefix List'), true);
      if (row['Match Type'] === 'interface') return make(interfaces(plan, row), true);
      if (row['Match Type'] === 'type') return make(['ipv4','ipv6'], true);
      if (row['Match Type'] === 'source-protocol') return make(['connected','static','bgp'], true);
    }
    if (sheet === 'MLAG' && column === 'Devices') return many(values('Devices','Hostname'), false);
    if (sheet === 'Port Profiles' && column === 'VLANs') {
      const vlans = values('VLAN','VLAN ID');
      return row.Mode === 'access' ? make(vlans, true) : many(['all',...vlans]);
    }
    if (['VLAN Templates Override','Default VLAN Templates'].includes(column)) {
      return many(values('VLAN','VLAN Template'));
    }
    if (['VLAN Template','Prefix List','Route Map','Peer Group','BFD Profile','Link Type','Layer'].includes(column)) {
      if (repeat().some(Boolean)) return make(repeat(), true);
    }
    if (definition.reference) {
      const [table, key] = definition.reference;
      const items = values(table, key);
      if (table === 'VRF Catalog') items.unshift('default','mgmt');
      if (sheet === 'P2P' && key === 'Hostname') {
        return make(items.concat(values(sheet,'A Device'), values(sheet,'Z Device')), true);
      }
      return make(items, definition.allow_custom, column === 'Import From VRFs');
    }
    if (definition.choices) {
      const items = definition.allow_custom ? [...definition.choices,...repeat().flatMap(tokens)] : definition.choices;
      return make(items, definition.allow_custom, column === 'Advertise Networks From');
    }
    return null;
  }
  return {menu, tokens};
})();
