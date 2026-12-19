'use strict';
const $ = id => document.getElementById(id);
const form = $('design-form');
const UI=window.SPXUI, t=(source,values)=>UI.t(source,values);
const state = {config:null, examples:[], targets:[], mode:'form', tab:null, preview:null, page:0, activeJob:null, busy:false,
  clusters:[], cluster:null, dirty:false, jobs:[], jobPage:0, selectedJobs:new Set(), historyCluster:null, stale:false, historyData:null, revisionPreview:null, notice:null, baseline:[], lldImport:null, lldProgress:null, deviceEdit:null, deviceSaving:false, deleteJob:null, deletingJob:false, deleteCluster:null, deletingCluster:false, ecmpAuto:{}, namingData:null,namingSchema:null,namingStatus:'idle',namingError:null};
const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
const count = value => UI.number(value);
const lldDownloads = new Map();
const deletedClusters = new Set();
const num = name => Number(form.elements.namedItem(name).value);
const val = name => form.elements.namedItem(name).value;
const addressPools = {
  host_address_pool:['172.16.0.0/16','fd02::/32'],
  fabric_address_pool:['10.254.0.0/16','fd03::/64'],
  loopback_pool:['10.253.128.0/18','fd01::/64']
};

async function api(path, payload, method) {
  const options = payload === undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)};
  if(method)options.method=method;
  const response=await fetch(path, options);
  const result=await response.json();
  if(response.status===401)window.SPXAuth?.requireLogin();
  if(!response.ok) throw new Error(result.error || '请求失败，请重试');
  return result;
}
const lldStages={
  preview:[['read','读取文件','正在读取 Excel 文件'],['upload','上传文件','正在上传工作簿'],['check','校验工作簿','正在校验并生成差异预览']],
  save:[['upload','上传文件','正在上传工作簿'],['check','校验并保存','正在重新校验并保存版本'],['load','载入规划','正在载入新规划']]
};
let lldProgressTimer;
function renderLldElapsed() {
  if(state.lldProgress) $('lld-progress-elapsed').textContent=t('已用时 {seconds} 秒',
    {seconds:count(Math.floor((performance.now()-state.lldProgress.started)/1000))});
}
function renderLldProgress() {
  const progress=state.lldProgress;if(!progress)return;
  const steps=lldStages[progress.mode], current=steps.findIndex(step=>step[0]===progress.stage);
  $('lld-progress-title').textContent=t(progress.mode==='save'?'正在保存 LLD 规划':'正在导入 Excel LLD');
  $('lld-progress-file').textContent=progress.filename;
  $('lld-progress-steps').innerHTML=steps.map(([key,label],index)=>
    `<li data-state="${index<current?'done':index===current?'active':'pending'}"${index===current?' aria-current="step"':''}><span>${index+1}</span>${esc(t(label))}</li>`).join('');
  const label=t(steps[current][2]);
  if($('lld-progress-stage').textContent!==label)$('lld-progress-stage').textContent=label;
  $('lld-progress-percent').textContent=progress.percent===null?'':progress.percent+'%';
  const bar=$('lld-progress-bar');
  if(progress.percent===null)bar.removeAttribute('value');else bar.value=progress.percent;
  $('lld-progress-description').textContent=t(progress.stage==='check'?
    '正在检查工作簿与规划数据。全量 LLD 校验需要一些时间，请等待。':
    progress.stage==='load'?'正在打开已保存的规划。':'文件就绪后将自动继续下一步。');
  renderLldElapsed();
}
function setLldProgress(stage,percent=null) {
  if(!state.lldProgress)return;
  Object.assign(state.lldProgress,{stage,percent});renderLldProgress();
}
async function withLldProgress(mode,filename,action) {
  const stage=lldStages[mode][0][0];
  state.lldProgress={mode,stage,percent:0,filename,started:performance.now()};
  renderLldProgress();$('lld-progress-dialog').showModal();$('lld-progress-title').focus();
  lldProgressTimer=setInterval(renderLldElapsed,1000);
  try {return await action()} finally {
    clearInterval(lldProgressTimer);state.lldProgress=null;$('lld-progress-dialog').close();
  }
}
function lldRequest(path,xlsx) {
  setLldProgress('upload',0);
  // XHR exposes real upload progress; server validation remains indeterminate.
  return new Promise((resolve,reject)=>{
    const request=new XMLHttpRequest();
    request.open('POST',path);request.setRequestHeader('Content-Type','application/json');request.responseType='json';
    request.upload.onprogress=event=>{
      if(event.lengthComputable)setLldProgress('upload',Math.round(event.loaded/event.total*100));
    };
    request.upload.onload=()=>setLldProgress('check');
    request.onload=()=>{
      const result=request.response;
      if(request.status<200||request.status>=300||!result)return reject(new Error(result?.error||'LLD 请求失败，请重试。'));
      resolve(result);
    };
    request.onerror=()=>reject(new Error('LLD 上传连接失败，请检查网络后重试。'));
    request.onabort=()=>reject(new Error('LLD 上传已中止，请重新导入。'));
    request.send(JSON.stringify({xlsx}));
  });
}
function message(text, info=false, values={}) {
  state.notice={text,info,values};
  $('message').textContent=info?t(text,values):UI.error(text);
  $('message').className=info?'message global-message info':'message global-message';
  $('message').hidden=!text;
}
function markDirty() {
  state.dirty=true;
  $('cluster-save-state').textContent=t('有未保存的修改；保存或生成时创建新版本。');
}
function markStale(dirty=true) {
  state.stale=true;
  if(dirty) markDirty();
  $('validation-state').textContent=t('参数已修改');
  $('validation-state').className='validation-state';
  $('device-count').textContent=state.preview?t('需重新校验'):'';
}
function updatePlaneChoices() {
  const n=Number(form.elements.plane_count.value), selected=Number($('output-plane').value);
  $('output-plane').replaceChildren(...Array.from({length:n},(_,i)=>new Option('Plane '+i,String(i))));
  $('output-plane').value=String(selected<n?selected:0);
  $('output-plane').disabled=$('scope').value==='all';
}
function updateHostCounts() {
  const perLeaf=form.elements.hosts_per_leaf, perSU=form.elements.hosts_per_su;
  const leaves=num('leaves_per_rail'), explicit=perLeaf.value!=='';
  perSU.disabled=explicit;
  if(explicit) perSU.value=Number.isFinite(perLeaf.valueAsNumber*leaves)?perLeaf.valueAsNumber*leaves:'';
  const total=perSU.valueAsNumber;
  const low=Math.floor(total/leaves), high=Math.ceil(total/leaves);
  $('host-count-hint').textContent=Number.isFinite(low)&&Number.isFinite(high)?
    t('实际每 Leaf：{hosts} Host；各 Rail 连接同一组 Host。',{hosts:low===high?count(low):count(low)+'–'+count(high)}):'';
}
function updateCumulusVersions(ra, platform, model, preferred) {
  const versions=state.targets.filter(target=>target.ra_version===ra&&target.platform===platform&&target.model===model)
    .map(target=>target.cumulus_version);
  if(!versions.length)return;
  const select=form.elements.namedItem('cumulus_version');
  if(versions.join()!==[...select.options].map(option=>option.value).join())
    select.replaceChildren(...versions.map(version=>new Option(version,version)));
  select.value=versions.includes(preferred)?preferred:versions.includes('5.18.3')?'5.18.3':versions[0];
}
function updateNetworkSettings() {
  const ra=val('ra_version');
  updateCumulusVersions(ra,val('platform'),val('model'),val('cumulus_version'));
  const pure=val('network_mode')==='pure_l3';
  for(const name of ['overlay_address_family','overlay_spines','overlay_ttl','tenant_bgp_multipaths']) {
    const field=form.elements.namedItem(name);field.disabled=pure;field.closest('label').hidden=pure;
  }
  if(!pure&&!$('tenants').children.length)addTenant({name:'tenant01',vni:4001,default:true});
  $('tenants').closest('section').hidden=pure;
  $('tenants').querySelectorAll('input,button').forEach(field=>field.disabled=pure);
  form.elements.spine_count.min=pure?'1':'2';
  const underlay=val('underlay_address_family'),host=val('host_address_family');
  for (const [key, defaults] of Object.entries(addressPools)) {
    const family=key==='host_address_pool'?host:underlay;
    form.elements.namedItem(key).placeholder=ra==='2.4'&&family==='ipv4'&&key==='loopback_pool'?
      '10.253.128.0/17':defaults[family==='ipv6'?1:0];
  }
  const planePrefix=form.elements.loopback_plane_prefix;
  planePrefix.disabled=underlay==='ipv6';
  planePrefix.closest('label').hidden=planePrefix.disabled;
  form.elements.loopback_offset.max=ra==='2.4'?'32766':'16382';
  const supported=pure?underlay===host:underlay==='ipv4'&&val('overlay_address_family')==='ipv4';
  const profile=pure?`PUREL3-U-${underlay.toUpperCase()}-H-${host.toUpperCase()}`:
    'L3EVPN-U-IPV4-O-IPV4'+(host==='ipv6'?'-H-IPV6':'');
  $('planning-template-name').textContent=supported?
    `${val('platform')}-${val('ra_version')}-${profile}`:t('所选组合尚未实现');
  const note=pure?
    (supported?'Pure L3 在 default VRF 使用 {family} 和 DC PIC。':
      'Pure L3 的 Underlay 和 Host–Leaf 必须同为 IPv4 或同为 IPv6'):
    (!supported?'L3EVPN 的 Underlay 和 Overlay 当前使用 IPv4。':host==='ipv6'?
      'L3EVPN：Host–Leaf 使用 IPv6，Underlay、Overlay 和 VTEP 使用 IPv4。':
      'L3EVPN：Host 使用 Tenant VRF，VTEP 复用 Loopback。');
  $('network-support-note').textContent=t(note,{family:host==='ipv6'?'IPv6':'IPv4'});
}
function setECMP(name,value) {
  const select=form.elements.namedItem(name);
  select.querySelectorAll('[data-legacy-ecmp]').forEach(option=>option.remove());
  if(!['64','128','256'].includes(String(value))) {
    const option=new Option(t('{value}（历史值）',{value}),String(value));
    option.disabled=true;option.dataset.legacyEcmp='true';select.add(option);
  }
  select.value=String(value);
}
function previewScope(config) {
  const plane=Number($('output-plane').value);
  return {scope:$('scope').value,plane:plane<config.fabric.plane_count?plane:0};
}
function fillForm(config,summary) {
  state.config=structuredClone(config);
  const f=config.fabric, p=config.defaults||{};
  state.ecmpAuto=Object.fromEntries(['bgp_multipaths','tenant_bgp_multipaths'].map(name=>
    [name,p[name]==null||p[name]==='auto']));
  const defaultECMP=state.ecmpAuto.bgp_multipaths?summary.default_bgp_multipaths:p.bgp_multipaths;
  const values={...f, leaves_per_rail:f.leaves_per_rail??f.leaf_count/(f.su_count*f.rail_count),
    host_breakout:f.host_breakout??(f.breakout==='auto'||f.breakout==null?(f.plane_count===4?4:2):f.breakout),
    fabric_breakout:f.fabric_breakout??(f.breakout==='auto'||f.breakout==null?(f.plane_count===4?4:2):f.breakout),
    spine_downlink_ports:f.spine_downlink_ports??32,
    links_per_pair:f.links_per_pair??'auto', overlay_spines:Array.isArray(f.overlay_spines)?f.overlay_spines.join(','):f.overlay_spines??'auto',
    hosts_per_su:f.hosts_per_su??'',hosts_per_leaf:f.hosts_per_leaf??'',
    hosts_per_rack:f.hosts_per_rack??128,leaf_id_start:f.leaf_id_start??0,spine_id_start:f.spine_id_start??0,
    su_id_start:f.su_id_start??0,loopback_offset:f.loopback_offset??0,
    loopback_plane_prefix:f.loopback_plane_prefix??'',
    management_subnet:f.management_subnet??'',management_gateway:f.management_gateway??'',
    ...Object.fromEntries(Object.keys(addressPools).map(key=>[key,f[key]??''])),
    ra_version:f.ra_version??'2.3.2',platform:f.platform??'GB300',model:f.model??'SN5610',
    cumulus_version:summary.version??f.cumulus_version??'5.18.3',
    network_mode:f.network_mode??'l3evpn',underlay_address_family:f.underlay_address_family??f.fabric_address_family??'ipv4',
    overlay_address_family:f.overlay_address_family??'ipv4',host_address_family:f.host_address_family??'ipv4',
    interconnect_cable_length_status:f.interconnect_cable_length_status??'unconfirmed',
    bgp_multipaths:defaultECMP,
    tenant_bgp_multipaths:state.ecmpAuto.tenant_bgp_multipaths?defaultECMP:p.tenant_bgp_multipaths,
    mtu:p.mtu??9216,overlay_ttl:p.overlay_ttl??2,ntp_servers:(p.ntp_servers||[]).join(', '),
    roce_enabled:p.roce_enabled??true,bgp_lldp_enabled:p.bgp_lldp_enabled??true,
    telemetry_enabled:p.telemetry_enabled??true,
    login_enabled:p.login_enabled??false,login_username:p.login_username??'cumulus',login_password:'',
    common_nv_set_enabled:p.common_nv_set_enabled??false,common_nv_set:(p.common_nv_set??[]).join('\n'),
    mac_enabled:config.mac?.enabled??false};
  updateCumulusVersions(values.ra_version,values.platform,values.model,values.cumulus_version);
  for(const name of ['bgp_multipaths','tenant_bgp_multipaths']) setECMP(name,values[name]);
  for(const input of form.elements) {
    if(!input.name || !(input.name in values)) continue;
    if(input.type==='checkbox') input.checked=values[input.name]; else input.value=values[input.name];
  }
  form.elements.leaf_count.value=values.su_count*values.rail_count*values.leaves_per_rail;
  $('tenants').replaceChildren();
  for(const tenant of config.tenants||[{name:'tenant01',vni:4001,default:true}]) addTenant(tenant);
  fillNaming(config);
  updatePlaneChoices();updateHostCounts();updateNetworkSettings();updatePasswordStatus();
}
const namingRoles=['host','leaf','spine','superspine'];
let namingTimer,namingSequence=0;
function addNamingVariable(key='',value='') {
  const row=document.createElement('tr');
  row.innerHTML=`<td><input data-naming-key value="${esc(key)}" maxlength="32" pattern="[a-z][a-z0-9_]{0,31}" placeholder="cluster_code" aria-label="${esc(t('命名变量'))}" spellcheck="false"></td><td><input data-naming-value value="${esc(value)}" maxlength="32" pattern="[A-Za-z0-9-]{1,32}" placeholder="spx01" aria-label="${esc(t('变量值'))}" spellcheck="false"></td><td><button type="button" class="text-button" data-remove-naming-variable aria-label="${esc(t('删除变量'))}">×</button></td>`;
  $('naming-variables').append(row);
}
function fillNaming(config) {
  clearTimeout(namingTimer);namingSequence++;
  for(const role of namingRoles)form.elements.namedItem('naming_template_'+role).value=config.naming?.templates?.[role]??'';
  $('naming-variables').replaceChildren();
  const variables=Object.entries(config.naming?.variables??{});
  for(const [key,value] of variables.length?variables:[['site',''],['cluster_code','']])addNamingVariable(key,value);
  state.namingData=null;state.namingStatus='idle';state.namingError=null;renderNamingPreview();
}
function captureNaming(result) {
  const naming={...result.naming},variables={},templates={};
  for(const row of $('naming-variables').children) {
    const key=row.querySelector('[data-naming-key]').value.trim(),value=row.querySelector('[data-naming-value]').value.trim();
    if(!value)continue;
    if(!key)throw new Error('请为命名变量填写名称');
    if(Object.hasOwn(variables,key))throw new Error(t('命名变量重复：{name}',{name:key}));
    variables[key]=value;
  }
  for(const role of namingRoles) {
    const value=form.elements.namedItem('naming_template_'+role).value.trim();
    if(value)templates[role]=value;
  }
  if(Object.keys(variables).length)naming.variables=variables;else delete naming.variables;
  if(Object.keys(templates).length)naming.templates=templates;else delete naming.templates;
  if(Object.keys(naming).length)result.naming=naming;else delete result.naming;
}
function renderNamingPreview() {
  const schema=state.namingSchema,data=state.namingData;
  const variables=[...$('naming-variables').querySelectorAll('[data-naming-key]')].map(input=>input.value.trim()).filter(key=>/^[a-z][a-z0-9_]{0,31}$/.test(key));
  for(const role of namingRoles) {
    const input=form.elements.namedItem('naming_template_'+role);
    if(schema)input.placeholder=schema.default_templates[role];
    const fields=[...new Set([...(schema?.fields[role]??[]),'role',...variables])];
    $('naming-fields-'+role).innerHTML=fields.map(field=>`<button type="button" class="naming-token" data-naming-token="{${field}}" data-naming-role="${role}">{${esc(field)}}</button>`).join('');
  }
  $('naming-preview-status').textContent=t({idle:'校验规划后显示命名预览',stale:'命名预览待更新',pending:'正在校验命名与全局唯一性…',valid:'命名校验通过，以下展示部分设备',error:'命名预览未通过'}[state.namingStatus]);
  $('preview-naming').disabled=state.namingStatus==='pending';
  $('naming-preview-error').hidden=!state.namingError;
  if(state.namingError)$('naming-preview-error').textContent=UI.error(state.namingError);
  $('naming-preview-table').hidden=state.namingStatus!=='valid';
  if(data&&state.namingStatus==='valid') {
    const sources={override:'单设备覆盖',template:'命名模板',default:'默认规则'};
    $('naming-preview-rows').innerHTML=data.samples.map(row=>`<tr><td>${esc(t(row.role))}</td><td><code>${esc(row.device_key)}</code></td><td><code>${esc(row.template_hostname)}</code></td><td><code>${esc(row.hostname)}</code></td><td>${esc(t(sources[row.source]))}</td></tr>`).join('');
    $('naming-override-count').textContent=t('单设备改名：{switches} 台交换机、{hosts} 台 Host，优先于模板。',{switches:count(data.override_counts.switches),hosts:count(data.override_counts.hosts)});
    $('naming-ssp-example').textContent=t('Super Spine 格式示例（预留，非实际设备）：{name}',{name:data.reserved_examples.superspine});
  }
  $('naming-override-count').hidden=state.namingStatus!=='valid';
  $('naming-ssp-example').hidden=state.namingStatus!=='valid';
}
function acceptNamingPreview(data) {
  clearTimeout(namingTimer);namingSequence++;
  state.namingData=data;state.namingSchema=data;state.namingStatus='valid';state.namingError=null;renderNamingPreview();
}
function scheduleNamingPreview() {
  clearTimeout(namingTimer);const sequence=++namingSequence;
  state.namingStatus='stale';state.namingError=null;renderNamingPreview();
  if(!state.config||state.mode!=='form'||!$('naming-panel').open)return;
  namingTimer=setTimeout(()=>previewNaming(sequence),400);
}
async function previewNaming(sequence=++namingSequence) {
  clearTimeout(namingTimer);state.namingStatus='pending';state.namingError=null;renderNamingPreview();
  try {
    const result=await api('/api/validate',{config:captureForm({report:false}),scope:$('scope').value,plane:Number($('output-plane').value)});
    if(sequence!==namingSequence)return;
    acceptNamingPreview(result.naming);
  } catch(error) {
    if(sequence!==namingSequence)return;
    state.namingStatus='error';state.namingError=error.message;renderNamingPreview();
  }
}
function updatePasswordStatus() {
  $('login-password-status').textContent=t(state.config?.defaults?.login_password_hash?
    '已保存密码；留空保留':'尚未设置密码');
}
function addTenant(tenant={}) {
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input data-key="name" aria-label="Tenant 名称" data-i18n-aria-label="Tenant 名称" required value="${esc(tenant.name??'tenant'+String($('tenants').children.length+1).padStart(2,'0'))}"></td>
    <td><input data-key="vni" aria-label="Tenant VNI" type="number" min="1" max="65535" required value="${esc(tenant.vni??4001+$('tenants').children.length)}"></td>
    <td><input data-key="host_start" aria-label="Host 起始 ID" data-i18n-aria-label="Host 起始 ID" type="number" min="0" max="127" value="${esc(tenant.host_start)}" placeholder="可选" data-i18n-placeholder="可选"></td>
    <td><input data-key="host_end" aria-label="Host 结束 ID" data-i18n-aria-label="Host 结束 ID" type="number" min="0" max="127" value="${esc(tenant.host_end)}" placeholder="可选" data-i18n-placeholder="可选"></td>
    <td><input data-key="default" aria-label="默认 Tenant" data-i18n-aria-label="默认 Tenant" type="radio" name="default-tenant" ${tenant.default?'checked':''}></td>
    <td><button type="button" class="remove-tenant" aria-label="删除 Tenant" data-i18n-aria-label="删除 Tenant">×</button></td>`;
  tr.querySelector('.remove-tenant').addEventListener('click',()=>{tr.remove();markStale()});
  $('tenants').append(tr);UI.translate(tr);
}
function captureForm({report=true}={}) {
  updateHostCounts();
  if(!(report?form.reportValidity():form.checkValidity())) throw new Error('请补全或修正标记的参数');
  const result=structuredClone(state.config), f=result.fabric;
  for(const key of ['plane_count','su_count','spine_count','rail_count','leaves_per_rail','hosts_per_su','hosts_per_rack',
    'host_breakout','fabric_breakout','spine_downlink_ports','leaf_id_start','spine_id_start','su_id_start','loopback_offset']) f[key]=num(key);
  f.leaf_count=f.su_count*f.rail_count*f.leaves_per_rail;
  if(val('hosts_per_leaf')!=='') {
    f.hosts_per_leaf=num('hosts_per_leaf');delete f.hosts_per_su;
  } else delete f.hosts_per_leaf;
  for(const key of ['ra_version','platform','model','cumulus_version','network_mode',
    'underlay_address_family','overlay_address_family','host_address_family']) f[key]=val(key);
  delete f.fabric_address_family;
  f.interconnect_cable_length_status=val('interconnect_cable_length_status');
  for(const key of ['management_subnet','management_gateway',...Object.keys(addressPools)]) {
    const value=val(key).trim();
    if(value)f[key]=value;else delete f[key];
  }
  const planePrefix=form.elements.loopback_plane_prefix;
  if(!planePrefix.disabled&&planePrefix.value!=='') f.loopback_plane_prefix=planePrefix.valueAsNumber;
  else delete f.loopback_plane_prefix;
  const links=val('links_per_pair').trim();
  if(links && links!=='auto' && !/^\d+$/.test(links)) throw new Error('每对 Leaf–Spine 链路数需为 auto 或正整数');
  f.links_per_pair=!links||links==='auto'?'auto':Number(links);
  const overlay=val('overlay_spines').trim();
  if(f.network_mode!=='pure_l3' && overlay && overlay!=='auto' && !/^\d+\s*,\s*\d+$/.test(overlay)) throw new Error('Overlay Spine 需为 auto 或两个 ID，如 0,1');
  f.overlay_spines=f.network_mode==='pure_l3'?[]:!overlay||overlay==='auto'?'auto':overlay.split(',').map(Number);
  if(f.network_mode==='pure_l3')f.overlay_address_family='ipv4';
  result.defaults??={};
  for(const key of ['bgp_multipaths','tenant_bgp_multipaths']) result.defaults[key]=state.ecmpAuto[key]?'auto':num(key);
  for(const key of ['mtu','overlay_ttl']) result.defaults[key]=num(key);
  for(const key of ['roce_enabled','bgp_lldp_enabled','telemetry_enabled']) result.defaults[key]=form.elements.namedItem(key).checked;
  for(const key of ['login_enabled','common_nv_set_enabled'])result.defaults[key]=form.elements.namedItem(key).checked;
  result.defaults.login_username=val('login_username').trim()||'cumulus';
  result.defaults.common_nv_set=val('common_nv_set').split('\n').map(line=>line.trim()).filter(Boolean);
  if(val('login_password')) {
    result.defaults.login_password=val('login_password');
    delete result.defaults.login_password_hash;
  }
  const ntp=val('ntp_servers').split(',').map(x=>x.trim()).filter(Boolean);
  if(ntp.length) result.defaults.ntp_servers=ntp; else delete result.defaults.ntp_servers;
  result.mac={...result.mac,enabled:form.elements.mac_enabled.checked};
  result.tenants=f.network_mode==='pure_l3'?[]:[...$('tenants').children].map(row=>{
    const get=key=>row.querySelector(`[data-key="${key}"]`);
    const t={name:get('name').value.trim(),vni:Number(get('vni').value),default:get('default').checked};
    for(const key of ['host_start','host_end']) if(get(key).value!=='') t[key]=Number(get(key).value);
    return t;
  });
  captureNaming(result);
  return result;
}
function payload() {
  return {...(state.mode==='yaml'?{yaml:$('yaml-editor').value}:{config:captureForm()}),
    scope:$('scope').value,plane:Number($('output-plane').value)};
}
function renderSummary() {
  const result=state.preview;if(!result)return;
  const s=result.summary;
  for(const [id,value] of [['total-devices',s.total_devices],['total-leaves',s.leaves_per_plane*s.planes],
    ['total-spines',s.spines_per_plane*s.planes],['physical-hosts',s.physical_hosts],['exported-devices',s.exported_devices]]) $(id).textContent=count(value);
  $('host-usage').textContent=s.host_ports_used+' / '+s.host_ports_total;
  $('uplink-usage').textContent=s.uplink_ports_used+' / '+s.uplink_ports_total;
  $('host-progress').max=s.host_ports_total;$('host-progress').value=s.host_ports_used;
  $('uplink-progress').max=s.uplink_ports_total;$('uplink-progress').value=s.uplink_ports_used;
  $('bandwidth').textContent=(s.downlink_gbps/1000).toFixed(1)+' / '+(s.uplink_gbps/1000).toFixed(1)+' Tbps';
  $('host-address-pool').textContent=s.host_address_pool;
  $('fabric-address-pool').textContent=s.fabric_address_pool;
  $('loopback-pool').textContent=s.loopback_pool;
  $('loopback-plane-subnets').replaceChildren(...(s.loopback_blocks??[]).filter(block=>block.subnet).map(block=>{
    const row=document.createElement('div');
    row.className='address-item';
    const label=document.createElement('span'), subnet=document.createElement('code');
    label.textContent='Plane '+block.plane;
    subnet.textContent=block.subnet;
    row.append(label,subnet);
    return row;
  }));
  $('warnings').replaceChildren(...result.warnings.map(text=>{const p=document.createElement('p');p.textContent=t(text);return p}));
  $('validation-state').textContent=t('校验通过');$('validation-state').className='validation-state valid';
  $('device-count').textContent=t('{count} 台',{count:count(result.devices.length)});
  if(state.stale) markStale(false);
}
function showPreview(result) {
  state.preview=result;state.page=0;state.stale=false;
  $('yaml-editor').value=result.yaml;
  state.config=structuredClone(result.config);
  form.elements.login_password.value='';updatePasswordStatus();
  if(state.mode==='form') {
    if(state.ecmpAuto.bgp_multipaths) setECMP('bgp_multipaths',result.summary.default_bgp_multipaths);
    if(state.ecmpAuto.tenant_bgp_multipaths) setECMP('tenant_bgp_multipaths',num('bgp_multipaths'));
  }
  renderSummary();renderDevices();
  acceptNamingPreview(result.naming);
}
function renderDevices() {
  const query=$('device-search').value.trim().toLowerCase();
  const devices=(state.preview?.devices||[]).filter(d=>[d.hostname,d.device_key,d.loopback,d.asn,d.role,d.management?.ip].some(v=>String(v).toLowerCase().includes(query)));
  const pages=Math.max(1,Math.ceil(devices.length/12));state.page=Math.min(Math.max(state.page,0),pages-1);
  const shown=devices.slice(state.page*12,state.page*12+12);
  $('device-rows').innerHTML=shown.length?shown.map(d=>`<tr><td>${esc(d.hostname)}${Object.keys(state.config?.devices?.[d.device_key]||{}).length?` <span class="device-override">${t('已覆盖')}</span>`:''}</td><td><span class="role-label ${esc(d.role)}">${esc(t(d.role))}</span></td><td><span class="plane-dot">P${d.plane_id}</span></td><td>${d.role==='leaf'?d.su_id+' / '+d.rail_id:'—'}</td><td>${esc(d.asn)}</td><td>${esc(d.loopback)}</td><td>${esc(d.management?.ip||'DHCP')}</td><td>${esc(d.management?.gateway||'—')}</td><td><button type="button" class="text-button" data-edit-device="${esc(d.device_key)}">${t('编辑')}</button></td></tr>`).join(''):`<tr><td colspan="9" class="empty">${t('没有匹配的设备')}</td></tr>`;
  $('page-label').textContent=t('{current} / {pages} 页 · {count} 台设备',{current:state.page+1,pages,count:count(devices.length)});
  $('prev-page').disabled=state.page===0;$('next-page').disabled=state.page>=pages-1;
}
const deviceFields=[
  ['loopback','Loopback','text'],
  ['management_ip','管理 IP','text'],['management_gateway','管理网关','text'],
  ['mtu','Fabric MTU','number',1500,9216],['bgp_multipaths','Underlay ECMP','ecmp'],
  ['tenant_bgp_multipaths','Tenant ECMP','ecmp'],['overlay_ttl','Overlay TTL','number',2,255],
  ['ntp_servers','NTP 服务器','text'],['roce_enabled','启用 RoCE','bool'],
  ['bgp_lldp_enabled','启用 BGP–LLDP','bool'],['telemetry_enabled','包含 Telemetry 配置','bool'],
  ['login_enabled','配置本地登录密码','bool'],['login_username','登录用户名','text'],
  ['login_password','新登录密码','password'],
  ['common_nv_set_enabled','追加公共 nv set 命令','bool'],['common_nv_set','公共 nv set 命令','commands']
];
function deviceInherited(field) {
  const edit=state.deviceEdit;
  if(field==='tenant_bgp_multipaths') {
    const parent=edit.config.roles?.[edit.device.role]?.tenant_bgp_multipaths??edit.config.defaults?.tenant_bgp_multipaths??'auto';
    if(parent==='auto') {
      const pending=$('device-edit-fields').querySelector('[data-setting="bgp_multipaths"]')?.value;
      return pending==='auto'?edit.device.settings.effective.bgp_multipaths:
        pending?Number(pending):edit.device.settings.inherited.bgp_multipaths;
    }
  }
  return field==='management_ip'?edit.device.settings.management_inherited.ip||'DHCP':
    field==='management_gateway'?edit.device.settings.management_inherited.gateway:
    edit.device.settings.inherited[field];
}
function deviceValueText(value) {
  return value==null?t('模板默认'):Array.isArray(value)?value.join(', '):
    typeof value==='boolean'?t(value?'启用':'禁用'):String(value);
}
function translateDeviceEditor() {
  const edit=state.deviceEdit;if(!edit)return;
  $('device-edit-title').textContent=t('编辑设备：{name}',{name:edit.device.hostname});
  $('device-edit-meta').textContent=`${edit.key} · ${t(edit.device.role)} · Plane ${edit.device.plane_id} · ${edit.device.loopback} · ASN ${edit.device.asn}`;
  document.querySelectorAll('[data-device-inherited]').forEach(node=>{
    if(node.dataset.deviceInherited==='common_nv_set') {
      node.textContent=t('继承 {count} 条命令',{count:(deviceInherited('common_nv_set')||[]).length});return;
    }
    if(node.dataset.deviceInherited==='login_password') {
      node.textContent=t(!edit.reset&&edit.config.devices?.[edit.key]?.login_password_hash?
        '此设备已设置独立密码；留空保留':edit.device.settings.inherited.login_password_hash?
        '继承公共密码；填写后覆盖':'尚未设置密码');return;
    }
    node.textContent=t('继承：{value}',{value:deviceValueText(deviceInherited(node.dataset.deviceInherited))});
  });
  for(const select of $('device-edit-fields').querySelectorAll('select')) {
    if(['roce_enabled','bgp_lldp_enabled','telemetry_enabled','login_enabled','common_nv_set_enabled'].includes(select.dataset.setting))
      for(const option of select.options)if(option.value)option.textContent=t(option.value==='true'?'启用':'禁用');
  }
  if(edit.error)$('device-edit-error').textContent=UI.error(edit.error);
}
async function openDeviceEditor(key) {
  const result=await validate(),device=result.devices.find(d=>d.device_key===key);
  if(!device)throw new Error('设备已不在当前规划中，请重新选择。');
  state.deviceEdit={key,device,config:structuredClone(result.config),reset:false};
  const values=result.config.devices?.[key]||{};
  $('device-hostname').value=device.hostname;
  $('device-edit-fields').innerHTML=deviceFields.filter(([field])=>
    !(result.config.fabric.network_mode==='pure_l3'&&field==='tenant_bgp_multipaths')&&
    !(device.role==='spine'&&(field==='tenant_bgp_multipaths'||
      field==='bgp_lldp_enabled'&&result.config.fabric.network_mode!=='pure_l3'))&&
    !(field==='overlay_ttl'&&!device.overlay_participant)
  ).map(([field,label,type,min,max])=>{
    let value=values[field]??'';if(Array.isArray(value))value=value.join(type==='commands'?'\n':', ');
    let input;
    if(type==='bool'||type==='ecmp') {
      const options=type==='bool'?[[true,'启用'],[false,'禁用']]:[64,128,256].map(n=>[n,String(n)]);
      if(value!==''&&!options.some(([key])=>String(key)===String(value)))options.push([value,t('已保存值：{value}',{value})]);
      input=`<select data-setting="${field}"><option value="" data-i18n="继承">${t('继承')}</option>${options.map(([key,text])=>`<option value="${key}"${String(key)===String(value)?' selected':''}>${esc(t(text))}</option>`).join('')}</select>`;
    } else if(type==='commands')input=`<textarea data-setting="${field}" rows="5" placeholder="${t('留空继承')}" data-i18n-placeholder="留空继承" spellcheck="false">${esc(value)}</textarea>`;
    else input=`<input data-setting="${field}" type="${type}"${type==='number'?` min="${min}" max="${max}"`:''} value="${esc(value)}" placeholder="${t(type==='password'?'留空保留密码':'留空继承')}" data-i18n-placeholder="${type==='password'?'留空保留密码':'留空继承'}" autocomplete="${type==='password'?'new-password':'off'}">`;
    return `<label><span data-i18n="${label}">${t(label)}</span>${input}<span class="field-help" data-device-inherited="${field}"></span></label>`;
  }).join('');
  $('device-edit-error').hidden=true;UI.translate($('device-edit-dialog'));translateDeviceEditor();
  $('device-edit-dialog').showModal();$('device-hostname').focus();
}
function closeDeviceEditor() {
  if(state.deviceSaving)return;
  $('device-edit-dialog').close();state.deviceEdit=null;
}
function deviceDraft() {
  const edit=state.deviceEdit,candidate=structuredClone(edit.config),key=edit.key;
  const hostname=$('device-hostname').value.trim();
  candidate.naming??={};candidate.naming.switches??={};
  if(hostname===key)delete candidate.naming.switches[key];else candidate.naming.switches[key]=hostname;
  if(!Object.keys(candidate.naming.switches).length)delete candidate.naming.switches;
  if(!Object.keys(candidate.naming).length)delete candidate.naming;
  const values=edit.reset?{}:{...candidate.devices?.[key]};
  for(const input of $('device-edit-fields').querySelectorAll('[data-setting]')) {
    const field=input.dataset.setting,value=input.type==='password'?input.value:input.value.trim();
    if(field==='login_password') {
      if(value){values.login_password=value;delete values.login_password_hash;}
      continue;
    }
    if(value===''){delete values[field];continue}
    values[field]=field==='common_nv_set'?value.split('\n').map(v=>v.trim()).filter(Boolean):
      field==='ntp_servers'?value.split(',').map(v=>v.trim()).filter(Boolean):
      ['roce_enabled','bgp_lldp_enabled','telemetry_enabled','login_enabled','common_nv_set_enabled'].includes(field)?value==='true':
      ['mtu','overlay_ttl','bgp_multipaths','tenant_bgp_multipaths'].includes(field)?value==='auto'?'auto':Number(value):value;
  }
  candidate.devices??={};
  if(Object.keys(values).length)candidate.devices[key]=values;else delete candidate.devices[key];
  if(!Object.keys(candidate.devices).length)delete candidate.devices;
  return candidate;
}
async function run(action) {
  if(state.busy||state.deletingCluster) return;
  const controls=['validate-btn','generate-btn','save-cluster','active-cluster','new-cluster','cluster-history','create-cluster-btn','upload-lld-btn'];
  state.busy=true;message('');controls.forEach(id=>$(id).disabled=true);
  try {await action()} catch(error) {message(error.message)} finally {
    state.busy=false;controls.forEach(id=>$(id).disabled=false);
  }
}
async function validate() {const result=await api('/api/validate',payload());showPreview(result);return result}
const statusNames={queued:'等待生成',running:'正在生成',succeeded:'生成完成',failed:'生成失败'};
function canDeleteJob(job) {return ['succeeded','failed'].includes(job.status)}
function jobDeleteLabel(job) {
  return (job.cluster_id?t('{name} · 规划 v{revision}',{name:job.cluster_name,revision:job.cluster_revision}):t('未归属的历史任务'))+' · '+UI.date(job.created_at)+' · '+job.id.slice(0,8);
}
// Attachment navigation in WebKit cancels pending API requests. Keep file links as downloads.
function lldDownloadText(progress) {
  if(!progress)return '';
  if(progress.phase==='error')return UI.error(progress.error);
  if(progress.phase==='complete')return t('文件已交给浏览器下载。');
  const seconds=count(Math.floor((performance.now()-progress.started)/1000));
  if(progress.phase==='transfer')return progress.percent===null?t('正在下载 LLD… 已用时 {seconds} 秒',{seconds}):
    t('正在下载 LLD… {percent}% · 已用时 {seconds} 秒',{percent:progress.percent,seconds});
  return t('正在准备 LLD… 已用时 {seconds} 秒',{seconds});
}
function lldDownloadLink(job,customer=false,inputs=false) {
  const key=job.id+(inputs?':inputs':customer?':customer':':design'),progress=lldDownloads.get(key);
  const busy=progress&&['prepare','transfer'].includes(progress.phase);
  return `<div class="lld-download"><a class="button secondary small" href="/api/jobs/${job.id}/${inputs?'import-lld':customer?'customer-lld':'lld'}.xlsx" download data-lld-key="${key}"${busy?' aria-disabled="true"':''}>${t(inputs?'精简回导版 LLD':customer?'客户版 LLD':'设计版 LLD')}</a><span class="lld-download-status" role="status" data-lld-status="${key}">${esc(lldDownloadText(progress))}</span></div>`;
}
function renderLldDownload(key) {
  const progress=lldDownloads.get(key),busy=progress&&['prepare','transfer'].includes(progress.phase);
  document.querySelectorAll(`[data-lld-key="${key}"]`).forEach(link=>{
    if(busy)link.setAttribute('aria-disabled','true');else link.removeAttribute('aria-disabled');
  });
  document.querySelectorAll(`[data-lld-status="${key}"]`).forEach(status=>status.textContent=lldDownloadText(progress));
}
async function downloadLld(link) {
  const key=link.dataset.lldKey;
  if(['prepare','transfer'].includes(lldDownloads.get(key)?.phase))return;
  const progress={phase:'prepare',percent:null,started:performance.now()};
  lldDownloads.set(key,progress);renderLldDownload(key);
  const timer=setInterval(()=>renderLldDownload(key),1000);
  try {
    const request=await new Promise((resolve,reject)=>{
      const request=new XMLHttpRequest();request.open('GET',link.href);request.responseType='blob';
      request.onprogress=event=>{
        progress.phase='transfer';progress.percent=event.lengthComputable?Math.round(event.loaded/event.total*100):null;
        renderLldDownload(key);
      };
      request.onload=()=>resolve(request);
      request.onerror=()=>reject(new Error('LLD 下载连接失败，请检查网络后重试。'));
      request.onabort=()=>reject(new Error('LLD 下载已中止，请重试。'));
      request.send();
    });
    if(request.status<200||request.status>=300) {
      let error;try{error=JSON.parse(await request.response.text()).error}catch{}
      throw new Error(error||'LLD 下载失败，请重试。');
    }
    const disposition=request.getResponseHeader('Content-Disposition')||'';
    const filename=disposition.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
    const anchor=document.createElement('a'),url=URL.createObjectURL(request.response);
    anchor.href=url;anchor.download=filename?decodeURIComponent(filename):key.endsWith(':inputs')?'LLD_Import.xlsx':key.endsWith(':customer')?'LLD_Customer.xlsx':'LLD.xlsx';
    document.body.append(anchor);anchor.click();anchor.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
    progress.phase='complete';
  } catch(error) {progress.phase='error';progress.error=error.message} finally {
    clearInterval(timer);renderLldDownload(key);
    setTimeout(()=>{if(lldDownloads.get(key)===progress){lldDownloads.delete(key);renderLldDownload(key)}},15000);
  }
}
document.addEventListener('click',event=>{
  const link=event.target.closest('a[data-lld-key]');
  if(!link||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey)return;
  event.preventDefault();downloadLld(link);
});
function jobMarkup(job,{selectable=false}={}) {
  const s=job.summary;
  const scope=t({sample:'单 SU 审阅样本',plane:'单 Plane',all:'全量集群'}[s.scope]);
  const label=t('{scope}{plane} · {count} 台设备',{scope,plane:s.scope==='all'?'':' · Plane '+s.plane,count:count(job.exported_devices??s.exported_devices)});
  const base='/api/jobs/'+job.id;
  const phase={configurations:'正在生成设备配置',lld:'正在生成 Excel LLD',archive:'正在打包配置和 LLD'}[job.phase];
  return `<div class="job-card-top">${selectable?`<label class="job-selection" title="${esc(t(canDeleteJob(job)?'选择任务 {name}':'排队或生成中的任务不能选择',{name:jobDeleteLabel(job)}))}"><input type="checkbox" data-select-job="${job.id}" aria-label="${esc(t('选择任务 {name}',{name:jobDeleteLabel(job)}))}"${canDeleteJob(job)?'':' disabled'}${state.selectedJobs.has(job.id)?' checked':''}></label>`:''}<div class="job-cluster-label">${job.cluster_id?esc(t('{name} · 规划 v{revision}',{name:job.cluster_name,revision:job.cluster_revision})):t('未归属的历史任务')}</div></div><div class="job-header"><h2>${esc(label)}</h2><span class="status ${esc(job.status)}">${job.status==='running'?'<span class="running-indicator"></span>':''}${statusNames[job.status]?t(statusNames[job.status]):esc(job.status)}</span></div>
    <p class="job-subtitle">${esc(UI.date(job.created_at))} · ${esc(t('{planes} Plane / {sus} SU / {spines} Spine / {leaves} Leaf',{planes:count(s.planes),sus:count(s.su_per_plane),spines:count(s.spines_per_plane),leaves:count(s.leaves_per_plane)}))} · RA ${esc(s.ra_version??'2.3.2')} / ${esc(s.platform??'GB300')} / ${esc(s.model??'SN5610')} / Cumulus ${esc(s.version)}</p>
    ${job.status==='running'&&phase?`<p class="job-subtitle" role="status">${t(phase)}</p>`:''}
    ${job.status==='succeeded'?`<div class="job-actions"><a class="button primary small" href="${base}/download" download>${t('下载配置 ZIP')} · ${(job.zip_bytes/1048576).toFixed(1)} MB</a><a class="button secondary small" href="${base}/files/LLD.html" target="_blank" rel="noopener">${t('查看 HTML LLD ↗')}</a><a class="button secondary small" href="${base}/files/inventory.csv" download>${t('IP / ASN 清单')}</a><a class="button secondary small" href="${base}/files/fabric-input.yaml" download>${t('输入 YAML')}</a></div>`:''}
    ${job.status==='succeeded'?`<div class="job-actions">${job.cluster_id?lldDownloadLink(job)+lldDownloadLink(job,false,true):''}${lldDownloadLink(job,true)}<button type="button" class="button secondary small" data-air-source="${job.id}">${t('AIR 模拟测试')}</button></div>`:''}
    ${job.status==='running'||job.status==='queued'?`<p class="job-subtitle">${t('后台任务会保留，关闭页面不会取消生成。')}</p>`:''}
    ${canDeleteJob(job)?`<div class="job-actions"><button type="button" class="text-button danger-text" data-delete-job="${job.id}">${t('删除任务')}</button></div>`:''}
    ${job.error?`<p class="job-error">${esc(UI.error(job.error))}</p>`:''}`;
}
async function refreshJobs() {
  const jobs=(await api('/api/jobs')).filter(job=>!deletedClusters.has(job.cluster_id));state.jobs=jobs;$('job-count').textContent=String(jobs.length);
  renderJobs();
  if(!jobs.some(j=>j.id===state.activeJob))state.activeJob=null;
  if(state.cluster && !state.activeJob) state.activeJob=jobs.find(j=>j.cluster_id===state.cluster.id)?.id??null;
  const job=jobs.find(j=>j.id===state.activeJob);
  $('active-job').hidden=!job;$('active-job').innerHTML=job?jobMarkup(job):'';
  return jobs;
}
function filteredJobs() {
  const selected=$('job-cluster-filter').value;
  return state.jobs.filter(j=>!selected||(selected==='unassigned'?!j.cluster_id:j.cluster_id===selected));
}
function renderJobSelection() {
  const eligible=filteredJobs().filter(canDeleteJob),valid=new Set(eligible.map(j=>j.id));
  for(const id of state.selectedJobs)if(!valid.has(id))state.selectedJobs.delete(id);
  const selected=state.selectedJobs.size,all=$('select-all-jobs');
  all.checked=eligible.length>0&&selected===eligible.length;
  all.indeterminate=selected>0&&selected<eligible.length;
  all.disabled=!eligible.length||state.deletingJob;
  $('selected-job-count').textContent=t('已选择 {count} 个任务',{count:count(selected)});
  $('clear-job-selection').disabled=!selected||state.deletingJob;
  $('delete-selected-jobs').textContent=t('删除所选（{count}）',{count:count(selected)});
  $('delete-selected-jobs').disabled=!selected||state.deletingJob;
  document.querySelectorAll('#jobs-list [data-select-job]').forEach(input=>{
    input.checked=state.selectedJobs.has(input.dataset.selectJob);
    input.closest('.job-card').classList.toggle('selected',input.checked);
  });
}
function renderJobs() {
  const jobs=filteredJobs();
  const pages=Math.max(1,Math.ceil(jobs.length/20));state.jobPage=Math.min(state.jobPage,pages-1);
  $('jobs-list').innerHTML=jobs.length?jobs.slice(state.jobPage*20,state.jobPage*20+20).map(j=>`<article class="job-card">${jobMarkup(j,{selectable:true})}</article>`).join(''):`<div class="panel empty">${t('该范围还没有生成任务。')}</div>`;
  $('job-history-count').textContent=t('{count} 个任务，输入和输出均保留',{count:count(jobs.length)});
  $('jobs-page-label').textContent=t('{current} / {pages} 页',{current:state.jobPage+1,pages});
  $('jobs-prev').disabled=state.jobPage===0;$('jobs-next').disabled=state.jobPage>=pages-1;
  renderJobSelection();
}
function renderDeleteJobProgress() {
  const batch=state.deleteJob;if(!batch)return;
  $('delete-job-progress').hidden=!state.deletingJob;
  $('delete-job-progress').textContent=t('正在删除任务和生成文件… {completed} / {total}',
    {completed:count(batch.completed),total:count(batch.attemptTotal)});
}
function renderDeleteJob() {
  const batch=state.deleteJob;if(!batch)return;
  const single=batch.jobs.length===1;
  $('delete-job-title').textContent=single?t('删除任务？'):t('删除 {count} 个任务？',{count:count(batch.jobs.length)});
  $('delete-job-summary').textContent=single?jobDeleteLabel(batch.jobs[0]):t('已选择 {count} 个任务',{count:count(batch.jobs.length)});
  $('delete-job-list').hidden=single;
  $('delete-job-list').innerHTML=single?'':batch.jobs.map(job=>`<li>${esc(jobDeleteLabel(job))}</li>`).join('');
  $('confirm-delete-job').textContent=batch.failures.length?t('重试失败项'):single?t('删除任务'):t('删除 {count} 个任务',{count:count(batch.pending.length)});
  $('delete-job-error').hidden=!batch.failures.length;
  if(batch.failures.length)$('delete-job-error').textContent=single?UI.error(batch.failures[0].error):
    t('已删除 {deleted} 个任务，{failed} 个未能删除。可重试失败项。',{deleted:count(batch.deleted),failed:count(batch.failures.length)})+'\n'+
    batch.failures.map(({job,error})=>jobDeleteLabel(job)+': '+UI.error(error)).join('\n');
  renderDeleteJobProgress();
}
function openDeleteJobs(jobs) {
  jobs=jobs.filter(canDeleteJob);if(!jobs.length||state.busy||state.deletingJob)return;
  state.deleteJob={jobs,pending:jobs,failures:[],deleted:0,cleanupPending:false,completed:0,attemptTotal:0};
  renderDeleteJob();$('delete-job-dialog').showModal();$('cancel-delete-job').focus();
}
function closeDeleteJob() {
  if(state.deletingJob)return;
  $('delete-job-dialog').close();state.deleteJob=null;
}
function renderDeleteCluster() {
  const deletion=state.deleteCluster;if(!deletion)return;
  const info=deletion.info;
  $('delete-cluster-title').textContent=t('删除集群？');
  $('delete-cluster-name').textContent=info.name+' · v'+info.revision;
  $('delete-cluster-scope').textContent=t('{versions} 个规划版本、{jobs} 个生成任务及其文件',
    {versions:count(info.versions),jobs:count(info.jobs)});
  $('delete-cluster-draft').hidden=state.cluster?.id!==info.id;
  const error=deletion.error||info.blocked;
  $('delete-cluster-error').hidden=!error;
  $('delete-cluster-error').textContent=error?UI.error(error):'';
  $('delete-cluster-progress').hidden=!state.deletingCluster;
  $('confirm-delete-cluster').disabled=state.deletingCluster||deletion.checking||!!info.blocked||!!deletion.error;
}
async function openDeleteCluster(id) {
  const current=state.cluster?.id===id;
  const example=state.examples.find(example=>example.id==='current')||state.examples[0];
  const [info,fallback]=await Promise.all([api(`/api/clusters/${id}/deletion`),
    current?api('/api/validate',{config:example.config,...previewScope(example.config)}):null]);
  state.deleteCluster={info,fallback,error:null};
  renderDeleteCluster();$('delete-cluster-dialog').showModal();$('cancel-delete-cluster').focus();
}
function closeDeleteCluster() {
  if(state.deletingCluster)return;
  $('delete-cluster-dialog').close();state.deleteCluster=null;
}
function forgetDeletedCluster(id,fallback) {
  deletedClusters.add(id);
  state.clusters=state.clusters.filter(cluster=>cluster.id!==id);
  state.jobs=state.jobs.filter(job=>job.cluster_id!==id);
  if($('job-cluster-filter').value===id)$('job-cluster-filter').value='';
  if(state.historyCluster===id) {
    state.historyCluster=null;state.historyData=null;state.revisionPreview=null;
    $('cluster-history-panel').hidden=true;$('revision-yaml').textContent='';$('revision-rows').replaceChildren();
  }
  if(state.cluster?.id===id) {
    state.cluster=null;state.dirty=false;state.activeJob=null;
    try{localStorage.removeItem('spx-active-cluster')}catch{}
    fillForm(fallback.config,fallback.summary);showPreview(fallback);
    $('cluster-name').value=nextClusterName();$('cluster-description').value='';
    $('cluster-revision').textContent=t('未保存');
    $('cluster-save-state').textContent=t('保存后独立保留规划版本和生成记录。');
    $('active-job').hidden=true;$('active-job').replaceChildren();
  }
  renderClusters();renderJobs();$('job-count').textContent=String(state.jobs.length);
}
function nextClusterName() {
  for(let n=1;;n++) {
    const name='SPX-Cluster-'+String(n).padStart(2,'0');
    if(!state.clusters.some(c=>c.name.toLowerCase()===name.toLowerCase())) return name;
  }
}
async function refreshClusters() {
  state.clusters=(await api('/api/clusters')).filter(cluster=>!deletedClusters.has(cluster.id));renderClusters();
}
function renderClusters() {
  $('cluster-count').textContent=String(state.clusters.length);
  $('active-cluster').replaceChildren(new Option(t('未保存的规划'),''),...state.clusters.map(c=>new Option(c.name+' · v'+c.revision,c.id)));
  $('active-cluster').value=state.cluster?.id??'';
  const filter=$('job-cluster-filter').value;
  $('job-cluster-filter').replaceChildren(new Option(t('所有 Cluster 与历史任务'),''),new Option(t('未归属的历史任务'),'unassigned'),
    ...state.clusters.map(c=>new Option(c.name,c.id)));
  $('job-cluster-filter').value=filter;
  $('clusters-list').innerHTML=state.clusters.length?state.clusters.map(c=>{
    const s=c.summary;
    return `<article class="cluster-card"><div class="job-header"><h2>${esc(c.name)}</h2><span class="tag">v${c.revision}</span></div><p class="cluster-description">${esc(c.description||t('未填写说明'))}</p><div class="cluster-scale"><span>${esc(t('{planes} Plane',{planes:count(s.planes)}))}</span><span>${esc(t('{sus} SU / Plane',{sus:count(s.su_per_plane)}))}</span><span>${t('{count} 台交换机',{count:count(s.total_devices)})}</span></div><p class="job-subtitle">RA ${esc(s.ra_version??'2.3.2')} / ${esc(s.platform??'GB300')} / ${esc(s.model??'SN5610')} / Cumulus ${esc(s.version)}</p><p class="job-subtitle">${esc(t('更新于 {date}',{date:UI.date(c.updated_at)}))}</p><div class="job-actions"><button class="button primary small" data-cluster-action="open" data-cluster="${c.id}">${t('打开规划')}</button><button class="button secondary small" data-cluster-action="history" data-cluster="${c.id}">${t('版本历史')}</button><button class="button secondary small" data-cluster-action="jobs" data-cluster="${c.id}">${t('生成记录')}</button><button class="text-button danger-text" data-cluster-action="delete" data-cluster="${c.id}">${t('删除集群')}</button></div></article>`;
  }).join(''):`<div class="panel empty">${t('还没有 Cluster。创建第一个集群后，可独立保存规划和版本历史。')}</div>`;
}
function acceptCluster(cluster) {
  state.cluster=cluster;state.dirty=false;
  $('cluster-name').value=cluster.name;$('cluster-description').value=cluster.description;
  $('cluster-revision').textContent='v'+cluster.revision;
  $('cluster-save-state').textContent=t('已保存。后续修改会保留为新版本。');
  try{localStorage.setItem('spx-active-cluster',cluster.id)}catch{}
}
async function saveCluster(result=null) {
  // Submit the current validated input even when browser edits did not mark the
  // page dirty. The backend keeps the revision unchanged for identical input.
  result??=await validate();
  const body={name:$('cluster-name').value.trim(),description:$('cluster-description').value,yaml:result.yaml};
  const cluster=state.cluster?await api(`/api/clusters/${state.cluster.id}/revisions`,{...body,base_revision:state.cluster.head_revision}):await api('/api/clusters',body);
  acceptCluster(cluster);await refreshClusters();return cluster;
}
async function openCluster(clusterId,{navigate=true,refresh=true}={}) {
  if(state.dirty) await saveCluster();
  const cluster=await api('/api/clusters/'+clusterId);
  const result=await api('/api/validate',{yaml:cluster.yaml,...previewScope(cluster.config)});
  fillForm(result.config,result.summary);acceptCluster(cluster);showPreview(result);
  state.activeJob=null;$('active-job').hidden=true;
  await Promise.all([refreshJobs(),...(refresh?[refreshClusters()]:[])]);if(navigate)showTab('design');
}
async function showHistory(clusterId,scroll=true,navigate=true) {
  state.historyCluster=clusterId;
  const [cluster,revisions]=await Promise.all([api('/api/clusters/'+clusterId),api(`/api/clusters/${clusterId}/revisions`)]);
  state.historyData={cluster,revisions};state.revisionPreview=null;renderHistory();
  $('cluster-history-panel').hidden=false;if(navigate)showTab('clusters');
  if(scroll) $('cluster-history-panel').scrollIntoView({behavior:'smooth',block:'start'});
}
function renderHistory() {
  if(!state.historyData)return;
  const {cluster,revisions}=state.historyData, clusterId=cluster.id;
  $('history-title').textContent=t('{name} · 规划版本历史',{name:cluster.name});
  $('revision-preview').hidden=!state.revisionPreview;
  $('revision-rows').innerHTML=revisions.map(r=>`<tr><td><strong>v${r.revision}</strong>${r.revision===cluster.head_revision?' · '+t('当前'):''}</td><td>${esc(UI.date(r.created_at))}</td><td>${esc(r.name)}<br><span class="history-detail">RA ${esc(r.summary.ra_version??'2.3.2')} / ${esc(r.summary.platform??'GB300')} / ${esc(r.summary.model??'SN5610')} / Cumulus ${esc(r.summary.version)}<br>${esc(t('{planes} Plane',{planes:count(r.summary.planes)}))} / ${t('{count} 台交换机',{count:count(r.summary.total_devices)})}</span></td><td>${r.restored_from?t('恢复自 v{revision}',{revision:r.restored_from}):t('保存规划')}</td><td><div class="revision-actions"><button class="text-button" data-revision-action="view" data-revision="${r.revision}">${t('查看')}</button><a class="text-button" href="/api/clusters/${clusterId}/revisions/${r.revision}/input.yaml" download>YAML</a><button class="text-button" data-revision-action="restore" data-revision="${r.revision}" ${r.revision===cluster.head_revision?'disabled':''}>${t('恢复为新版本')}</button></div></td></tr>`).join('');
  if(state.revisionPreview) $('revision-preview-title').textContent=t('{name} · v{revision}（只读）',state.revisionPreview);
}
const tabs=['design','clusters','site-network','jobs','baseline','air'];
function tabFromURL() {
  const tab=location.hash.slice(1);
  return tabs.includes(tab)?tab:'design';
}
function showTab(tab,record=true) {
  if(!tabs.includes(tab))tab='design';
  state.tab=tab;
  document.body.dataset.view=tab;
  for(const name of tabs) $(name+'-view').hidden=name!==tab;
  document.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));
  if(record&&location.hash!=='#'+tab)history.pushState(null,'','#'+tab);
  window.dispatchEvent(new CustomEvent('spx-tab-change',{detail:tab}));
}
async function loadTab(tab) {
  if(tab==='clusters') {
    await refreshClusters();
    if(state.historyCluster)await showHistory(state.historyCluster,false,false);
  }
  if(tab==='jobs')await refreshJobs();
  if(tab==='baseline')await loadBaseline();
  if(tab==='site-network')await window.SPXSiteNetwork.refresh();
  if(tab==='air')await window.SPXAIR?.refresh();
}
function restoreTab() {
  const tab=tabFromURL();
  if(tab!==state.tab) {
    showTab(tab,false);loadTab(tab).catch(error=>message(error.message));
  }
}
window.addEventListener('popstate',restoreTab);
window.addEventListener('hashchange',restoreTab);
function openCreateDialog() {
  $('new-cluster-name').value=nextClusterName();$('new-cluster-description').value='';
  $('new-cluster-source').value='current';$('cluster-dialog-error').hidden=true;
  renderTemplatePreview();
  $('create-cluster-dialog').showModal();
}
function renderTemplateChoices() {
  for(const id of ['preset','new-cluster-source']) {
    const select=$(id),previous=select.value;
    const options=state.examples.map(e=>new Option(t(e.title),e.id));
    if(id==='new-cluster-source')options.push(new Option(t('使用当前编辑的规划'),'draft'));
    select.replaceChildren(...options);
    select.value=previous||'current';
  }
  renderTemplatePreview();
}
function renderTemplatePreview() {
  const example=state.examples.find(e=>e.id===$('new-cluster-source').value);
  const box=$('cluster-template-preview');
  if(!example){box.textContent=t('复制当前草稿，保留已有的参数修改。');return}
  const f=example.config.fabric;
  box.innerHTML=`<strong>${esc(t(example.title))}</strong><p>${esc(t(example.description||''))}</p><p>RA ${esc(f.ra_version)} · ${esc(f.platform)} · ${esc(f.model)} · Cumulus ${esc(f.cumulus_version)}</p><p>${esc(t('{planes} Plane · 每 Plane {sus} SU / {leaves} Leaf / {spines} Spine · 每 SU {hosts} Host',
    {planes:f.plane_count,sus:f.su_count,leaves:f.leaf_count??f.su_count*f.rail_count*f.leaves_per_rail,spines:f.spine_count,
      hosts:f.hosts_per_su??f.hosts_per_leaf*(f.leaves_per_rail??f.leaf_count/(f.su_count*f.rail_count))}))}</p>`;
}
$('new-cluster-source').addEventListener('change',renderTemplatePreview);
async function loadBaseline() {
  state.baseline=await api('/api/baseline');renderBaseline();
}
function renderBaseline() {
  const files=state.baseline;
  $('baseline-files').innerHTML=files.length?files.map(f=>`<article class="baseline-file"><h2>${esc(t(f.name))}</h2><p>${t('4 Plane / 每 Plane 104 Leaf ＋ 63 Spine')} · ${(f.size/1048576).toFixed(1)} MB</p><a href="${esc(f.url)}" class="button secondary" download>${t('下载历史文件 ↗')}</a></article>`).join(''):`<div class="panel empty">${t('本机未找到历史输出。CLI 源码基线保存在 main 与 v0.1.0-cli 标签。')}</div>`;
}
document.querySelectorAll('[data-tab]').forEach(button=>button.addEventListener('click',()=>{
  showTab(button.dataset.tab);
  loadTab(button.dataset.tab).catch(error=>message(error.message));
}));
form.addEventListener('submit',e=>e.preventDefault());
form.addEventListener('input',event=>{
  if(['bgp_multipaths','tenant_bgp_multipaths'].includes(event.target.name)) {
    for(const name of ['bgp_multipaths','tenant_bgp_multipaths']) {
      state.ecmpAuto[name]=false;setECMP(name,event.target.value);
    }
  }
  form.elements.leaf_count.value=num('su_count')*num('rail_count')*num('leaves_per_rail');
  updatePlaneChoices();updateHostCounts();updateNetworkSettings();markStale();
  scheduleNamingPreview();
});
$('add-naming-variable').addEventListener('click',()=>{addNamingVariable();markStale();scheduleNamingPreview()});
$('naming-variables').addEventListener('click',event=>{
  if(!event.target.closest('[data-remove-naming-variable]'))return;
  event.target.closest('tr').remove();markStale();scheduleNamingPreview();
});
$('naming-panel').addEventListener('click',event=>{
  const token=event.target.closest('[data-naming-token]');if(!token)return;
  const input=form.elements.namedItem('naming_template_'+token.dataset.namingRole);
  input.setRangeText(token.dataset.namingToken,input.selectionStart,input.selectionEnd,'end');input.focus();
  input.dispatchEvent(new Event('input',{bubbles:true}));
});
$('naming-panel').addEventListener('toggle',()=>{if($('naming-panel').open&&state.namingStatus!=='valid')scheduleNamingPreview()});
$('preview-naming').addEventListener('click',()=>previewNaming());
$('reset-naming-templates').addEventListener('click',()=>{
  for(const role of namingRoles)form.elements.namedItem('naming_template_'+role).value='';
  markStale();scheduleNamingPreview();
});
$('scope').addEventListener('change',()=>{updatePlaneChoices();markStale(false)});
$('output-plane').addEventListener('change',()=>markStale(false));
$('yaml-editor').addEventListener('input',()=>markStale());
$('add-tenant').addEventListener('click',()=>{addTenant();markStale()});
$('validate-btn').addEventListener('click',()=>run(validate));
$('generate-btn').addEventListener('click',()=>run(async()=>{
  const result=await validate();const cluster=await saveCluster(result);
  const job=await api('/api/jobs',{cluster_id:cluster.id,revision:cluster.revision,
    scope:$('scope').value,plane:Number($('output-plane').value)});state.activeJob=job.id;
  await refreshJobs();$('active-job').scrollIntoView({behavior:'smooth',block:'center'});
}));
$('form-mode').addEventListener('click',()=>run(async()=>{
  if(state.mode==='form') return;
  const result=await validate();fillForm(result.config,result.summary);state.mode='form';
  acceptNamingPreview(result.naming);
  form.hidden=false;$('yaml-panel').hidden=true;$('form-mode').classList.add('selected');$('yaml-mode').classList.remove('selected');
}));
$('yaml-mode').addEventListener('click',()=>run(async()=>{
  if(state.mode==='yaml') return;
  await validate();state.mode='yaml';form.hidden=true;$('yaml-panel').hidden=false;
  $('form-mode').classList.remove('selected');$('yaml-mode').classList.add('selected');
}));
$('preset').addEventListener('change',()=>run(async()=>{
  const example=state.examples.find(e=>e.id===$('preset').value);
  const result=await api('/api/validate',{config:example.config,...previewScope(example.config)});
  fillForm(result.config,result.summary);showPreview(result);markDirty();
}));
$('upload-btn').addEventListener('click',()=>$('yaml-file').click());
$('upload-lld-btn').addEventListener('click',()=>$('lld-file').click());
$('lld-file').addEventListener('change',()=>run(async()=>{
  const file=$('lld-file').files[0];if(!file)return;
  try {
    if(state.dirty)throw new Error('请先保存当前草稿，再导入 Excel LLD。');
    if(file.size>20*1024*1024)throw new Error('Excel 文件需为不超过 20 MiB 的 .xlsx。');
    let encoded;
    const result=await withLldProgress('preview',file.name,async()=>{
      encoded=await new Promise((resolve,reject)=>{
        const reader=new FileReader();
        reader.onprogress=event=>{if(event.lengthComputable)setLldProgress('read',Math.round(event.loaded/event.total*100))};
        reader.onload=()=>resolve(String(reader.result).split(',')[1]);
        reader.onerror=()=>reject(reader.error||new Error('无法读取 Excel 文件，请重新选择。'));
        reader.onabort=()=>reject(new Error('文件读取已中止，请重新选择。'));
        reader.readAsDataURL(file);
      });
      return lldRequest('/api/lld/preview',encoded);
    });
    if(state.dirty)throw new Error('请先保存当前草稿，再导入 Excel LLD。');
    state.lldImport={xlsx:encoded,result,filename:file.name};renderLldImport();$('lld-import-error').hidden=true;
    $('lld-import-dialog').showModal();
  } finally {$('lld-file').value=''}
}));
$('lld-progress-dialog').addEventListener('cancel',event=>event.preventDefault());
function renderLldImport() {
  if(!state.lldImport)return;
  const result=state.lldImport.result;
  $('lld-import-summary').textContent=t('{name} · v{revision} · {count} 项变更 · 新规划 {devices} 台设备',
    {name:result.cluster_name,revision:result.base_revision,count:result.changes.length,devices:count(result.summary.total_devices)});
  const display=value=>value==null?'—':JSON.stringify(value);
  $('lld-import-rows').innerHTML=result.changes.length?result.changes.map(change=>`<tr><td>${esc(change.path)}</td><td>${esc(display(change.before))}</td><td>${esc(display(change.after))}</td></tr>`).join(''):`<tr><td colspan="3">${t('没有参数变更，原有配置保持一致。')}</td></tr>`;
  $('confirm-lld-import').disabled=state.lldProgress?.mode==='save'||!result.changes.length;
}
for(const id of ['cancel-lld-import','close-lld-import'])$(id).addEventListener('click',()=>{
  if(state.busy)return;
  $('lld-import-dialog').close();state.lldImport=null;
});
$('lld-import-dialog').addEventListener('cancel',event=>{
  if(state.busy)event.preventDefault();else state.lldImport=null;
});
$('confirm-lld-import').addEventListener('click',()=>run(async()=>{
  $('confirm-lld-import').disabled=true;
  try {
    await withLldProgress('save',state.lldImport.filename,async()=>{
      const result=await lldRequest('/api/lld/import',state.lldImport.xlsx);
      setLldProgress('load');state.dirty=false;await openCluster(result.cluster.id);
    });
    $('lld-import-dialog').close();state.lldImport=null;
    message('Excel 已保存为新版本，可继续检查并生成配置。',true);
  }catch(error){$('lld-import-error').textContent=UI.error(error.message);$('lld-import-error').hidden=false}
  finally{if(state.lldImport)$('confirm-lld-import').disabled=false}
}));
$('yaml-file').addEventListener('change',()=>run(async()=>{
  const file=$('yaml-file').files[0];if(!file)return;
  if(file.size>2*1024*1024)throw new Error('YAML 文件不能超过 2 MiB');
  const text=await file.text();
  const result=await api('/api/validate',{yaml:text,scope:$('scope').value,plane:0});
  fillForm(result.config,result.summary);$('yaml-editor').value=result.yaml;showPreview(result);
  markDirty();
  $('yaml-file').value='';message('已导入 {filename}',true,{filename:file.name});
}));
$('save-yaml').addEventListener('click',()=>run(async()=>{
  const result=await validate();const url=URL.createObjectURL(new Blob([result.yaml],{type:'application/yaml'}));
  const link=document.createElement('a');link.href=url;link.download='fabric-input.yaml';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}));
$('clear-login-password').addEventListener('click',()=>{
  if(state.config?.defaults) {
    delete state.config.defaults.login_password_hash;delete state.config.defaults.login_password;
    state.config.defaults.login_enabled=false;
  }
  form.elements.login_password.value='';form.elements.login_enabled.checked=false;
  updatePasswordStatus();markStale();
});
$('device-search').addEventListener('input',()=>{state.page=0;renderDevices()});
$('device-rows').addEventListener('click',event=>{
  const button=event.target.closest('[data-edit-device]');
  if(button)run(()=>openDeviceEditor(button.dataset.editDevice));
});
for(const id of ['close-device-edit','cancel-device-edit'])$(id).addEventListener('click',closeDeviceEditor);
$('device-edit-dialog').addEventListener('cancel',event=>{
  if(state.deviceSaving)event.preventDefault();else state.deviceEdit=null;
});
$('reset-device-parameters').addEventListener('click',()=>{
  if(state.deviceSaving)return;
  state.deviceEdit.reset=true;
  for(const input of $('device-edit-fields').querySelectorAll('[data-setting]'))input.value='';
  translateDeviceEditor();
});
$('device-edit-fields').addEventListener('change',translateDeviceEditor);
$('device-edit-form').addEventListener('submit',async event=>{
  event.preventDefault();if(state.deviceSaving)return;
  state.deviceSaving=true;state.deviceEdit.error=null;$('device-edit-error').hidden=true;
  const controls=[...$('device-edit-form').elements];
  controls.forEach(input=>input.disabled=true);$('device-edit-saving').hidden=false;
  try {
    const result=await api('/api/validate',{config:deviceDraft(),scope:$('scope').value,plane:Number($('output-plane').value)});
    const changed=JSON.stringify(result.config)!==JSON.stringify(state.deviceEdit.config);
    showPreview(result);if(changed)markDirty();
    $('device-edit-dialog').close();state.deviceEdit=null;
  } catch(error) {
    state.deviceEdit.error=error.message;$('device-edit-error').textContent=UI.error(error.message);$('device-edit-error').hidden=false;
  } finally {
    state.deviceSaving=false;controls.forEach(input=>input.disabled=false);$('device-edit-saving').hidden=true;
  }
});
$('prev-page').addEventListener('click',()=>{state.page--;renderDevices()});
$('next-page').addEventListener('click',()=>{state.page++;renderDevices()});
$('refresh-jobs').addEventListener('click',()=>refreshJobs().catch(e=>message(e.message)));
for(const id of ['jobs-list','active-job'])$(id).addEventListener('click',event=>{
  const button=event.target.closest('[data-delete-job]');if(!button||state.busy)return;
  const job=state.jobs.find(j=>j.id===button.dataset.deleteJob);
  if(job)openDeleteJobs([job]);
});
$('jobs-list').addEventListener('change',event=>{
  const input=event.target.closest('[data-select-job]');if(!input||state.deletingJob)return;
  const job=state.jobs.find(j=>j.id===input.dataset.selectJob);if(!job||!canDeleteJob(job))return;
  if(input.checked)state.selectedJobs.add(job.id);else state.selectedJobs.delete(job.id);
  renderJobSelection();
});
$('select-all-jobs').addEventListener('change',event=>{
  if(state.deletingJob)return;
  state.selectedJobs=new Set(event.target.checked?filteredJobs().filter(canDeleteJob).map(j=>j.id):[]);
  renderJobSelection();
});
$('clear-job-selection').addEventListener('click',()=>{state.selectedJobs.clear();renderJobSelection()});
$('delete-selected-jobs').addEventListener('click',()=>openDeleteJobs(filteredJobs().filter(j=>state.selectedJobs.has(j.id))));
for(const id of ['cancel-delete-job','close-delete-job'])$(id).addEventListener('click',closeDeleteJob);
$('delete-job-dialog').addEventListener('cancel',event=>{
  if(state.deletingJob)event.preventDefault();else state.deleteJob=null;
});
$('delete-job-form').addEventListener('submit',async event=>{
  event.preventDefault();if(state.deletingJob||!state.deleteJob)return;
  const batch=state.deleteJob,pending=[...batch.pending];
  state.deletingJob=true;batch.failures=[];batch.completed=0;batch.attemptTotal=pending.length;
  const controls=[...$('delete-job-form').elements];controls.forEach(input=>input.disabled=true);
  renderDeleteJob();renderJobSelection();
  try {
    let index=0;
    // Reuse the existing guarded endpoint with bounded concurrency. A failure
    // leaves only that job pending; retries never resubmit successful deletions.
    await Promise.all(Array.from({length:Math.min(3,pending.length)},async()=>{
      while(index<pending.length) {
        const job=pending[index++];
        try {
          const result=await api('/api/jobs/'+job.id,undefined,'DELETE');
          batch.deleted++;batch.cleanupPending||=result.cleanup_pending;
          state.selectedJobs.delete(job.id);state.jobs=state.jobs.filter(j=>j.id!==job.id);
        } catch(error) {batch.failures.push({job,error:error.message})}
        finally {batch.completed++;renderDeleteJobProgress()}
      }
    }));
    batch.pending=batch.failures.map(({job})=>job);
    if(!batch.pending.length) {
      $('delete-job-dialog').close();state.deleteJob=null;
      message(batch.cleanupPending?'已删除 {count} 个任务记录，部分文件待服务重启后继续清理。':'已删除 {count} 个任务及生成文件，集群规划和版本历史保留。',true,{count:count(batch.deleted)});
    }
    try {await refreshJobs()}catch {message('删除结果已更新，但列表刷新失败，请点击刷新。')}
  } finally {
    state.deletingJob=false;controls.forEach(input=>input.disabled=false);$('delete-job-progress').hidden=true;
    renderDeleteJob();renderJobs();
  }
});
$('job-cluster-filter').addEventListener('change',()=>{state.jobPage=0;state.selectedJobs.clear();renderJobs()});
$('jobs-prev').addEventListener('click',()=>{state.jobPage--;renderJobs()});
$('jobs-next').addEventListener('click',()=>{state.jobPage++;renderJobs()});
for(const id of ['cluster-name','cluster-description']) $(id).addEventListener('input',markDirty);
$('save-cluster').addEventListener('click',()=>run(async()=>{const cluster=await saveCluster();message('已保存 {name} · v{revision}',true,{name:cluster.name,revision:cluster.revision})}));
$('active-cluster').addEventListener('change',()=>run(async()=>{
  const id=$('active-cluster').value;
  try{if(id) await openCluster(id);else {$('active-cluster').value=state.cluster?.id??'';openCreateDialog()}}
  catch(error){$('active-cluster').value=state.cluster?.id??'';throw error}
}));
for(const id of ['new-cluster','create-cluster-btn']) $(id).addEventListener('click',openCreateDialog);
for(const id of ['close-cluster-dialog','cancel-cluster-dialog']) $(id).addEventListener('click',()=>$('create-cluster-dialog').close());
$('cluster-history').addEventListener('click',()=>run(async()=>{
  if(!state.cluster) throw new Error('请先保存或创建 Cluster');
  await showHistory(state.cluster.id);
}));
$('clusters-list').addEventListener('click',event=>{
  const button=event.target.closest('[data-cluster-action]');if(!button)return;
  run(async()=>{
    const id=button.dataset.cluster;
    if(button.dataset.clusterAction==='delete')await openDeleteCluster(id);
    else if(button.dataset.clusterAction==='open') await openCluster(id);
    else if(button.dataset.clusterAction==='history') await showHistory(id);
    else {$('job-cluster-filter').value=id;state.jobPage=0;state.selectedJobs.clear();await refreshJobs();showTab('jobs')}
  });
});
for(const id of ['cancel-delete-cluster','close-delete-cluster'])$(id).addEventListener('click',closeDeleteCluster);
$('delete-cluster-dialog').addEventListener('cancel',event=>{
  if(state.deletingCluster)event.preventDefault();else state.deleteCluster=null;
});
$('refresh-delete-cluster').addEventListener('click',async()=>{
  const deletion=state.deleteCluster;if(!deletion||state.deletingCluster||deletion.checking)return;
  deletion.checking=true;$('refresh-delete-cluster').disabled=true;renderDeleteCluster();
  try {deletion.info=await api(`/api/clusters/${deletion.info.id}/deletion`);deletion.error=null}
  catch(error){deletion.error=error.message}
  finally {deletion.checking=false;$('refresh-delete-cluster').disabled=false;renderDeleteCluster()}
});
$('delete-cluster-form').addEventListener('submit',async event=>{
  event.preventDefault();
  const deletion=state.deleteCluster;
  if(!deletion||state.deletingCluster||deletion.checking||deletion.info.blocked||deletion.error)return;
  state.deletingCluster=true;
  const controls=[...$('delete-cluster-form').elements];controls.forEach(control=>control.disabled=true);
  renderDeleteCluster();
  let result;
  try {
    const response=await fetch('/api/clusters/'+deletion.info.id,{method:'DELETE',
      headers:{'If-Match':'"'+deletion.info.token+'"'}});
    result=await response.json();
    if(!response.ok)throw new Error(result.error||'删除集群失败，请重试。');
  } catch(error) {deletion.error=error.message}
  finally {
    state.deletingCluster=false;controls.forEach(control=>control.disabled=false);renderDeleteCluster();
  }
  if(!result?.deleted)return;
  forgetDeletedCluster(deletion.info.id,deletion.fallback);closeDeleteCluster();
  message(result.cleanup_pending?'集群已删除，部分文件将在服务重启时继续清理。':'集群及其规划版本、关联任务和文件已删除。',true);
  try {await Promise.all([refreshClusters(),refreshJobs()])}
  catch {message('集群已删除，但列表刷新失败，请刷新页面。',true)}
});
$('revision-rows').addEventListener('click',event=>{
  const button=event.target.closest('[data-revision-action]');if(!button)return;
  run(async()=>{
    const id=state.historyCluster,revision=Number(button.dataset.revision);
    if(button.dataset.revisionAction==='view') {
      const old=await api(`/api/clusters/${id}/revisions/${revision}`);
      state.revisionPreview={name:old.name,revision};
      $('revision-preview-title').textContent=t('{name} · v{revision}（只读）',state.revisionPreview);
      $('revision-yaml').textContent=old.yaml;$('revision-preview').hidden=false;
    } else {
      if(state.dirty) await saveCluster();
      const head=await api('/api/clusters/'+id);
      await api(`/api/clusters/${id}/restore`,{revision,base_revision:head.head_revision});
      if(state.cluster?.id===id) {await openCluster(id,{navigate:false});showTab('clusters')}
      await refreshClusters();await showHistory(id);message('已恢复为新版本，原有规划和生成记录继续保留。',true);
    }
  });
});
$('create-cluster-form').addEventListener('submit',event=>{
  event.preventDefault();if(state.busy)return;
  $('confirm-create-cluster').disabled=true;
  run(async()=>{
    try{
      const source=$('new-cluster-source').value;
      const input=source==='draft'?payload():{config:state.examples.find(e=>e.id===source).config};
      const body={name:$('new-cluster-name').value,description:$('new-cluster-description').value,
        ...('yaml' in input?{yaml:input.yaml}:{config:input.config})};
      const cluster=await api('/api/clusters',body);
      // Creating from a draft intentionally leaves the source Cluster's saved revision intact.
      state.dirty=false;await openCluster(cluster.id);$('create-cluster-dialog').close();
    }catch(error){$('cluster-dialog-error').textContent=UI.error(error.message);$('cluster-dialog-error').hidden=false}
    finally{$('confirm-create-cluster').disabled=false}
  });
});
async function init() {
  try {await UI.ready;
    await window.SPXAuth?.ready;
    if(window.SPXAuth?.required&&!window.SPXAuth?.user)await window.SPXAuth.waitForLogin();
    const [targets,examples,clusters]=await Promise.all([api('/api/targets'),api('/api/examples'),api('/api/clusters')]);
    state.targets=targets;
    for(const key of ['ra_version','platform','model','cumulus_version']) {
      const select=form.elements.namedItem(key),previous=select.value;
      select.replaceChildren(...[...new Set(targets.map(target=>target[key]))].map(value=>new Option(value,value)));
      select.value=[...select.options].some(option=>option.value===previous)?previous:select.options[0].value;
    }
    state.examples=examples;renderTemplateChoices();state.clusters=clusters;renderClusters();
    let preferred;try{preferred=localStorage.getItem('spx-active-cluster')}catch{}
    const cluster=state.clusters.find(c=>c.id===preferred)||state.clusters[0];
    if(cluster) await openCluster(cluster.id,{navigate:false,refresh:false});
    else {const result=await api('/api/validate',{yaml:state.examples[0].yaml,...previewScope(state.examples[0].config)});
      fillForm(result.config,result.summary);showPreview(result);
      $('cluster-name').value=nextClusterName();await refreshJobs()}
    if(['baseline','site-network'].includes(tabFromURL()))await loadTab(tabFromURL());
    window.dispatchEvent(new Event('spx-language-change'));
  }catch(error){message(error.message)}
  setInterval(()=>{if(!state.deletingJob&&!state.deletingCluster)refreshJobs().catch(()=>{})},2500);
}
window.addEventListener('spx-language-change',()=>{
  updatePasswordStatus();
  renderNamingPreview();
  document.querySelectorAll('[data-naming-key]').forEach(input=>input.setAttribute('aria-label',t('命名变量')));
  document.querySelectorAll('[data-naming-value]').forEach(input=>input.setAttribute('aria-label',t('变量值')));
  document.querySelectorAll('[data-remove-naming-variable]').forEach(input=>input.setAttribute('aria-label',t('删除变量')));
  for(const name of ['bgp_multipaths','tenant_bgp_multipaths']) setECMP(name,val(name));
  updateHostCounts();updateNetworkSettings();
  renderTemplateChoices();
  renderLldImport();
  renderLldProgress();
  translateDeviceEditor();
  renderDeleteJob();
  renderDeleteCluster();
  renderSummary();renderDevices();renderJobs();renderClusters();renderHistory();renderBaseline();
  if(state.activeJob){const job=state.jobs.find(j=>j.id===state.activeJob);if(job)$('active-job').innerHTML=jobMarkup(job)}
  $('cluster-revision').textContent=state.cluster?'v'+state.cluster.revision:t('未保存');
  $('cluster-save-state').textContent=t(state.dirty?'有未保存的修改；保存或生成时创建新版本。':state.cluster?'已保存。后续修改会保留为新版本。':'保存后独立保留规划版本和生成记录。');
  if(state.notice)message(state.notice.text,state.notice.info,state.notice.values);
});
showTab(tabFromURL(),false);
init();
