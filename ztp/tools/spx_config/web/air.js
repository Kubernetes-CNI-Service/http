'use strict';
(() => {
  const $=id=>document.getElementById(id), UI=window.SPXUI, t=(key,values)=>UI.t(key,values);
  const taskError=message=>/^(AIR 启动失败：|等待 AIR 状态超时（)/.test(message)?UI.error(message):t(message);
  const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const s={auth:null,profiles:[],tasks:[],jobs:[],catalog:null,catalogStatus:'idle',catalogError:null,source:null,planes:[],selected:new Set(),preview:null,
    terminalAddresses:new Map(),pendingSource:null,editing:null,busy:false,detail:null,refreshing:false,waiters:[],requestId:null,taskOptions:{},profileEpoch:0,profileFeedback:null,
    nodePage:0,nodePageSize:50,remote:null,remoteKey:null,remoteRequest:0,remoteBusy:false,remoteError:'',remotePage:0,panel:'planning',remoteDetail:null,instanceRequest:0,catalogEpoch:0,verificationCache:new Map(),removedPlans:new Set(),editingPlan:null,planEditorInitialized:false,profileChoiceRequired:false,autoSimulationName:null};
  async function api(path,payload,method) {
    const r=await fetch(path,{method:method||(payload===undefined?'GET':'POST'),credentials:'same-origin',
      ...(payload===undefined?{}:{headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})});
    const data=await r.json();
    if(!r.ok){if(r.status===401){s.auth={...s.auth,user:null};renderAuth()}throw new Error(UI.error(data.error||'AIR request failed'))}
    return data;
  }
  const say=(key,values)=>{s.message={key,values};const n=$('air-message');n.textContent=t(key,values);n.hidden=!key};
  const label=(key,name,type='text',extra='')=>`<label><span data-i18n="${key}">${t(key)}</span><input name="${name}" type="${type}" ${extra}></label>`;
  const button=(key,id,kind='secondary')=>`<button type="button" id="${id}" class="button ${kind}" data-i18n="${key}">${t(key)}</button>`;
  const opt=(value,text)=>`<option value="${esc(value)}">${esc(text)}</option>`;
  const profileFields=['name','api_url','organization','simulation_owner','switch_image','host_image','oob_username','switch_username','host_username',
    'api_key','ssh_private_key','ssh_passphrase','oob_password','switch_password','host_password'];
  const active=new Set(['queued','checking','creating','starting','booting','connecting','applying','verifying']);
  let disposeInstanceHold=()=>{};
  let accountView;
  const statuses={prepared:'待提交',queued:'排队中',checking:'检查连接',creating:'正在创建',created:'已创建',starting:'正在启动',
    booting:'等待节点启动',connecting:'正在连接 SSH',applying:'正在下发配置',verifying:'正在验证',verified:'验证通过',applied:'已应用配置',
    running:'已启动',inspected:'已刷新状态',failed:'执行失败',needs_attention:'需要核查',deleted:'已删除'};
  function mount() {
    $('baseline-view').insertAdjacentHTML('afterend',`<section id="air-view" class="view" hidden>
      <div class="page-heading"><div><div class="eyebrow">NVIDIA AIR</div><h1 data-i18n="AIR 仿真">${t('AIR 仿真')}</h1>
      <p data-i18n="从生成版本选择节点，创建独立仿真并验证路由。">${t('从生成版本选择节点，创建独立仿真并验证路由。')}</p></div>${button('刷新','air-refresh')}</div>
      <div id="air-message" class="message info" role="status" hidden></div>
      <section id="air-login-note" class="panel"><p data-i18n="登录后管理自己的 AIR Profiles 和仿真记录。">${t('登录后管理自己的 AIR Profiles 和仿真记录。')}</p>${button('登录','air-sign-in','primary')}</section>
      <div id="air-workspace" hidden>
      <section id="air-profiles-panel" class="panel"><div class="air-heading"><h2 data-i18n="AIR Profiles">AIR Profiles</h2>${button('新建 Profile','air-new-profile')}</div><div id="air-profiles" class="air-cards"></div></section>
      <div class="segmented air-tabs" role="tablist" aria-label="AIR"><button type="button" id="air-planning-tab" role="tab" data-air-panel="planning" aria-controls="air-planning-panel" aria-selected="true" class="selected" data-i18n="创建仿真">${t('创建仿真')}</button><button type="button" id="air-remote-tab" role="tab" data-air-panel="remote" aria-controls="air-remote-panel" aria-selected="false" data-i18n="AIR 实例">${t('AIR 实例')}</button><button type="button" id="air-history-tab" role="tab" data-air-panel="history" aria-controls="air-history-panel" aria-selected="false" data-i18n="执行记录">${t('执行记录')}</button></div>
      <section id="air-planning-panel" class="panel" role="tabpanel" aria-labelledby="air-planning-tab"><div class="air-heading"><h2 data-i18n="仿真方案">${t('仿真方案')}</h2>${button('新建方案','air-new-plan')}</div><div id="air-saved-plans"></div><details id="air-plan-editor" class="air-plan-editor" open><summary id="air-plan-editor-title">${t('新建仿真方案')}</summary><p id="air-plan-editor-note" class="field-help"></p><form id="air-create-form">
        <h2 data-i18n="基本信息">${t('基本信息')}</h2><div class="fields air-context-fields"><label><span data-i18n="来源配置版本">${t('来源配置版本')}</span><select id="air-source" required></select></label>
        <label><span>AIR Profile</span><select id="air-profile" required></select></label>
        ${label('仿真名称','simulation_name','text','id="air-name" maxlength="100" required')}
        </div><p id="air-catalog-message" class="field-help" role="status" aria-live="polite" hidden></p><label><span data-i18n="交换机端口模式">${t('交换机端口模式')}</span><select id="air-port-mode"><option value="breakout" data-i18n="Breakout（沿用生产端口）">${t('Breakout（沿用生产端口）')}</option><option value="flat" data-i18n="普通端口映射（兼容旧方案）">${t('普通端口映射（兼容旧方案）')}</option></select></label><div class="air-scope-card" id="air-fabric-scope"><h3 data-i18n="仿真规模">${t('仿真规模')}</h3><fieldset class="air-plane-field"><legend>Planes</legend><div id="air-planes" class="air-plane-options"></div></fieldset><div class="fields air-quick-fields">
        ${label('每 Plane 的 Spine 数量','spine_count','number','id="air-spine-count" min="1" step="1" value="2" required')}
        ${label('SU 数量','su_count','number','id="air-su-count" min="1" step="1" value="2" required')}${label('每 SU 的 Host 数量','hosts_per_su','number','id="air-host-count" min="1" step="1" value="2" required')}${button('更新设备选择','air-quick-select')}</div>
        <p id="air-quick-message" class="field-help" role="status"></p></div>
        <div class="air-scope-card" id="air-control-scope" hidden>
          <div><strong id="air-control-info"></strong><span id="air-control-total" aria-live="polite"></span></div>
          <p class="field-help" data-i18n="外部终端仅模拟接线。要验证 IP 连通性，请添加测试终端。">${t('外部终端仅模拟接线。要验证 IP 连通性，请添加测试终端。')}</p>
          <section class="air-terminal-editor">
            <h3><span data-i18n="测试终端">${t('测试终端')}</span> <span id="air-terminal-count" class="tag">0</span></h3>
            <div class="fields air-terminal-fields">
              <label>VLAN<select id="air-terminal-vlan"></select></label>
              <label><span data-i18n="接入交换机">${t('接入交换机')}</span><select id="air-terminal-switch"></select></label>
              <label><span data-i18n="接入端口">${t('接入端口')}</span><select id="air-terminal-port"></select></label>
              ${button('添加终端','air-terminal-add')}${button('添加同 VLAN 两台终端','air-terminal-pair')}
            </div>
            <p id="air-terminal-note" class="field-help" role="status"></p>
            <div id="air-terminal-list"></div>
            <div id="air-terminal-routes" hidden></div>
          </section>
        </div><div class="air-heading"><h3 data-i18n="已选设备">${t('已选设备')}</h3><span class="field-help" id="air-catalog-summary"></span></div><div id="air-selected-devices" class="air-selected-devices" aria-live="polite"></div>
        <details id="air-device-details" class="air-device-details"><summary><span data-i18n="详细选择">${t('详细选择')}</span><span id="air-selection-count"></span></summary>
        <div class="fields air-node-filters">
        <label><span id="air-filter-title">SU</span><select id="air-su"></select></label>
        <label><span data-i18n="节点类型">${t('节点类型')}</span><select id="air-role"><option value="" data-i18n="全部">${t('全部')}</option><option value="leaf">Leaf</option><option value="spine">Spine</option><option value="host">GPU Nodes</option></select></label>
        <label><span data-i18n="搜索节点">${t('搜索节点')}</span><input id="air-search" type="search" autocomplete="off"></label></div>
        <div class="air-heading"><span class="field-help" data-i18n="可逐台调整，跨页保留选择。">${t('可逐台调整，跨页保留选择。')}</span><div>${button('选择筛选结果','air-select-filtered')}${button('清空选择','air-clear-selection')}</div></div>
        <div class="table-scroll air-node-table"><table><thead><tr id="air-node-columns"><th></th><th data-i18n="设备名称">${t('设备名称')}</th><th data-i18n="角色">${t('角色')}</th><th>Plane</th><th>SU</th><th>Loopback / Host ID</th></tr></thead><tbody id="air-node-rows"></tbody></table></div>
        <div class="air-pagination"><span class="field-help" id="air-node-limit" role="status"></span><div>${button('上一页','air-node-prev')}${button('下一页','air-node-next')}</div></div>
        </details>
        <div class="air-heading air-create-actions"><p class="field-help" id="air-network-mode-note"></p><button class="button primary" id="air-preview-button" data-i18n="预览 AIR 拓扑">${t('预览 AIR 拓扑')}</button></div></form>
        <div id="air-preview" hidden></div></details>
      </section><section id="air-remote-panel" class="panel" role="tabpanel" aria-labelledby="air-remote-tab" hidden>
        <div class="fields air-remote-filters"><label><span>AIR Profile</span><select id="air-remote-profile"></select></label><label><span>Owner</span><input id="air-owner" readonly></label><label><span data-i18n="搜索仿真">${t('搜索仿真')}</span><input id="air-remote-search" type="search" autocomplete="off"></label>${button('刷新实例','air-remote-refresh')}</div>
        <p class="field-help" data-i18n="仅显示 Profile 中 Owner 对应的 AIR 仿真；修改 Owner 请编辑 Profile。">${t('仅显示 Profile 中 Owner 对应的 AIR 仿真；修改 Owner 请编辑 Profile。')}</p>
        <p id="air-remote-message" class="field-help" role="status" aria-live="polite"></p>
        <div class="table-scroll"><table><thead><tr><th data-i18n="仿真名称">${t('仿真名称')}</th><th data-i18n="操作">${t('操作')}</th><th>Owner</th><th data-i18n="状态">${t('状态')}</th><th data-i18n="创建时间">${t('创建时间')}</th><th>ID</th></tr></thead><tbody id="air-remote-rows"></tbody></table></div>
        <div class="air-pagination"><span class="field-help" id="air-remote-count" role="status"></span><div>${button('上一页','air-remote-prev')}${button('下一页','air-remote-next')}</div></div>
      </section><section id="air-history-panel" class="panel" role="tabpanel" aria-labelledby="air-history-tab" hidden><div class="air-heading"><h2 data-i18n="执行记录">${t('执行记录')}</h2><span class="field-help" data-i18n="本工具提交的仿真任务与验证结果。">${t('本工具提交的仿真任务与验证结果。')}</span></div><div id="air-tasks" class="air-cards"></div></section>
      </div></section>`);
    document.querySelector('.topbar-actions').insertAdjacentHTML('beforeend',button('登录','account-button'));
    document.body.insertAdjacentHTML('beforeend',`<dialog id="air-profile-dialog" class="air-dialog wide"><div class="air-heading"><h2>AIR Profile</h2>${button('关闭','air-profile-close')}</div>
      <p class="field-help" data-i18n="Profile 可重复使用；每个仿真的名称在创建时单独填写。凭据留空保留原值。">${t('Profile 可重复使用；每个仿真的名称在创建时单独填写。凭据留空保留原值。')}</p>
      <p id="air-profile-credential-note" class="field-help"></p><form id="air-profile-form"><div class="fields three">
      ${label('Profile 名称','name','text','required maxlength="100"')}
      <label><span data-i18n="AIR 组织">${t('AIR 组织')}</span><input name="organization" list="air-org-options" autocomplete="off"><datalist id="air-org-options"></datalist></label>
      ${label('Owner','simulation_owner','text','maxlength="300" autocomplete="off" spellcheck="false" aria-describedby="air-owner-help"')}
      ${label('AIR API 地址','api_url','url','required')}
      ${label('交换机镜像','switch_image','text','required list="air-image-options"')}${label('主机镜像','host_image','text','required list="air-image-options"')}<datalist id="air-image-options"></datalist>
      <label class="air-profile-key"><span>API Key</span><input name="api_key" type="password" autocomplete="new-password"></label>
      ${label('管理服务器用户名','oob_username','text','required autocomplete="off"')}${label('交换机用户名','switch_username','text','required autocomplete="off"')}${label('主机用户名','host_username','text','required autocomplete="off"')}
      ${label('管理服务器密码','oob_password','password','autocomplete="new-password"')}${label('交换机密码','switch_password','password','autocomplete="new-password"')}${label('主机密码','host_password','password','autocomplete="new-password"')}
      </div><p id="air-owner-help" class="field-help" data-i18n="Owner 填写 AIR 中的 creator（通常为邮箱），用于精确筛选仿真列表。">${t('Owner 填写 AIR 中的 creator（通常为邮箱），用于精确筛选仿真列表。')}</p>
      <details><summary data-i18n="SSH 私钥（可选）">${t('SSH 私钥（可选）')}</summary><label><textarea name="ssh_private_key" rows="5" spellcheck="false" autocomplete="off"></textarea></label>
      ${label('私钥口令','ssh_passphrase','password','autocomplete="new-password"')}</details>
      <label class="checkbox-label"><input name="initialize_access" type="checkbox"><span data-i18n="初始化新仿真登录">${t('初始化新仿真登录')}</span></label>
      <p class="field-help" data-i18n="仅对新建节点设置所填密码、安装 SSH 公钥并启用 sudo；需要镜像包含 AIR Agent。">${t('仅对新建节点设置所填密码、安装 SSH 公钥并启用 sudo；需要镜像包含 AIR Agent。')}</p>
      <p class="field-help" data-i18n="下发和验证需要 SSH 私钥或节点密码。新仿真首次连接记录 SSH 主机密钥，后续变更会被拒绝。">${t('下发和验证需要 SSH 私钥或节点密码。新仿真首次连接记录 SSH 主机密钥，后续变更会被拒绝。')}</p>
      <div id="air-profile-message" class="air-connection-result" role="status" aria-live="polite" aria-atomic="true" hidden></div>
      <div class="air-heading">${button('保存并测试连接','air-profile-test')}<button class="button primary" id="air-profile-save" data-i18n="保存 Profile">${t('保存 Profile')}</button></div></form></dialog>
      <dialog id="air-task-dialog" class="air-dialog wide"><div class="air-heading"><h2 id="air-task-title"></h2>${button('关闭','air-task-close')}</div><div id="air-task-detail"></div></dialog>
      <dialog id="air-instance-dialog" class="air-dialog wide"><div class="air-heading"><h2 id="air-instance-title"></h2>${button('关闭','air-instance-close')}</div><p id="air-instance-message" role="status"></p><div id="air-instance-detail"></div></dialog>`);
    accountView=window.SPXAccount.create({api,getAuth:()=>s.auth,reloadAuth:loadAuth,
      signedIn:async()=>{s.waiters.splice(0).forEach(resolve=>resolve());window.dispatchEvent(new Event('spx-auth-change'));await refresh()},
      signedOut:()=>location.reload()});
  }
  function renderAuth() {
    if(!s.auth)return;
    accountView.render();
    $('air-login-note').hidden=!!s.auth.user;$('air-workspace').hidden=!s.auth.user;
  }
  function openAccount(){accountView.open()}
  async function loadAuth(){s.auth=await api('/api/auth/state');renderAuth();return s.auth}
  async function refresh() {
    if(s.refreshing)return;
    s.refreshing=true;
    try{
      await loadAuth();if(!s.auth.user)return;
      const [profiles,tasks,jobs,control]=await Promise.all([api('/api/air/profiles'),api('/api/air/labs?summary=1'),
        api('/api/jobs'),api('/api/air/control-sources').catch(()=>null)]);
      s.profiles=profiles;s.tasks=tasks.filter(task=>!s.removedPlans.has(task.id));s.jobs=jobs.filter(j=>j.status==='succeeded').concat(control??s.jobs.filter(j=>j.kind==='site-network'));
      const oldProfile=$('air-profile').value,oldSource=$('air-source').value,oldRemote=$('air-remote-profile').value;
      $('air-profile').innerHTML=(s.profileChoiceRequired?opt('',t('请选择 AIR Profile。')):'')+profiles.map(p=>opt(p.id,p.name)).join('');
      $('air-remote-profile').innerHTML=profiles.map(p=>opt(p.id,p.name)).join('');
      if(profiles.some(p=>p.id===oldRemote))$('air-remote-profile').value=oldRemote;
      if(profiles.some(p=>p.id===oldProfile))$('air-profile').value=oldProfile;
      else if(s.profileChoiceRequired)$('air-profile').value='';
      if(oldProfile!==$('air-profile').value&&!s.editingPlan&&$('air-name').value===s.autoSimulationName)setDefaultName();
      $('air-source').innerHTML=s.jobs.map(j=>opt(j.id,`${sourceLabel(j)} · ${UI.date(j.created_at)}`)).join('');
      if(s.jobs.some(j=>j.id===oldSource))$('air-source').value=oldSource;
      const requested=s.pendingSource;
      if(requested){
        const available=s.jobs.some(j=>j.id===requested);
        $('air-source').value=available?requested:'';
        s.pendingSource=null;s.editingPlan=null;s.profileChoiceRequired=false;
        $('air-plan-editor').open=true;s.planEditorInitialized=true;
        if(!available)say(control===null?'Control 配置列表暂时无法加载，请刷新后重试。':'此旧方案的来源配置已不存在，请选择新的来源版本。');
      }
      renderProfiles();renderTasks();renderPlans();
      if(requested||s.source!==($('air-source').value||null))await loadCatalog();
      if(requested)$('air-plan-editor').scrollIntoView({block:'start'});
      if(s.panel==='remote')loadRemote();
      if(s.detail){
        const id=s.detail, summary=s.tasks.find(task=>task.id===id), previous=s.currentTask;
        // In-flight node results can change between updates to the task timestamp.
        if(summary?.summary && !active.has(summary.status) && previous?.id===id &&
           summary.status===previous.status && summary.updated_at && summary.updated_at===previous.updated_at)return;
        const task=await api('/api/air/labs/'+id);
        if(s.detail===id && s.currentTask===previous)renderDetail(task);
      }
    }catch(error){say(error.message)}finally{s.refreshing=false}
  }
  function renderProfiles(){
    $('air-profiles').innerHTML=s.profiles.length?s.profiles.map(p=>`<article class="air-card air-profile-card"><div><strong>${esc(p.name)}</strong><p>${esc(p.organization||t('尚未选择组织'))} · Owner: ${esc(p.simulation_owner||t('未设置'))}</p><p class="field-help">${esc(p.api_url)}</p></div>${connectionResult(p.connection_test)}<div class="job-actions"><button class="button secondary small" data-edit-profile="${p.id}">${t('编辑')}</button><button class="text-button danger-text" data-delete-profile="${p.id}">${t('删除 Profile')}</button></div></article>`).join(''):`<p class="field-help">${t('先创建一个 AIR Profile。')}</p>`;
  }
  function selectPanel(panel){
    s.panel=['planning','remote','history'].includes(panel)?panel:'planning';
    for(const name of ['planning','remote','history']){
      $('air-'+name+'-panel').hidden=name!==s.panel;
      const tab=$('air-'+name+'-tab');tab.classList.toggle('selected',name===s.panel);tab.setAttribute('aria-selected',String(name===s.panel));
    }
    try{sessionStorage.setItem('spx-air-panel',s.panel)}catch{}
    if(s.panel==='remote')loadRemote();
  }
  async function loadRemote(force=false){
    const profile=s.profiles.find(p=>p.id===$('air-remote-profile').value),key=profile?profile.id+':'+profile.revision:null;
    if(!force&&s.remoteKey===key)return;
    const request=++s.remoteRequest;s.remoteKey=key;s.remote=null;s.remoteError='';s.remotePage=0;s.remoteBusy=!!profile?.simulation_owner;
    renderRemote();if(!profile?.simulation_owner)return;
    try{
      const data=await api('/api/air/simulations?profile_id='+encodeURIComponent(profile.id));
      if(request!==s.remoteRequest)return;s.remote=data;
    }catch(error){if(request===s.remoteRequest)s.remoteError=error.message}
    finally{if(request===s.remoteRequest){s.remoteBusy=false;renderRemote()}}
  }
  function instanceControls(d){const busy=d.can_control===false;return ['start','stop','extend'].map(action=>`<button type="button" class="button secondary small" data-air-control="${action}" data-instance="${esc(d.id)}" ${busy||d.state!==(action==='start'?'INACTIVE':'ACTIVE')||action==='extend'&&!d.sleep_at?'disabled':''}>${t({start:'启动',stop:'停止',extend:'延长运行'}[action])}</button>`).join('')}
  function renderRemote(){
    const profile=s.profiles.find(p=>p.id===$('air-remote-profile').value),owner=profile?.simulation_owner||'',search=$('air-remote-search').value.trim().toLowerCase();
    $('air-owner').value=owner;
    const items=(s.remote?.simulations||[]).filter(n=>owner&&n.owner===owner&&(!search||(n.name+' '+n.id+' '+n.owner).toLowerCase().includes(search)));
    const prompt=!profile?'请选择 AIR Profile。':!owner?'请先在 Profile 中设置 Owner。':'';
    const pages=Math.max(1,Math.ceil(items.length/10));s.remotePage=Math.max(0,Math.min(s.remotePage,pages-1));
    $('air-remote-refresh').disabled=s.remoteBusy||!owner;
    $('air-remote-message').classList.toggle('air-error',!!s.remoteError);
    $('air-remote-message').textContent=prompt?t(prompt):s.remoteBusy?t('正在读取 AIR 实例…'):s.remoteError||(s.remote?t('最近刷新：{time}',{time:UI.date(s.remote.fetched_at)}):'');
    $('air-remote-rows').innerHTML=items.slice(s.remotePage*10,s.remotePage*10+10).map(n=>`<tr><td class="air-instance-name">${esc(n.name)}</td><td><div class="air-instance-row-actions">${instanceControls(n)}<button type="button" class="button secondary small" data-open-instance="${esc(n.id)}">${t('打开实例')}</button><button type="button" class="button secondary small danger-text" data-delete-instance="${esc(n.id)}">${t('删除实例')}</button></div></td><td>${esc(n.owner||'—')}</td><td><span class="tag">${esc(n.state)}</span></td><td>${n.created_at?esc(UI.date(n.created_at)):'—'}</td><td><code title="${esc(n.id)}">${esc(n.id.slice(0,8))}</code></td></tr>`).join('')||`<tr><td colspan="6" class="air-empty">${t(prompt|| (s.remoteBusy?'正在读取 AIR 实例…':s.remoteError?'AIR 实例读取失败。':'没有匹配的 AIR 实例。'))}</td></tr>`;
    $('air-remote-count').textContent=t('共 {count} 个实例 · 第 {page} / {pages} 页',{count:items.length,page:s.remotePage+1,pages});
    $('air-remote-prev').disabled=s.remotePage===0;$('air-remote-next').disabled=s.remotePage>=pages-1;
  }
  function connectionResult(result){
    const status=result?.status||'untested',passed=status==='passed';
    return `<div class="air-connection-result" data-state="${passed?'passed':status==='failed'?'failed':'untested'}"><strong>${esc(t(passed?'AIR API 连接成功':status==='failed'?'AIR API 连接失败':'AIR API 尚未测试'))}</strong>${result?.tested_at?`<p>${esc(t('最近测试：{time}',{time:UI.date(result.tested_at)}))}</p>`:''}</div>`;
  }
  function profileMessage(state,key,values={},detailKey='',detailValues={},scroll=true){
    s.profileFeedback={state,key,values,detailKey,detailValues};
    const n=$('air-profile-message');n.hidden=!key;n.dataset.state=state;
    n.innerHTML=key?`<strong>${esc(t(key,values))}</strong>${detailKey?`<p>${esc(t(detailKey,detailValues))}</p>`:''}`:'';
    if(scroll&&key&&$('air-profile-dialog').open)n.scrollIntoView({block:'nearest'});
  }
  function onlineReportLink(taskId, runId, label){
    const params=new URLSearchParams({task:taskId});
    if(runId)params.set('run',runId);
    return `<a class="text-button" href="${esc('/air/report?'+params)}" target="_blank" rel="noopener">${t(label)}</a>`;
  }
  function renderTasks(){
    $('air-tasks').innerHTML=s.tasks.length?s.tasks.map(task=>{
      const reportLink=task.verification_result_run_id||task.verification
        ?onlineReportLink(task.id,task.verification_result_run_id,'在线测试报告'):'';
      return `<article class="air-card"><div class="air-heading"><strong>${esc(task.name)}</strong><span class="tag">${t(statuses[task.status]||task.status)}</span></div><p>${esc(sourceLabel(task.source))} · ${esc(task.profile_name)}</p><p class="field-help">${esc(UI.date(task.created_at))} · ${task.report.counts.nodes} ${t('节点')} ${task.remote_state?'· AIR '+esc(task.remote_state):''}</p>${task.error?`<p class="job-error">${esc(taskError(task.error))}</p>`:''}<div class="job-actions"><button class="button secondary small" data-task-detail="${task.id}">${t('查看详情')}</button>${reportLink}<a class="text-button" href="/api/air/labs/${task.id}/download" download>${t('下载 AIR 配置')}</a></div></article>`;
    }).join(''):`<p class="field-help">${t('尚无仿真记录。')}</p>`;
  }
  function renderPlans(){
    if(!s.planEditorInitialized){$('air-plan-editor').open=!s.tasks.length;s.planEditorInitialized=true;}
    $('air-plan-editor-title').textContent=t(s.editingPlan?'调整仿真方案':'新建仿真方案');
    $('air-plan-editor-note').textContent=s.editingPlan?t('已载入保存时的输入；保存后生成新的配置快照，原方案和实例保留。'):'';
    $('air-saved-plans').innerHTML=s.tasks.length?`<div class="table-scroll air-plan-table"><table><thead><tr><th>${t('仿真名称')}</th><th>${t('来源配置版本')}</th><th>${t('设备规模')}</th><th>${t('保存时间')}</th><th>${t('状态')}</th><th>${t('操作')}</th></tr></thead><tbody>${s.tasks.map(task=>`<tr><td>${esc(task.name)}</td><td>${esc(sourceLabel(task.source))}</td><td>${esc(deviceSummary(task.report))}</td><td>${esc(UI.date(task.created_at))}</td><td>${esc(t(statuses[task.status]||task.status))}</td><td><div class="air-instance-row-actions"><button type="button" class="button secondary small" data-edit-plan="${task.id}">${t('调整方案')}</button><button type="button" class="text-button" data-plan-detail="${task.id}">${t('配置与执行')}</button><button type="button" class="text-button danger-text" data-delete-plan="${task.id}" ${active.has(task.status)?'disabled':''}>${t('删除方案')}</button></div></td></tr>`).join('')}</tbody></table></div>`:`<p class="field-help">${t('尚无已保存方案。填写参数并预览后，保存 AIR 配置即可加入列表。')}</p>`;
  }
  async function deletePlan(id){
    const task=s.tasks.find(task=>task.id===id);if(!task)return;
    if(!confirm(t('删除仿真方案「{name}」？将删除此方案、本地配置及校验记录，对应的 AIR 实例保留。',{name:task.name})))return;
    say('正在删除仿真方案…');const result=await api('/api/air/labs/'+id,undefined,'DELETE');
    s.removedPlans.add(id);s.tasks=s.tasks.filter(task=>task.id!==id);
    for(const key of s.verificationCache.keys())if(key.startsWith(id+':'))s.verificationCache.delete(key);
    if(s.detail===id){$('air-task-dialog').close();s.detail=null}
    if(s.editingPlan===id){s.editingPlan=null;s.preview=null;s.previewInput=null;$('air-preview').hidden=true;$('air-plan-editor').open=false;setDefaultName()}
    renderPlans();renderTasks();await refresh();
    say(result.cleanup_pending?'方案已删除，文件将在服务重启后继续清理。AIR 实例保留。':'仿真方案及本地配置、校验记录已删除。AIR 实例保留。');
  }
  function newPlan(){
    s.editingPlan=null;s.profileChoiceRequired=false;s.preview=null;$('air-preview').hidden=true;
    $('air-port-mode').value='breakout';
    if(s.catalog)resetSelection();
    if(!$('air-profile').value&&s.profiles.length)$('air-profile').value=s.profiles[0].id;
    setDefaultName();
    $('air-plan-editor').open=true;renderPlans();$('air-plan-editor').scrollIntoView({block:'start'});
  }
  async function restorePlan(id){
    say('正在载入方案…');const input=await api('/api/air/labs/'+id+'/input');
    if(!s.jobs.some(j=>j.id===input.source_job))throw new Error(t('此旧方案的来源配置已不存在，请选择新的来源版本。'));
    $('air-source').value=input.source_job;await loadCatalog(input.port_mode||'flat');
    if(!s.catalog||s.source!==input.source_job)return;
    const restoredPlanes=controlMode()?[]:input.selection.planes||[input.selection.plane];
    if(!restoredPlanes.every(p=>s.catalog.planes.includes(p)))throw new Error(t('来源配置与保存的方案不匹配，请选择新的来源版本。'));
    s.planes=[...restoredPlanes].sort((a,b)=>a-b);renderPlanes();resetSelection();
    const keys=[...input.selection.switches,...input.selection.hosts];
    if(controlMode()){
      const ports=new Map(terminalPorts().map(n=>[n.key,n]));
      $('air-terminal-routes').innerHTML=routeFields('air-route',input.selection.route_policy);
      const available=new Set([...s.catalog.switches,...s.catalog.hosts,...terminalPorts()].map(n=>n.key));
      const terminals=input.selection.terminals||[];
      if(keys.some(k=>!available.has(k))||terminals.some(n=>!ports.has(n.key)))throw new Error(t('来源配置与保存的方案不匹配，请选择新的来源版本。'));
      for(const {key,address} of terminals){
        keys.push(key);
        s.terminalAddresses.set(key,address??ports.get(key).address);
      }
    }
    s.selected=new Set(keys);s.editingPlan=id;
    if(!controlMode()){
      const hosts=s.catalog.hosts.filter(n=>s.selected.has(n.key)),counts=new Map();for(const n of hosts)counts.set(n.su_id,(counts.get(n.su_id)||0)+1);
      const planning=input.planning||{spine_count:Math.max(1,...s.planes.map(p=>selectedNodes().filter(n=>n.role==='spine'&&n.plane===p).length)),su_count:Math.max(1,counts.size),hosts_per_su:Math.max(1,...counts.values())};
      $('air-spine-count').value=planning.spine_count;$('air-su-count').value=planning.su_count;$('air-host-count').value=planning.hosts_per_su;
    }
    s.profileChoiceRequired=!s.profiles.some(p=>p.id===input.profile_id);
    $('air-profile').innerHTML=(s.profileChoiceRequired?opt('',t('请选择 AIR Profile。')):'')+s.profiles.map(p=>opt(p.id,p.name)).join('');
    $('air-profile').value=s.profileChoiceRequired?'':input.profile_id;$('air-name').value=input.name;s.autoSimulationName=null;
    s.preview=null;$('air-preview').hidden=true;markManualSelection();renderNodes();renderPlans();$('air-plan-editor').open=true;
    $('air-plan-editor').scrollIntoView({block:'start'});say(s.profileChoiceRequired?'原 Profile 已不存在，请选择新的 Profile。':'已恢复保存时的输入，可调整后重新预览并保存。');
  }
  function profilePayload(){return {...Object.fromEntries(profileFields.map(k=>[k,$('air-profile-form').elements[k].value])),initialize_access:$('air-profile-form').elements.initialize_access.checked}}
  function bindHoldDeletion(button,confirm){
    const events=new AbortController(),dialog=button.closest('dialog'),section=button.closest('details');
    const idle=t('长按删除（1.5 秒）');
    let holding=null,frame=0;
    const listen=(target,type,handler)=>target.addEventListener(type,handler,{signal:events.signal});
    const available=()=>button.isConnected&&!button.disabled&&dialog.open&&section.open&&!document.hidden;
    function cancel(){
      const previous=holding;holding=null;cancelAnimationFrame(frame);
      button.style.removeProperty('--hold-progress');button.classList.remove('holding');button.textContent=idle;
      if(previous?.pointerId!==undefined&&button.hasPointerCapture(previous.pointerId))button.releasePointerCapture(previous.pointerId);
    }
    function begin(input){
      if(holding||!available())return;
      holding={...input,since:performance.now()};button.classList.add('holding');button.textContent=t('继续按住…');
      function tick(now){
        if(!holding)return;
        if(!available()){cancel();return}
        const progress=Math.min(1,(now-holding.since)/1500);
        button.style.setProperty('--hold-progress',progress);
        if(progress===1){cancel();confirm();return}
        frame=requestAnimationFrame(tick);
      }
      frame=requestAnimationFrame(tick);
    }
    listen(button,'click',event=>event.preventDefault());
    listen(button,'contextmenu',event=>event.preventDefault());
    listen(button,'pointerdown',event=>{
      if(event.button!==0||!event.isPrimary){cancel();return}
      event.preventDefault();button.focus({preventScroll:true});
      begin({pointerId:event.pointerId});if(holding)button.setPointerCapture(event.pointerId);
    });
    listen(window,'pointermove',event=>{
      if(holding?.pointerId!==event.pointerId)return;
      const box=button.getBoundingClientRect();
      if(!event.buttons||event.clientX<box.left||event.clientX>box.right||event.clientY<box.top||event.clientY>box.bottom)cancel();
    });
    for(const type of ['pointerup','pointercancel','lostpointercapture'])listen(window,type,event=>{if(holding?.pointerId===event.pointerId)cancel()});
    listen(button,'keydown',event=>{
      if(![' ','Enter'].includes(event.key))return;
      event.preventDefault();if(!event.repeat)begin({key:event.key});
    });
    listen(window,'keyup',event=>{if(holding?.key===event.key){event.preventDefault();cancel()}});
    listen(window,'keydown',event=>{if(event.key==='Escape')cancel()});
    listen(button,'blur',cancel);listen(window,'blur',cancel);
    listen(document,'visibilitychange',cancel);
    listen(dialog,'cancel',cancel);listen(dialog,'close',cancel);
    listen(section,'toggle',()=>{if(!section.open)cancel()});
    return ()=>{cancel();events.abort()};
  }
  async function openInstance(id,profileId=$('air-remote-profile').value,confirmDelete=false){
    disposeInstanceHold();
    const request=++s.instanceRequest;
    s.remoteDetail=null;$('air-instance-title').textContent=t('AIR 实例');$('air-instance-message').textContent=t('正在读取 AIR 实例…');$('air-instance-detail').innerHTML='';
    if(!$('air-instance-dialog').open)$('air-instance-dialog').showModal();
    try{const detail=await api('/api/air/simulations/'+encodeURIComponent(id)+'?profile_id='+encodeURIComponent(profileId));if(request!==s.instanceRequest||!$('air-instance-dialog').open)return;s.remoteDetail=detail;renderInstance();if(confirmDelete)showInstanceDeletion()}
    catch(error){if(request===s.instanceRequest)$('air-instance-message').textContent=error.message}
  }
  function showInstanceDeletion(){
    const section=$('air-instance-detail').querySelector('.air-delete-section');if(!section)return;
    section.open=true;section.scrollIntoView({block:'nearest'});$('air-delete-instance').focus({preventScroll:true});
  }
  function renderInstance(){
    disposeInstanceHold();
    const d=s.remoteDetail;if(!d)return;$('air-instance-title').textContent=d.name;$('air-instance-message').textContent=d.owner+' · '+d.state+' · '+d.id;
    $('air-instance-detail').innerHTML=`<div class="air-instance-actions">${instanceControls(d)}<button type="button" class="button secondary small danger-text" id="air-instance-delete">${t('删除实例')}</button></div><p class="field-help">${t('自动停止时间')}：${d.sleep_at?esc(UI.date(d.sleep_at)):t('未设置')} · ${t('自动删除时间')}：${d.expires_at?esc(UI.date(d.expires_at)):t('未设置')}</p><details id="air-extend-section"><summary>${t('延长运行时间')}</summary><p>${t('只推迟自动停止时间，不改变自动删除时间。')}</p><label>${t('延长时长')}<select id="air-extend-hours">${[1,4,8,24].map(h=>`<option value="${h}">${h} ${t('小时')}</option>`).join('')}</select></label><p id="air-extend-preview" class="field-help"></p><button type="button" class="button secondary small" id="air-extend-confirm" ${d.state!=='ACTIVE'||!d.sleep_at||d.can_control===false?'disabled':''}>${t('确认延长')}</button></details><div class="table-scroll"><table><thead><tr><th>${t('设备名称')}</th><th>${t('角色')}</th><th>${t('状态')}</th><th>${t('管理 IP')}</th><th>${t('登录类型')}</th><th>Shell</th></tr></thead><tbody>${d.nodes.map((n,i)=>`<tr><td>${esc(n.name)}</td><td>${esc(n.role)}</td><td>${esc(n.state)}</td><td>${esc(n.management_interfaces?.eth0?.ip||'—')}</td><td><select data-login-role="${i}">${['switch','host','oob'].filter(r=>r!=='oob'||n.role==='oob').map(r=>`<option value="${r}" ${r===(n.role==='host'?'host':n.role==='oob'?'oob':'switch')?'selected':''}>${r==='switch'?'Switch':r==='host'?'Host':'OOB'}</option>`).join('')}</select></td><td><button class="button secondary small" data-node-shell="${i}" ${d.state==='ACTIVE'&&n.state==='ACTIVE'?'':'disabled'}>${t('打开 Shell')}</button></td></tr>`).join('')}</tbody></table></div>
      <details class="air-delete-section"><summary>${t('删除 AIR 实例')}</summary><p>${t('删除将永久移除此 AIR 实例及其中的配置。')}</p><p class="field-help">${esc(d.name)}</p><p class="field-help" id="air-delete-help">${t('按住按钮 1.5 秒确认删除，提前松开即可取消。也可按住空格或 Enter 键。')}</p><button type="button" class="button danger air-hold-delete" id="air-delete-instance" aria-describedby="air-delete-help" ${d.can_delete?'':'disabled'}>${t('长按删除（1.5 秒）')}</button>${!d.can_delete?`<p>${t('此实例有任务正在执行，请等待结束后删除。')}</p>`:''}</details>`;
    $('air-instance-delete').onclick=showInstanceDeletion;
    function extendPreview(){const old=Date.parse(d.sleep_at),hours=Number($('air-extend-hours').value);$('air-extend-preview').textContent=d.sleep_at?t('预计自动停止：{time}',{time:UI.date(new Date(Math.max(old,Date.now())+hours*3600000).toISOString())}):t('当前未设置自动停止时间，无需延长。')}
    $('air-extend-hours').onchange=extendPreview;extendPreview();
    $('air-extend-confirm').onclick=()=>controlInstance(d,'extend',Number($('air-extend-hours').value));
    $('air-instance-detail').querySelectorAll('[data-air-control]').forEach(b=>b.onclick=()=>b.dataset.airControl==='extend'?($('air-extend-section').open=true):controlInstance(d,b.dataset.airControl));
    disposeInstanceHold=bindHoldDeletion($('air-delete-instance'),async()=>{const b=$('air-delete-instance');b.disabled=true;$('air-instance-message').textContent=t('正在删除 AIR 实例…');try{await api('/api/air/simulations/'+d.id+'/delete',{profile_id:d.profile_id,profile_revision:d.profile_revision,confirmation_name:d.name});$('air-instance-dialog').close();say('AIR 实例已删除。');await refresh();await loadRemote(true)}catch(error){$('air-instance-message').textContent=error.message;b.disabled=false}});
    $('air-instance-detail').querySelectorAll('[data-node-shell]').forEach(b=>b.onclick=()=>{
      const i=Number(b.dataset.nodeShell),n=d.nodes[i],query=new URLSearchParams({profile_id:d.profile_id,simulation_id:d.id,node_id:n.id,
        login_role:$('air-instance-detail').querySelector(`[data-login-role="${i}"]`).value});
      window.open('/air/shell?'+query.toString(),'_blank','noopener');
    });
  }
  async function controlInstance(d,action,hours){
    if(action==='stop'&&!window.confirm(t('停止仿真“{name}”？所有节点将关闭，Shell 会话将断开。',{name:d.name})))return;
    const buttons=[...$('air-instance-detail').querySelectorAll('button')];buttons.forEach(b=>b.disabled=true);$('air-instance-message').textContent=t('正在提交 AIR 操作…');
    try{await api('/api/air/simulations/'+encodeURIComponent(d.id)+'/action',{profile_id:d.profile_id,profile_revision:d.profile_revision,action,...(action==='extend'?{hours}:{})});
      await openInstance(d.id,d.profile_id);$('air-instance-message').textContent=t('AIR 操作已提交，请刷新查看最新状态。');await refresh();await loadRemote(true);
    }catch(error){if(s.remoteDetail?.id===d.id){renderInstance();$('air-instance-message').textContent=error.message}}
  }
  function editProfile(id){
    s.profileEpoch++;
    s.editing=s.profiles.find(p=>p.id===id)||null;
    const p=s.editing||{name:'',api_url:'https://api.air-inside.nvidia.com/api',organization:'',switch_image:'cumulus-vx-5.18.3',host_image:'generic/ubuntu2204',oob_username:'ubuntu',switch_username:'cumulus',host_username:'ubuntu'};
    $('air-profile-form').reset();for(const k of profileFields)$('air-profile-form').elements[k].value=p[k]||'';
    $('air-profile-form').elements.initialize_access.checked=s.editing?!!p.initialize_access:true;
    $('air-profile-credential-note').textContent=p.has_api_key?t('API Key 已保存；留空保留。'):'';
    profileMessage('', '');
    if(p.connection_test)profileMessage(p.connection_test.status,p.connection_test.status==='passed'?'AIR API 连接成功':'AIR API 连接失败',{},'最近测试：{time}',{time:UI.date(p.connection_test.tested_at)});
    $('air-profile-test').disabled=false;$('air-profile-test').textContent=t('保存并测试连接');$('air-profile-save').disabled=false;
    $('air-org-options').innerHTML='';$('air-image-options').innerHTML='';$('air-profile-dialog').showModal();
  }
  async function saveProfile(){
    if(!$('air-profile-form').reportValidity())throw new Error(t('请检查 Profile 参数。'));
    const epoch=s.profileEpoch;
    const payload=profilePayload();if(s.editing)payload.revision=s.editing.revision;
    const saved=await api('/api/air/profiles'+(s.editing?'/'+s.editing.id:''),payload);
    if(epoch===s.profileEpoch){
      s.editing=saved;
      for(const key of ['api_key','ssh_private_key','ssh_passphrase','oob_password','switch_password','host_password'])$('air-profile-form').elements[key].value='';
    }
    s.preview=null;$('air-preview').hidden=true;await refresh();return saved;
  }
  function sourceLabel(job){
    const name=job.site||job.cluster_name||job.id.slice(0,8);
    return (job.kind==='site-network'||job.site_id?'Control · ':'')+name+' · v'+(job.site_revision??job.cluster_revision??'?');
  }
  function deviceSummary(report){
    const c=report.counts,tests=c.terminals??report.terminals?.length;
    if(tests)return t('{switches} 台交换机 · {hosts} 台外部终端 · {tests} 台测试终端',
      {switches:c.switches,hosts:c.hosts-tests,tests});
    return c.switches!==undefined?t('{switches} 台交换机 · {hosts} 台外部终端',c):
      `${c.spines} Spine · ${c.leaves} Leaf · ${c.hosts} GPU Nodes`;
  }
  function controlMode(){return s.catalog?.network_mode==='control'}
  function roleLabel(role){
    if(role==='host')return controlMode()?t('外部终端'):'GPU Nodes';
    return role==='switch'?t('交换机'):role==='leaf'?'Leaf':'Spine';
  }
  function displayMode(reset=false){
    const control=controlMode();
    const form=$('air-create-form');
    form.classList.toggle('air-control-mode',control);
    $('air-fabric-scope').hidden=control;
    $('air-control-scope').hidden=!control;
    for(const field of $('air-fabric-scope').querySelectorAll('input'))field.disabled=control;
    const roles=$('air-role'),role=roles.value;
    roles.innerHTML=opt('',t('全部'))+(control?['switch','host']:['leaf','spine','host']).map(r=>opt(r,roleLabel(r))).join('');
    if(!reset)roles.value=role;
    $('air-filter-title').textContent=control?t('设备组'):'SU';
    const group=$('air-su');
    if(control){
      const old=group.value;
      const groups=[...new Set(s.catalog.switches.map(n=>n.group).filter(Boolean))].sort();
      group.innerHTML=opt('',t('所有设备组'))+groups.map(g=>opt(g,g)).join('');
      if(!reset)group.value=old;
      $('air-control-info').textContent=t('{switches} 台交换机 · {hosts} 台外部终端',{switches:s.catalog.switches.length,hosts:s.catalog.hosts.length});
    }else if(group.options.length)group.options[0].textContent=t('全部 SU');
    if(reset){
      $('air-search').value='';
      $('air-terminal-vlan').innerHTML=$('air-terminal-switch').innerHTML=$('air-terminal-port').innerHTML='';
      $('air-device-details').open=control;
    }
    const fields=control?['设备组','Loopback','ASN']:['Plane','SU','Loopback / Host ID'];
    $('air-node-columns').innerHTML=['','设备名称','角色',...fields].map(f=>`<th>${esc(t(f))}</th>`).join('');
  }
  function selectedSwitches(host){
    return controlMode()?host.switch_keys:s.planes.flatMap(plane=>host.leaf_keys?.[plane]||[]);
  }
  const terminalPorts=()=>s.catalog?.terminal_ports||[];
  const selectedTerminals=()=>terminalPorts().filter(n=>s.selected.has(n.key));
  const terminalVlan=n=>n.native_vlan?'Native VLAN '+n.vlan:String(n.vlan);
  const terminalPortsText=n=>n.attachments.map(a=>a.node+' / '+a.port).join(', ');
  function setChoices(id,choices){
    const select=$(id),value=select.value;
    select.innerHTML=choices.map(([k,label])=>opt(k,label)).join('');
    if(choices.some(([k])=>String(k)===value))select.value=value;
    select.disabled=!choices.length;
    return select.value;
  }
  function terminalNote(text,error=false){
    $('air-terminal-note').textContent=t(text);
    $('air-terminal-note').classList.toggle('air-error',error);
  }
  function availableTerminals(){
    const vlan=$('air-terminal-vlan').value,sw=$('air-terminal-switch').value;
    const switches=new Set(selectedNodes().filter(n=>n.role==='switch').map(n=>n.hostname));
    const selected=n=>n.attachments.every(a=>switches.has(a.node));
    return terminalPorts().filter(n=>!s.selected.has(n.key)&&!s.selected.has('host:'+n.source_host)&&
      String(n.vlan)===vlan&&(!sw||n.attachments.some(a=>a.node===sw)))
      .sort((a,b)=>Number(selected(b))-Number(selected(a)));
  }
  function renderTerminalChoices(){
    const ports=terminalPorts();
    const vlans=[...new Set(ports.map(n=>n.vlan))].sort((a,b)=>a-b);
    const vlan=setChoices('air-terminal-vlan',vlans.map(v=>[v,v]));
    const names=new Set(ports.filter(n=>String(n.vlan)===vlan).flatMap(n=>n.attachments.map(a=>a.node)));
    setChoices('air-terminal-switch',[['',t('全部交换机')],...[...names].sort().map(n=>[n,n])]);
    const available=availableTerminals();
    setChoices('air-terminal-port',available.map(n=>[n.key,
      (n.native_vlan?terminalVlan(n)+' · ':'')+terminalPortsText(n)+' · '+n.source_host]));
    $('air-terminal-add').disabled=!available.length;
    $('air-terminal-pair').disabled=available.length<2;
    terminalNote(!ports.length?'此版本没有可用于测试的接入端口。':!available.length?
      '当前筛选下没有空闲端口。请选择其他 VLAN、交换机，或移除占用端口的终端。':
      'Ubuntu 测试终端仅在 AIR 中使用所选接线。系统会补齐关联交换机，请确认路径上的其他设备也已选中。');
  }
  function addTerminals(pair){
    const choices=availableTerminals(),first=choices.find(n=>n.key===$('air-terminal-port').value);
    if(!first)return;
    const add=[first];
    if(pair){
      // Ports can share a VLAN number but belong to separate IP domains.
      const subnet=terminal=>{
        const [ip,prefix]=terminal.address.split('/');
        const value=ip.split('.').reduce((sum,byte)=>sum*256+Number(byte),0);
        return Math.floor(value/2**(32-Number(prefix)))+'/'+prefix;
      };
      const network=subnet(first);
      const others=choices.filter(n=>n.key!==first.key&&n.vrf===first.vrf&&subnet(n)===network);
      const separate=n=>n.attachments.every(a=>first.attachments.every(b=>b.node!==a.node));
      const chosen=new Set(selectedNodes().map(n=>n.hostname));
      const selected=others.filter(n=>n.attachments.every(a=>chosen.has(a.node)));
      const second=selected.find(separate)||selected[0]||others.find(separate)||others[0];
      if(!second)return terminalNote('请在同一 VLAN、VRF 和子网中选择两个可用接入端口。',true);
      add.push(second);
    }
    const next=new Set([...s.selected,...add.map(n=>n.key)]);
    if(selectedNodes(next).length+2>(s.catalog.max_nodes||64)){
      terminalNote('所选节点超出上限，请减少交换机或外部终端。',true);return;
    }
    s.selected=next;
    for(const n of add)s.terminalAddresses.set(n.key,n.address);
    s.preview=null;$('air-preview').hidden=true;renderNodes();
  }
  function routeFields(id,policy){
    const enabled=policy?.enabled!==false;
    const prefixes=policy?.prefixes?.length?policy.prefixes:['10.0.0.0/8'];
    return `<div class="air-route-fields">
      <label class="checkbox-label"><input id="${id}-enabled" type="checkbox" ${enabled?'checked':''}><span data-i18n="启用终端静态路由">${t('启用终端静态路由')}</span></label>
      <label><span data-i18n="IPv4 目标网段">${t('IPv4 目标网段')}</span>
        <textarea id="${id}-prefixes" rows="2" spellcheck="false" autocomplete="off" aria-describedby="${id}-hint" ${enabled?'':'disabled'}>${esc(prefixes.join(', '))}</textarea>
      </label>
      <p id="${id}-hint" class="field-help">
        <span data-i18n="最多 64 个 CIDR，可用逗号、空格或换行分隔。">${t('最多 64 个 CIDR，可用逗号、空格或换行分隔。')}</span>
        <span data-i18n="每台终端使用所在 VLAN 的网关，管理默认路由保留在 eth0。">${t('每台终端使用所在 VLAN 的网关，管理默认路由保留在 eth0。')}</span>
      </p>
    </div>`;
  }
  function readRoutes(id){
    const enabled=$(id+'-enabled').checked;
    return {enabled,prefixes:enabled?$(id+'-prefixes').value.split(/[\s,，]+/).filter(Boolean):[]};
  }
  function routeList(routes){
    return routes?.map(r=>`<code>${esc(r.to)} → ${esc(r.via)}</code>`).join('<br>')||'—';
  }
  function terminalTable(ports,editing=false){
    if(!ports.length)return '';
    const showRoutes=!editing&&ports.some(n=>Array.isArray(n.routes));
    return `<div class="table-scroll air-node-table air-terminal-table"><table><thead><tr>
      <th>${t('测试终端')}</th><th>VLAN / VRF</th><th>${t('接入端口')}</th><th>IPv4 / CIDR</th><th>${t('网关')}</th>
      ${showRoutes?`<th>${t('终端静态路由')}</th>`:''}
      <th>${t(editing?'操作':'Ping 目标')}</th></tr></thead><tbody>
      ${ports.map(n=>`<tr><td><strong>${esc(n.hostname)}</strong><small>${esc(n.interface)}${n.nic_model?' · LACP · '+esc(n.nic_model):''}</small></td>
        <td>${esc(terminalVlan(n))}<small>${esc(n.vrf||'—')}</small></td>
        <td>${n.attachments.map(a=>esc(a.node)+' / '+esc(a.port)).join('<br>')}<small>${esc(n.source_host)}</small></td>
        <td>${editing?`<input aria-label="${esc(n.hostname)} IPv4 / CIDR" data-terminal-address="${esc(n.key)}" value="${esc(s.terminalAddresses.get(n.key)??n.address)}" type="text" autocomplete="off" spellcheck="false" maxlength="18" required>`:esc(n.address)}</td>
        <td>${esc(n.gateway||'—')}</td>
        ${showRoutes?`<td>${routeList(n.routes)}</td>`:''}
        <td>${editing?`<button type="button" class="text-button danger-text" data-remove-node="${esc(n.key)}" aria-label="${esc(t('移除 {name}',{name:n.hostname}))}">${t('移除终端')}</button>`:
          (n.targets||[]).map(p=>esc(p.kind==='gateway'?t('网关'):p.name)+' · '+esc(p.address)+
            (p.kind==='gateway'?'':' · '+t(p.kind==='routed'?'跨 VLAN':'同 VLAN'))).join('<br>')||'—'}</td>
        </tr>`).join('')}</tbody></table></div>`;
  }
  function controlSelection(){
    const selected=selectedNodes(),max=s.catalog.max_nodes||64,count=selected.length+2;
    const valid=selected.some(n=>n.role==='switch')&&count<=max;
    const meter=$('air-control-total');
    meter.textContent=t('节点 {count} / {max}（含 2 个管理节点）',{count,max});
    meter.classList.toggle('air-error',count>max);
    const portNote=$('air-port-mode').value==='breakout'?
      '保留交换机端口号，仅拆分所选链路涉及的父端口。AIR 不模拟物理速率。':
      '使用 Cumulus VX 普通端口，预览时可查看端口映射。';
    $('air-network-mode-note').textContent=t(count>max?'所选节点超出上限，请减少交换机或外部终端。':
      !valid?'请至少选择一台交换机。':portNote);
    $('air-network-mode-note').classList.toggle('air-error',!valid);
    $('air-preview-button').disabled=!valid||s.busy;
  }

  function renderPlanes(){
    $('air-planes').innerHTML=(s.catalog?.planes||[]).map(p=>`<label><input type="checkbox" data-air-plane="${p}" value="${p}" ${s.planes.includes(p)?'checked':''}><span>Plane ${p}</span></label>`).join('');
  }
  function commonHosts(){return s.planes.length?(s.catalog?.hosts||[]).filter(h=>s.planes.every(p=>h.planes.includes(p))):[]}
  function filteredNodes(){
    if(!s.catalog)return[];
    const group=$('air-su').value,role=$('air-role').value,search=$('air-search').value.trim().toLowerCase();
    const available=controlMode()?[...s.catalog.switches,...s.catalog.hosts]:
      [...s.catalog.switches.filter(n=>s.planes.includes(n.plane)),...commonHosts()];
    return available.filter(n=>(!group||(controlMode()?n.group===group:n.su_id===Number(group)))&&(!role||n.role===role)&&
      (!search||[n.hostname,n.key,n.group,n.loopback,n.asn].join(' ').toLowerCase().includes(search)));
  }
  function renderNodes(){
    const nodes=filteredNodes(),pages=Math.max(1,Math.ceil(nodes.length/s.nodePageSize));
    s.nodePage=Math.max(0,Math.min(s.nodePage,pages-1));const start=s.nodePage*s.nodePageSize;
    const selected=selectedNodes(),required=new Set(selected.map(n=>n.key));
    const terminals=selectedTerminals();
    const occupied=new Set(terminals.map(n=>'host:'+n.source_host));
    $('air-terminal-count').textContent=terminals.length;
    $('air-terminal-list').innerHTML=terminalTable(terminals,true);
    $('air-terminal-routes').hidden=!terminals.length;
    if(controlMode())renderTerminalChoices();
    $('air-node-rows').innerHTML=nodes.slice(start,start+s.nodePageSize).map(n=>{
      const auto=required.has(n.key)&&!s.selected.has(n.key);
      const blocked=occupied.has(n.key);
      const fields=controlMode()?[n.group,n.loopback,n.asn]:[n.role==='host'?s.planes.join(', '):n.plane,n.su_id,n.loopback??n.host_id];
      return `<tr><td><input type="checkbox" data-air-node="${esc(n.key)}" aria-label="${esc(n.hostname)}" ${required.has(n.key)?'checked':''} ${auto||blocked?'disabled':''}></td>
        <td>${esc(n.hostname)}${auto||blocked?` <small class="field-help">${t(blocked?'测试终端占用':'自动补齐')}</small>`:''}</td>
        <td>${esc(n.role==='switch'&&UI.language==='en'?'Switch':roleLabel(n.role))}</td>${fields.map(value=>`<td>${esc(value??'—')}</td>`).join('')}</tr>`;
    }).join('')||`<tr><td colspan="6" class="air-empty">${t('没有匹配的设备。')}</td></tr>`;
    $('air-node-limit').textContent=t('显示 {start}–{end} / {total} · 第 {page} / {pages} 页',{start:nodes.length?start+1:0,end:Math.min(start+s.nodePageSize,nodes.length),total:nodes.length,page:s.nodePage+1,pages});
    $('air-node-prev').disabled=s.nodePage===0;$('air-node-next').disabled=s.nodePage>=pages-1;
    $('air-selection-count').textContent=t(selected.length>s.selected.size?'已选择 {count} 个节点（含自动补齐）':'已选择 {count} 个节点',{count:selected.length});
    const hosts=commonHosts();
    $('air-catalog-summary').textContent=s.catalog&&!controlMode()?t('来源版本包含 {sus} 个 SU、{hosts} 台 Host；可按 SU 筛选或翻页选择。',{sus:new Set(hosts.map(h=>h.su_id)).size,hosts:hosts.length}):'';
    renderSelected(selected.filter(n=>!s.terminalAddresses.has(n.key)));renderCatalogState();
  }
  function selectedNodes(keys=s.selected){
    if(!s.catalog)return[];
    const wanted=new Set(keys);
    const hosts=[...s.catalog.hosts,...terminalPorts()];
    for(const n of hosts)if(wanted.has(n.key))for(const key of selectedSwitches(n))wanted.add(key);
    return [...s.catalog.switches,...hosts].filter(n=>wanted.has(n.key));
  }
  function renderSelected(nodes){
    const groups=controlMode()?['switch','host']:['spine','leaf','host'];
    $('air-selected-devices').innerHTML=groups.map(role=>{const items=nodes.filter(n=>n.role===role);
      return `<section><strong>${esc(roleLabel(role))} <span class="tag">${items.length}</span></strong><div>${items.map(n=>`<span class="air-device-chip ${role}" title="${esc(n.hostname)}" data-selected-node="${esc(n.key)}"><span>${esc(n.hostname)}</span>${!s.selected.has(n.key)?` <small>${t('自动补齐')}</small>`:''}<button type="button" class="air-remove-node" data-remove-node="${esc(n.key)}" aria-label="${esc(t('移除 {name}',{name:n.hostname}))}" title="${esc(t('移出选择'))}">×</button></span>`).join('')||'—'}</div></section>`}).join('');
  }
  function removeSelected(key){
    const node=selectedNodes().find(n=>n.key===key);if(!node)return;
    const hosts=node.role==='host'?[]:[...s.catalog.hosts,...terminalPorts()].filter(h=>s.selected.has(h.key)&&selectedSwitches(h).includes(key));
    const prompt=controlMode()?'移除交换机 {name} 会同时移除依赖它的 {count} 台终端，是否继续？':'移除 Leaf {name} 会同时取消选择依赖它的 {count} 台 GPU Node，是否继续？';
    if(hosts.length&&!confirm(t(prompt,{name:node.hostname,count:hosts.length})))return;
    for(const host of hosts){s.selected.delete(host.key);s.terminalAddresses.delete(host.key)}
    s.terminalAddresses.delete(key);
    s.selected.delete(key);s.preview=null;$('air-preview').hidden=true;markManualSelection();renderNodes();
  }

  function renderCatalogState(){
    const note=$('air-catalog-message'),waiting=s.catalogStatus==='loading',failed=s.catalogStatus==='error';
    const image=s.catalog?.switch_image;
    note.hidden=!waiting&&!failed&&!image;
    note.classList.toggle('job-error',failed);
    note.textContent=waiting?t('正在载入节点…'):failed?t('设备列表载入失败：{error}',{error:s.catalogError}):
      image?'RA '+s.catalog.ra_version+' · '+t('交换机镜像')+' · '+image:'';
    if(controlMode()){controlSelection();return}
    $('air-network-mode-note').classList.remove('air-error');
    $('air-network-mode-note').textContent=s.catalog?
      t('Two-tier IPv4 {mode}；多选 Plane 自动启用逐包 Bond，选择 Host 会补齐各 Plane 的 Leaf。',
        {mode:s.catalog.network_mode==='pure_l3'?'Pure L3':'L3EVPN'}):t('请选择来源版本以载入设备。');
    $('air-quick-select').disabled=!s.catalog||s.busy;
    $('air-preview-button').disabled=!s.catalog||!s.planes.length||s.busy||!!s.quickFeedback?.error;
  }
  async function loadCatalog(portMode='breakout'){
    const epoch=++s.catalogEpoch,source=$('air-source').value;
    $('air-port-mode').value=portMode;
    s.source=null;s.catalog=null;s.planes=[];s.selected.clear();s.terminalAddresses.clear();s.quickFeedback=null;
    displayMode(true);
    s.catalogStatus=source?'loading':'idle';s.catalogError=null;renderPlanes();renderNodes();
    s.preview=null;$('air-preview').hidden=true;if(!source)return;
    try{
      say('正在载入节点…');const nodes=await api('/api/air/catalog?job_id='+encodeURIComponent(source));
      if(epoch!==s.catalogEpoch||source!==$('air-source').value)return;
      s.source=source;s.catalog=nodes;s.catalogStatus='ready';
      s.planes=(s.catalog.planes||[]).slice(0,1);displayMode(true);renderPlanes();resetSelection();say('');setDefaultName();
    }catch(error){
      if(epoch!==s.catalogEpoch||source!==$('air-source').value)return;
      s.catalogStatus='error';s.catalogError=error.message;renderCatalogState();throw error;
    }
  }
  function setDefaultName(){
    const job=s.jobs.find(j=>j.id===$('air-source').value),profile=s.profiles.find(p=>p.id===$('air-profile').value),
      suffix='_v'+(job?.cluster_revision||1)+'_'+new Date().toISOString().replace(/[-:]/g,'').slice(0,15),
      stem=(profile?.name.trim()?profile.name.trim()+'-':'')+(job?.cluster_name||'SPX');
    s.autoSimulationName=Array.from(stem).slice(0,100-suffix.length).join('')+suffix;$('air-name').value=s.autoSimulationName;
  }
  function resetSelection(){
    s.selected.clear();s.terminalAddresses.clear();s.nodePage=0;s.preview=null;$('air-preview').hidden=true;
    if(controlMode()){
      displayMode(true);
      $('air-terminal-routes').innerHTML=routeFields('air-route');
      if(s.catalog.switches.length+2<=(s.catalog.max_nodes||64))s.selected=new Set(s.catalog.switches.map(n=>n.key));
      renderNodes();return;
    }
    if(!s.planes.length){quickMessage('请至少选择一个 Plane。',{},true);renderNodes();return}
    const susAvailable=[...new Set([...s.catalog.switches.filter(n=>s.planes.includes(n.plane)),...commonHosts()].map(n=>n.su_id).filter(v=>v!==null&&v!==undefined))].sort((a,b)=>a-b);
    $('air-su').innerHTML=opt('',t('全部 SU'))+susAvailable.map(su=>opt(su,'SU '+String(su).padStart(2,'0'))).join('');
    const spineCount=Math.min(...s.planes.map(p=>s.catalog.switches.filter(n=>n.plane===p&&n.role==='spine').length));
    $('air-spine-count').max=spineCount;$('air-spine-count').value=Math.min(2,spineCount);
    const groups=hostGroups();
    $('air-su-count').max=groups.length||1;$('air-su-count').value=Math.min(2,groups.length)||1;
    $('air-host-count').max=Math.max(1,...groups.map(g=>g.hosts.length));$('air-host-count').value=Math.min(2,...groups.slice(0,2).map(g=>g.hosts.length))||1;
    applyQuickSelection();
  }
  function hostGroups(){
    const hosts=commonHosts();
    return [...new Set(hosts.map(h=>h.su_id))].sort((a,b)=>a-b).map(su=>({su,hosts:hosts.filter(h=>h.su_id===su).sort((a,b)=>a.host_id-b.host_id)}));
  }
  function quickMessage(key,values={},error=false){
    s.quickFeedback={key,values,error};$('air-quick-message').textContent=t(key,values);$('air-quick-message').classList.toggle('air-error',error);$('air-preview-button').disabled=!s.catalog||error||s.busy;
  }
  function applyQuickSelection(){
    if(!s.catalog)return;
    if(!s.planes.length){quickMessage('请至少选择一个 Plane。',{},true);return}
    const count=Number($('air-su-count').value),perSu=Number($('air-host-count').value),spineCount=Number($('air-spine-count').value),groups=hostGroups();
    if(!Number.isInteger(count)||!Number.isInteger(perSu)||count<1||perSu<1||count>groups.length){quickMessage('请填写有效的 SU 数量和每 SU Host 数量。',{},true);return}
    const chosen=groups.slice(0,count),short=chosen.find(g=>g.hosts.length<perSu);
    if(short){quickMessage('SU {su} 仅有 {available} 台 Host，请减小数量。',{su:short.su,available:short.hosts.length},true);return}
    const available=s.planes.map(p=>s.catalog.switches.filter(n=>n.plane===p&&n.role==='spine').sort((a,b)=>a.switch_id-b.switch_id));
    if(!Number.isInteger(spineCount)||spineCount<1||available.some(nodes=>spineCount>nodes.length)){quickMessage('请填写有效的 Spine 数量。',{},true);return}
    const selected=new Set([...available.flatMap(nodes=>nodes.slice(0,spineCount).map(n=>n.key)),...chosen.flatMap(g=>g.hosts.slice(0,perSu).map(h=>h.key))]);
    if(selectedNodes(selected).length+2>(s.catalog.max_nodes||64)){quickMessage('所选规模超出 {max} 个节点的仿真上限，请减少 SU 或 Host 数量。',{max:s.catalog.max_nodes||64},true);return}
    s.selected=selected;
    s.nodePage=0;s.preview=null;$('air-preview').hidden=true;
    quickMessage(s.planes.length>1?'已选择 {planes} 个 Plane，每 Plane {spines} 台 Spine；{sus} 个 SU、每 SU {hosts} 台 Host。':'已选择 {spines} 台 Spine、{sus} 个 SU、每 SU {hosts} 台 Host。',{planes:s.planes.length,spines:spineCount,sus:count,hosts:perSu});renderNodes();
  }
  function markManualSelection(){
    if(controlMode())return;
    if(selectedNodes().length+2>(s.catalog?.max_nodes||64)){quickMessage('所选规模超出 {max} 个节点的仿真上限，请减少 SU 或 Host 数量。',{max:s.catalog?.max_nodes||64},true);return}
    quickMessage('已手动调整设备；再次更新规模会替换 Spine 和 Host 选择。');
  }
  function createPayload(){
    const selection={switches:[...s.selected].filter(k=>!k.startsWith('host:')&&!s.terminalAddresses.has(k)),hosts:[...s.selected].filter(k=>k.startsWith('host:'))};
    if(controlMode()&&s.terminalAddresses.size){
      selection.terminals=selectedTerminals().map(({key})=>({key,address:s.terminalAddresses.get(key).trim()}));
      selection.route_policy=readRoutes('air-route');
    }
    const payload={source_job:$('air-source').value,profile_id:$('air-profile').value,name:$('air-name').value,
      port_mode:$('air-port-mode').value,selection,...(s.editingPlan?{derived_from:s.editingPlan}:{})};
    if(!controlMode()){
      Object.assign(selection,s.planes.length===1?{plane:s.planes[0]}:{planes:[...s.planes]});
      payload.planning={spine_count:Number($('air-spine-count').value),su_count:Number($('air-su-count').value),hosts_per_su:Number($('air-host-count').value)};
    }
    return payload;
  }
  function adaptationList(report){
    return report.adaptations.map(text=>{
      const label=report.network_mode==='control'?UI.error(text):t(text);
      return `<li>${esc(label)}</li>`;
    }).join('');
  }
  function controlPortPlan(report){
    if(report.port_mode!=='breakout')return `<p>${t('普通端口映射（兼容旧方案）')}</p>`;
    const groups=report.breakout_ports||[],direct=report.direct_ports||[];
    const summary=esc(t('AIR 仿真模板 {template} · 拆分父端口 {split} · 直连端口 {direct}',{
      template:report.port_template||'SN5610',split:groups.length,direct:direct.length
    }));
    if(!groups.length&&!direct.length)return `<p>${summary}</p>`;
    const rows=[...groups,...direct.map(({node,port})=>({node,parent:port,connected:[port],subports:[]}))];
    rows.sort((a,b)=>a.node.localeCompare(b.node)||Number(a.parent.slice(3))-Number(b.parent.slice(3)));
    return `<details class="air-control-port-plan" data-task-section="port-plan"><summary>${summary}</summary>
      <div class="table-scroll air-node-table"><table><thead><tr>${['设备名称','物理端口','模式','接线接口','未接线子端口'].map(key=>`<th>${t(key)}</th>`).join('')}</tr></thead>
      <tbody>${rows.map(p=>{
        const unused=p.subports.filter(port=>!p.connected.includes(port));
        return `<tr><td>${esc(p.node)}</td><td>${esc(p.parent)}</td><td>${p.split?esc(p.split)+'x':t('直连')}</td><td>${p.connected.map(esc).join(', ')}</td><td>${unused.map(esc).join(', ')||'—'}</td></tr>`;
      }).join('')}</tbody></table></div></details>`;
  }
  function portModeInfo(report,overrides={}){
    if(report.network_mode==='control'){
      const ports=report.port_mapping||[];
      const terminals=(report.terminals||[]).map(n=>({...n,routes:overrides[n.hostname]?.routes??n.routes}));
      const extraRoutes=report.route_policy&&!Object.keys(overrides).length&&terminals.some(n=>
        n.routes?.some(r=>r.to.endsWith('/32')&&!report.route_policy.prefixes.includes(r.to)));
      const excluded=report.excluded_rows||0,omitted=report.omitted_links||0;
      return `<p>${esc(t('交换机互联 {fabric} 条 · 终端链路 {host} 条',{fabric:report.counts.fabric_links??0,host:report.counts.host_links??0}))}</p>
        ${excluded||omitted?`<p class="field-help">${esc(t('未选链路 {omitted} 条。另跳过 {excluded} 行管理口、外部设备间或信息不完整的接线。',{omitted,excluded}))}</p>`:''}
        ${report.isolated_switches?.length?`<p class="field-help">${esc(t('仅验证单机配置（无数据链路）'))} · ${esc(report.isolated_switches.join(', '))}</p>`:''}
        ${terminalTable(terminals)}
        ${extraRoutes?`<p class="field-help">${t('已为网段外的跨 VLAN 测试目标补充 /32 路由。')}</p>`:''}
        ${controlPortPlan(report)}
        <details data-task-section="mapping"><summary>${t('Control 端口映射')} · ${ports.length}</summary>
        <div class="table-scroll air-node-table"><table><thead><tr><th>${t('设备名称')}</th><th>${t('接线表端口')}</th><th>${t('源端口')}</th><th>${t('AIR 端口')}</th></tr></thead>
        <tbody>${ports.map(p=>`<tr><td>${esc(p.node)}</td><td>${esc(p.source_label||'—')}</td><td>${esc(p.source_port)}</td><td>${esc(p.air_port)}</td></tr>`).join('')}</tbody></table></div></details>`;
    }
    if(report.port_mode!=='breakout')return '';
    const devices=new Map();for(const p of report.breakout_ports||[]){if(!devices.has(p.node))devices.set(p.node,[]);devices.get(p.node).push(p)}
    return `<p>${t('Breakout（沿用生产端口）')} · SN5610</p><details data-task-section="breakout"><summary>${t('Breakout 端口规划')}</summary><div class="table-scroll"><table><thead><tr><th>${t('设备名称')}</th><th>${t('物理端口 / 拆分 / 子端口')}</th></tr></thead><tbody>${[...devices].map(([name,ports])=>`<tr><td>${esc(name)}</td><td>${ports.map(p=>`${esc(p.parent)} · ${p.split}x → ${p.subports.map(esc).join(', ')}`).join('<br>')}</td></tr>`).join('')}</tbody></table></div></details>`;
  }
  function imageInfo(report){
    return report.switch_image?'<p>'+t('交换机镜像')+' · '+esc(report.switch_image)+'</p>':'';
  }
  function renderPreview(){
    const p=s.preview;if(!p)return;
    const c=p.counts;$('air-preview').hidden=false;
    $('air-preview').innerHTML=`<h3>${t('拓扑预览')}</h3><p>${p.network_mode==='control'?t('Control 网络'):'Two-tier IPv4 '+(p.network_mode==='pure_l3'?'Pure L3':'L3EVPN')}</p><p>${t('仿真名称')}：<strong>${esc(p.name)}</strong></p><p>${esc(deviceSummary(p))} · ${c.nodes} ${t('节点（含管理网络）')}</p><p>${p.resources.cpu} vCPU · ${(p.resources.memory_mib/1024).toFixed(1)} GiB RAM · ${p.resources.storage_gb} GB</p>${p.resources.oob_estimated?`<p class="field-help">${t('资源为估算；OOB 节点沿用 AIR 系统模板资源。')}</p>`:''}
      ${imageInfo(p)}${portModeInfo(p)}${p.planes?.length>1?`<p class="air-bond-summary">Planes ${p.planes.join(', ')} · ${t('每 Rail 一个逐包 Bond，使用源 MAC 规划和双向静态邻居。')}</p><details class="air-bond-plan"><summary>${t('Host Bond 与静态邻居规划')}</summary><div class="table-scroll"><table><thead><tr><th>GPU Node</th><th>Rail</th><th>Bond / MAC</th><th>Host IP / Gateway / MAC</th><th>${t('成员接口')}</th></tr></thead><tbody>${(p.host_bonds||[]).map(b=>`<tr><td>${esc(b.host)}</td><td>${b.rail_id}</td><td>${esc(b.interface)}<br><code>${esc(b.mac)}</code></td><td><code>${esc(b.address)}<br>${esc(b.gateway)}<br>${esc(b.leaf_mac)}</code></td><td>${b.members.map(m=>`P${m.plane} ${esc(m.interface)} → ${esc(m.leaf)} / ${esc(m.leaf_port)}`).join('<br>')}</td></tr>`).join('')}</tbody></table></div></details>`:''}<div id="air-topology-graph"></div><details><summary>${t('仿真适配与验证范围')}</summary><ul>${adaptationList(p)}</ul></details>
      <p class="field-help">${t('保存 AIR 配置只准备文件；在仿真详情点击创建后才会调用 AIR。')}</p><button type="button" class="button primary" id="air-prepare">${t('保存 AIR 配置')}</button>`;
    $('air-prepare').onclick=()=>guard(async()=>{
      const payload=createPayload();if(JSON.stringify(payload)!==s.previewInput)throw new Error(t('参数已变化，请重新预览。'));
      const task=await api('/api/air/labs',{...payload,digest:p.digest,request_id:s.requestId});await refresh();s.editingPlan=null;$('air-plan-editor').open=false;renderPlans();showDetail(task);
    });
    window.SPXAirGraph.render($('air-topology-graph'),p.topology,t);
  }
  async function showDetail(task){
    if(!task)return;
    s.detail=task.id;
    if(task.summary){
      try{task=await api('/api/air/labs/'+task.id)}catch(error){s.detail=null;say(error.message);return}
    }
    if(s.detail!==task.id)return;
    renderDetail(task);if(!$('air-task-dialog').open)$('air-task-dialog').showModal()}
  const checkNames={control_links:'端口链路状态',control_evidence:'Control 运行信息',applied_config:'配置基线比对',evpn_type5:'EVPN Type-5 前缀与 VTEP',evpn_type2:'EVPN Type-2 IP/MAC',tenant_fib:'Tenant 转发表',tenant_bgp:'Tenant BGP 路由',fabric_ecmp:'Fabric ECMP 路径',weighted_ecmp:'W-ECMP 带宽与权重抽查',adaptive_routing:'硬件自适应路由',fabric_host_routes:'Pure L3 Host 路由',host_bond:'Bond 模式、成员与 MAC',static_neighbors:'静态邻居',bond_counters:'Bond 成员计数器',ssh:'SSH 连接',bgp:'BGP 邻居',bfd:'BFD 邻居',evpn_sessions:'EVPN 邻居',evpn_table:'EVPN 路由表',
    control_address:'终端 IPv4 地址',control_ping:'终端 Ping',control_default_route:'管理默认路由',
    control_route:'终端静态路由',control_route_removed:'终端路由已移除',
    host_interfaces:'Host IPv4 地址',host_routes:'Host IPv4 路由',host_address_routes_mtu:'Host 地址、路由与 MTU',jumbo_ping:'Jumbo Ping'};
  function verificationChecks(node){
    const lines=(node.checks||[]).filter(c=>!c.informational).map(c=>{
      const label=esc(t(checkNames[c.check]||c.check));
      if(c.skipped)return label+': '+esc(t(c.reason==='underlay_only'?'未启用 EVPN，跳过检查':'已跳过'));
      const passed=c.passed_ports??c.up;
      const counts=Number.isInteger(passed)&&Number.isInteger(c.expected)?` (${passed}/${c.expected})`:'';
      return label+': '+esc(t(c.passed?'通过':'未通过'))+counts;
    });
    if(node.error)lines.push((node.error_check?esc(t(checkNames[node.error_check]||node.error_check))+': ':'')+esc(node.error));
    if(node.connectivity_skipped)lines.push(esc(t(node.network_mode==='control'?'无可用的 Ping 目标':'无其他 Host，连通性测试已跳过')));
    return lines.join('<br>');
  }
  async function renderVerificationHistory(task,force=false){
    const box=$('air-verification-history');if(!box)return;
    const key=task.id+':'+task.updated_at;let runs=s.verificationCache.get(key);
    if(!runs||force){try{runs=await api('/api/air/labs/'+task.id+'/verifications');s.verificationCache.set(key,runs)}
      catch(error){if(s.detail===task.id&&box.isConnected)box.textContent=error.message;return}}
    if(s.detail!==task.id||!box.isConnected)return;
    box.innerHTML=runs.length?`<div class="table-scroll"><table><thead><tr><th>${t('开始时间')}</th><th>${t('结果')}</th><th>${t('校验轮次')}</th><th>${t('日志')}</th></tr></thead><tbody>${runs.map(r=>{
      const base='/api/air/labs/'+task.id+'/verifications/'+encodeURIComponent(r.id)+'/log';
      const states={passed:'通过',failed:'未通过',running:'正在验证',interrupted:'已中断'};
      return `<tr><td>${esc(UI.date(r.started_at))}${r.legacy?'<br><small>'+t('历史摘要（无原始输出）')+'</small>':''}</td><td>${esc(t(states[r.status]||r.status))}</td><td>${r.attempts.length}</td><td>${onlineReportLink(task.id,r.id,'在线报告')}<a class="text-button" href="${base}" target="_blank" rel="noopener">${t('查看日志')}</a><a class="text-button" href="${base}?download=1" download>${t('下载日志')}</a></td></tr>`;
    }).join('')}</tbody></table></div>`:`<p class="field-help">${t('执行校验后，日志会按次保存在这里。')}</p>`;
    const current=runs.find(r=>r.id===task.verification_result_run_id)||runs.find(r=>r.attempts.length);
    if(current)$('air-task-detail').querySelectorAll('[data-verification-actions]').forEach(cell=>{
      const name=cell.dataset.verificationActions,params=new URLSearchParams({task:task.id,run:current.id,node:name});
      const log='/api/air/labs/'+task.id+'/verifications/'+current.id+'/log?'+new URLSearchParams({node:name});
      cell.innerHTML=`<a class="text-button" href="${esc('/air/report?'+params)}" target="_blank" rel="noopener">${t('设备详情')}</a><a class="text-button" href="${esc(log)}" target="_blank" rel="noopener">${t('节点日志')}</a>`;
    });
  }
  function initializationInfo(progress){
    if(!progress)return '';
    const entries=[...(progress.management||[]),...(progress.nodes||[])];
    return `<section class="air-initialization"><h3>${t('登录初始化进度')} · ${esc(progress.complete)}/${esc(progress.total)} ${t('已完成')}</h3>
      <details data-task-section="initialization"><summary>${t('查看初始化指令')}</summary><div class="table-scroll"><table><thead><tr><th>${t('设备名称')}</th><th>${t('初始化指令')}</th><th>${t('状态')}</th></tr></thead><tbody>${entries.map(i=>`<tr><td>${esc(i.node||i.name.replace(/^SPX access:/,''))}</td><td>${esc(i.name)}</td><td>${esc(i.state)}</td></tr>`).join('')}</tbody></table></div></details></section>`;
  }
  const portSteps={'wait-inactive':'等待实例停止','create-node':'创建设备','create-interface':'创建接口','create-hostname-instruction':'创建主机名初始化指令','enable-oob':'创建管理网络','inspect-instance':'检查实例','read-interfaces':'读取接口','breakout':'拆分端口','restore-parent':'恢复直连端口','read-back-breakout':'回读端口状态','verify-interfaces':'核对接口','create-link':'创建链路','create-service':'创建管理入口','create-access-instruction':'创建登录初始化指令','complete':'端口配置完成'};
  function portStep(step={}){return [t(portSteps[step.operation]||step.operation||'—'),step.node,step.port,step.endpoints?.map(e=>e.node+'/'+e.interface).join(' ↔ ')].filter(Boolean).join(' · ')}
  function portSetupInfo(task){
    const p=task.port_setup_progress,attempts=task.port_setup_attempts||[];
    return (p?`<p class="field-help" role="status">${t('端口配置步骤')}：${esc(portStep(p))}${p.total?' · '+esc(p.completed)+'/'+esc(p.total):''}</p>`:'')+
      (attempts.length?`<details data-task-section="attempts"><summary>${t('配置尝试记录')} · ${attempts.length}</summary><div class="table-scroll"><table><thead><tr><th>${t('时间')}</th><th>${t('状态')}</th><th>${t('失败步骤')}</th><th>${t('原因')}</th></tr></thead><tbody>${attempts.map(a=>`<tr><td>${esc(UI.date(a.started_at))}</td><td>${esc(t(a.status==='complete'?'已完成':a.status==='failed'?'未通过':'执行中'))}</td><td>${a.failure?esc(portStep(a.failure.step)):'—'}</td><td>${esc(a.failure?.message||'—')}</td></tr>`).join('')}</tbody></table></div></details>`:'');
  }
  // Capture only the current dialog. A node can move when another result arrives.
  function terminalUpdateInfo(task){
    const update=task.terminal_update;
    if(!update)return '';
    const results=update.nodes||[],pending=Object.keys(update.pending||{});
    const status=!update.complete?t('测试终端更新进度')+' · '+results.length+'/'+(update.total??update.changed):
      !update.all_passed?t('部分终端未能更新，请查看记录后重新预览。'):
      update.changed?t('已更新 {count} 台测试终端。',{count:update.changed}):t('配置无变更，已同步验证计划。');
    return `<section class="air-application-errors" id="air-terminal-update-status">
      <p role="status">${esc(status)}</p>
      ${pending.length?`<details data-task-section="terminal-pending">
        <summary>${t('待更新')} · ${pending.length}</summary><pre>${esc(pending.join('\n'))}</pre></details>`:''}
      ${update.error_detail?`<pre data-task-section="terminal-error">${esc(update.error_detail)}</pre>`:''}
      ${results.filter(n=>!n.passed).map(n=>`<details data-task-section="terminal-result:${esc(n.node)}">
        <summary>${esc(n.node)} · ${t('未通过')}</summary>
        <pre>${esc(n.error_detail||n.error||t('旧记录未保存下发错误输出。'))}</pre></details>`).join('')}
    </section>`;
  }
  function terminalEditor(task){
    if(task.report.network_mode!=='control'||!task.report.terminals?.length||!task.simulation_id||task.status==='deleted')return '';
    if(active.has(task.status)||task.remote_state!=='ACTIVE')return terminalUpdateInfo(task);
    return `<details class="air-terminal-update" id="air-terminal-update" data-task-section="terminal-update">
      <summary>${t('更新测试终端配置')}</summary>
      <p class="field-help">${t('仅下发有变更的测试终端，成功后验证全网。现有仿真和交换机配置保持不变。')}</p>
      ${routeFields('air-update-route',task.terminal_update?.route_policy??task.report.route_policy)}
      <div class="job-actions">${button('预览变更','air-terminal-preview')}
        <span class="field-help">${t('按最近下发记录比较，缺少记录时使用原计划。下发失败或静态路由验证未通过的终端也会列入重试。')}</span>
      </div>
      <div id="air-terminal-diff" role="status"></div>
    </details>${terminalUpdateInfo(task)}`;
  }
  function terminalDiff(preview){
    const rows=preview.nodes.slice().sort((a,b)=>Number(b.changed)-Number(a.changed));
    return `<div class="table-scroll air-node-table air-terminal-table"><table><thead><tr>
      ${['测试终端','网关','原计划路由','更新后路由','状态'].map(key=>`<th>${t(key)}</th>`).join('')}
      </tr></thead><tbody>${rows.map(n=>`<tr><td>${esc(n.node)}<small>${esc(n.interface)}</small></td>
        <td data-label="${esc(t('网关'))}">${esc(n.gateway||'—')}</td>
        <td data-label="${esc(t('原计划路由'))}">${routeList(n.previous_routes)}</td>
        <td data-label="${esc(t('更新后路由'))}">${routeList(n.routes)}</td>
        <td>${n.changed?`<span class="tag">${t('待更新')}</span>`:t('未变更')}</td></tr>`).join('')}
      </tbody></table></div>
      <div class="job-actions"><strong>${esc(t('共 {total} 台测试终端，{changed} 台需要更新。',{total:rows.length,changed:preview.changed}))}</strong>
      ${button(preview.changed?'确认更新并验证':'仅同步验证计划并验证','air-terminal-apply','primary')}</div>`;
  }
  function bindTerminalEditor(task){
    const editor=$('air-terminal-update');
    if(!editor)return;
    const preview=$('air-terminal-preview'),diff=$('air-terminal-diff');
    const enabled=$('air-update-route-enabled'),prefixes=$('air-update-route-prefixes');
    editor.oninput=()=>{prefixes.disabled=!enabled.checked;diff.replaceChildren()};
    const request=previewDigest=>guard(async()=>{
      const apply=!!previewDigest;
      const payload={action:apply?'update_terminals':'preview_terminals',digest:task.report.digest,
        route_policy:readRoutes('air-update-route'),preview_digest:previewDigest};
      preview.disabled=enabled.disabled=prefixes.disabled=true;
      diff.textContent=t(apply?'正在提交更新…':'正在比较路由…');
      try{
        const result=await api('/api/air/labs/'+task.id+'/action',payload);
        if(apply){renderDetail(result);await refresh();return}
        if(!editor.isConnected)return;
        diff.innerHTML=terminalDiff(result);
        $('air-terminal-apply').onclick=()=>request(result.digest);
      }catch(error){
        const note=document.createElement('p');note.className='job-error';note.textContent=error.message;
        diff.replaceChildren(note);
      }finally{
        preview.disabled=enabled.disabled=false;
        prefixes.disabled=!enabled.checked;
      }
    });
    preview.onclick=()=>request();
  }
  function rememberTaskView(dialog){
    const top=dialog.scrollTop, sections=new Map();
    const selector='[data-task-section]';
    const pane=el=>el.querySelector('pre,.table-scroll')||el;
    const bounds=dialog.getBoundingClientRect();
    let anchor;
    for(const el of dialog.querySelectorAll(selector)){
      const focus=el.contains(document.activeElement);
      if(el.tagName==='DETAILS'&&!el.open&&!focus)continue;
      const key=el.dataset.taskSection, box=pane(el);
      sections.set(key,{open:el.open,top:box.scrollTop,left:box.scrollLeft,focus});
      const rect=el.getBoundingClientRect();
      if((!anchor||focus)&&rect.top<bounds.bottom&&rect.bottom>bounds.top)anchor={key,top:rect.top};
    }
    return ()=>{
      let target;
      for(const el of dialog.querySelectorAll(selector)){
        const saved=sections.get(el.dataset.taskSection);
        if(!saved)continue;
        if(el.tagName==='DETAILS')el.open=saved.open;
        const box=pane(el);
        box.scrollTop=saved.top;box.scrollLeft=saved.left;
        if(saved.focus)el.querySelector('summary')?.focus({preventScroll:true});
        if(el.dataset.taskSection===anchor?.key)target=el;
      }
      dialog.scrollTop=target?dialog.scrollTop+target.getBoundingClientRect().top-anchor.top:top;
    };
  }
  function renderDetail(task){
    if(!task||s.detail!==task.id)return;
    const dialog=$('air-task-dialog'), same=dialog.open&&s.currentTask?.id===task.id;
    const running=active.has(task.status),c=task.report.counts;
    const continuing=!!(task.simulation_id&&!running&&task.status!=='deleted'&&task.report.port_mode==='breakout'&&['nodes','ports'].includes(task.port_setup_stage)&&!task.port_setup?.complete&&task.remote_state==='INACTIVE');
    const profile=s.profiles.find(p=>p.id===task.profile_id),sshReady=!!(profile?.has_ssh_key||profile?.has_ssh_passwords);
    const app=task.application, resume=app&&!app.complete;
    const applyButton=(mode,label)=>`<button class="button secondary" data-air-action="apply" data-apply-mode="${mode}">${t(label)}</button>`;
    const applyButtons=app?[
      resume?applyButton('resume','继续上次下发'):'',
      !resume&&app.nodes.some(n=>!n.passed)?applyButton('failed','仅重试失败节点'):'',
      !resume?applyButton('changed','仅下发变更'):'',
      applyButton('all','全部重新下发')
    ].join(''):applyButton('all','下发配置');
    const options=s.taskOptions[task.id]??={start:true,apply:sshReady,verify:sshReady};
    const markup=`<p><span class="tag">${esc(t(statuses[task.status]||task.status))}</span> ${task.remote_state?'AIR '+esc(task.remote_state):''}</p><p>${esc(deviceSummary(task.report))}</p>${imageInfo(task.report)}${portModeInfo(task.report,task.terminal_overrides)}${task.report.planes?.length>1?`<p>Planes ${task.report.planes.join(', ')} · balance-rr · ${t('逐包分担')}</p>`:''}<p>${t('来源配置版本')}：${esc(sourceLabel(task.source))}</p><p>Profile：${esc(task.profile_name)} · ${esc(task.organization||'—')}</p><p class="field-help">Simulation ID：${esc(task.simulation_id||'—')}</p>${task.error?`<p class="job-error">${esc(taskError(task.error))}</p>`:''}
      <div class="job-actions">${task.status==='prepared'||continuing?`<label class="checkbox-label"><input type="checkbox" id="air-run-start" ${options.start?'checked':''}>${t(continuing?'配置后启动':'创建后启动')}</label><label class="checkbox-label"><input type="checkbox" id="air-run-apply" ${options.apply?'checked':''} ${options.start?'':'disabled'}>${t('下发配置')}</label><label class="checkbox-label"><input type="checkbox" id="air-run-verify" ${options.verify?'checked':''} ${options.start?'':'disabled'}>${t('执行验证')}</label><button class="button primary" data-air-action="${continuing?'setup':'create'}">${t(continuing?'重试 / 继续配置':'创建独立 AIR 仿真')}</button>`:''}
      ${task.simulation_id&&!running&&task.status!=='deleted'?`<button class="button secondary" data-air-action="refresh">${t('刷新 AIR 状态')}</button>${task.remote_state==='INACTIVE'&&!continuing?`<button class="button secondary" data-air-action="start">${t('启动')}</button>`:''}${task.remote_state==='ACTIVE'?`${applyButtons}<button class="button secondary" data-air-action="verify">${t('执行验证')}</button>`:''}`:''}
      <a class="text-button" href="/api/air/labs/${task.id}/download" download>${t('下载 AIR 配置')}</a></div>
      ${task.simulation_id&&task.status!=='deleted'?`<div class="job-actions"><button type="button" class="button secondary" id="air-task-open-instance">${t('设备与 Shell')}</button><button type="button" class="button secondary danger-text" id="air-task-delete-instance" ${running?'disabled':''}>${t('删除实例')}</button></div>`:''}
      ${terminalEditor(task)}
      ${running?`<p role="status">${t('任务在 WSL 后台执行，关闭页面后继续。')}</p>`:''}${portSetupInfo(task)}${initializationInfo(task.access_initialization)}
      ${task.runtime?.services?.length?`<h3>${t('管理入口')}</h3>${task.runtime.services.filter(v=>v.worker_fqdn&&v.worker_port).map(v=>`<p><code>${esc(v.worker_fqdn)}:${esc(v.worker_port)}</code></p>`).join('')}`:''}
      ${task.application?.total?`<p role="status">${t('配置下发进度')} · ${task.application.nodes.length}/${task.application.total}${app.reused?' · '+t('保留已有结果')+' '+app.reused:''}</p>`:''}
      ${task.application?.error_detail||task.application?.nodes?.some(n=>!n.passed)?`<section class="air-application-errors"><h3>${t('下发失败详情')}</h3>${task.application.error_detail?`<pre data-task-section="application-error">${esc(task.application.error_detail)}</pre>`:''}${task.application.nodes.filter(n=>!n.passed).map(n=>`<details data-task-section="failure:${esc(n.node)}"><summary>${esc(n.node)} · Exit ${esc(n.exit??'—')}</summary><pre>${esc([n.stage,n.unit,n.error_detail||t('旧记录未保存下发错误输出。')].filter(Boolean).join('\n'))}</pre></details>`).join('')}</section>`:''}
      ${task.verification?`<h3>${t('验证结果')}</h3><div class="table-scroll"><table><thead><tr><th>${t('设备名称')}</th><th>${t('结果')}</th><th>${t('检查项')}</th><th>${t('报告与日志')}</th></tr></thead><tbody>${task.verification.nodes.map(n=>`<tr><td>${esc(n.node)}</td><td>${t(n.passed?'通过':'未通过')}</td><td>${verificationChecks(n)}</td><td data-verification-actions="${esc(n.node)}">—</td></tr>`).join('')}</tbody></table></div>`:''}
      <div class="air-heading air-log-heading"><h3>${t('校验日志')}</h3><button type="button" class="text-button" id="air-refresh-logs">${t('刷新日志')}</button></div><div id="air-verification-history"><p class="field-help">${t('正在读取日志…')}</p></div>
      <details data-task-section="adaptation"><summary>${t('仿真适配与验证范围')}</summary><ul>${adaptationList(task.report)}</ul></details>
      <h3>${t('执行记录')}</h3><ol class="air-events" data-task-section="events">${task.events.map(e=>`<li><time>${esc(UI.date(e.at))}</time> ${esc(e.message)}</li>`).join('')}</ol>`;
    const unchanged=same&&s.detailMarkup===markup&&s.currentTask.updated_at===task.updated_at;
    s.currentTask=task;
    if(unchanged)return;
    const restore=same?rememberTaskView(dialog):null;
    s.detailMarkup=markup;
    $('air-task-title').textContent=task.name;
    $('air-task-detail').innerHTML=markup;
    if(!same)dialog.scrollTop=0;
    if(task.status==='prepared'||continuing)for(const key of ['start','apply','verify'])$('air-run-'+key).onchange=()=>{
      options[key]=$('air-run-'+key).checked;if(!options.start){options.apply=false;options.verify=false}renderDetail(task);
    };
    bindTerminalEditor(task);
    if($('air-task-open-instance'))$('air-task-open-instance').onclick=()=>openInstance(task.simulation_id,task.profile_id);
    if($('air-task-delete-instance'))$('air-task-delete-instance').onclick=()=>openInstance(task.simulation_id,task.profile_id,true);
    $('air-refresh-logs').onclick=()=>renderVerificationHistory(task,true);renderVerificationHistory(task);
    restore?.();
    $('air-task-detail').querySelectorAll('[data-air-action]').forEach(button=>button.onclick=()=>guard(async()=>{
      const action=button.dataset.airAction,payload={action,digest:task.report.digest};
      if(action==='create'||action==='setup'){payload.start=$('air-run-start').checked;payload.apply=$('air-run-apply').checked;payload.verify=$('air-run-verify').checked}
      if(action==='apply'){payload.verify=true;payload.apply_mode=button.dataset.applyMode}
      button.disabled=true;try{const updated=await api('/api/air/labs/'+task.id+'/action',payload);renderDetail(updated);await refresh()}finally{button.disabled=false}
    }));
  }
  async function guard(fn){if(s.busy)return;s.busy=true;$('air-workspace').setAttribute('aria-busy','true');$('air-preview-button').disabled=true;try{await fn()}catch(e){say(e.message);if($('air-task-dialog').open){const n=document.createElement('p');n.className='job-error';n.textContent=t(e.message);$('air-task-detail').prepend(n)}}finally{s.busy=false;$('air-workspace').setAttribute('aria-busy','false');renderCatalogState()}}
  function bind(){
    $('air-sign-in').onclick=openAccount;
    $('air-refresh').onclick=async()=>{await refresh();if(s.panel==='remote'&&!s.remoteBusy)loadRemote(true)};$('air-new-profile').onclick=()=>editProfile();
    document.querySelectorAll('[data-air-panel]').forEach(tab=>{
      tab.onclick=()=>selectPanel(tab.dataset.airPanel);
      tab.onkeydown=e=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();const tabs=[...tab.parentElement.children],index=tabs.indexOf(tab),next=e.key==='Home'?0:e.key==='End'?tabs.length-1:(index+(e.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;tabs[next].focus();tabs[next].click()};
    });
    $('air-remote-profile').onchange=()=>loadRemote();$('air-remote-refresh').onclick=()=>loadRemote(true);
    $('air-remote-rows').onclick=async e=>{const control=e.target.closest('[data-air-control]');if(control){control.disabled=true;await openInstance(control.dataset.instance);const d=s.remoteDetail;if(d?.id===control.dataset.instance){if(control.dataset.airControl==='extend')$('air-extend-section').open=true;else await controlInstance(d,control.dataset.airControl)}return}const open=e.target.closest('[data-open-instance]'),remove=e.target.closest('[data-delete-instance]');
      if(open)openInstance(open.dataset.openInstance);if(remove)openInstance(remove.dataset.deleteInstance,$('air-remote-profile').value,true)};
    $('air-instance-close').onclick=()=>{s.instanceRequest++;$('air-instance-dialog').close();s.remoteDetail=null};
    $('air-instance-dialog').addEventListener('close',()=>disposeInstanceHold());
    $('air-remote-search').oninput=()=>{s.remotePage=0;renderRemote()};
    $('air-remote-prev').onclick=()=>{s.remotePage--;renderRemote()};$('air-remote-next').onclick=()=>{s.remotePage++;renderRemote()};
    $('air-profile-close').onclick=()=>{$('air-profile-form').reset();$('air-profile-dialog').close()};
    $('air-profile-dialog').addEventListener('close',()=>{$('air-profile-form').reset();s.editing=null;s.profileEpoch++});
    $('air-profile-form').onsubmit=async e=>{e.preventDefault();const epoch=s.profileEpoch;$('air-profile-save').disabled=true;$('air-profile-test').disabled=true;try{await saveProfile();if(epoch===s.profileEpoch){$('air-profile-dialog').close();say('Profile 已保存。')}}catch(error){if(epoch===s.profileEpoch)profileMessage('failed','Profile 保存失败',{},error.message)}finally{if(epoch===s.profileEpoch){$('air-profile-save').disabled=false;$('air-profile-test').disabled=false}}};
    $('air-profile-test').onclick=async()=>{const epoch=s.profileEpoch,button=$('air-profile-test');let saved=false;button.disabled=true;button.textContent=t('正在测试…');$('air-profile-save').disabled=true;profileMessage('testing','正在测试 AIR 连接…',{},'正在验证 API Key、组织权限并读取镜像列表。');
      try{const p=await saveProfile();saved=true;if(epoch!==s.profileEpoch)return;const result=await api('/api/air/profiles/'+p.id+'/test',{});if(epoch!==s.profileEpoch)return;
        $('air-org-options').innerHTML=result.organizations.map(o=>opt(o.key,o.name)).join('');$('air-image-options').innerHTML=result.images.map(i=>opt(i.name,i.name)).join('');
        profileMessage('passed','AIR API 连接成功',{},'已读取 {organizations} 个组织、{images} 个镜像。仅验证 API 访问，SSH 登录和配置下发尚未测试。',{organizations:result.organizations.length,images:result.images.length});
        await refresh();
      }catch(error){if(epoch===s.profileEpoch)profileMessage('failed',saved?'AIR API 连接失败':'Profile 保存失败',{},error.message);await refresh()}finally{if(epoch===s.profileEpoch){button.disabled=false;button.textContent=t('保存并测试连接');$('air-profile-save').disabled=false}}};
    for(const key of ['api_url','organization','api_key'])$('air-profile-form').elements[key].addEventListener('input',()=>profileMessage('untested','连接设置已修改，请保存并重新测试。',{},'',{},false));
    $('air-profiles').onclick=e=>{const edit=e.target.closest('[data-edit-profile]'),del=e.target.closest('[data-delete-profile]');
      if(edit)editProfile(edit.dataset.editProfile);
      if(del&&confirm(t('删除此 Profile？已有 AIR 仿真不会被删除。')))guard(async()=>{await api('/api/air/profiles/'+del.dataset.deleteProfile,undefined,'DELETE');await refresh()})};
    $('air-source').onchange=()=>{s.editingPlan=null;renderPlans();loadCatalog().catch(e=>say(e.message))};$('air-planes').onchange=()=>{s.planes=[...$('air-planes').querySelectorAll('input:checked')].map(n=>Number(n.value));resetSelection()};
    $('air-new-plan').onclick=newPlan;
    $('air-saved-plans').onclick=e=>{const edit=e.target.closest('[data-edit-plan]'),detail=e.target.closest('[data-plan-detail]'),remove=e.target.closest('[data-delete-plan]');
      if(remove)guard(()=>deletePlan(remove.dataset.deletePlan));if(edit)guard(()=>restorePlan(edit.dataset.editPlan));if(detail)showDetail(s.tasks.find(t=>t.id===detail.dataset.planDetail))};
    $('air-profile').addEventListener('change',()=>{s.profileChoiceRequired=false;if(!s.editingPlan&&(!$('air-name').value||$('air-name').value===s.autoSimulationName))setDefaultName()});
    $('air-quick-select').onclick=applyQuickSelection;for(const id of ['air-spine-count','air-su-count','air-host-count'])$(id).onchange=applyQuickSelection;
    const filterNodes=()=>{s.nodePage=0;renderNodes();$('air-node-rows').closest('.table-scroll').scrollTop=0};
    $('air-su').onchange=filterNodes;$('air-role').onchange=filterNodes;$('air-search').oninput=filterNodes;
    $('air-node-prev').onclick=()=>{s.nodePage--;renderNodes();$('air-node-rows').closest('.table-scroll').scrollTop=0};
    $('air-node-next').onclick=()=>{s.nodePage++;renderNodes();$('air-node-rows').closest('.table-scroll').scrollTop=0};
    $('air-node-rows').onchange=e=>{const k=e.target.dataset.airNode;if(k){if(e.target.checked)s.selected.add(k);else if(controlMode()){removeSelected(k);renderNodes();return}else s.selected.delete(k);markManualSelection();s.preview=null;$('air-preview').hidden=true;renderNodes()}};
    $('air-selected-devices').onclick=e=>{const b=e.target.closest('[data-remove-node]');if(b)removeSelected(b.dataset.removeNode)};
    $('air-terminal-vlan').onchange=()=>{$('air-terminal-switch').value='';renderTerminalChoices()};
    $('air-terminal-switch').onchange=renderTerminalChoices;
    $('air-terminal-pair').onclick=()=>addTerminals(true);
    $('air-terminal-add').onclick=()=>addTerminals(false);
    $('air-terminal-list').onclick=$('air-selected-devices').onclick;
    $('air-terminal-list').oninput=e=>{
      const key=e.target.dataset.terminalAddress;
      if(key){s.terminalAddresses.set(key,e.target.value);invalidatePreview()}
    };
    $('air-select-filtered').onclick=()=>{
      const occupied=new Set(selectedTerminals().map(n=>'host:'+n.source_host));
      const next=new Set([...s.selected,...filteredNodes().map(n=>n.key).filter(k=>!occupied.has(k))]);
      if(controlMode()&&selectedNodes(next).length+2>(s.catalog.max_nodes||64)){
        $('air-network-mode-note').textContent=t('选择结果超出节点上限，请缩小筛选范围。');
        $('air-network-mode-note').classList.add('air-error');return;
      }
      s.selected=next;markManualSelection();s.preview=null;$('air-preview').hidden=true;renderNodes()};
    $('air-clear-selection').onclick=()=>{s.selected.clear();s.terminalAddresses.clear();markManualSelection();s.preview=null;$('air-preview').hidden=true;renderNodes()};
    $('air-create-form').onsubmit=e=>{e.preventDefault();guard(async()=>{const button=$('air-preview-button');button.disabled=true;try{const p=createPayload(),result=await api('/api/air/labs/preview',p);if(JSON.stringify(p)!==JSON.stringify(createPayload()))return;s.preview=result;s.previewInput=JSON.stringify(p);s.requestId=window.crypto?.randomUUID?window.crypto.randomUUID():Date.now()+'-'+Math.random();renderPreview();say('')}finally{button.disabled=!!s.quickFeedback?.error}})};
    const invalidatePreview=()=>{if(s.previewInput===JSON.stringify(createPayload()))return;s.preview=null;$('air-preview').hidden=true};
    $('air-terminal-routes').oninput=()=>{
      $('air-route-prefixes').disabled=!$('air-route-enabled').checked;
      invalidatePreview();
    };
    $('air-name').addEventListener('input',invalidatePreview);
    for(const id of ['air-name','air-profile','air-port-mode'])$(id).addEventListener('change',invalidatePreview);
    $('air-port-mode').addEventListener('change',()=>{if(controlMode())controlSelection()});
    $('air-task-close').onclick=()=>{$('air-task-dialog').close();s.detail=null};$('air-task-dialog').addEventListener('close',()=>{
      if($('air-task-dialog').open)return;
      s.detail=null;s.currentTask=null;s.detailMarkup=null;
    });
    $('air-tasks').onclick=e=>{const b=e.target.closest('[data-task-detail]');if(b)showDetail(s.tasks.find(t=>t.id===b.dataset.taskDetail))};
    window.addEventListener('spx-tab-change',e=>{if(e.detail==='air')refresh()});
    document.addEventListener('click',e=>{const b=e.target.closest('[data-air-source]');if(b)window.SPXAIR.open(b.dataset.airSource)});
  }
  mount();bind();renderRemote();
  try{selectPanel(sessionStorage.getItem('spx-air-panel')||'planning')}catch{selectPanel('planning')}
  const ready=UI.ready.then(loadAuth).catch(e=>{say(e.message);throw e});
  window.SPXAuth={ready,get user(){return s.auth?.user},get required(){return s.auth?.required},requireLogin:()=>{s.auth={...s.auth,user:null};renderAuth();openAccount()},waitForLogin:()=>s.auth?.user?Promise.resolve():new Promise(resolve=>{s.waiters.push(resolve);openAccount()})};
  window.SPXAIR={refresh,open:async source=>{s.pendingSource=source;selectPanel('planning');location.hash='air';if(!s.auth?.user){openAccount();return}await refresh()}};
  window.addEventListener('spx-language-change',()=>{if(s.message)say(s.message.key,s.message.values);renderAuth();renderProfiles();renderTasks();renderPlans();displayMode();renderNodes();renderRemote();renderPreview();if(s.quickFeedback){const p=s.quickFeedback;quickMessage(p.key,p.values,p.error)}if(s.profileFeedback){const p=s.profileFeedback;profileMessage(p.state,p.key,p.values,p.detailKey,p.detailValues,false)}if(s.detail&&s.currentTask?.id===s.detail)renderDetail(s.currentTask);if(s.remoteDetail&&$('air-instance-dialog').open){const expanded=$('air-instance-detail').querySelector('.air-delete-section').open;renderInstance();if(expanded)showInstanceDeletion()}});
  setInterval(()=>{if(location.hash==='#air'&&!document.hidden&&s.auth?.user&&!s.busy&&!$('air-profile-dialog').open)refresh()},4000);
})();
