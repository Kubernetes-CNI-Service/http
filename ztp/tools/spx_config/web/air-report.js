'use strict';
(async()=>{
  const $=id=>document.getElementById(id),UI=window.SPXUI;await UI.ready;
  const t=(key,values)=>UI.t(key,values),esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const query=new URLSearchParams(location.search),task=query.get('task');
  const historyPath='/api/air/labs/'+encodeURIComponent(task||'')+'/verifications';
  let base;
  const s={data:null,node:null,tab:'devices',requestedAttempt:query.get('attempt'),requestedNode:query.get('node'),requestedCheck:query.get('check'),epoch:0};
  const badge=(passed,label)=>`<span class="report-badge ${passed?'pass':'fail'}">${esc(label||t(passed?'通过':'未通过'))}</span>`;
  const control=()=>s.data?.nodes[0]?.network_mode==='control';
  const checks=node=>node.checks||[];
  const type=node=>checks(node).some(c=>c.check==='control_address')?t('测试终端'):
    control()?t(node.role==='host'?'外部终端':'交换机'):node.role==='host'?'GPU Node':node.role||'—';
  const routeLabels={control_route:'终端静态路由',control_default_route:'管理默认路由',control_route_removed:'终端路由已移除'};
  const labels={...routeLabels,control_address:'终端 IPv4 地址',control_ping:'终端 Ping',control_links:'端口链路状态',control_evidence:'Control 运行信息',evpn_type5:'EVPN Type-5 前缀与 VTEP',evpn_type2:'EVPN Type-2 IP/MAC',tenant_fib:'Tenant 转发表',tenant_bgp:'Tenant BGP 路由',fabric_ecmp:'Fabric ECMP 路径',weighted_ecmp:'W-ECMP 带宽与权重抽查',adaptive_routing:'硬件自适应路由',fabric_host_routes:'Pure L3 Host 路由',ssh:'SSH 连接',host_interfaces:'Host 接口查询',host_routes:'Host 路由查询',host_bond:'Bond 模式、成员与 MAC',static_neighbors:'静态邻居',bond_counters:'Bond 成员计数器',ra_checks:'RA 扩展校验',bgp:'BGP 邻居',bfd:'BFD 邻居',evpn_sessions:'EVPN 邻居',evpn_table:'EVPN 路由表',host_address_routes_mtu:'Host 地址、路由与 MTU',jumbo_ping:'Jumbo Ping',loopback_config:'Loopback 配置',routing_config:'BGP、BFD、策略与 Tenant 配置',interface_config:'接口配置',vtep_config:'VTEP 配置',evpn_config:'EVPN 配置',lldp_config:'LLDP 配置',switch_interfaces:'接口 IP、MAC、MTU 与状态',loopback_routes:'Loopback 路由可达性',applied_config:'配置基线比对'};
  async function api(path){const r=await fetch(path,{credentials:'same-origin'});const data=await r.json();if(!r.ok)throw new Error(UI.error(data.error||'Request failed'));return data}
  function endpoint(node,download=false){const params=new URLSearchParams();if(node)params.set('node',node);if(download)params.set('download','1');return base+'/log'+(params.size?'?'+params:'')}
  function configEndpoint(node,download=false){const p=new URLSearchParams();if(s.data?.attempt)p.set('attempt',s.data.attempt);if(node)p.set('node',node);if(download)p.set('download','1');return base+'/configs?'+p}
  const configLinks=node=>`<a href="${esc(configEndpoint(node))}" target="_blank" rel="noopener">${t('完整配置')}</a><a href="${esc(configEndpoint(node,true))}" download>${t('下载配置')}</a>`;
  const logLinks=node=>`<a href="${esc(endpoint(node))}" target="_blank" rel="noopener">${t('节点日志')}</a><a href="${esc(endpoint(node,true))}" download>${t('下载日志')}</a>`;
  const nodeButton=name=>`<button type="button" class="report-link" data-report-node="${esc(name)}">${esc(name)}</button>`;
  const table=(headers,rows)=>rows.length?`<div class="report-table-scroll"><table><thead><tr>${headers.map(h=>'<th>'+esc(t(h))+'</th>').join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`:`<p class="report-empty">${t('没有匹配的校验明细。')}</p>`;
  function checkTitle(check){
    if(Object.hasOwn(routeLabels,check.check))return t(routeLabels[check.check])+' · '+(check.prefix||'—');
    return (['ra_evidence','control_evidence'].includes(check.check)?check.command:t(labels[check.check]||check.check))+(check.tenant?' · '+check.tenant:'')+(check.interface?' · '+check.interface:'')+(check.target||check.address?' → '+(check.target||'')+' '+(check.address||''):'')}
  const checkLogButton=(node,check)=>`<button type="button" class="report-link" data-report-check-node="${esc(node.node)}" data-report-check="${checks(node).indexOf(check)}">${t('查看日志')}</button>`;
  function commandOutput(command){
    const at=command.at?(Number.isNaN(Date.parse(command.at))?command.at:UI.date(command.at)):'—';
    return `<p class="report-command-meta">${t('采集时间')}：${esc(at)}</p>`+['stdout','stderr'].map(stream=>Object.hasOwn(command,stream)?`<h4>${stream}</h4><pre>${esc(command[stream]||t('无输出'))}</pre>${command[stream+'_truncated']?'<p class="report-note">'+t('输出已截断，最多保存 64 KiB。')+'</p>':''}`:'').join('')+
      (command.error?'<pre class="report-error">'+esc(command.error)+'</pre>':'');
  }
  function commandPanel(command,index,open=false){return `<details class="report-command" data-command-id="${esc(command.id)}" ${open?'open':''}><summary><code>${index+1}. ${esc(command.command)}</code><span>Exit ${esc(command.exit??'—')} · ${esc(command.duration_ms??0)} ms</span></summary><div class="report-command-output" ${open?'data-loaded="1"':''}>${open?commandOutput(command):''}</div></details>`}
  function wireCommandOutputs(container,node){container.querySelectorAll('.report-command').forEach(panel=>panel.ontoggle=()=>{
    const body=panel.querySelector('.report-command-output');if(!panel.open||body.dataset.loaded)return;
    const command=(node.commands||[]).find(c=>c.id===panel.dataset.commandId);if(command){body.innerHTML=commandOutput(command);body.dataset.loaded='1'}
  })}
  function checkPanel(node,check,index){
    const state=check.skipped?'已跳过':check.informational?(check.passed?'已采集':'采集失败'):check.passed?'通过':'未通过';
    const passed=check.passed_ports??check.up;
    return `<details class="report-check-evidence" data-check-index="${index}"><summary><span class="report-check-name">${esc(checkTitle(check))}<span class="report-badge ${check.skipped?'skip':check.passed?'pass':'fail'}">${esc(t(state))}${Number.isInteger(passed)?' '+passed+'/'+check.expected:''}</span></span><span class="report-check-access">${t(check.command_refs?.length?'查看日志':'查看说明')}${check.command_refs?.length?' · '+check.command_refs.length:''}</span></summary><div class="report-check-output"></div></details>`;
  }
  function checkPanels(node){
    return `<div class="report-check-list">${checks(node).map((c,i)=>!c.informational?checkPanel(node,c,i):'').join('')}</div>`+
      (checks(node).some(c=>c.informational)?`<details class="report-diagnostic-checks"><summary>${t('诊断采集日志')}</summary>${checks(node).map((c,i)=>c.informational?checkPanel(node,c,i):'').join('')}</details>`:'');
  }
  function routeDetails(check){
    if(Object.hasOwn(routeLabels,check.check))return terminalRoutesTable([{check}]);
    const rows=check.routes||[];
    const cells=values=>values.map(v=>`<td class="mono">${esc(v??'—')}</td>`).join('');
    const row=(values,pass)=>`<tr>${cells(values)}<td>${badge(pass)}</td></tr>`;
    if(check.check==='evpn_type5'&&rows.length){
      return table(['VRF','目的前缀','规划 VTEP','实际 VTEP','结果'],rows.map(r=>
        row([r.tenant,r.prefix,r.expected.join(', '),r.observed.join(', ')||'—'],r.passed)));
    }
    if(check.check==='evpn_type2'&&rows.length){
      return table(['IP','规划 MAC','实际 MAC','结果'],rows.map(r=>row([r.address,r.expected,r.mac],r.passed)));
    }
    if(check.check==='fabric_ecmp'&&rows.length){
      return table(['目的前缀','设备名称','路径数（实际 / 规划）','下一跳 / 接口 / 权重','结果'],rows.map(r=>{
        const hops=r.paths.map(h=>[h.gateway,h.interface,h.weight].join(' / ')).join(', ');
        const missing=Object.entries(r.allowed||{}).filter(([ip,port])=>!r.paths.some(h=>h.gateway===ip&&h.interface===port));
        const hint=missing.length?`<small>${t('未使用的规划路径')} · ${esc(missing.map(pair=>pair.join(' / ')).join(', '))}</small>`:'';
        return `<tr>${cells([r.prefix,r.target,r.up+' / '+r.expected])}<td class="mono">${esc(hops||'—')}${hint}</td><td>${badge(r.passed)}</td></tr>`;
      }));
    }
    if(check.check==='weighted_ecmp'&&rows.length){
      return table(['目的前缀','下一跳','接口','带宽社区值','实际权重','预期权重'],rows.map((r,i)=>
        `<tr>${cells([check.prefix,r.gateway,r.interface,check.bandwidth?.[r.gateway],r.weight,check.expected_weights?.[i]?.toFixed(2)])}</tr>`));
    }
    if(check.missing?.length)return `<p class="report-error">${t('缺失前缀')} · ${esc(check.missing.join(', '))}</p>`;
    return '';
  }
  function wireCheckOutputs(node){$('report-node-detail').querySelectorAll('.report-check-evidence').forEach(panel=>panel.ontoggle=()=>{
    if(!panel.open)return;
    const check=checks(node)[Number(panel.dataset.checkIndex)],body=panel.querySelector('.report-check-output');if(body.dataset.loaded)return;
    const refs=new Set(check.command_refs||[]),commands=(node.commands||[]).filter(c=>refs.has(c.id));
    const reasons={no_control_route:'未规划到此目标的终端路由',no_control_targets:'无可用的 Ping 目标',no_control_links:'未选择数据链路',no_remote_hosts:'此平面没有远端 Host 前缀',no_host_macip:'未观察到规划内 Host 的 Type-2 条目，三层接入不强制要求',missing_bandwidth_community:'缺少完整带宽社区，无法判断权重比例',vx_no_asic:'Cumulus VX 无法验证硬件 AR 转发行为',underlay_only:'未启用 EVPN，跳过检查',legacy_plan_no_config_baseline:'旧规划未保存配置基线',no_selected_hosts:'未选择 Host，跳过路由检查'};
    body.innerHTML=(check.reference?'<p class="report-note">'+esc(check.reference)+'</p>':'')+
      routeDetails(check)+
      (check.error?'<pre class="report-error">'+esc(check.error)+(check.error_detail?'\n'+esc(check.error_detail):'')+'</pre>':'')+
      (check.skipped?'<p class="report-note">'+esc(t(reasons[check.reason]||'该检查项已跳过，未执行对应命令。'))+'</p>':'')+
      (commands.length?(check.evidence_source==='historical'?'<p class="report-note">'+t('历史记录按相同查询命令关联。')+'</p>':'')+commands.map(c=>commandPanel(c,(node.commands||[]).indexOf(c),true)).join(''):
        !check.skipped?'<p class="report-note">'+t('该检查项未保存可关联的命令输出，可查看节点完整日志。')+'</p>':'');
    body.dataset.loaded='1';wireCommandOutputs(body,node);
  })}
  function openCheck(index){
    if(!Number.isInteger(index)||index<0)return;
    const panel=$('report-node-detail').querySelector(`[data-check-index="${index}"]`);if(!panel)return;
    const group=panel.closest('.report-diagnostic-checks');if(group)group.open=true;
    panel.open=true;panel.scrollIntoView({block:'nearest'});panel.querySelector('summary').focus({preventScroll:true});
  }
  const roleMatch=n=>!$('report-role').value||n.role===$('report-role').value;
  const resultMatch=passed=>!$('report-result').value||passed===($('report-result').value==='passed');
  function searchMatch(...values){const text=$('report-search').value.trim().toLowerCase();return !text||values.join(' ').toLowerCase().includes(text)}
  function neighborRows(nodes){
    return nodes.flatMap(node=>checks(node).filter(c=>['bgp','bfd'].includes(c.check)).flatMap(c=>(c.neighbors||[]).map(peer=>{
      const evpn=checks(node).find(c=>c.check==='evpn_sessions')?.neighbors?.find(p=>p.address===peer.address);
      return {node,check:c,protocol:c.check==='bfd'?'BFD':'BGP',peer,evpn,passed:peer.passed&&(!evpn||evpn.negotiated)};
    })));
  }
  function neighborsTable(rows){
    if(control())return table(['设备名称','VRF','协议','邻居 / IP','ASN','状态','结果','日志'],rows.map(({node,check,protocol,peer,passed})=>
      `<tr><td>${nodeButton(node.node)}</td><td>${esc(check.tenant)}</td><td>${protocol}</td><td class="mono">${esc(peer.address)}${peer.expected===false?'<small class="report-error">'+t('非规划邻居')+'</small>':''}</td><td>${esc(peer.remote_as??'—')}</td><td>${esc(peer.state)}</td><td>${badge(passed)}</td><td>${checkLogButton(node,check)}</td></tr>`));
    return table(['设备名称','协议','邻居 / IP','接口','类型','状态','EVPN 协商','结果','日志'],rows.map(({node,check,protocol,peer,evpn,passed})=>{
    const expectation=peer.expected===false?'<small class="report-error">'+t('非规划邻居')+'</small>':'';
    return `<tr><td>${nodeButton(node.node)}</td><td>${protocol}</td><td><strong>${esc(peer.peer||peer.address)}</strong><small class="mono">${peer.peer?esc(peer.address):''}</small>${peer.description?'<small>'+esc(peer.description)+'</small>':''}${expectation}</td><td class="mono">${esc(peer.interface||'—')}${peer.peer_interface?' → '+esc(peer.peer_interface):''}</td><td>${peer.kind==='overlay'?'Overlay':'Underlay'}</td><td><span class="report-state ${peer.passed?'up':'down'}">${esc(peer.state||'missing')}</span>${peer.duplicate?'<small>'+t('重复会话')+'</small>':''}</td><td>${evpn?badge(evpn.negotiated,evpn.negotiated?'l2vpn-evpn':t('未协商')):'—'}</td><td>${badge(passed)}</td><td>${checkLogButton(node,check)}</td></tr>`;
  }))}
  function linkRows(nodes){
    return nodes.flatMap(node=>checks(node).filter(c=>c.check==='control_links')
      .flatMap(check=>(check.interfaces||[]).map(port=>({node,check,port}))));
  }
  function portNote(port){
    if(port.local_admin_down)return t('本端按规划关闭');
    return port.admin_down?t('对端按规划关闭，仅检查接口是否存在'):'';
  }
  function linksTable(rows){
    return table(['设备名称','接口','对端设备','对端端口','状态','结果','日志'],rows.map(({node,check,port})=>
      `<tr><td>${nodeButton(node.node)}</td><td>${esc(port.interface)}</td><td>${esc(port.peer)}</td>
        <td>${esc(port.peer_interface)}</td><td>${esc(port.state)}${port.admin_state?' · Admin '+esc(port.admin_state):''}
        ${port.admin_down?'<small>'+esc(portNote(port))+'</small>':''}</td><td>${badge(port.passed)}</td><td>${checkLogButton(node,check)}</td></tr>`));
  }
  function terminalRouteRows(nodes){
    return nodes.flatMap(node=>checks(node).filter(c=>Object.hasOwn(routeLabels,c.check)).map(check=>({node,check})));
  }
  const routePath=path=>[path?.gateway,path?.interface].filter(Boolean).join(' / ')||'—';
  function terminalRoutesTable(rows){
    const linked=Boolean(rows[0]?.node);
    const headers=['目的前缀','规划下一跳 / 接口','主表下一跳 / 接口','查询目标','查询下一跳 / 接口','结果'];
    if(linked){headers.unshift('设备名称');headers.push('日志')}
    return table(headers,rows.map(({node,check:c})=>{
      const actual=(c.paths||[]).map(routePath).join(', ')||'—';
      const probe=c.lookup_skipped?t('无可单独查询的地址'):c.lookup_address||'—';
      return `<tr>${node?'<td>'+nodeButton(node.node)+'</td>':''}
        <td class="mono">${esc(c.prefix||'—')}<small>${esc(t(routeLabels[c.check]))}</small></td>
        <td class="mono">${esc(routePath(c))}</td><td class="mono">${esc(actual)}</td>
        <td class="mono">${esc(probe)}</td><td class="mono">${esc(routePath(c.lookup))}</td>
        <td>${badge(c.passed)}</td>${node?'<td>'+checkLogButton(node,c)+'</td>':''}</tr>`;
    }));
  }
  function pingRows(nodes){return nodes.flatMap(node=>checks(node).filter(c=>c.check==='jumbo_ping'||(c.check==='control_ping'&&!c.skipped)).map(check=>({node,check})))}
  function pingsTable(rows){return table(['源设备 / 接口 / IP','目标设备 / 接口 / IP','测试范围','收包 / 发包','丢包率','平均 RTT','IPv4 报文','结果','日志'],rows.map(({node,check:c})=>{
    const scopes={same_su:'同 SU',cross_su:'跨 SU',cross_rail:'跨 Rail',peer:'同 VLAN',gateway:'网关',routed:'跨 VLAN'};
    return `<tr><td>${nodeButton(c.source||node.node)}<small class="mono">${esc(c.source_address||'—')} · ${esc(c.interface||'—')}</small><small>${c.source_su!==undefined?'SU '+esc(c.source_su)+' · Rail '+esc(c.source_rail):''}</small></td><td><strong>${esc(c.target||'—')}</strong><small class="mono">${esc(c.address||'—')} · ${esc(c.target_interface||'—')}</small><small>${c.target_su!==undefined?'SU '+esc(c.target_su)+' · Rail '+esc(c.target_rail):''}</small></td><td>${esc(t(scopes[c.scope]||'未记录'))}</td><td class="mono">${esc(c.received??'—')} / ${esc(c.transmitted??'—')}</td><td>${c.loss_percent===null||c.loss_percent===undefined?'—':esc(c.loss_percent)+'%'}</td><td>${c.rtt_avg_ms===null||c.rtt_avg_ms===undefined?'—':esc(c.rtt_avg_ms)+' ms'}</td><td>${c.ipv4_packet_bytes?esc(c.ipv4_packet_bytes)+' B':'—'}</td><td>${badge(c.passed)}</td><td>${checkLogButton(node,c)}</td></tr>`;
  }))}
  function wireNodes(container){
    container.querySelectorAll('[data-report-node]').forEach(b=>b.onclick=()=>selectNode(b.dataset.reportNode));
    container.querySelectorAll('[data-report-check-node]').forEach(b=>b.onclick=()=>selectNode(b.dataset.reportCheckNode,Number(b.dataset.reportCheck)));
  }
  function renderOverview(){
    if(!s.data)return;const nodes=s.data.nodes;
    const count=kind=>nodes.flatMap(checks).filter(c=>c.check===kind).reduce((r,c)=>({up:r.up+(c.passed_ports??c.up??0),expected:r.expected+(c.expected||0)}),{up:0,expected:0});
    const bgp=count('bgp'),bfd=count('bfd'),pings=pingRows(nodes);
    const metrics=[['设备通过',nodes.filter(n=>n.passed).length,nodes.length],['BGP 邻居',bgp.up,bgp.expected]];
    const pingMetric=['Ping 通过',pings.filter(r=>r.check.passed).length,pings.length];
    if(control()){
      const ports=count('control_links'),tests=nodes.flatMap(checks).filter(c=>!c.skipped&&!c.informational);
      metrics.push(['端口通过',ports.up,ports.expected],pings.length?pingMetric:['检查通过',tests.filter(c=>c.passed).length,tests.length]);
    }else metrics.push(['BFD 邻居',bfd.up,bfd.expected],pingMetric);
    const roles=$('report-role').options;
    for(const role of roles){
      if(role.value==='host'){
        const endpoints=new Set(nodes.filter(n=>n.role==='host').map(type));
        role.textContent=control()?(Array.from(endpoints).join(' / ')||t('外部终端')):'GPU Nodes';
      }
      if(['leaf','spine','switch'].includes(role.value))role.hidden=(role.value==='switch')!==control();
    }
    document.querySelector('[data-report-tab="links"]').hidden=!control();
    const hideRoutes=!control()||!terminalRouteRows(nodes).length;
    document.querySelector('[data-report-tab="routes"]').hidden=hideRoutes;
    if(hideRoutes&&s.tab==='routes')s.tab='devices';
    const hidePings=control()&&!pings.length;
    document.querySelector('[data-report-tab="pings"]').hidden=hidePings;
    if(hidePings&&s.tab==='pings')s.tab='devices';
    document.querySelector('[data-report-tab="neighbors"]').textContent=control()?'BGP':'BGP / BFD';
    $('report-summary').innerHTML=metrics.map(([label,up,total])=>`<div><span>${esc(t(label))}</span><strong>${up}<small> / ${total}</small></strong></div>`).join('');
    $('report-filters').hidden=!!s.node;$('report-results').hidden=!!s.node;$('report-node-detail').hidden=!s.node;
    document.querySelectorAll('[data-report-tab]').forEach(b=>{b.classList.toggle('selected',b.dataset.reportTab===s.tab&&!s.node);b.setAttribute('aria-selected',String(b.dataset.reportTab===s.tab&&!s.node))});
    if(s.node){renderNode();return}
    const filtered=nodes.filter(roleMatch);let content;
    if(s.tab==='neighbors')content=neighborsTable(neighborRows(filtered).filter(r=>resultMatch(r.passed)&&searchMatch(r.node.node,r.check.tenant,r.peer.address,r.peer.peer,r.peer.description,r.peer.state)));
    else if(s.tab==='links')content=linksTable(linkRows(filtered).filter(({node,port})=>
      resultMatch(port.passed)&&searchMatch(node.node,port.interface,port.peer,port.peer_interface,port.state,portNote(port))));
    else if(s.tab==='routes')content=terminalRoutesTable(terminalRouteRows(filtered).filter(({node,check:c})=>
      resultMatch(c.passed)&&searchMatch(node.node,c.prefix,routePath(c),...(c.paths||[]).map(routePath),
                                        c.lookup_address,routePath(c.lookup),t(routeLabels[c.check]))));
    else if(s.tab==='pings')content=pingsTable(pingRows(filtered).filter(r=>resultMatch(r.check.passed)&&searchMatch(r.node.node,r.check.target,r.check.address,r.check.source_address,r.check.interface,r.check.target_interface)));
    else content=table(['设备名称','角色','结果','检查项','耗时','报告与日志'],filtered.filter(n=>resultMatch(n.passed)&&searchMatch(n.node,n.role,n.error)).map(n=>`<tr><td>${nodeButton(n.node)}</td><td>${esc(type(n))}</td><td>${badge(n.passed)}</td><td>${checks(n).filter(c=>!c.informational).map(c=>`<button type="button" data-report-check-node="${esc(n.node)}" data-report-check="${checks(n).indexOf(c)}" class="report-check ${c.skipped?'skip':c.passed?'pass':'fail'}">${esc(t(labels[c.check]||c.check))}${control()&&c.tenant?' · '+esc(c.tenant):Object.hasOwn(routeLabels,c.check)&&c.prefix?' · '+esc(c.prefix):''} · ${esc(t(c.skipped?'已跳过':c.passed?'通过':'未通过'))}${Number.isInteger(c.passed_ports??c.up)?' '+(c.passed_ports??c.up)+'/'+c.expected:''}</button>`).join('')}${n.error?'<small class="report-error">'+esc(n.error)+'</small>':''}</td><td>${n.duration_ms===undefined?'—':esc((n.duration_ms/1000).toFixed(2))+' s'}</td><td><div class="report-row-actions"><button class="report-link" data-report-node="${esc(n.node)}">${t('设备详情')}</button>${logLinks(n.node)}${n.config_snapshots?.length?configLinks(n.node):''}</div></td></tr>`));
    if(!s.data.attempt)content=`<p class="report-empty">${t('尚无已完成的校验轮次，请刷新后查看。')}</p>`;
    $('report-results').innerHTML=content;wireNodes($('report-results'));
  }
  function renderNode(){
    const node=s.node;if(!node)return;
    const links=linkRows([node]),hostChecks=checks(node).filter(c=>c.check==='host_address_routes_mtu'),peers=neighborRows([node]),pings=pingRows([node]);
    const terminal=checks(node).find(c=>c.check==='control_address');
    const routes=terminalRouteRows([node]);
    const terminalTable=terminal?`<h3>${t('终端 IPv4 地址')}</h3>`+
      table(['接口','VLAN','VRF','规划地址','实际地址','网关','结果','日志'],[`<tr>
        <td>${esc(terminal.interface)}</td><td>${esc(terminal.vlan)}</td><td>${esc(terminal.vrf||'—')}</td>
        <td>${esc(terminal.address)}</td><td>${esc(terminal.actual_addresses?.join(', ')||'—')}</td>
        <td>${esc(terminal.gateway||'—')}</td><td>${badge(terminal.passed)}</td>
        <td>${checkLogButton(node,terminal)}</td></tr>`]):'';
    const hostTable=hostChecks.length?`<h3>${t('Host 地址、路由与 MTU')}</h3>`+table(['接口','规划地址','实际地址','MTU','地址','路由','结果'],hostChecks.map(c=>`<tr><td>${esc(c.interface)}</td><td class="mono">${esc(c.address||'—')}</td><td class="mono">${esc(c.actual_addresses?.join(', ')||'—')}</td><td>${esc(c.mtu??'—')} / ${esc(c.expected_mtu??'—')}</td><td>${c.address_ok===undefined?'—':badge(c.address_ok)}</td><td>${c.routes_ok===undefined?'—':badge(c.routes_ok)}</td><td>${badge(c.passed)}</td></tr>`))+table(['前缀','网关','接口','结果'],hostChecks.flatMap(c=>(c.routes||[]).map(r=>`<tr><td class="mono">${esc(r.prefix)}</td><td class="mono">${esc(r.gateway)}</td><td>${esc(r.interface)}</td><td>${badge(r.passed)}</td></tr>`))):'';
    $('report-node-detail').innerHTML=`<div class="report-node-heading"><div><button type="button" class="report-link" id="report-back">← ${t('全部设备')}</button><h2>${esc(node.node)} ${badge(node.passed)}</h2><p>${esc(type(node))}${node.duration_ms!==undefined?' · '+esc((node.duration_ms/1000).toFixed(2))+' s':''}</p></div><div class="report-row-actions">${logLinks(node.node)}${node.config_snapshots?.length?configLinks(node.node):''}</div></div>${node.error?'<p class="report-error">'+esc(node.error_check||'')+' · '+esc(node.error)+' · '+esc(node.error_detail||'')+'</p>':''}
      ${checkPanels(node)}
      ${links.length?'<h3>'+t('端口链路状态')+'</h3>'+linksTable(links):''}
      ${checks(node).some(c=>c.check==='bgp'||c.check==='bfd')?'<h3>'+(control()?'BGP':'BGP / BFD')+'</h3>'+neighborsTable(peers)+(!control()&&!peers.length?'<p class="report-note">'+t('旧记录未采集逐项明细，可重新执行校验。')+'</p>':''):''}${hostTable}${terminalTable}
      ${routes.length?'<h3>'+t('终端路由')+'</h3>'+terminalRoutesTable(routes):''}
      ${pings.length?'<h3>'+t('Ping 连通性')+'</h3>'+pingsTable(pings):(node.connectivity_skipped||terminal)?'<p class="report-note">'+t(terminal?'无可用的 Ping 目标':'无其他 Host，连通性测试已跳过')+'</p>':''}
      ${bondDetails(node)}${configurationDetails(node)}
      <h3>${t('原始命令输出')}</h3><div class="report-all-commands">${node.commands?.length?node.commands.map((c,i)=>commandPanel(c,i)).join(''):'<p class="report-note">'+t('历史摘要（无原始输出）')+'</p>'}</div>`;
    $('report-back').onclick=()=>{s.epoch++;s.node=null;s.requestedNode=null;s.requestedCheck=null;query.delete('node');query.delete('check');history.replaceState(null,'','?'+query);renderOverview()};
    wireNodes($('report-node-detail'));wireCheckOutputs(node);wireCommandOutputs($('report-node-detail'),node);
    if(s.requestedCheck!==null)openCheck(Number(s.requestedCheck));
  }
  function bondDetails(node){
    const bonds=checks(node).filter(c=>c.check==='host_bond'),neighbors=checks(node).filter(c=>c.check==='static_neighbors').flatMap(c=>c.neighbors||[]),counters=checks(node).filter(c=>c.check==='bond_counters').flatMap(c=>c.counters||[]);
    return (bonds.length?'<h3>'+t('Bond 模式、成员与 MAC')+'</h3>'+table(['接口','模式','Packets / Slave','MII / ms','MAC','结果'],bonds.map(b=>`<tr><td>${esc(b.interface)}</td><td>${esc(b.mode)}</td><td>${esc(b.packets_per_slave)}</td><td>${esc(b.miimon)}</td><td>${esc(b.mac)}<small>${esc(b.expected_mac)}</small></td><td>${badge(b.passed)}</td></tr>`))+table(['Bond','Plane','成员接口','Leaf / Port','Master','MAC','状态','结果'],bonds.flatMap(b=>(b.members||[]).map(m=>`<tr><td>${esc(b.interface)}</td><td>${m.plane}</td><td>${esc(m.interface)}</td><td>${esc(m.leaf)} / ${esc(m.leaf_port)}</td><td>${esc(m.master)}</td><td>${esc(m.mac)}</td><td>${esc(m.state)}</td><td>${badge(m.passed)}</td></tr>`))):'')+
      (neighbors.length?'<h3>'+t('静态邻居')+'</h3>'+table(['接口','IP','规划 MAC','实际 MAC','状态','结果'],neighbors.map(n=>`<tr><td>${esc(n.interface)}</td><td>${esc(n.address)}</td><td>${esc(n.lladdr)}</td><td>${esc(n.observed_mac)}</td><td>${esc(n.state.join(', '))}</td><td>${badge(n.passed)}</td></tr>`)):'')+
      (counters.length?'<h3>'+t('Bond 成员计数器')+'</h3><p class="report-note">'+t('Ping 前后的成员报文增量，包含后台流量，仅供观测。')+'</p>'+table(['Bond','Plane','成员接口','Tx packets','Rx packets'],counters.map(c=>`<tr><td>${esc(c.bond)}</td><td>${c.plane}</td><td>${esc(c.interface)}</td><td>${esc(c.tx_packets??'—')}</td><td>${esc(c.rx_packets??'—')}</td></tr>`)):'');
  }
  function configurationDetails(node){
    const snapshots=node.config_snapshots||[],ports=checks(node).filter(c=>c.check!=='control_links').flatMap(c=>c.interfaces||[]),mismatches=checks(node).flatMap(c=>(c.mismatches||[]).map(m=>({...m,check:c.check}))),evidence=checks(node).filter(c=>c.check==='ra_evidence');
    return (snapshots.length?`<h3>${t('完整配置输出')}</h3><p class="report-note">${t('保存校验时的实际配置；密码和密钥已脱敏，不用于回导。')}</p>`+table(['配置文件','采集命令','采集状态'],snapshots.map(c=>`<tr><td>${esc(c.name)}</td><td><code>${esc(c.command)}</code></td><td>${badge(c.collected,t(c.collected?'已采集':'采集失败'))}${c.error?'<small>'+esc(c.error)+'</small>':''}</td></tr>`)):'')+
      (ports.length?'<h3>'+t('接口 IP、MAC、MTU 与状态')+'</h3>'+table(['接口','规划地址','实际地址','状态','MTU','MAC','结果'],ports.map(p=>`<tr><td>${esc(p.interface)}</td><td>${esc(p.expected_addresses.join(', '))}</td><td>${esc(p.addresses.join(', '))}</td><td>${esc(p.state)}</td><td>${esc(p.mtu)}</td><td>${esc(p.mac)}</td><td>${badge(p.passed)}</td></tr>`)):'')+
      (mismatches.length?'<h3>'+t('配置差异')+'</h3>'+table(['配置路径','规划值','实际值'],mismatches.map(m=>`<tr><td><code>${esc(m.path)}</code></td><td><code>${esc(JSON.stringify(m.expected))}</code></td><td><code>${esc(JSON.stringify(m.actual))}</code></td></tr>`)):'')+
      checks(node).filter(c=>c.missing?.length||c.error).map(c=>`<p class="report-error">${esc(t(labels[c.check]||c.check))}：${esc(c.error||c.missing.join(', '))}</p>`).join('')+
      (evidence.length?'<h3>'+t('RA 诊断证据')+'</h3><p class="report-note">'+t('以下状态只表示命令采集结果，命令输出请在下方展开查看。')+'</p>'+table(['采集命令','参考章节','采集状态','日志'],evidence.map(c=>`<tr><td><code>${esc(c.command)}</code></td><td>${esc(c.reference)}</td><td>${badge(c.status==='collected',t(c.status==='collected'?'已采集':'采集失败'))}</td><td>${checkLogButton(node,c)}</td></tr>`)):'');
  }
  async function selectNode(name,checkIndex=null){
    if(!Number.isInteger(checkIndex)||checkIndex<0)checkIndex=null;
    if(s.node?.node===name&&checkIndex!==null){s.epoch++;s.requestedCheck=checkIndex;query.set('check',checkIndex);history.replaceState(null,'','?'+query);openCheck(checkIndex);return}
    const epoch=++s.epoch;try{
      const params=new URLSearchParams({node:name});if(s.data.attempt)params.set('attempt',s.data.attempt);
      const data=await api(base+'/report?'+params);if(epoch!==s.epoch)return;
      s.node=data.nodes[0];s.requestedNode=name;s.requestedCheck=checkIndex;query.set('node',name);
      if(checkIndex===null)query.delete('check');else query.set('check',checkIndex);
      history.replaceState(null,'','?'+query);renderOverview();
    }catch(error){if(epoch===s.epoch)message(error.message)}
  }
  function message(text){$('report-message').textContent=text;$('report-message').hidden=!text}
  function renderTime(){const states={passed:'通过',failed:'未通过',running:'正在验证',interrupted:'已中断'};$('report-time').textContent=UI.date(s.data.run.started_at)+' · '+t(states[s.data.run.status]||s.data.run.status)}
  async function load(){const epoch=++s.epoch;$('report-refresh').disabled=true;message(t('正在读取报告…'));
    try{
      if(!task)throw new Error(t('校验日志不存在。'));
      let run=query.get('run');
      if(!run){
        const runs=await api(historyPath);
        if(epoch!==s.epoch)return;
        run=runs.find(item=>item.attempts.length)?.id;
        if(!run)throw new Error(t('尚无已完成的校验轮次，请刷新后查看。'));
        query.set('run',run);
        history.replaceState(null,'','?'+query);
      }
      base=historyPath+'/'+encodeURIComponent(run);
      const params=new URLSearchParams();if(s.requestedAttempt)params.set('attempt',s.requestedAttempt);
      const data=await api(base+'/report'+(params.size?'?'+params:''));if(epoch!==s.epoch)return;s.data=data;s.node=null;
      $('report-name').textContent=data.run.name;document.title=data.run.name+' · AIR Verification';
      renderTime();
      $('report-log').href=endpoint();$('report-configs').href=configEndpoint();$('report-configs').hidden=!data.nodes.some(n=>n.config_snapshots?.length);$('report-scope').textContent=data.skipped?.length?t('AIR 未验证：')+data.skipped.join(' · '):'';$('report-attempt').innerHTML=data.run.attempts.map(a=>`<option value="${a.number}" ${a.number===data.attempt?'selected':''}>${esc(t('第 {number} 轮',{number:a.number}))} · ${esc(t(a.all_passed?'通过':'未通过'))}</option>`).join('');
      message(data.run.legacy?t('历史摘要（无原始输出）'):data.run.error?UI.error(data.run.error):'');renderOverview();
      if(s.requestedNode&&data.attempt)await selectNode(s.requestedNode,s.requestedCheck===null?null:Number(s.requestedCheck));
    }catch(error){message(error.message)}finally{$('report-refresh').disabled=false}
  }
  document.querySelectorAll('[data-report-tab]').forEach(b=>b.onclick=()=>{s.epoch++;s.tab=b.dataset.reportTab;s.node=null;s.requestedNode=null;s.requestedCheck=null;query.delete('node');query.delete('check');history.replaceState(null,'','?'+query);renderOverview()});
  $('report-attempt').onchange=()=>{s.requestedCheck=null;query.delete('check');s.requestedAttempt=$('report-attempt').value;query.set('attempt',s.requestedAttempt);history.replaceState(null,'','?'+query);load()};
  for(const id of ['report-search','report-role','report-result'])$(id).addEventListener(id==='report-search'?'input':'change',renderOverview);
  $('report-refresh').onclick=load;window.addEventListener('spx-language-change',()=>{if(s.data){renderOverview();renderTime();}});
  await load();
})();
