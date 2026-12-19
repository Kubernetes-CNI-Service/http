'use strict';
(() => {
  const instances=new WeakMap(),G=window.G6;
  const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const order=(a,b)=>(a.su_id??-1)-(b.su_id??-1)||(a.rail_id??-1)-(b.rail_id??-1)||a.name.localeCompare(b.name,undefined,{numeric:true});
  const suLabel=id=>'SU '+String(id).padStart(2,'0');
  const palette=()=>document.documentElement.dataset.theme==='dark'?
    {surface:'#19271f',text:'#e4ede5',muted:'#a3b4a6',line:'#3c5142',group:'#142019',spine:'#a3d448',leaf:'#74ad83',host:'#81b3d7',edge:'#698773',background:'#101b15'}:
    {surface:'#ffffff',text:'#213b2c',muted:'#6e8173',line:'#c9d8cb',group:'#f4f8f2',spine:'#649b0b',leaf:'#548766',host:'#5485ad',edge:'#91ac98',background:'#f9fbf8'};
  if(G){
    class FabricNode extends G.Rect{
      render(attributes=this.parsedAttributes,container=this){
        super.render(attributes,container);
        const [w,h]=this.getSize(attributes),x=-w/2+17;
        this.upsert('accent','rect',{x:-w/2+1,y:-h/2+13,width:3,height:h-26,radius:2,fill:attributes.accent,opacity:attributes.opacity??1},container);
        this.upsert('title','text',{x,y:-h/2+23,text:attributes.title,fill:attributes.titleFill,fontFamily:'Arial, sans-serif',fontSize:attributes.groupNode?16:13,fontWeight:600,opacity:attributes.opacity??1,textBaseline:'middle'},container);
        this.upsert('subtitle','text',{x,y:-h/2+45,text:attributes.subtitle,fill:attributes.captionFill,fontFamily:'Arial, sans-serif',fontSize:10,opacity:attributes.opacity??1,textBaseline:'middle'},container);
        this.upsert('caption','text',{x,y:-h/2+64,text:attributes.caption,fill:attributes.captionFill,fontFamily:'Arial, sans-serif',fontSize:10,opacity:attributes.opacity??1,textBaseline:'middle'},container);
        this.upsert('badge','text',attributes.badge?{x:w/2-12,y:-h/2+17,text:attributes.badge,fill:attributes.accent,fontSize:8,fontWeight:700,textAlign:'right',opacity:attributes.opacity??1}:false,container);
      }
    }
    G.register(G.ExtensionCategory.NODE,'spx-fabric-card',FabricNode);
  }
  function render(container,topology,t){
    instances.get(container)?.destroy();
    if(!topology)return;
    const nodes=[...topology.nodes].sort(order),nodeMap=new Map(nodes.map(n=>[n.id,n])),spines=nodes.filter(n=>n.role==='spine'),
      sus=[...new Set(nodes.filter(n=>n.role!=='spine').map(n=>n.su_id??0))].sort((a,b)=>a-b);
    const control=nodes.some(n=>n.role==='switch');
    const controlGroups=control?[...new Set(nodes.filter(n=>n.role==='switch').map(n=>n.group||''))]:[];
    const controlBuckets=control?controlGroups.map((group,index)=>({
      id:'group:'+index,role:'switch',label:group||t('未分组'),
      nodes:nodes.filter(n=>n.role==='switch'&&(n.group||'')===group)
    })):[];
    const hostTitle=nodes.some(n=>n.terminal)?t('终端'):t('外部终端');
    if(control)for(const terminal of [false,true]){
      const members=nodes.filter(n=>n.role==='host'&&!!n.terminal===terminal);
      if(members.length)controlBuckets.push({
        id:terminal?'tests':'endpoints',role:'host',label:t(terminal?'测试终端':'外部终端'),nodes:members
      });
    }
    const controlBucket=n=>controlBuckets.find(g=>g.nodes.includes(n));
    const planes=[...new Set(nodes.filter(n=>n.role!=='host'&&n.plane!==undefined).map(n=>n.plane))].sort((a,b)=>a-b),multi=planes.length>1;
    const expanded=new Set(),hostSUs=new Set();let showSpines=!multi&&spines.length<=6,selected=null,disposed=false,graph=null,projected=null,queue=Promise.resolve(),pending=0;
    if(control&&nodes.length<=12)for(const g of controlBuckets)expanded.add(g.id);
    const legend=control?
      `<span><i class="leaf"></i>${esc(t('交换机'))}</span><span><i class="host"></i>${esc(hostTitle)}</span>`:
      '<span><i class="spine"></i>Spine</span><span><i class="leaf"></i>Leaf</span><span><i class="host"></i>GPU Nodes</span>';
    container.innerHTML=`<section class="air-topology"><div class="air-graph-toolbar"><div class="air-graph-legend">${legend}<span class="air-graph-caption">${nodes.length} ${esc(t('台设备'))} · ${topology.links.length} ${esc(t('条物理链路'))}</span></div><div class="air-graph-controls"><select data-find aria-label="${esc(t('查找设备'))}"><option value="">${esc(t('查找设备'))}</option>${nodes.map(n=>`<option value="${esc(n.id)}">${esc(n.name)}</option>`).join('')}</select><button type="button" class="button secondary small" data-overview>${esc(t('总览'))}</button><button type="button" class="button secondary small" data-devices>${esc(t('展开设备'))}</button><button type="button" class="button secondary small" data-zoom="-" aria-label="${esc(t('缩小'))}">−</button><button type="button" class="button secondary small" data-zoom="+" aria-label="${esc(t('放大'))}">+</button><button type="button" class="button secondary small" data-fit>${esc(t('适应画布'))}</button><button type="button" class="button secondary small" data-export>${esc(t('下载 PNG'))}</button></div></div><div class="air-graph-scope"><button type="button" data-spines></button><div data-su-controls></div><label><input type="checkbox" data-hosts>GPU Nodes</label><select data-link-mode aria-label="${esc(t('链路显示'))}"><option value="all">${esc(t('全部连接'))}</option><option value="selected">${esc(t('选中设备的连接'))}</option></select></div><div class="air-graph-layout"><div class="air-graph-stage"><div class="air-graph-canvas" role="img" aria-label="${esc(t('AIR 网络拓扑'))}"></div><div class="air-graph-loading" role="status">${esc(t('正在排列拓扑…'))}</div><div class="air-graph-status" aria-live="polite"></div></div><aside class="air-graph-detail" aria-label="${esc(t('设备连接详情'))}"></aside></div></section>`;
    const $=selector=>container.querySelector(selector),canvas=$('.air-graph-canvas'),detail=$('.air-graph-detail'),loading=$('.air-graph-loading');
    if(control){
      $('[data-spines]').hidden=true;
      $('[data-hosts]').closest('label').remove();
    }
    const api={get graph(){return graph},get data(){return projected},select:selectDevice,destroy(){if(disposed)return;disposed=true;resize.disconnect();theme.disconnect();removed.disconnect();if(graph&&!graph.destroyed)graph.destroy();instances.delete(container)}};
    instances.set(container,api);
    const resize=new ResizeObserver(()=>{if(graph&&!graph.destroyed&&container.isConnected&&canvas.clientWidth>0)graph.setSize(canvas.clientWidth,canvas.clientHeight)});
    const theme=new MutationObserver(()=>schedule(draw));
    const removed=new MutationObserver(()=>{if(!container.isConnected)api.destroy()});
    resize.observe(canvas);theme.observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});removed.observe(document.body,{childList:true,subtree:true});
    function schedule(fn){pending++;container.dataset.graphState='loading';queue=queue.then(async()=>{if(!disposed)await fn()}).catch(error=>{if(!disposed){container.dataset.graphState='error';loading.hidden=false;loading.textContent=t('拓扑加载失败，请重新预览。');console.error('AIR topology:',error)}}).finally(()=>{pending--;if(!disposed&&!pending&&container.dataset.graphState!=='error')container.dataset.graphState='ready'});return queue}
    function projection(){
      const colors=palette(),visible=new Map(),mapping=new Map(),combos=[];
      function add(id,data,group){visible.set(id,{id,data,combo:group,states:[]});return id}
      if(!showSpines&&spines.length)for(const plane of multi?planes:[null]){const bank=multi?spines.filter(n=>n.plane===plane):spines,id=multi?'spine-group:'+plane:'spine-group';add(id,{kind:'spine-group',title:multi?'PLANE '+plane+' · SPINE':'SPINE',subtitle:bank.length+' '+t('台交换机'),caption:t('点击展开 Spine'),role:'spine',count:bank.length,badge:bank.filter(n=>n.overlay_participant).length+' EVPN'});for(const n of bank)mapping.set(n.id,id)}
      if(control)for(const group of controlBuckets){
        if(expanded.has(group.id)||group.nodes.length===1)continue;
        add(group.id,{kind:'control-group',title:group.label,role:group.role,
          subtitle:group.nodes.length+' '+t('台设备'),caption:t('点击展开设备组')});
        for(const n of group.nodes)mapping.set(n.id,group.id);
      }
      else for(const su of sus){
        const group=nodes.filter(n=>n.role!=='spine'&&(n.su_id??0)===su),leaves=group.filter(n=>n.role==='leaf'),hosts=group.filter(n=>n.role==='host');
        if(!expanded.has(su)){const id='su:'+su;add(id,{kind:'su',su,title:suLabel(su),subtitle:leaves.length+' Leaf · '+hosts.length+' GPU Nodes',caption:t('点击展开 SU'),role:'leaf',count:group.length});for(const n of group)mapping.set(n.id,id)}
        else{
          const combo='combo:'+su;combos.push({id:combo,style:{labelText:suLabel(su)+'   ·   '+leaves.length+' Leaf / '+hosts.length+' GPU',fill:colors.group,stroke:colors.line,lineWidth:1,radius:14,padding:[48,24,26,24],labelPlacement:'top-left',labelOffsetY:14,labelOffsetX:14,labelFill:colors.muted,labelFontSize:11,labelFontWeight:600}});
          if(hosts.length&&!hostSUs.has(su)){const id='hosts:'+su;add(id,{kind:'hosts',su,title:'GPU NODES',subtitle:hosts.length+' '+t('台主机'),caption:t('点击展开 GPU Nodes'),role:'host',count:hosts.length},combo);for(const n of hosts)mapping.set(n.id,id)}
        }
      }
      for(const n of nodes){
        if(mapping.has(n.id))continue;
        const id='device:'+n.id,caption=n.terminal?n.address:n.loopback?.split('/')[0]||(n.role==='host'?t('查看接口连接'):''),subtitle=control?controlBucket(n).label:n.role==='spine'?'Spine':n.role==='leaf'?'Leaf · Rail '+(n.rail_id??'—'):'GPU Node';
        add(id,{kind:'device',node:n,title:n.name.length>23?n.name.slice(0,21)+'…':n.name,subtitle:multi?(n.role==='host'?subtitle+' · '+t('跨 Plane 共享'):'Plane '+n.plane+' · '+subtitle):subtitle,caption,role:n.role,badge:n.overlay_participant?'EVPN':''},control||n.role==='spine'?undefined:'combo:'+(n.su_id??0));mapping.set(n.id,id);
      }
      const pairs=new Map();
      for(const link of topology.links){
        let a=link.source,b=link.target;if(!nodeMap.has(a)||!nodeMap.has(b))continue;
        if(nodeMap.get(b).role==='spine'||nodeMap.get(a).role==='host')[a,b]=[b,a];
        if(control&&nodeMap.get(a).role===nodeMap.get(b).role&&mapping.get(a)>mapping.get(b))[a,b]=[b,a];
        const source=mapping.get(a),target=mapping.get(b);if(!source||!target||source===target)continue;
        const key=JSON.stringify([source,target]);if(!pairs.has(key))pairs.set(key,{id:'link:'+pairs.size,source,target,data:{links:[]},states:[]});pairs.get(key).data.links.push(link);
      }
      for(const node of visible.values()){
        const d=node.data,accent=colors[d.role]||colors.leaf;
        node.style={opacity:1,size:d.kind==='device'?[194,82]:[226,86],radius:10,fill:colors.surface,stroke:colors.line,lineWidth:1,title:d.title,subtitle:d.subtitle,caption:d.caption,accent,titleFill:colors.text,captionFill:colors.muted,groupNode:d.kind!=='device',badge:d.badge||'',label:false,ports:[{key:'top',placement:'top'},{key:'bottom',placement:'bottom'}]};
      }
      const edges=[...pairs.values()];for(const edge of edges){const isHost=visible.get(edge.target).data.role==='host';edge.style={stroke:isHost?colors.host:colors.edge,lineWidth:1.2,opacity:.75,sourcePort:'bottom',targetPort:'top',radius:8,router:false,labelText:'',labelFill:colors.muted,labelFontSize:10,labelBackground:true,labelBackgroundFill:colors.background,labelBackgroundRadius:3,labelPadding:[2,5]}}
      return {nodes:[...visible.values()],edges,combos,mapping};
    }
    function controls(){
      $('[data-find]').value=selected||'';
      if(control){
        const groups=controlBuckets.filter(g=>g.nodes.length>1);
        $('[data-devices]').hidden=!groups.length;
        $('[data-su-controls]').innerHTML=groups.map(g=>
          `<button type="button" data-group="${g.id}" aria-expanded="${expanded.has(g.id)}">${esc(g.label)} <span>${expanded.has(g.id)?'−':'+'}</span></button>`).join('');
        container.querySelectorAll('[data-group]').forEach(b=>b.onclick=()=>schedule(async()=>{
          const group=b.dataset.group;
          if(expanded.has(group))expanded.delete(group);else expanded.add(group);
          selected=null;await draw();
        }));
        return;
      }
      $('[data-su-controls]').innerHTML=sus.map(su=>`<button type="button" class="air-graph-su-control" data-su="${su}" aria-expanded="${expanded.has(su)}">${suLabel(su)} <span>${expanded.has(su)?'−':'+'}</span></button>`).join('');
      $('[data-spines]').textContent='Spine '+spines.length+' '+(showSpines?'−':'+');$('[data-spines]').setAttribute('aria-expanded',String(showSpines));
      $('[data-hosts]').checked=expanded.size>0&&[...expanded].every(su=>hostSUs.has(su));
      container.querySelectorAll('[data-su]').forEach(b=>b.onclick=()=>schedule(async()=>{const su=Number(b.dataset.su);expanded.has(su)?expanded.delete(su):expanded.add(su);selected=null;await draw()}));
    }
    function idleDetail(){
      if(control){
        const hosts=nodes.filter(n=>n.role==='host').length;
        detail.innerHTML=`<div class="air-graph-detail-eyebrow">${esc(t('连接详情'))}</div><h3>${esc(t('Control 网络'))}</h3>
          <p>${esc(t('点击设备查看所属分组、Loopback、ASN 和端口连接。'))}</p>
          <div class="air-graph-facts"><span>${esc(t('交换机'))}<strong>${nodes.length-hosts}</strong></span>
            <span>${esc(hostTitle)}<strong>${hosts}</strong></span></div>
          <p class="air-graph-note">${esc(t('图中的分组和筛选不会改变仿真设备选择。'))}</p>`;
        return;
      }
      detail.innerHTML=`<div class="air-graph-detail-eyebrow">${esc(t('连接详情'))}</div><h3>${esc(t('浏览 Fabric'))}</h3><p>${esc(t('点击 SU 展开设备，点击设备查看 IP、ASN 和端口连接。'))}</p><div class="air-graph-facts"><span>Spine<strong>${spines.length}</strong></span><span>SU<strong>${sus.length}</strong></span><span>Leaf<strong>${nodes.filter(n=>n.role==='leaf').length}</strong></span><span>GPU Nodes<strong>${nodes.filter(n=>n.role==='host').length}</strong></span></div><p class="air-graph-note">${esc(t('图中的分组和筛选不会改变仿真设备选择。'))}</p>`}
    function showDevice(n){
      const links=topology.links.filter(l=>l.source===n.id||l.target===n.id),peers=new Map();
      for(const link of links){const peer=link.source===n.id?link.target:link.source;if(!peers.has(peer))peers.set(peer,[]);peers.get(peer).push(link)}
      detail.innerHTML=`<div class="air-graph-detail-eyebrow">${esc(control?t(n.terminal?'测试终端':n.role==='host'?'外部终端':'交换机'):n.role==='host'?'GPU NODE':n.role.toUpperCase())}${n.overlay_participant?' · EVPN':''}</div><h3>${esc(n.name)}</h3><dl>${[[t('设备组'),n.group],['VLAN',n.vlan],['IPv4',n.address],['Plane',n.plane],['Loopback',n.loopback],['ASN',n.asn],['SU',n.su_id],['Rail',n.rail_id]].filter(([,v])=>v!==null&&v!==undefined).map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl><div class="air-graph-detail-heading"><strong>${peers.size} ${esc(t('台相邻设备'))}</strong><span>${links.length} ${esc(t('条物理链路'))}</span></div><div class="air-graph-peer-list">${[...peers].map(([id,items])=>`<button type="button" data-peer="${esc(id)}"><strong>${esc(nodeMap.get(id)?.name||id)}</strong><span>${items.map(l=>esc(l.source===n.id?l.source_port+' → '+l.target_port:l.target_port+' → '+l.source_port)).join('<br>')}</span>${items.length>1?'<small>×'+items.length+'</small>':''}</button>`).join('')}</div>`;
      detail.querySelectorAll('[data-peer]').forEach(b=>b.onclick=()=>selectDevice(b.dataset.peer));
    }
    async function highlight(){
      if(!graph||!projected)return;
      const states={},visibility={},id=selected?projected.mapping.get(selected):null,connected=new Set(id?[id]:[]);
      for(const edge of projected.edges)if(edge.source===id||edge.target===id){connected.add(edge.source);connected.add(edge.target)}
      for(const node of projected.nodes)states[node.id]=node.id===id?['selected']:id&&!connected.has(node.id)?['muted']:[];
      for(const edge of projected.edges){const match=edge.source===id||edge.target===id;states[edge.id]=id?(match?['selected']:['muted']):[];visibility[edge.id]=$('[data-link-mode]').value==='selected'&&id&&!match?'hidden':'visible'}
      await graph.setElementState(states,false);await graph.setElementVisibility(visibility,false);
    }
    async function draw(){
      if(disposed)return;loading.hidden=false;container.dataset.graphState='loading';controls();projected=projection();
      const colors=palette();
      if(!graph){graph=new G.Graph({container:canvas,width:canvas.clientWidth||800,height:canvas.clientHeight||540,animation:false,autoResize:false,padding:30,zoomRange:[.08,2.5],background:colors.background,
        data:{nodes:projected.nodes,edges:projected.edges,combos:projected.combos},
        layout:{type:'antv-dagre',rankdir:'TB',ranksep:78,nodesep:26,sortByCombo:true,controlPoints:true},
        node:{type:'spx-fabric-card',state:{selected:{stroke:colors.spine,lineWidth:2.2,shadowColor:'#76b90026',shadowBlur:12},muted:{opacity:.25}}},
        edge:{type:'cubic-vertical',state:{selected:{stroke:colors.spine,lineWidth:2.2,opacity:1,labelText:d=>d.data.links.length>1?'×'+d.data.links.length:''},muted:{opacity:.12}}},combo:{type:'rect'},behaviors:['drag-canvas','zoom-canvas']});
        graph.on('node:click',e=>schedule(()=>clickNode(e.target.id)));graph.on('canvas:click',()=>schedule(async()=>{selected=null;$('[data-find]').value='';idleDetail();await highlight()}));
      }else{await graph.setElementState(Object.fromEntries([...graph.getData().nodes,...graph.getData().edges].map(e=>[e.id,[]])),false);graph.setData({nodes:projected.nodes,edges:projected.edges,combos:projected.combos});graph.setOptions({background:colors.background});graph.setNode({type:'spx-fabric-card',state:{selected:{stroke:colors.spine,lineWidth:2.2},muted:{opacity:.25}}});graph.setEdge({type:'cubic-vertical',state:{selected:{stroke:colors.spine,lineWidth:2.2,opacity:1,labelText:d=>d.data.links.length>1?'×'+d.data.links.length:''},muted:{opacity:.12}}})}
      await graph.render();if(disposed)return;await graph.fitView(undefined,false);if(graph.getZoom()>1)await graph.zoomTo(1,false);const focus=selected?projected.mapping.get(selected):control?null:expanded.size?'combo:'+Array.from(expanded).at(-1):showSpines&&spines.length>6?'device:'+spines[0].id:null;if(focus&&graph.getZoom()<.85){await graph.zoomTo(.85,false);await graph.focusElement(focus,false)}
      await highlight();loading.hidden=true;$('.air-graph-status').textContent=t('当前显示 {count} 个图形节点 · 选择设备查看物理链路',{count:projected.nodes.length});if(selected)showDevice(nodeMap.get(selected));else idleDetail();
    }
    async function clickNode(id){const d=projected.nodes.find(n=>n.id===id)?.data;if(!d)return;if(d.kind==='device'){selected=d.node.id;$('[data-find]').value=selected;showDevice(d.node);await highlight()}else if(d.kind==='control-group'){expanded.add(id);await draw()}else if(d.kind==='su'){expanded.add(d.su);await draw()}else if(d.kind==='hosts'){hostSUs.add(d.su);await draw()}else if(d.kind==='spine-group'){showSpines=true;await draw()}}
    function selectDevice(id){return schedule(async()=>{const n=nodeMap.get(id);if(!n)return;selected=id;if(control)expanded.add(controlBucket(n).id);else if(n.role==='spine')showSpines=true;else{expanded.add(n.su_id??0);if(n.role==='host')hostSUs.add(n.su_id??0)}$('[data-find]').value=id;await draw();await graph.focusElement(projected.mapping.get(id),false)})}
    $('[data-find]').onchange=e=>{if(e.target.value)selectDevice(e.target.value)};
    $('[data-overview]').onclick=()=>schedule(async()=>{expanded.clear();hostSUs.clear();showSpines=!multi&&spines.length<=6;selected=null;$('[data-find]').value='';await draw()});
    $('[data-devices]').onclick=()=>schedule(async()=>{for(const key of control?controlBuckets.map(g=>g.id):sus)expanded.add(key);selected=null;await draw()});
    $('[data-spines]').onclick=()=>schedule(async()=>{showSpines=!showSpines;selected=null;await draw()});
    if(!control)$('[data-hosts]').onchange=e=>{const checked=e.target.checked;schedule(async()=>{for(const su of sus){expanded.add(su);checked?hostSUs.add(su):hostSUs.delete(su)}selected=null;await draw()})};
    $('[data-link-mode]').onchange=()=>{if($('[data-link-mode]').value==='selected'&&!selected)selectDevice(spines[0]?.id||nodes[0]?.id);else schedule(highlight)};
    container.querySelectorAll('[data-zoom]').forEach(b=>b.onclick=()=>schedule(()=>graph.zoomBy(b.dataset.zoom==='+'?1.2:1/1.2,false)));
    $('[data-fit]').onclick=()=>schedule(()=>graph.fitView(undefined,false));
    $('[data-export]').onclick=()=>schedule(async()=>{const data=await graph.toDataURL({mode:'overall',type:'image/png'}),a=document.createElement('a');a.href=data;a.download='air-topology.png';a.click()});
    if(!G){loading.textContent=t('拓扑组件未加载，请刷新页面。');container.dataset.graphState='error';return api}
    schedule(draw);return api;
  }
  window.SPXAirGraph={render,get:container=>instances.get(container),destroy:container=>instances.get(container)?.destroy()};
})();
