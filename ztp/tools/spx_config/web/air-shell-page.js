'use strict';
(async()=>{
  const $=id=>document.getElementById(id),UI=window.SPXUI;await UI.ready;const t=(key,values)=>UI.t(key,values);
  const query=new URLSearchParams(location.search),profileId=query.get('profile_id'),simulationId=query.get('simulation_id'),nodeId=query.get('node_id'),role=query.get('login_role');
  let consoleSession=null,connecting=false,epoch=0,status={state:'connecting',message:''};
  async function api(path,payload,method){
    const r=await fetch(path,{method:method||(payload===undefined?'GET':'POST'),credentials:'same-origin',
      ...(payload===undefined?{}:{headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})});
    const data=await r.json();if(!r.ok)throw new Error(UI.error(data.error||'AIR request failed'));return data;
  }
  function setStatus(state,message){status={state,message};$('shell-state').dataset.state=state;$('shell-status').textContent=message;
    $('shell-disconnect').disabled=state!=='connected';$('shell-reconnect').disabled=state==='connecting';}
  async function connect(){if(connecting)return;connecting=true;const current=++epoch;
    try{
      if(consoleSession)await consoleSession.dispose();consoleSession=null;$('shell-terminal').replaceChildren();
      setStatus('connecting',t('正在连接 Shell…'));
      if(!profileId||!simulationId||!nodeId||!['switch','host','oob'].includes(role))throw new Error(t('请选择 AIR 实例、节点和登录类型。'));
      const auth=await api('/api/auth/state');if(!auth.user)throw new Error(t('请先在 AIR 管理页面登录，再点击重新连接。'));
      const detail=await api('/api/air/simulations/'+encodeURIComponent(simulationId)+'?profile_id='+encodeURIComponent(profileId));
      const node=detail.nodes.find(n=>n.id===nodeId);if(!node)throw new Error(t('目标节点不在所选 AIR 实例中。'));
      $('shell-node').textContent=node.name;$('shell-simulation').textContent=detail.name;
      $('shell-metadata').textContent=(node.management_interfaces?.eth0?.ip||'')+' · '+(role==='switch'?'Switch':role==='host'?'GPU Node':'OOB');
      document.title=node.name+' · AIR Shell';
      consoleSession=window.SPXAirConsole.create($('shell-terminal'),{api,t,onStatus:(...args)=>{if(current===epoch)setStatus(...args)}});
      await consoleSession.connect({profile_id:profileId,profile_revision:detail.profile_revision,simulation_id:simulationId,node_id:nodeId,login_role:role});
    }catch(error){setStatus('error',error.message)}finally{connecting=false}
  }
  $('shell-reconnect').onclick=connect;$('shell-disconnect').onclick=()=>consoleSession?.close();
  $('shell-font-smaller').onclick=()=>consoleSession?.font(-1);$('shell-font-larger').onclick=()=>consoleSession?.font(1);
  window.addEventListener('spx-language-change',()=>{
    if(status.state==='connected')setStatus('connected',t('已连接；关闭页面将断开 Shell。'));
    else if(status.state==='closed')setStatus('closed',t('Shell 已断开。'));
  });
  await connect();
})();
