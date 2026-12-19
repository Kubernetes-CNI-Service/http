'use strict';
window.SPXAirConsole={create(box,{api,t,onStatus}){
  const family='ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
  const term=new window.Terminal({cols:100,rows:28,cursorBlink:true,fontSize:14,fontFamily:family,lineHeight:1.25,
    scrollback:5000,disableStdin:true,theme:{background:'#0c1319',foreground:'#e1e9ed',cursor:'#a3d95b',selectionBackground:'#426a8055'}});
  term.open(box);
  let sid=null,closed=false,timer=null,busy=false,input='',seq=0,fontSize=14;
  const measure=document.createElement('canvas').getContext('2d');
  const fit=()=>{if(closed)return;measure.font=fontSize+'px '+family;
    term.resize(Math.max(20,Math.min(500,Math.floor((box.clientWidth-24)/measure.measureText('W').width))),
      Math.max(2,Math.min(500,Math.floor((box.clientHeight-24)/Math.ceil(fontSize*1.25)))));};
  const observer=new ResizeObserver(fit);observer.observe(box);fit();
  const release=async()=>{const id=sid;sid=null;if(id)try{await api('/api/air/shells/'+id,undefined,'DELETE')}catch{}};
  const unload=()=>{if(sid)fetch('/api/air/shells/'+sid,{method:'DELETE',credentials:'same-origin',keepalive:true}).catch(()=>{})};
  window.addEventListener('pagehide',unload);
  const close=async()=>{if(closed)return;closed=true;clearTimeout(timer);observer.disconnect();term.options.disableStdin=true;
    window.removeEventListener('pagehide',unload);await release();onStatus('closed',t('Shell 已断开。'));};
  const pump=async()=>{if(closed||busy||!sid)return;busy=true;const chunk=Array.from(input).slice(0,2048).join('');input=input.slice(chunk.length);
    try{const result=await api('/api/air/shells/'+sid,{input:chunk,seq:++seq,cols:term.cols,rows:term.rows});if(closed)return;
      if(result.output)term.write(Uint8Array.from(atob(result.output),c=>c.charCodeAt(0)));
      if(result.closed){await close();return}
      timer=setTimeout(pump,input||result.output?100:400);
    }catch(error){if(!closed){term.options.disableStdin=true;await release();onStatus('error',error.message)}}
    finally{busy=false}};
  term.onData(data=>{if(closed||!sid)return;if(input.length+data.length>32768){onStatus('connected',t('输入过长，请分段粘贴。'));return}
    input+=data;clearTimeout(timer);pump()});
  return {
    async connect(payload){onStatus('connecting',t('正在连接 Shell…'));
      try{const session=await api('/api/air/shells',payload);if(closed){await api('/api/air/shells/'+session.id,undefined,'DELETE');return}
        sid=session.id;term.options.disableStdin=false;onStatus('connected',t('已连接；关闭页面将断开 Shell。'));fit();term.focus();pump()}
      catch(error){if(!closed)onStatus('error',error.message)}},
    close,
    async dispose(){await close();term.dispose()},
    font(delta){fontSize=Math.max(11,Math.min(22,fontSize+delta));term.options.fontSize=fontSize;fit();term.focus()},
    focus(){term.focus()}
  };
}};
