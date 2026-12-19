'use strict';
// Web accounts are independent of AIR connection profiles and device credentials.
window.SPXAccount={create({api,getAuth,reloadAuth,signedIn,signedOut}){
  const $=id=>document.getElementById(id),UI=window.SPXUI,t=(key,values)=>UI.t(key,values);
  const state={tab:'profile',busy:false,feedback:null,users:null,usersLoading:false,userId:null,epoch:0};
  const text=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const password=(id,name,label,autocomplete='new-password',minimum=5)=>`<label class="account-field"><span data-i18n="${label}">${t(label)}</span><span class="account-password-input"><input id="${id}" name="${name}" type="password" autocomplete="${autocomplete}" minlength="${minimum}" maxlength="1024" required><button type="button" class="account-reveal" data-reveal="${id}" aria-controls="${id}" aria-pressed="false">${t('显示密码')}</button></span></label>`;
  document.body.insertAdjacentHTML('beforeend',`<dialog id="account-dialog" class="account-dialog" aria-labelledby="account-title" aria-describedby="account-note">
    <header class="account-header"><div><p class="account-eyebrow">FABRIC STUDIO</p><h2 id="account-title"></h2><p id="account-note"></p></div><button type="button" id="account-close" class="account-close" aria-label="${t('关闭')}" data-i18n-aria-label="关闭">×</button></header>
    <p id="account-error" class="account-feedback" role="status" aria-live="polite" hidden></p>
    <form id="account-form" class="account-form">
      <label class="account-field"><span data-i18n="用户名">${t('用户名')}</span><input id="account-login-username" name="username" autocomplete="username" required maxlength="80"></label>
      ${password('account-login-password','password','密码','current-password',1)}
      <div id="account-setup-confirm" hidden>${password('account-setup-password-confirm','password_confirm','确认密码')}</div>
      <label id="account-setup-field" class="account-field" hidden><span data-i18n="首次设置令牌">${t('首次设置令牌')}</span><input name="setup_token" type="password" autocomplete="off"></label>
      <button type="submit" class="button primary account-submit" id="account-submit"></button>
    </form>
    <div id="account-signed-in" hidden>
      <div class="account-identity"><span id="account-avatar" class="account-avatar" aria-hidden="true"></span><div><strong id="account-username"></strong><span id="account-role" class="account-role"></span></div><button type="button" class="text-button" id="account-logout" data-i18n="退出登录">${t('退出登录')}</button></div>
      <div class="account-tabs" role="tablist" aria-label="${t('账户管理')}" data-i18n-aria-label="账户管理">
        <button type="button" role="tab" id="account-tab-profile" data-account-tab="profile" aria-controls="account-panel-profile" data-i18n="账户信息">${t('账户信息')}</button>
        <button type="button" role="tab" id="account-tab-password" data-account-tab="password" aria-controls="account-panel-password" data-i18n="修改登录密码">${t('修改登录密码')}</button>
        <button type="button" role="tab" id="account-tab-users" data-account-tab="users" aria-controls="account-panel-users" data-i18n="用户管理" hidden>${t('用户管理')}</button>
      </div>
      <section id="account-panel-profile" role="tabpanel" aria-labelledby="account-tab-profile" class="account-panel"><dl class="account-details"><div><dt data-i18n="用户名">${t('用户名')}</dt><dd id="account-detail-username"></dd></div><div><dt data-i18n="账户角色">${t('账户角色')}</dt><dd id="account-detail-role"></dd></div><div><dt data-i18n="登录方式">${t('登录方式')}</dt><dd data-i18n="用户名和密码">${t('用户名和密码')}</dd></div></dl></section>
      <section id="account-panel-password" role="tabpanel" aria-labelledby="account-tab-password" class="account-panel" hidden>
        <p class="account-help" data-i18n="密码至少 5 个字符。更新后请使用新密码重新登录。">${t('密码至少 5 个字符。更新后请使用新密码重新登录。')}</p>
        <form id="account-password-form" class="account-form">
          ${password('account-old-password','old_password','当前密码','current-password',1)}
          <div class="account-two-fields">${password('account-new-password','new_password','新密码')}${password('account-new-password-confirm','password_confirm','确认新密码')}</div>
          <div class="account-actions"><button type="submit" class="button primary" id="account-password-submit" data-i18n="更新密码">${t('更新密码')}</button></div>
        </form>
      </section>
      <section id="account-panel-users" role="tabpanel" aria-labelledby="account-tab-users" class="account-panel" hidden>
        <div class="account-users-layout"><div class="account-users-list"><div class="account-section-heading"><h3 data-i18n="用户列表">${t('用户列表')}</h3><button type="button" id="account-users-refresh" class="text-button" data-i18n="刷新">${t('刷新')}</button></div><p id="account-users-status" class="account-help" role="status"></p><div class="account-table-scroll"><table><thead><tr><th data-i18n="用户名">${t('用户名')}</th><th data-i18n="账户角色">${t('账户角色')}</th></tr></thead><tbody id="account-users-rows"></tbody></table></div></div>
        <form id="account-user-form" class="account-form account-create-user"><h3 data-i18n="创建用户">${t('创建用户')}</h3><p class="account-help" data-i18n="新建账户使用普通用户角色。">${t('新建账户使用普通用户角色。')}</p>
          <label class="account-field"><span data-i18n="用户名">${t('用户名')}</span><input name="username" autocomplete="off" required maxlength="80"></label>
          ${password('account-user-password','password','初始密码')}${password('account-user-password-confirm','password_confirm','确认密码')}
          <button type="submit" class="button primary" id="account-user-submit" data-i18n="创建用户">${t('创建用户')}</button>
        </form></div>
      </section>
    </div>
  </dialog>`);
  const dialog=$('account-dialog');
  function feedback(key='',kind='error',values={}){
    state.feedback=key?{key,kind,values}:null;renderFeedback();
  }
  function renderFeedback(){
    const f=state.feedback,node=$('account-error');node.hidden=!f;
    node.textContent=f?(f.kind==='error'?UI.error(f.key):t(f.key,f.values)):'';
    node.dataset.kind=f?.kind||'';node.setAttribute('role',f?.kind==='error'?'alert':'status');
  }
  function clearPasswords(){
    dialog.querySelectorAll('input[type=password],input[data-password-visible]').forEach(input=>{input.value='';input.type='password';delete input.dataset.passwordVisible});
    dialog.querySelectorAll('[data-reveal]').forEach(button=>{button.textContent=t('显示密码');button.setAttribute('aria-pressed','false')});
  }
  function renderUsers(){
    const me=getAuth()?.user;
    $('account-users-status').textContent=state.usersLoading?t('正在载入用户…'):state.users?t('共 {count} 个账户',{count:state.users.length}):'';
    $('account-users-refresh').disabled=state.usersLoading||state.busy;
    $('account-users-rows').innerHTML=(state.users||[]).map(user=>`<tr><td><strong>${text(user.username)}</strong>${user.id===me?.id?`<span class="account-current">${t('当前账户')}</span>`:''}</td><td><span class="account-user-role ${user.admin?'admin':''}">${t(user.admin?'管理员':'普通用户')}</span></td></tr>`).join('');
  }
  async function loadUsers(){
    if(!getAuth()?.user?.admin||state.usersLoading)return;
    const epoch=state.epoch;state.usersLoading=true;renderUsers();
    try{const users=await api('/api/auth/users');if(epoch===state.epoch){state.users=users;renderUsers()}}
    catch(error){if(epoch===state.epoch)feedback(error.message)}
    finally{if(epoch===state.epoch){state.usersLoading=false;renderUsers()}}
  }
  function showTab(tab,clear=true){
    if(tab==='users'&&!getAuth()?.user?.admin)tab='profile';state.tab=tab;
    for(const button of dialog.querySelectorAll('[data-account-tab]')){
      const selected=button.dataset.accountTab===tab;
      button.setAttribute('aria-selected',String(selected));button.tabIndex=selected?0:-1;
      $('account-panel-'+button.dataset.accountTab).hidden=!selected;
    }
    if(clear)feedback();
    if(tab==='users'&&!state.users&&!state.usersLoading)loadUsers();
  }
  function render(){
    const auth=getAuth();if(!auth)return;
    const user=auth.user,setup=!!auth.setup_required;
    if((user?.id||null)!==state.userId){
      state.userId=user?.id||null;state.epoch++;state.users=null;state.usersLoading=false;state.tab='profile';clearPasswords();
    }
    dialog.dataset.state=user?'signed-in':setup?'setup':'login';
    $('account-title').textContent=t(user?'账户管理':setup?'创建管理员':'欢迎登录');
    $('account-note').textContent=t(user?'管理你的 Web 账户和登录密码。':setup?
      '首次设置需要 WSL 数据卷 access/setup-token 中的令牌。密码至少 5 个字符。':'使用 Fabric Studio 的用户名和密码登录。');
    $('account-button').textContent=user?.username||t('登录');
    $('account-button').setAttribute('aria-label',user?t('打开账户管理'):t('登录'));
    $('account-form').hidden=!!user;$('account-signed-in').hidden=!user;
    $('account-setup-field').hidden=!setup;
    $('account-form').elements.setup_token.required=setup;
    $('account-form').elements.setup_token.disabled=!setup;
    $('account-setup-confirm').hidden=!setup;
    $('account-setup-password-confirm').disabled=!setup;
    $('account-login-password').minLength=setup?5:1;
    $('account-login-password').autocomplete=setup?'new-password':'current-password';
    $('account-submit').textContent=t(state.busy?'正在提交…':setup?'创建管理员':'登录');
    $('account-close').hidden=!!auth.required&&!user;
    $('account-close').disabled=state.busy;
    $('account-username').textContent=user?.username||'';
    $('account-avatar').textContent=user?.username?.slice(0,1).toUpperCase()||'';
    for(const id of ['account-role','account-detail-role'])$(id).textContent=t(user?.admin?'管理员':'普通用户');
    $('account-detail-username').textContent=user?.username||'';
    $('account-tab-users').hidden=!user?.admin;
    $('account-user-form').hidden=!user?.admin;
    for(const button of dialog.querySelectorAll('button[type=submit],[data-account-tab],#account-logout'))button.disabled=state.busy;
    showTab(state.tab,false);renderUsers();renderFeedback();
    if(!user&&auth.required&&!dialog.open)dialog.showModal();
  }
  function open(){feedback();render();if(!dialog.open)dialog.showModal()}
  async function submit(action){
    if(state.busy)return;state.busy=true;feedback();render();dialog.setAttribute('aria-busy','true');
    try{await action()}catch(error){feedback(error.message)}
    finally{state.busy=false;dialog.setAttribute('aria-busy','false');render()}
  }
  function confirmPassword(value,confirmation){
    if(value===confirmation)return true;feedback('两次输入的密码不一致。');return false;
  }
  $('account-form').onsubmit=e=>{
    e.preventDefault();const f=e.target,setup=getAuth().setup_required;
    const credentials={username:f.elements.username.value,password:f.elements.password.value};
    if(setup&&!confirmPassword(credentials.password,f.elements.password_confirm.value))return;
    const token=f.elements.setup_token.value;
    submit(async()=>{
      if(setup)await api('/api/auth/setup',{...credentials,setup_token:token});
      await api('/api/auth/login',credentials);f.reset();await reloadAuth();dialog.close();await signedIn();
    });
  };
  $('account-password-form').onsubmit=e=>{
    e.preventDefault();const f=e.target;
    const payload={old_password:f.elements.old_password.value,new_password:f.elements.new_password.value};
    if(!confirmPassword(payload.new_password,f.elements.password_confirm.value))return;
    const username=getAuth().user.username;
    submit(async()=>{
      await api('/api/auth/password',payload);f.reset();await reloadAuth();
      $('account-login-username').value=username;
      feedback('密码已更新，请使用新密码重新登录。','success');$('account-login-password').focus();
    });
  };
  $('account-user-form').onsubmit=e=>{
    e.preventDefault();const f=e.target,payload={username:f.elements.username.value,password:f.elements.password.value};
    if(!confirmPassword(payload.password,f.elements.password_confirm.value))return;
    submit(async()=>{
      await api('/api/auth/users',payload);f.reset();clearPasswords();state.users=null;await loadUsers();
      feedback('用户 {username} 已创建。','success',{username:payload.username});
    });
  };
  $('account-logout').onclick=()=>submit(async()=>{await api('/api/auth/logout',{});clearPasswords();signedOut()});
  $('account-button').onclick=open;
  $('account-close').onclick=()=>{if(!state.busy&&(!getAuth()?.required||getAuth()?.user))dialog.close()};
  dialog.addEventListener('cancel',e=>{if(state.busy||getAuth()?.required&&!getAuth()?.user)e.preventDefault()});
  dialog.addEventListener('close',()=>{clearPasswords();feedback()});
  dialog.querySelectorAll('[data-reveal]').forEach(button=>button.onclick=()=>{
    const input=$(button.dataset.reveal),visible=input.type==='password';
    input.type=visible?'text':'password';if(visible)input.dataset.passwordVisible='1';else delete input.dataset.passwordVisible;
    button.textContent=t(visible?'隐藏密码':'显示密码');button.setAttribute('aria-pressed',String(visible));
  });
  dialog.querySelectorAll('[data-account-tab]').forEach(button=>{
    button.onclick=()=>showTab(button.dataset.accountTab);
    button.onkeydown=e=>{
      if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();
      const tabs=[...dialog.querySelectorAll('[data-account-tab]')].filter(b=>!b.hidden),index=tabs.indexOf(button);
      const next=e.key==='Home'?0:e.key==='End'?tabs.length-1:(index+(e.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;
      tabs[next].click();tabs[next].focus();
    };
  });
  $('account-users-refresh').onclick=loadUsers;
  window.addEventListener('spx-language-change',()=>{
    render();for(const button of dialog.querySelectorAll('[data-reveal]'))button.textContent=t($(button.dataset.reveal).type==='password'?'显示密码':'隐藏密码');
  });
  return {render,open};
}};
