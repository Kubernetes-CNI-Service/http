'use strict';
(() => {
  const read=key=>{try{return localStorage.getItem(key)}catch{return null}};
  const write=(key,value)=>{try{localStorage.setItem(key,value)}catch{}};
  const root=document.documentElement;
  let language=read('spx-language')==='en'?'en':'zh';
  let theme=read('spx-theme');
  if(!['light','dark'].includes(theme)) theme=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';
  root.dataset.theme=theme;root.lang=language==='en'?'en':'zh-CN';
  let catalog={},errorPatterns=[];
  const escapePattern=text=>text.replace(/[\\^$.*+?()[\]{}|]/g,'\\$&');
  function compileErrorPatterns() {
    errorPatterns=Object.keys(catalog).filter(key=>/\{\w+\}/.test(key)).map(key=>{
      let pattern='^',cursor=0;const fields=[];
      for(const match of key.matchAll(/\{(\w+)\}/g)) {
        pattern+=escapePattern(key.slice(cursor,match.index))+'([\\s\\S]+?)';
        fields.push(match[1]);cursor=match.index+match[0].length;
      }
      return {key,fields,regex:new RegExp(pattern+escapePattern(key.slice(cursor))+'$'),
        specificity:key.replace(/\{\w+\}/g,'').length};
    }).sort((a,b)=>b.specificity-a.specificity);
  }
  function t(source,values={}) {
    const text=language==='en'?(catalog[source]??source):source;
    return text.replace(/\{(\w+)\}/g,(match,key)=>Object.hasOwn(values,key)?String(values[key]):match);
  }
  function error(source,depth=0) {
    source=String(source??'');
    if(language!=='en'||catalog[source]||!/[\u3400-\u9fff]/.test(source)) return t(source);
    // Keep the tenant location while translating the underlying validation error.
    if(depth<4) {
      const command=source.match(/^公共 nv set 第 (\d+) 行：([\s\S]+)$/);
      if(command)return t('公共 nv set 第 {line} 行：{reason}',{line:command[1],reason:error(command[2],depth+1)});
      const tenant=source.match(/^(tenants\[\d+\])：([\s\S]+)$/);
      if(tenant)return tenant[1]+': '+error(tenant[2],depth+1);
      const row=source.match(/^Tenants 第 (\d+) 行：([\s\S]+)$/);
      if(row)return 'Tenants row '+row[1]+': '+error(row[2],depth+1);
    }
    // Trusted catalog templates preserve field names, values and cell locations.
    for(const {regex,key,fields} of errorPatterns) {
      const match=source.match(regex);
      if(match)return t(key,Object.fromEntries(fields.map((field,i)=>
        [field,['field','source'].includes(field)?t(match[i+1]):match[i+1]])));
    }
    if(source.includes('YAML 语法错误')) return 'Invalid YAML syntax. Check indentation, quotes, and brackets.';
    return t('输入校验失败。请检查参数。');
  }
  function translate(container=document) {
    container.querySelectorAll('[data-i18n]').forEach(node=>{node.textContent=t(node.dataset.i18n)});
    for(const attribute of ['placeholder','aria-label','title']) {
      container.querySelectorAll(`[data-i18n-${attribute}]`).forEach(node=>{
        node.setAttribute(attribute,t(node.getAttribute('data-i18n-'+attribute)));
      });
    }
    const select=document.getElementById('language-select');if(select)select.value=language;
    const label=document.getElementById('theme-label');if(label)label.textContent=t(theme==='dark'?'浅色主题':'深色主题');
    const toggle=document.getElementById('theme-toggle');if(toggle)toggle.setAttribute('aria-pressed',String(theme==='dark'));
  }
  const api={t,error,translate,get language(){return language},get theme(){return theme},
    date:value=>new Date(value).toLocaleString(language==='en'?'en-US':'zh-CN'),
    number:value=>Number(value).toLocaleString(language==='en'?'en-US':'zh-CN')};
  api.ready=fetch('/assets/translations.json').then(response=>{
    if(!response.ok)throw new Error('Translation catalog unavailable');return response.json();
  }).then(data=>{catalog=data;compileErrorPatterns()});
  window.SPXUI=api;
  document.addEventListener('DOMContentLoaded',async()=>{
    await api.ready;translate();
    document.getElementById('language-select').addEventListener('change',event=>{
      language=event.target.value==='en'?'en':'zh';write('spx-language',language);
      root.lang=language==='en'?'en':'zh-CN';translate();window.dispatchEvent(new Event('spx-language-change'));
    });
    document.getElementById('theme-toggle').addEventListener('click',()=>{
      theme=theme==='dark'?'light':'dark';write('spx-theme',theme);root.dataset.theme=theme;translate();
    });
  });
})();
