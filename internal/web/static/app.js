'use strict';
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
let csrf = '', snapshot = null, poller = null, latestJob = '', lastTouch = 0;
const titles = {overview:'概览',sites:'站点管理',certs:'SSL 证书',dns:'DNS 配置',settings:'系统设置'};
const actions = {'settings':'保存 ACME 设置','profile':'保存 DNS 配置','init':'初始化 Nginx','site.add':'应用站点','site.toggle':'更新站点状态','site.remove':'移除站点','cert.issue':'申请证书','cert.renew':'检查证书续期','cert.delete':'删除本机证书并停止其续期','dns.sync':'同步 DNS','timer.install':'安装续期任务','selinux.setup':'配置 SELinux','recover':'恢复配置','ip.detect':'检测公网 IP'};
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;}
function notify(message,error=false){const n=$('#notice');n.textContent=message;n.className='notice'+(error?' danger':'');}
async function api(path,data){
  let res;
  try{res=await fetch('/api/'+path,{method:data===undefined?'GET':'POST',headers:data===undefined?{}:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:data===undefined?undefined:JSON.stringify(data),credentials:'same-origin'});}catch(e){throw Error('无法连接控制台。请检查终端是否仍在运行、SSH 转发或会话是否已到期。');}
  const obj=await res.json();if(!res.ok){if(res.status===401){showLogin();}throw Error(obj.error||'请求失败');}return obj;
}
function showLogin(){clearInterval(poller);csrf='';$('#app').classList.add('hidden');$('#login').classList.remove('hidden');}
async function enter(){
  $('#login').classList.add('hidden');$('#app').classList.remove('hidden');$('#login-error').textContent='';
  await refresh();await jobs();clearInterval(poller);poller=setInterval(()=>jobs().catch(e=>notify(e.message,true)),2500);
}
$('#login-form').addEventListener('submit',async e=>{e.preventDefault();const button=$('button',e.target);button.disabled=true;try{const result=await api('login',{key:e.target.elements.key.value});e.target.reset();csrf=result.csrf;await enter();}catch(err){$('#login-error').textContent=err.message;}finally{button.disabled=false;}});
$('#logout').onclick=async()=>{try{await api('logout',{});}catch(e){}showLogin();};
$('#shutdown').onclick=async()=>{if(!confirm('关闭临时管理控制台？当前操作完成后进程退出，网站继续运行。'))return;try{await api('shutdown',{});showLogin();$('#login-error').textContent='控制台正在关闭。再次使用时请在 VPS 上运行 ngm web。';}catch(e){notify(e.message,true);}};
function view(name){$$('.view').forEach(e=>e.classList.toggle('hidden',e.id!=='view-'+name));$$('nav button').forEach(e=>e.classList.toggle('selected',e.dataset.view===name));$('#page-title').textContent=titles[name];}
$$('[data-view]').forEach(b=>b.onclick=()=>view(b.dataset.view));
function badge(text,good){return el('span',text,'badge '+(good?'good':'bad'));}
function date(text){return new Date(text).toLocaleString('zh-CN',{hour12:false});}
function empty(tbody,count){if(!count){const tr=el('tr'),td=el('td','尚无记录。','empty');td.colSpan=tbody.closest('table').querySelectorAll('thead th').length;tr.append(td);tbody.append(tr);}}
function cell(tr,node){const td=el('td');td.append(typeof node==='string'?document.createTextNode(node):node);tr.append(td);return td;}
function button(text,fn,danger=false){const b=el('button',text,'secondary'+(danger?' text-danger':''));b.type='button';b.onclick=fn;return b;}
function render(){
  const {config,state,environment:env}=snapshot;const sites=Object.values(state.sites),certs=Object.values(state.certificates),profiles=Object.entries(config.profiles);
  const renewal=snapshot.renewal||{};
  const renewalOK=renewal.known&&renewal.enabled&&renewal.active&&renewal.last_result!=='unknown';
  $$('.renewal-badge').forEach(e=>{e.textContent=!renewal.known?'状态未知':!renewal.installed?'未安装':renewalOK?'已开启':'需要检查';e.className='badge renewal-badge '+(renewalOK?'good':'bad');});
  $$('.renewal-message').forEach(e=>e.textContent=renewal.message||'尚未取得状态');
  $$('.renewal-details').forEach(e=>{e.replaceChildren();const result=renewal.service_state==='activating'?'正在检查 / 续期':renewal.last_result==='unknown'?'无法查询':!renewal.last_result?'尚无执行记录':renewal.last_result==='success'&&renewal.exit_code==='0'?'成功（不代表每次都需签发新证书）':renewal.last_result+'，退出码 '+renewal.exit_code;[['下次检查（服务器时间）',renewal.next_check||'未安排'],['上次触发（服务器时间）',renewal.last_check||'尚未触发'],['最近执行结果',result]].forEach(([k,v])=>{const row=el('div');row.append(el('dt',k),el('dd',v));e.append(row);});});
  $('#stat-sites').textContent=sites.length;$('#stat-certs').textContent=certs.length;$('#stat-profiles').textContent=profiles.length;$('#site-count').textContent=sites.length+' 个站点';
  const soon=certs.filter(c=>new Date(c.expires_at)-Date.now()<14*86400000).length;$('#cert-summary').textContent=soon?soon+' 张证书临近到期，请检查续期任务':renewalOK?'自动续期已开启':'请在 SSL 证书页检查自动续期状态';
  const status=$('#server-status');status.textContent=env.nginx_active?'● Nginx 运行中':'○ Nginx 未运行';status.className='badge '+(env.nginx_active?'good':'bad');$('#recovery').classList.toggle('hidden',!snapshot.recovery_needed);
  const dl=$('#environment');dl.replaceChildren();[['操作系统',env.name||env.os],['架构',env.arch],['包管理器',env.package_manager||'未识别'],['执行权限',env.root?'root':'普通用户（系统操作需要 root）'],['Nginx',env.nginx||'未安装'],['服务管理',env.systemd?'systemd':'未检测到 systemd']].forEach(([k,v])=>{const row=el('div');row.append(el('dt',k),el('dd',v));dl.append(row);});
  $$('.profile-select').forEach(s=>{const old=s.value;s.replaceChildren();for(const [name,p] of profiles){const o=el('option',name+' · '+p.zone);o.value=name;s.append(o);}if(profiles.some(([n])=>n===old))s.value=old;else s.value=config.default_profile;});
  const sr=$('#site-rows');sr.replaceChildren();sites.sort((a,b)=>a.domain.localeCompare(b.domain)).forEach(s=>{const tr=el('tr'),info=el('div');info.append(el('strong',s.domain),el('small',s.upstream));cell(tr,info);cell(tr,s.profile);cell(tr,badge(s.enabled?'已启用':'已停用',s.enabled));const ops=el('div');ops.append(button('编辑',()=>{const f=$('#site-form');f.elements.domain.value=s.domain;f.elements.upstream.value=s.upstream;f.elements.profile.value=s.profile;f.elements.websocket.checked=s.websocket;f.elements.skip_dns.checked=true;view('sites');f.scrollIntoView({behavior:'smooth',block:'start'});}),button(s.enabled?'停用':'启用',()=>submitAction({action:'site.toggle',domain:s.domain,enabled:!s.enabled})),button('移除',()=>{if(confirm('移除站点 '+s.domain+'？DNS 和共用证书将保留。'))submitAction({action:'site.remove',domain:s.domain});},true),button('连同 DNS 移除',()=>{if(confirm('移除 '+s.domain+'，并清理 ngm 创建且未被外部修改的 DNS 记录？'))submitAction({action:'site.remove',domain:s.domain,delete_dns:true});},true));cell(tr,ops);sr.append(tr);});empty(sr,sites.length);
  const cr=$('#cert-rows');cr.replaceChildren();Object.entries(state.certificates).forEach(([id,c])=>{
    const tr=el('tr');cell(tr,c.domains.join(' / '));cell(tr,c.profile);
    const td=cell(tr,date(c.expires_at));if(new Date(c.expires_at)<new Date())td.classList.add('text-danger');
    cell(tr,badge(c.ca.includes('staging')?'测试':'正式',!c.ca.includes('staging')));
    const refs=sites.filter(s=>s.certificate===id).sort((a,b)=>a.domain.localeCompare(b.domain));
    const usage=el('div');if(!refs.length)usage.append(el('span','未引用','muted'));else refs.forEach(s=>usage.append(el('div',s.domain+(s.enabled?'':'（已停用）'))));cell(tr,usage);
    const remove=button('删除',()=>{if(confirm('删除证书 '+c.domains.join(' / ')+'？\n将永久删除本机该证书及其历史版本，并停止其自动续期。此操作不会向 CA 吊销证书，其他证书继续自动续期。'))submitAction({action:'cert.delete',certificate_id:id});},true);
    remove.disabled=refs.length>0;remove.title=refs.length?'证书仍被站点引用，请先移除相关站点':'删除未引用证书并停止其续期';cell(tr,remove);cr.append(tr);
  });empty(cr,certs.length);
  const pr=$('#profile-rows');pr.replaceChildren();profiles.forEach(([name,p])=>{const tr=el('tr');cell(tr,name+(name===config.default_profile?' · 默认':''));cell(tr,(p.provider==='alidns'?'阿里云':'Cloudflare')+' / '+p.zone);cell(tr,p.configured?'已保存 · 隐藏显示':'待配置');cell(tr,button('编辑',()=>{const f=$('#profile-form');f.elements.name.value=name;f.elements.provider.value=p.provider;f.elements.zone.value=p.zone;f.elements.zone_id.value=p.zone_id||'';f.elements.default.checked=name===config.default_profile;['token','access_key_id','access_key_secret','security_token'].forEach(n=>f.elements[n].value='');providerFields();f.scrollIntoView({behavior:'smooth'});}));pr.append(tr);});empty(pr,profiles.length);
  const dr=$('#dns-rows');dr.replaceChildren();const records=Object.values(state.dns);records.forEach(b=>{const tr=el('tr');cell(tr,b.record.name);cell(tr,b.record.type+' / '+b.record.content+(b.record.proxied?' · 代理':''));cell(tr,b.owned?'ngm 创建':'复用外部记录');dr.append(tr);});empty(dr,records.length);
  const settings=$('#settings-form');if(!settings.contains(document.activeElement)){settings.elements.email.value=config.email;settings.elements.accept_tos.checked=config.accept_tos;settings.elements.ca.value=config.acme_directory.includes('staging')?'staging':'production';}
}
async function refresh(){try{snapshot=await api('state');render();}catch(e){notify(e.message,true);}}
$('#refresh').onclick=refresh;
async function submitAction(payload){try{const job=await api('action',payload);notify('已开始：'+(actions[job.action]||job.action)+'。可在下方操作记录查看结果。');await jobs();return job;}catch(e){notify(e.message,true);return null;}}
$$('[data-action]').forEach(b=>b.onclick=()=>{if(b.dataset.action==='selinux.setup'&&!confirm('将持久开启 SELinux httpd_can_network_connect，并为 ngm 数据目录设置配置文件标签。继续？'))return;submitAction({action:b.dataset.action,install:b.dataset.action==='init'});});
function fields(form){const o={};new FormData(form).forEach((v,k)=>o[k]=v);$$('input[type=checkbox]',form).forEach(e=>o[e.name]=e.checked);return o;}
$('#site-form').onsubmit=e=>{e.preventDefault();submitAction({action:'site.add',site:fields(e.target)});};
$('#cert-form').onsubmit=e=>{e.preventDefault();submitAction({action:'cert.issue',...fields(e.target)});};
$('#dns-form').onsubmit=e=>{e.preventDefault();submitAction({action:'dns.sync',...fields(e.target)});};
$('#settings-form').onsubmit=e=>{e.preventDefault();const v=fields(e.target);submitAction({action:'settings',settings:{email:v.email,accept_tos:v.accept_tos,staging:v.ca==='staging'}});};
$('#profile-form').onsubmit=async e=>{e.preventDefault();const v=fields(e.target);const profile={provider:v.provider,zone:v.zone};if(v.provider==='cloudflare'){profile.zone_id=v.zone_id;profile.token=v.token;}else{profile.access_key_id=v.access_key_id;profile.access_key_secret=v.access_key_secret;profile.security_token=v.security_token;}const job=await submitAction({action:'profile',name:v.name,profile,default:v.default});if(job)['token','access_key_id','access_key_secret','security_token'].forEach(n=>e.target.elements[n].value='');};
function providerFields(){const ali=$('#provider').value==='alidns';$$('.cf-field').forEach(e=>e.classList.toggle('hidden',ali));$$('.ali-field').forEach(e=>e.classList.toggle('hidden',!ali));}
$('#provider').onchange=providerFields;
$('#detect-ip').onclick=()=>submitAction({action:'ip.detect'});
async function jobs(){
  if(!csrf)return;const list=(await api('jobs'))||[];const root=$('#jobs');root.replaceChildren();
  if(!list.length){root.append(el('p','暂无操作，准备就绪。','empty'));return;}
  const busy=list.some(j=>j.status==='running');$$('form:not(#login-form) button[type=submit],[data-action],#detect-ip').forEach(b=>b.disabled=busy);
  [...list].reverse().forEach(j=>{const row=el('div',undefined,'job'),head=el('div',undefined,'job-head');head.append(badge({running:'执行中',success:'已完成',failed:'失败'}[j.status],j.status==='success'),el('span',actions[j.action]||j.action),el('time',date(j.started)));row.append(head);if(j.error)row.append(el('pre',j.error));if(j.result)row.append(el('p',j.result,'muted fine'));root.append(row);});
  const last=list[list.length-1],signature=last.id+'/'+last.status;
  if(signature!==latestJob){latestJob=signature;if(last.status!=='running'){if(last.action==='ip.detect'&&last.result){$('#site-form').elements.ip.value=last.result;notify('检测到公网 IP：'+last.result+'，请核对是否为本机公网入口。');}else notify((actions[last.action]||last.action)+(last.status==='success'?'已完成。':'失败：'+last.error),last.status==='failed');await refresh();}}
}
function touch(){if(!csrf||Date.now()-lastTouch<15000)return;lastTouch=Date.now();api('touch',{}).catch(()=>{});}
document.addEventListener('pointerdown',touch);document.addEventListener('keydown',touch);
(async()=>{try{const s=await api('session');csrf=s.csrf;await enter();}catch(e){showLogin();}})();
