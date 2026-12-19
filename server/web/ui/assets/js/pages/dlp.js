/* dlp.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
const themeToggle=document.getElementById('themeToggle');
function syncThemeToggle(){const light=document.documentElement.dataset.theme==='light';themeToggle?.setAttribute('aria-pressed',light?'true':'false');themeToggle?.setAttribute('aria-label',light?'Aktifkan mode gelap':'Aktifkan mode terang');}
themeToggle?.addEventListener('click',()=>{const next=document.documentElement.dataset.theme==='light'?'dark':'light';document.documentElement.dataset.theme=next;localStorage.setItem('cakra-theme',next);syncThemeToggle();});
syncThemeToggle();
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let DLP={},SOAR={},SIEM={};
let ROLE='';const can=set=>set.includes(ROLE);
const FLOW_ROLES=['superadmin','admin','operator','supervisor'],CASE_ROLES=[...FLOW_ROLES,'investigator'];
// CAKRA-41 (U4): tuning is changed by admin and operator only
// (/api/dlp/tuning also needs the default tenant). Locked until /api/me answers.
const OPS_ROLES=['superadmin','admin','operator'];let TENANT='';
const canOps=platform=>can(OPS_ROLES)&&(!platform||ROLE==='superadmin'||TENANT==='default');
function applyOpsRights(){
  document.querySelectorAll('.ops-write').forEach(card=>{
    const ok=canOps(card.dataset.platform==='1');
    card.querySelectorAll('input,select,textarea,button').forEach(e=>{e.disabled=!ok;if(e.matches('button'))e.classList.toggle('hidden',!ok);});
    let note=card.querySelector('.ro-note');
    if(!ok&&!note){note=document.createElement('div');note.className='hint ro-note';note.textContent='Hanya bisa dilihat. Yang bisa mengubah: admin dan operator.';card.querySelector('.card-b').prepend(note);}
    if(note)note.classList.toggle('hidden',ok);
  });
}
const hdr=()=>({'Content-Type':'application/json'});
function toast(msg,ok=true,act){const d=document.createElement('div');d.className='toast '+(ok?'ok':'err');d.textContent=msg;
  if(act){const b=document.createElement('button');b.type='button';b.className='btn small toast-act';b.textContent=act.label;b.onclick=()=>{d.remove();act.fn();};d.append(' ',b);}
  $('#toasts').appendChild(d);setTimeout(()=>d.remove(),act?8000:4200);}
async function api(path,opt={}){
  const r=await fetch(path,{...opt,headers:{...hdr(),...(opt.headers||{})}});
  if(r.status===401){location.href='index.html';return null;}
  const j=await r.json().catch(()=>null);
  if(!r.ok){if(r.status!==403||opt.method)toast((j&&(j.detail||j.error))||('HTTP '+r.status),false);return null;}
  return j;
}
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID'):'—';
const ago=t=>{if(!t)return '—';const d=Math.max(0,Date.now()/1000-t);if(d<60)return Math.floor(d)+'s';if(d<3600)return Math.floor(d/60)+'m';if(d<86400)return Math.floor(d/3600)+'h';return Math.floor(d/86400)+'d';};
const fmtBytes=n=>{n=Number(n||0);if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(2)+' MB';};
// words for server codes: one dictionary in garuda.js (CAKRA-41 U9)
const L=(kind,v)=>window.Cakra?Cakra.label(kind,v):(v??'—');
const sevTag=s=>{const v=String(s||'').toLowerCase();const c=v==='critical'||v==='high'?'bad':v==='medium'?'warn':'info';return `<span class="tag ${c}">${esc(L('severity',v))}</span>`;};

function showTab(name){
  document.querySelectorAll('.tab').forEach(t=>{t.classList.toggle('active',t.dataset.tab===name);t.setAttribute('aria-selected',String(t.dataset.tab===name));});
  document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='panel-'+name));
  history.replaceState({},'','#'+name);
}
// CAKRA-72: tab roles, so aria-selected from showTab() is a valid attribute (axe)
document.querySelector('.workspace-tabs')?.setAttribute('role','tablist');
document.querySelector('.workspace-tabs')?.setAttribute('aria-label','Bagian DLP');
document.querySelectorAll('.tab').forEach(t=>{t.setAttribute('role','tab');t.setAttribute('aria-selected',String(t.classList.contains('active')));t.onclick=()=>showTab(t.dataset.tab);});
if(location.hash&&document.getElementById('panel-'+location.hash.slice(1)))showTab(location.hash.slice(1));
// CAKRA-41 (U23): dlp.html#insiden-95 opens incident 95 (link from Admin > Papan alert)
const INC_LINK=/^#insiden-(\d+)$/.exec(location.hash);
if(INC_LINK){showTab('insiden');setTimeout(()=>loadIncident(Number(INC_LINK[1])),0);}
else if(location.hash&&!document.getElementById('panel-'+location.hash.slice(1)))history.replaceState({},'',location.pathname+location.search);

async function refreshAll(){
  const [d,s,si]=await Promise.all([api('/api/dlp/state'),api('/api/soar/state'),api('/api/siem/state')]);
  if(d)DLP=d; if(s)SOAR=s; if(si)SIEM=si;
  renderIncidents();renderSummary();renderVectors();renderSuppressions();renderPlaybooks();renderInsider();renderTuning();renderDomains();loadFlow(true);loadReasons();
}
let rsSeq=0;
async function loadReasons(){
  const seq=++rsSeq,o=await api('/api/dlp/reasons?period='+encodeURIComponent($('#rs-period').value));
  if(!o||seq!==rsSeq)return;
  const rows=o.reasons||[];
  $('#rs-meta').textContent=`· ${o.events.total} event, ${o.events.audit} mode audit · ${o.drops.total} dibuang dari ${o.drops.hosts} PC`;
  $('#rs-empty').classList.toggle('hidden',rows.length>0);
  if(!rows.length)Cakra.state('#rs-empty','empty',{text:'Belum ada data alasan keputusan dari PC pada periode ini',retry:loadReasons,compact:true});
  $('#rs-body').innerHTML=rows.map(r=>`<tr><td class="mono"><span class="tag ${r.code.startsWith('PASS_')?'ok':'info'}">${esc(r.code)}</span></td>
    <td class="mono">${Number(r.events)}</td><td class="mono">${Number(r.drops)}</td><td class="mono">${Number(r.total)}</td></tr>`).join('');
}

function renderTuning(){
  const t=(DLP.settings||{}).tuning||{};
  const map={'t-email-risk':'email_risk_min','t-email-high':'email_require_high','t-web-risk':'web_risk_min',
    't-volume-hits':'volume_hits','t-volume-window':'volume_window','t-volume-policies':'volume_policies',
    't-endpoint-risk':'endpoint_risk_min','t-endpoint-conf':'endpoint_confidence_min'};
  for(const [id,k] of Object.entries(map)){const el=$('#'+id);if(el&&t[k]!==undefined)el.value=t[k];}
}

async function saveTuning(){
  const body={email_risk_min:Number($('#t-email-risk').value),email_require_high:Number($('#t-email-high').value),
    web_risk_min:Number($('#t-web-risk').value),volume_hits:Number($('#t-volume-hits').value),
    volume_window:Number($('#t-volume-window').value),volume_policies:Number($('#t-volume-policies').value),
    endpoint_risk_min:Number($('#t-endpoint-risk').value),
    endpoint_confidence_min:Number($('#t-endpoint-conf').value)};
  const o=await api('/api/dlp/tuning',{method:'PUT',body:JSON.stringify(body)});
  if(o){toast('tuning disimpan');refreshAll();}
}

/* CAKRA-83: which malware detector raised the alert, in plain words */
const MW_DET={hash:'daftar hash',defender:'Defender',clamav:'ClamAV',yara:'aturan YARA',macro:'makro Office',amsi:'AMSI',script:'skrip',archive:'isi arsip',pe_static:'ciri program'};
function mwFired(ev){const f=(ev.fired||[]).map(n=>MW_DET[n]||n);return f.length?' · terdeteksi oleh '+esc(f.join(', ')):'';}
function renderSummary(){
  const st=DLP.stats||{};
  $('#s-events').textContent=st.events_24h??0;$('#s-blocked').textContent=st.blocked_24h??0;
  $('#s-det').textContent=st.detections_open??0;$('#s-actions').textContent=st.actions_24h??0;
  $('#s-ueba').textContent=st.ueba_high??0;
  $('#s-fp').textContent=(st.fp_rate??0)+'%';$('#s-mttc').textContent=st.mttc_minutes?st.mttc_minutes+'m':'—';
  const dets=DLP.detections||[];$('#det-count').textContent=`(${dets.length})`;
  $('#det-empty').classList.toggle('hidden',dets.length>0);
  $('#det-body').innerHTML=dets.map(d=>`<tr>
    <td class="dim tiny">${fmtTime(d.ts)}</td>
    <td class="mono tiny">${esc(d.rule_id)}${d.rule_id==='DLP-MALWARE-001'?'<div><span class="tag bad">Malware</span></div>':''}</td>
    <td class="mono">${esc(d.entity)}${d.evidence&&(agentText(d.evidence)||d.evidence.agent_incident_id)?`<div class="tiny dim">Menurut agen: ${esc(agentText(d.evidence)||'—')}${d.evidence.agent_incident_id?' · insiden agen '+esc(d.evidence.agent_incident_id):''}</div>`:''}${d.rule_id==='DLP-MALWARE-001'&&d.evidence?`<div class="tiny dim">${d.evidence.quarantined?'dikarantina':'tidak dikarantina'}${d.evidence.origin==='usb'?' · dari USB'+(d.evidence.device?' '+esc(d.evidence.device):''):(d.evidence.origin==='download'?' · dari unduhan':'')}${mwFired(d.evidence)}</div>`:''}</td>
    <td>${sevTag(d.severity)}</td>
    <td><span class="tag ${d.status==='open'?'warn':'ok'}">${esc(L('status',d.status))}</span></td>
    <td class="actions-cell">${incBtn(d.incident_id,'detToIncident',d.id)}${d.status==='open'&&can(CASE_ROLES)?`<button class="btn small" type="button" data-on-click="detStatus" data-args="${CakraAct.args(d.id,"ack")}" title="Sudah dicek, alert tidak lagi dihitung terbuka">Tandai dicek</button> `:''}<button class="btn small" type="button" data-on-click="suppressDet" data-args="${CakraAct.args(d.id)}" title="Tandai false positive dan suppress pola">False positive</button></td>
  </tr>`).join('');
  const acts=DLP.actions||[];$('#act-empty').classList.toggle('hidden',acts.length>0);
  $('#act-body').innerHTML=acts.map(a=>`<tr>
    <td class="dim tiny">${fmtTime(a.ts)}</td><td class="mono tiny">${esc(a.kind)}</td>
    <td class="mono">${esc(a.entity||'—')}</td>
    <td><span class="tag ${a.status==='ok'?'ok':a.status==='skipped'?'info':'bad'}">${esc(L('status',a.status))}</span></td>
    <td class="dim tiny">${esc(a.detail||'')}</td>
  </tr>`).join('');
  const lbls=DLP.labels||[];$('#lbl-empty').classList.toggle('hidden',lbls.length>0);
  $('#lbl-body').innerHTML=lbls.map(l=>`<tr><td><span class="tag info">${esc(l.label)}</span></td>
    <td class="dim tiny">${esc(l.entity||'—')}</td><td class="mono">${l.n??0}</td><td class="dim tiny">${fmtTime(l.last_ts)}</td></tr>`).join('');
}

function renderVectors(){
  const v=(DLP.stats||{}).endpoint_vectors||{};
  for(const k of ['removable','network','cloud','clipboard','chatapp','local']){
    const el=document.getElementById('vec-'+k); if(el)el.textContent=v[k]??0;
  }
}

function renderSuppressions(){
  const sups=DLP.suppressions||[];$('#sup-empty').classList.toggle('hidden',sups.length>0);
  $('#sup-body').innerHTML=sups.map(x=>`<tr><td class="mono dim">#${x.id}</td><td>${esc(L('suppress',x.kind))}</td>
    <td class="mono">${esc(x.value)}</td><td class="mono tiny">${esc(x.policy||'—')}</td>
    <td class="dim tiny">${esc(x.note||'')}</td>
    <td class="actions-cell"><button class="btn small danger" data-on-click="delSuppression" data-args="${CakraAct.args(x.id)}">Hapus</button></td></tr>`).join('');
}

// ── data flow ──
const DIR={out:['Keluar','bad'],in:['Masuk','info'],internal:['Internal','ok'],unknown:['Arah tidak diketahui','warn']};
const PLACE={local:'Folder di PC',network:'Folder jaringan',removable:'USB / media lepas',cloud:'Cloud',web:'Situs web',email:'Email',print:'Printer',clipboard:'Clipboard',chatapp:'Aplikasi chat',app:'Aplikasi',unknown:'Tidak diketahui'};
const place=t=>PLACE[t]||PLACE.unknown;
const FLOW_FILTERS=['direction','origin_type','dest_type','days','origin','dest','person','department','agent_incident'];
// CAKRA-34: the endpoint agent's own verdict, shown as "menurut agen", never used by the server
const AGENT_ACT={block:'Blokir',minta_justifikasi:'Minta justifikasi',justify:'Minta justifikasi',peringatkan:'Peringatkan',warn:'Peringatkan',pantau:'Pantau',monitor:'Pantau',report:'Laporkan',allow:'Izinkan'};
const AGENT_PART={S:'Sensitivitas',J:'Jalur tujuan',P:'Profil pengguna',W:'Waktu'};
function agentText(d){
  const out=[];
  if(d.agent_risk_score!=null){
    const parts=Object.entries(d.agent_risk_breakdown||{}).map(([k,v])=>(AGENT_PART[k]||k)+' '+v);
    out.push('risiko '+d.agent_risk_score+(parts.length?' ('+parts.join(' · ')+')':''));
  }
  if(d.agent_recommended_action)out.push('saran '+(AGENT_ACT[d.agent_recommended_action]||d.agent_recommended_action));
  return out.join(' · ');
}
function agentLine(e){
  const d=e.details||{},txt=agentText(d),id=d.agent_incident_id;
  if(!txt&&!id)return '';
  const why=(d.agent_risk_reasons||[]).join(', ');
  return `<div class="flow-agent"${why?` title="Alasan agen: ${esc(why)}"`:''}>Menurut agen: ${esc(txt||'—')}${id?` · insiden agen <span class="mono">${esc(id)}</span>${Number(e.agent_group)>1?` <button class="btn small" type="button" data-on-click="agentIncident" data-args="${CakraAct.args(String(id))}" title="Tampilkan semua event dengan ID insiden agen ini">${Number(e.agent_group)} event</button>`:''}`:''}</div>`;
}
function agentIncident(id){
  for(const k of FLOW_FILTERS)$('#f-'+k).value=k==='days'?'90':'';
  $('#f-agent_incident').value=String(id||'');loadFlow();
  $('#fl-head').scrollIntoView({block:'start',behavior:'smooth'});
}
let flowSeq=0,FLOW_EVENTS=new Map();
const FLOW_PAGE=25;let flowOffset=0,flowTotal=0;  // CAKRA-77: 25 events per page
for(const [id,types] of [['#f-origin_type',['local','network','removable','cloud','web','email','clipboard','app','unknown']],['#f-dest_type',['removable','network','cloud','print','clipboard','chatapp','local','email','web','unknown']]])
  $(id).innerHTML='<option value="">Semua</option>'+types.map(t=>`<option value="${t}">${place(t)}</option>`).join('');

// CAKRA-54: departments of the web (browser-extension) tokens
api('/api/dlp/departments',{quiet:true}).then(o=>{
  const sel=$('#f-department');if(!o||!sel)return;
  sel.innerHTML='<option value="">Semua</option>'+(o.departments||[]).map(d=>`<option value="${esc(d.code)}">${esc(d.name)}</option>`).join('');
});
async function loadFlow(keepPage){
  if(keepPage!==true)flowOffset=0;  // a filter change starts at page 1
  const seq=++flowSeq,q=new URLSearchParams({limit:String(FLOW_PAGE),offset:String(flowOffset)});
  for(const k of FLOW_FILTERS){const v=$('#f-'+k).value.trim();if(v)q.set(k,v);}
  const ai=$('#f-agent_incident').value,note=$('#fl-agent-note');
  note.classList.toggle('hidden',!ai);note.textContent=ai?'Insiden agen: '+ai:'';
  const o=await api('/api/dlp/flow?'+q);
  if(o&&seq===flowSeq)renderFlow(o);
}

function flowEvent(e,now){
  const d=e.details||{},dir=DIR[e.direction]||DIR.unknown;
  const act=String(e.action||'').toLowerCase(),blocked=['block','quarantine'].includes(act);
  const originPath=e.origin_derived?d.likely_origin_path:d.origin_path;
  const origin=originPath||d.origin_url||e.origin;
  const step=(title,main,subs,cls='')=>`<div class="flow-step ${cls}"><small>${esc(title)}</small>${esc(main)}${subs.filter(Boolean).map(x=>`<small>${esc(x)}</small>`).join('')}</div>`;
  const originTitle=e.origin_derived?'Kemungkinan asal · '+place(e.origin_type):(e.origin_type==='unknown'?'Asal':'Asal · '+place(e.origin_type));
  const target=e.dest||PLACE.unknown;
  return `<div class="flow-meta"><span class="dim">${fmtTime(e.ts)}</span><span class="tag ${dir[1]}">${dir[0]}</span>
      <span class="tag ${blocked?'bad':act==='encrypt'?'warn':'info'}">${esc(L('action',e.action))}</span><span>Risiko ${esc(e.risk_score??'—')}</span>
      <span>${esc(d.policy||'')}</span>${d.sensitive?'<span class="tag warn">sensitif</span>':''}
      ${d.audit===true?'<span class="tag warn" title="Mode audit: hanya lapor">audit</span>':''}${(d.reason_codes||[]).map(c=>`<span class="tag info mono" title="reason_codes">${esc(c)}</span>`).join('')}
      ${d.score!=null&&d.pipeline_version?`<span class="dim" title="Skor${d.strength?' · '+esc(d.strength):''}">skor ${esc(d.score)}</span>`:''}
      ${now===undefined?`<span class="flow-acts">${incBtn(e.incident_id,'evToIncident',e.id,e.incident_shared)}${e.sha256||(e.file_name&&e.host)?`<button class="btn small" type="button" aria-expanded="false" data-file="${Number(e.id)}">Riwayat file</button>`:''}</span>`:''}</div>
    <div class="flow-path">
      ${step(originTitle,origin||(e.origin_type==='unknown'?PLACE.unknown:place(e.origin_type)),[e.origin_derived?'Perkiraan: file yang sama terlihat di sini '+fmtTime(d.likely_origin_ts):'',d.origin_app&&d.origin_app!==origin?'Aplikasi: '+d.origin_app:'',originPath&&d.origin_url&&!e.origin_derived?d.origin_url:''],e.origin_derived?'guess':'')}
      <div class="flow-arrow" aria-hidden="true">→</div>
      ${step('Orang / PC',e.user||e.host||e.src_ip||PLACE.unknown,[e.user?(e.host||e.src_ip):'',d.department?'Departemen: '+d.department:''])}
      <div class="flow-arrow" aria-hidden="true">→</div>
      ${step(e.dest_type==='unknown'?'Tujuan':'Tujuan · '+place(e.dest_type),target,[d.path&&d.path!==target?d.path:'',d.url&&d.url!==target&&e.direction!=='in'?d.url:'',d.destination&&d.destination!==target&&!String(d.path||'').startsWith(d.destination)?d.destination:'',d.encrypted_as?'Disimpan terenkripsi sebagai '+d.encrypted_as:''])}
    </div>${agentLine(e)}`;
}

function renderFlow(o){
  for(const k of ['out','in','internal','unknown'])$('#fl-'+k).textContent=(o.directions||{})[k]??0;
  $('#fl-origin').textContent=o.origin_unknown??0;
  const top=(id,rows,key,typeKey)=>{$(id).innerHTML=rows.length?rows.map(r=>`<button type="button" data-filter="${key}" data-value="${esc(r.name)}"${typeKey&&r.type!=='unknown'?` data-type="${typeKey}" data-type-value="${esc(r.type)}"`:''}><span class="flow-name">${esc(r.name)}${typeKey?`<small class="dim"> · ${esc(place(r.type))}${r.derived?` · ${Number(r.derived)} perkiraan`:''}</small>`:''}</span><b>${Number(r.n)}</b></button>`).join(''):'<div class="dim small">Belum ada data.</div>';};
  top('#top-origins',o.origins||[],'origin','origin_type');
  top('#top-destinations',o.destinations||[],'dest','dest_type');
  top('#top-people',o.people||[],'person','');
  const evs=o.events||[];
  flowTotal=Number(o.total)||0;
  // the list shrank under this page (new filter result, deleted rows): go back to the last page
  if(!evs.length&&flowOffset>0&&flowTotal>0){flowOffset=Math.floor((flowTotal-1)/FLOW_PAGE)*FLOW_PAGE;loadFlow(true);return;}
  const n=x=>x.toLocaleString('id-ID'),pages=Math.max(1,Math.ceil(flowTotal/FLOW_PAGE)),pg=Math.floor(flowOffset/FLOW_PAGE)+1;
  $('#fl-count').textContent=!evs.length?'(0)':flowTotal>FLOW_PAGE?`(${n(flowOffset+1)}–${n(flowOffset+evs.length)} dari ${n(flowTotal)})`:`(${n(flowTotal)})`;
  $('#fl-empty').classList.toggle('hidden',evs.length>0);
  $('#fl-pager').classList.toggle('hidden',pages<=1);
  $('#fl-page').textContent=`Halaman ${n(pg)} dari ${n(pages)}`;
  $('#fl-prev').disabled=flowOffset<=0;
  $('#fl-next').disabled=flowOffset+FLOW_PAGE>=flowTotal;
  FLOW_EVENTS=new Map(evs.map(e=>[Number(e.id),e]));
  $('#fl-body').innerHTML=evs.map(e=>`<div class="flow-ev">${flowEvent(e)}</div>`).join('');
}

async function toggleFile(btn){
  const box=btn.closest('.flow-ev'),old=box.querySelector('.flow-time');
  if(old){old.remove();btn.setAttribute('aria-expanded','false');return;}
  btn.disabled=true;
  const o=await api('/api/dlp/flow/'+btn.dataset.file+'/timeline');
  btn.disabled=false;
  if(!o||box.querySelector('.flow-time'))return;
  btn.setAttribute('aria-expanded','true');
  const el=document.createElement('div');el.className='flow-time';
  el.innerHTML=`<div class="dim">${esc(o.file_name||'File')} · ${o.basis==='sha256'?'isi file sama persis':'dicocokkan dari nama file di PC yang sama, isinya bisa berbeda'}</div>`+
    o.events.map(e=>`<div class="${e.id===Number(btn.dataset.file)?'now':''}"><span class="dim">${fmtTime(e.ts)}</span> · ${DIR[e.direction]?DIR[e.direction][0]:DIR.unknown[0]} · ${esc(e.user||'—')} @ ${esc(e.host||'—')} → ${esc(place(e.dest_type))}: ${esc(e.dest||PLACE.unknown)} <span class="tag ${['block','quarantine'].includes(String(e.action))?'bad':String(e.action)==='encrypt'?'warn':'info'}">${esc(L('action',e.action))}</span></div>`).join('');
  box.appendChild(el);
}
$('#fl-body').addEventListener('click',ev=>{const b=ev.target.closest('[data-file]');if(b)toggleFile(b);});
document.querySelector('.flow-top').addEventListener('click',ev=>{
  const b=ev.target.closest('[data-filter]');if(!b)return;
  $('#f-'+b.dataset.filter).value=b.dataset.value;
  if(b.dataset.type)$('#f-'+b.dataset.type).value=b.dataset.typeValue;
  loadFlow();
});
let flowTimer=0;
for(const k of FLOW_FILTERS.filter(k=>k!=='agent_incident'))$('#f-'+k).addEventListener('input',()=>{clearTimeout(flowTimer);flowTimer=setTimeout(loadFlow,300);});
function flowPage(dir){
  const next=Math.max(0,flowOffset+Number(dir)*FLOW_PAGE);
  if(next===flowOffset||next>=flowTotal)return;
  flowOffset=next;loadFlow(true);
  $('#fl-head').scrollIntoView({block:'start',behavior:'smooth'});
}
function resetFlow(){for(const k of FLOW_FILTERS)$('#f-'+k).value=k==='days'?'7':'';loadFlow();}

// ── internal domains: edited on pengaturan.html (CAKRA-35), shown here ──
applyOpsRights();
api('/api/me').then(me=>{
  ROLE=me?.role||'';TENANT=me?.tenant||'';
  applyOpsRights();
  document.querySelectorAll('.case-write input,.case-write select,.case-write textarea,.case-write button').forEach(e=>e.disabled=!can(CASE_ROLES));
  renderPlaybooks();renderSummary();
  const edit=!!me&&(me.role==='superadmin'||(me.role==='admin'&&me.tenant==='default'));
  $('#dom-edit').classList.toggle('hidden',!edit);
  
});
function renderDomains(){
  if(!DLP.settings)return;
  const list=DLP.settings.internal_domains||[],example=DLP.settings.internal_domains_example||[];
  $('#dom-warn').classList.toggle('hidden',list.length>0&&!example.length);
  $('#dom-warn-text').textContent=example.length?`Domain internal masih memakai contoh (${example.join(', ')}). Arah email bisa salah.`:'Domain internal belum diisi. Arah email tidak bisa ditentukan.';
}

function renderPlaybooks(){
  const pbs=(DLP.playbooks||[]).filter(p=>/dlp|dspm/i.test((p.name||'')+(p.description||'')));
  $('#pb-count').textContent=`(${pbs.length})`;
  $('#pb-empty').classList.toggle('hidden',pbs.length>0);
  const trigs=SOAR.triggers||[];
  $('#pb-body').innerHTML=pbs.map(p=>{
    const t=trigs.filter(x=>Number(x.playbook_id)===Number(p.id)).map(x=>x.rule_id||x.category).filter(Boolean);
    return `<tr><td>${esc(p.name)}<div class="dim tiny">${esc((p.description||'').slice(0,90))}</div></td>
      <td class="mono tiny">${esc(t.join(', ')||'—')}</td>
      <td class="mono">${(p.steps||[]).length}</td>
      <td><span class="tag ${p.enabled?'ok':'warn'}">${p.enabled?'aktif':'nonaktif'}</span></td>
      <td class="actions-cell">${can(FLOW_ROLES)?`<button class="btn small" type="button" data-on-click="togglePlaybook" data-args="${CakraAct.args(p.id,p.enabled?0:1)}">${p.enabled?'Matikan':'Aktifkan'}</button>`:''}</td></tr>`;}).join('');
  const hubs=SOAR.hubs||[],w=can(FLOW_ROLES);
  $('#hub-empty').classList.toggle('hidden',hubs.length>0);
  $('#hub-warn').textContent=(SOAR.warnings||[]).join(' · ');
  $('#hub-body').innerHTML=hubs.map(h=>`<tr><td>${esc(h.name)}</td><td class="mono">${esc(h.kind)}</td>
    <td class="mono tiny">${esc(h.config?.url||h.config?.host||'—')}</td>
    <td>${h.last_status?`<span class="tag ${h.last_status==='ok'?'ok':'bad'}">${esc(h.last_status)}</span>`:'<span class="dim tiny">—</span>'}</td>
    <td class="actions-cell">${w&&['smtp','graph','gmail'].includes(h.kind)?(h.is_default?'<span class="tag ok">utama</span> ':`<button class="btn small" type="button" data-on-click="defaultHub" data-args="${CakraAct.args(h.id)}">Jadikan utama</button> `):''}<button class="btn small" type="button" data-on-click="testHub" data-args="${CakraAct.args(h.id)}">Test</button>${w?` <button class="btn small danger" type="button" data-on-click="delHub" data-args="${CakraAct.args(h.id)}">Hapus</button>`:''}</td></tr>`).join('');
  const runs=DLP.runs||[];$('#run-empty').classList.toggle('hidden',runs.length>0);
  $('#run-body').innerHTML=runs.map(r=>`<tr><td class="mono dim">#${r.id}</td><td>${esc(r.playbook_name||('#'+r.playbook_id))}</td>
    <td><span class="tag ${r.status==='done'?'ok':r.status==='error'?'bad':'warn'}">${esc(L('status',r.status))}</span></td>
    <td class="mono tiny">${r.detection_id?'#'+r.detection_id:'—'}</td><td class="dim tiny">${ago(r.ts)}</td>
    <td class="actions-cell"><button class="btn small" type="button" data-on-click="showRun" data-args="${CakraAct.args(r.id)}">Detail</button></td></tr>`).join('');
}

// ── moved from the SOAR page (CAKRA-26): hubs, run details, playbook on/off ──
const RUN_STATUS={queued:'warn',running:'warn',done:'ok',partial:'bad',error:'bad',interrupted:'bad',dropped:'bad'};
const STEP_STATUS={ok:'ok',skipped:'warn',error:'bad'};
const statusTag=(map,s)=>`<span class="tag ${map[s]||'info'}">${esc(L('status',s))}</span>`;
function showRun(id){
  const r=(DLP.runs||[]).find(x=>x.id===id); if(!r)return;
  const steps=r.detail||[];
  $('#run-detail-id').innerHTML=`#${r.id} · ${esc(r.playbook_name||'')} ${statusTag(RUN_STATUS,r.status)}`;
  $('#run-detail-body').innerHTML=steps.map((t,i)=>`<tr><td class="mono dim">${i+1}</td><td class="mono">${esc(t.step)}</td>
    <td>${statusTag(STEP_STATUS,t.status)}</td><td class="small">${esc(String(t.detail||'').replace(/^dilewati: /,''))}</td></tr>`).join('');
  const note=steps.length&&!['interrupted','dropped'].includes(r.status)?'':(r.error||'Belum ada langkah.');
  $('#run-detail-empty').textContent=note;$('#run-detail-empty').classList.toggle('hidden',!note);
  $('#run-detail-card').classList.remove('hidden');
  $('#run-detail-card').scrollIntoView({block:'nearest'});
}
async function defaultHub(id){const o=await api('/api/soar/hubs/'+id+'/default',{method:'POST'});if(o){toast('hub utama disimpan');refreshAll();}}
async function delHub(id){const h=(SOAR.hubs||[]).find(x=>x.id===id);if(!await Cakra.confirm({title:'Hapus hub '+(h?.name||'#'+id)+'?',text:'Notifikasi yang memakai hub ini berhenti terkirim.',ok:'Hapus hub',danger:true}))return;const o=await api('/api/soar/hubs/'+id,{method:'DELETE'});if(o){toast('hub dihapus');refreshAll();}}
async function togglePlaybook(id,en){const o=await api('/api/soar/playbooks/'+id,{method:'PATCH',body:JSON.stringify({enabled:!!en})});if(o){toast('playbook diperbarui');refreshAll();}}

// ── incidents, moved from the SIEM page (CAKRA-26) ──
function renderIncidents(){
  const inc=SIEM.incidents||[];$('#inc-count').textContent=`(${inc.length})`;
  $('#inc-empty').classList.toggle('hidden',inc.length>0);
  $('#inc-body').innerHTML=inc.map(i=>`<tr><td class="mono dim">#${i.id}</td><td>${esc(i.title)}</td>
    <td>${sevTag(i.severity)}</td><td><span class="tag ${i.status==='open'?'warn':'info'}">${esc(L('status',i.status))}</span></td>
    <td class="dim small">${esc(i.assignee||'—')}</td>
    <td class="actions-cell"><button class="btn small" type="button" data-on-click="loadIncident" data-args="${CakraAct.args(i.id)}">Detail</button></td></tr>`).join('');
}
async function createIncident(){
  if(!$('#inc-title').value.trim()){toast('judul wajib diisi',false);return;}
  const o=await api('/api/siem/incidents',{method:'POST',body:JSON.stringify({title:$('#inc-title').value,severity:$('#inc-sev').value,summary:$('#inc-summary').value})});
  if(o){toast('insiden #'+o.id+' dibuka');$('#inc-title').value='';$('#inc-summary').value='';refreshAll();}
}
async function loadIncident(id){
  const inc=await api('/api/siem/incidents/'+id);if(!inc)return;
  const w=can(CASE_ROLES);
  $('#inc-detail-card').classList.remove('hidden');
  $('#inc-detail-id').textContent='#'+id+' · '+inc.title;
  const notes=(inc.notes||[]).map(n=>`<div class="rowline incident-note"><span class="mono tiny dim">${fmtTime(n.ts)}</span>
    <span class="tag info">${esc(n.kind||'catatan')}</span><span>${esc(n.note)}</span></div>`).join('')||'<div class="dim small">Belum ada catatan.</div>';
  $('#inc-detail').innerHTML=`<div class="rowline incident-controls">
      <span class="tag ${inc.status==='open'?'warn':'info'}">${esc(L('status',inc.status))}</span>
      <span class="dim small">Tingkat ${esc(L('severity',inc.severity))}</span><span class="dim small">Penanggung jawab: ${esc(inc.assignee||'—')}</span>
      ${w?`<select class="input select-170" id="inc-det-status" aria-label="Status insiden">${['open','investigating','contained','resolved','closed'].map(s=>`<option value="${s}" ${s===inc.status?'selected':''}>${esc(L('status',s))}</option>`).join('')}</select>
      <button class="btn small" type="button" data-on-click="setIncidentStatus" data-args="${CakraAct.args(id)}">Simpan Status</button>`:''}
    </div>
    <div class="incident-notes-body">${notes}</div>
    ${w?`<div class="form-row"><input class="input" id="inc-note" aria-label="Catatan" placeholder="tambah catatan investigasi"><button class="btn primary" type="button" data-on-click="addIncidentNote" data-args="${CakraAct.args(id)}">Catat</button></div>`:''}
    <div class="ev-section"><div class="ev-title">Bukti <span class="dim small mono" id="ev-count"></span></div>
      ${w?`<div class="ev-drop" id="ev-drop"><span>Tarik file ke sini atau</span>
        <button class="btn small" type="button" data-on-click="evPick">Pilih file</button>
        <input type="file" id="ev-file" hidden multiple accept="${EV_ACCEPT}" aria-label="Pilih file bukti" data-on-change="evPicked" data-args='["$el"]'>
        <div class="hint">Gambar, video, PDF, Word, Excel, PowerPoint. Maksimal 50 MB per file. Disimpan terenkripsi.</div></div>
      <div class="ev-progress hidden" id="ev-progress" aria-live="polite"><span class="small" id="ev-progress-text"></span><progress id="ev-progress-bar" max="100" value="0" aria-label="Kemajuan unggah"></progress></div>`:''}
      <div id="ev-list"></div>
      <div class="ev-preview hidden" id="ev-preview"></div>
    </div>`;
  EV_INC=id;evPreviewClose();
  if(w)evDropInit();
  loadEvidence();
  $('#inc-detail-card').scrollIntoView({block:'nearest'});
}
// ── CAKRA-72: evidence files (images, video, PDF, Office) ──
// Uploaded raw with XHR (for the progress bar). Preview only through a blob: URL of
// bytes fetched from the download route; the CSP allows blob: for img and media.
const EV_TYPES={jpg:'image',jpeg:'image',png:'image',webp:'image',gif:'image',mp4:'video',webm:'video',mov:'video',
  pdf:'document',docx:'document',xlsx:'document',pptx:'document',doc:'document',xls:'document',ppt:'document'};
const EV_ACCEPT=Object.keys(EV_TYPES).map(e=>'.'+e).join(',');
const EV_MAX=50*1048576;
let EV_INC=0,EV_ITEMS=[],EV_URL='';
const evExt=n=>String(n||'').includes('.')?String(n).split('.').pop().toLowerCase():'';
const EV_ICON={image:'<path d="M4 5h16v14H4z"/><path d="m4 16 5-5 4 4 3-3 4 4"/><circle cx="15.5" cy="9" r="1.5"/>',
  video:'<path d="M3 6h13v12H3z"/><path d="m16 10 5-3v10l-5-3"/>',
  document:'<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
  text:'<path d="M5 4h14v16H5z"/><path d="M8 8h8M8 12h8M8 16h5"/>'};
const evIcon=g=>`<svg class="ev-icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6">${EV_ICON[g]||EV_ICON.document}</svg>`;
const EV_KIND={image:'Gambar',video:'Video',document:'Dokumen',text:'Teks'};
async function loadEvidence(){
  const id=EV_INC;if(!id)return;
  CakraState('#ev-list','loading',{compact:true});
  const r=await fetch('/api/siem/incidents/'+id+'/evidence').catch(()=>null);
  const j=r?await r.json().catch(()=>null):null;
  if(id!==EV_INC)return;
  if(!r||!r.ok){CakraState('#ev-list','error',{detail:(j&&j.detail)||'',retry:loadEvidence,compact:true});return;}
  EV_ITEMS=j.evidence||[];renderEvidence();
}
function renderEvidence(){
  $('#ev-count').textContent='('+EV_ITEMS.length+')';
  if(!EV_ITEMS.length){CakraState('#ev-list','empty',{text:'Belum ada bukti',compact:true});return;}
  CakraState('#ev-list',null);
  const del=canOps(false);
  $('#ev-list').innerHTML='<ul class="ev-items">'+EV_ITEMS.map(e=>{const g=e.group||'document',view=g==='image'||g==='video';
    return `<li class="ev-item">${evIcon(g)}<div class="ev-main"><b class="ev-name">${esc(e.name)}</b>
      <div class="tiny dim">${EV_KIND[g]||'File'} · ${fmtBytes(e.size)} · ${esc(e.actor||'—')} · ${fmtTime(e.ts)} · <span class="mono" title="SHA-256 ${esc(e.sha256)}">${esc(String(e.sha256||'').slice(0,12))}…</span></div>
      ${e.note?`<div class="tiny">${esc(e.note)}</div>`:''}</div>
      <div class="ev-actions">${view?`<button class="btn small" type="button" data-on-click="evPreview" data-args="${CakraAct.args(e.id)}">Lihat</button>`:''}
      <a class="btn small" href="/api/siem/evidence/${Number(e.id)}/download" download>Unduh</a>
      ${del?`<button class="btn small danger" type="button" data-on-click="delEvidence" data-args="${CakraAct.args(e.id)}">Hapus</button>`:''}</div></li>`;}).join('')+'</ul>';
}
function evPick(){$('#ev-file')?.click();}
function evPicked(input){const files=[...(input.files||[])];input.value='';evUpload(files);}
function evDropInit(){
  const z=$('#ev-drop');if(!z)return;
  ['dragenter','dragover'].forEach(t=>z.addEventListener(t,ev=>{ev.preventDefault();z.classList.add('over');}));
  ['dragleave','drop'].forEach(t=>z.addEventListener(t,ev=>{ev.preventDefault();z.classList.remove('over');}));
  z.addEventListener('drop',ev=>evUpload([...(ev.dataTransfer?.files||[])]));
}
function evSend(id,f,onp){
  return new Promise(res=>{const x=new XMLHttpRequest();
    x.open('POST','/api/siem/evidence/upload/'+id+'?name='+encodeURIComponent(f.name));
    x.upload.onprogress=ev=>{if(ev.lengthComputable)onp(ev.loaded/ev.total);};
    x.onload=()=>{let j=null;try{j=JSON.parse(x.responseText);}catch(_){}res({ok:x.status>=200&&x.status<300,status:x.status,j});};
    x.onerror=()=>res({ok:false,status:0,j:null});
    x.send(f);});
}
async function evUpload(files){
  const id=EV_INC;if(!id||!files.length)return;
  const box=$('#ev-progress'),bar=$('#ev-progress-bar'),txt=$('#ev-progress-text');
  let done=0;
  for(const [i,f] of files.entries()){
    if(!EV_TYPES[evExt(f.name)]){toast(f.name+': jenis file tidak didukung',false);continue;}
    if(f.size>EV_MAX){toast(f.name+': lebih dari 50 MB',false);continue;}
    box.classList.remove('hidden');bar.value=0;
    txt.textContent=`Mengunggah ${f.name}${files.length>1?` (${i+1}/${files.length})`:''}…`;
    const r=await evSend(id,f,p=>{bar.value=Math.round(p*100);});
    if(r.status===401){location.href='index.html';return;}
    if(r.ok)done++;else toast(f.name+': '+((r.j&&r.j.detail)||'gagal diunggah'),false);
  }
  box.classList.add('hidden');
  if(done)toast(done+' bukti diunggah');
  if(id===EV_INC)loadEvidence();
}
function evPreviewClose(){
  if(EV_URL){URL.revokeObjectURL(EV_URL);EV_URL='';}
  const p=$('#ev-preview');if(p){p.innerHTML='';p.classList.add('hidden');}
}
async function evPreview(eid){
  const e=EV_ITEMS.find(x=>x.id===eid);if(!e)return;
  const p=$('#ev-preview');evPreviewClose();p.classList.remove('hidden');
  CakraState(p,'loading',{compact:true});
  const r=await fetch('/api/siem/evidence/'+Number(eid)+'/download?purpose=preview').catch(()=>null);
  if(!r||!r.ok){const j=r?await r.json().catch(()=>null):null;CakraState(p,'error',{detail:(j&&j.detail)||'',retry:()=>evPreview(eid),compact:true});return;}
  const type=r.headers.get('content-type')||'';
  if(!/^(image|video)\//.test(type)){evPreviewClose();return;}
  EV_URL=URL.createObjectURL(new Blob([await r.arrayBuffer()],{type}));
  p.innerHTML=`<div class="ev-preview-h"><b>${esc(e.name)}</b><button class="btn small" type="button" data-on-click="evPreviewClose">Tutup</button></div>`;
  const m=document.createElement(type.startsWith('image/')?'img':'video');
  m.src=EV_URL;m.className='ev-media';
  if(m.tagName==='IMG')m.alt='Pratinjau '+e.name;else{m.controls=true;m.setAttribute('aria-label','Pratinjau '+e.name);}
  p.appendChild(m);
}
async function delEvidence(eid){
  const e=EV_ITEMS.find(x=>x.id===eid);
  if(!await Cakra.confirm({title:'Hapus bukti?',text:(e?e.name:'File ini')+' dihapus dari penyimpanan. Nama, SHA-256, dan siapa yang menghapus tetap tercatat di audit.',ok:'Hapus bukti',danger:true}))return;
  const o=await api('/api/siem/evidence/'+Number(eid),{method:'DELETE'});
  if(o){toast('bukti dihapus');evPreviewClose();loadEvidence();}
}
async function addIncidentNote(id){if(!$('#inc-note').value.trim())return;const o=await api('/api/siem/incidents/'+id+'/note',{method:'POST',body:JSON.stringify({note:$('#inc-note').value})});if(o){toast('catatan ditambah');loadIncident(id);}}
// ── CAKRA-49 (U3): "Jadikan insiden" from a DLP alert / event row ──
// Same roles as the "Buka insiden" form (CASE_ROLES = access.CASE on the server).
function incBtn(incId,fn,rowId,shared){
  if(incId)return `<button class="btn small" type="button" data-on-click="openIncident" data-args="${CakraAct.args(Number(incId))}" title="${shared?'Insiden #'+Number(incId)+' dibuka dari event lain dengan ID insiden agen yang sama':'Insiden #'+Number(incId)+' sudah dibuka dari baris ini'}">Lihat insiden</button> `;
  return can(CASE_ROLES)?`<button class="btn small" type="button" data-on-click="${fn}" data-args="${CakraAct.args(Number(rowId))}" title="Buka insiden dari baris ini, judul dan ringkasan sudah terisi">Jadikan insiden</button> `:'';
}
function openIncident(id){showTab('insiden');loadIncident(id);}
const SEVS=['critical','high','medium','low'];
const hid=v=>String(v??'').replace(/\bredacted\b/g,'disembunyikan');
const lines=rows=>rows.filter(([,v])=>v!==undefined&&v!==null&&String(v).trim()!=='').map(([k,v])=>k+': '+v).join('\n');
async function incidentFrom(src,title,sev,summary,body){
  const v=await Cakra.ask({title:'Jadikan insiden',text:'Judul dan ringkasan diisi dari '+src+'. Ubah bila perlu.',ok:'Buka insiden',fields:[
    {id:'title',label:'Judul',value:title.slice(0,256),required:true,maxlength:256},
    {id:'severity',label:'Tingkat',type:'select',value:SEVS.includes(sev)?sev:'medium',options:SEVS.map(x=>[x,L('severity',x)])},
    {id:'summary',label:'Ringkasan',type:'textarea',value:summary.slice(0,4000),maxlength:4000}]});
  if(!v)return;
  const o=await api('/api/siem/incidents',{method:'POST',body:JSON.stringify({...body,...v})});
  if(!o)return;
  toast(o.existing?'Insiden #'+o.id+' sudah ada untuk baris ini':'Insiden #'+o.id+' dibuka',true,{label:'Buka di tab Insiden',fn:()=>openIncident(o.id)});
  refreshAll();
}
function detToIncident(id){
  const d=(DLP.detections||[]).find(x=>x.id===id);if(!d)return;
  const ev=d.evidence||{},who=[ev.user,ev.host].filter(Boolean).join(' @ ')||d.entity;
  const ch=/^DLP-(EMAIL|WEB|ENDPOINT|MALWARE)/.exec(d.rule_id||'');
  incidentFrom('alert #'+id,`${ev.policy||d.title||d.rule_id} · ${who}`,String(d.severity||'').toLowerCase(),lines([
    ['Sumber','alert DLP #'+id+' ('+d.rule_id+')'],['Waktu',fmtTime(d.ts)],
    ['Saluran',ch?L('channel',ch[1].toLowerCase()):''],['PC / orang',who],
    ['Tujuan',ev.recipient||ev.url||ev.destination],['File',ev.path],['Subjek email',ev.subject],
    ['Jenis data',ev.data_class],['Tindakan',ev.action?L('action',ev.action):''],
    ['Tingkat',L('severity',String(d.severity||'').toLowerCase())],
    ['Menurut agen',agentText(ev)],['ID insiden agen',ev.agent_incident_id],
    ['Bukti (sudah disamarkan)',typeof ev.evidence==='string'?hid(ev.evidence):'']]),{detection_ids:[id]});
}
function evToIncident(id){
  const e=FLOW_EVENTS.get(id);if(!e)return;
  const d=e.details||{},who=[e.user,e.host].filter(Boolean).join(' @ ')||e.src_ip||PLACE.unknown;
  incidentFrom('event #'+id,`${d.policy||'Event DLP'} · ${who}`,String(e.severity||'').toLowerCase(),lines([
    ['Sumber','event DLP #'+id],['Waktu',fmtTime(e.ts)],['Saluran',L('channel',e.channel)],
    ['Arah',(DIR[e.direction]||DIR.unknown)[0]],['PC / orang',who],
    ['Tujuan',place(e.dest_type)+(e.dest?' · '+e.dest:'')],['File',e.file_name||d.path],
    ['Jenis data',d.data_class],['Tindakan',L('action',e.action)],['Risiko',e.risk_score],
    ['Tingkat',e.severity?L('severity',String(e.severity).toLowerCase()):''],
    ['Menurut agen',agentText(d)],['ID insiden agen',d.agent_incident_id],
    ['Bukti (sudah disamarkan)',hid(Array.isArray(d.evidence)?d.evidence.join(', '):d.evidence)]]),{event_id:id});
}
async function setIncidentStatus(id){const o=await api('/api/siem/incidents/'+id+'/status',{method:'POST',body:JSON.stringify({status:$('#inc-det-status').value})});if(o){toast('status insiden disimpan');loadIncident(id);refreshAll();}}
async function detStatus(id,st){const o=await api('/api/siem/detections/'+id+'/status',{method:'POST',body:JSON.stringify({status:st})});if(o){toast('alert ditandai dicek');refreshAll();}}


function renderInsider(){
  const u=DLP.ueba||{};const rows=u.users||[];
  $('#u-count').textContent=`(${rows.length})`;
  $('#u-empty').classList.toggle('hidden',rows.length>0);
  $('#u-body').innerHTML=rows.map(r=>{const sc=Number(r.score||0);
    return `<tr><td class="mono">${esc(r.user)}</td>
      <td><span class="tag ${sc>=85?'bad':sc>=70?'warn':'info'}">${sc.toFixed(0)}</span></td>
      <td class="dim tiny">${esc(r.reasons||'—')}</td>
      <td class="mono">${r.samples??0}</td><td class="dim tiny">${ago(r.updated)}</td></tr>`;}).join('');
}

async function ingestDlp(){
  const text=$('#ing-text').value.trim();
  if(!text){toast('log kosong',false);return;}
  const o=await api('/api/dlp/ingest',{method:'POST',body:JSON.stringify({source:$('#ing-source').value,text})});
  if(o){toast(`ingest: ${o.accepted??0} event, ${o.detections??0} deteksi`);$('#ing-text').value='';refreshAll();}
}
async function addSuppression(){
  const value=$('#sup-value').value.trim();
  if(!value){toast('nilai suppression kosong',false);return;}
  const o=await api('/api/dlp/suppressions',{method:'POST',body:JSON.stringify({kind:$('#sup-kind').value,value,policy:$('#sup-policy').value,note:$('#sup-note').value})});
  if(o){toast('suppression ditambah');$('#sup-value').value='';$('#sup-policy').value='';$('#sup-note').value='';refreshAll();}
}
async function delSuppression(id){const o=await api('/api/dlp/suppressions/'+id,{method:'DELETE'});if(o){toast('suppression dihapus');refreshAll();}}
async function suppressDet(id){
  const o=await api('/api/dlp/detections/'+id+'/suppress',{method:'POST'});
  if(o){toast('ditandai false positive');refreshAll();}
}
async function testHub(id){const o=await api('/api/soar/hubs/'+id+'/test',{method:'POST'});if(o){toast(o.ok?'hub OK: '+o.detail:'hub gagal: '+o.detail,!!o.ok);refreshAll();}}
async function recomputeUeba(){const o=await api('/api/ueba/recompute',{method:'POST'});if(o){toast(`UEBA: ${o.users??0} user, ${o.alerts??0} alert`);refreshAll();}}

refreshAll();

CakraAct.allow("agentIncident", "delEvidence", "evPick", "evPicked", "evPreview", "evPreviewClose", "detToIncident", "evToIncident", "flowPage", "addIncidentNote", "addSuppression", "createIncident", "defaultHub", "delHub", "delSuppression", "detStatus", "ingestDlp", "loadIncident", "loadReasons", "openIncident", "recomputeUeba", "refreshAll", "resetFlow", "saveTuning", "setIncidentStatus", "showRun", "suppressDet", "testHub", "togglePlaybook");
