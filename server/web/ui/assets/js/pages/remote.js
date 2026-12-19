/* remote.html page script (moved out of the template for the CSP, CAKRA-56). */
const L=(kind,v)=>window.Cakra?Cakra.label(kind,v):(v??'—');
const $=s=>document.querySelector(s);
const esc = CakraEsc;  // CAKRA-84 (N27): shared, escapes ' too
const hdr=()=>({'Content-Type':'application/json'});
// T21: access token ~60 mnt, diperbarui diam-diam ~2 mnt sebelum habis (static/cakra-auth.js)
const refreshToken=CakraAuth.refresh;
CakraAuth.autoRefresh();
function toast(msg,ok=true){const d=document.createElement('div');d.className='toast '+(ok?'ok':'err');d.textContent=msg;$('#toasts').appendChild(d);setTimeout(()=>d.remove(),4200);}
async function api(path,opt={},retried=false){
  const r=await fetch(path,{...opt,headers:{...hdr(),...(opt.headers||{})}});
  if(r.status===401){
    if(!retried&&await refreshToken())return api(path,opt,true);
    location.href='index.html';return null;
  }
  const j=await r.json().catch(()=>null);
  if(!r.ok){if(r.status!==403||opt.method)toast((j&&(j.detail||j.error))||('HTTP '+r.status),false);return null;}
  return j;
}
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID'):'—';
const ago=t=>{if(!t)return '—';const d=Math.max(0,Date.now()/1000-t);if(d<60)return Math.floor(d)+'s';if(d<3600)return Math.floor(d/60)+'m';if(d<86400)return Math.floor(d/3600)+'h';return Math.floor(d/86400)+'d';};
let AGENTS=[],HOSTS=[],SHOW_REVOKED=false,SESSIONS=[],SELECTED=null,VIEW=null,WS=null,POLL=null,ART={};
let LIVE=false,LIVE_TIMER=null,LIVE_BUSY=false,LIVE_STARTED=0,LIVE_LAST=0,LIVE_INFLIGHT=false,LIVE_SENT=0,LIVE_MISS=0,LIVE_RTT=0;
let WS_RETRY=0,WS_TIMER=null,WS_SID=null,WS_FATAL=false,WS_AUTH=false,WS_AUTH_TRIED=false,WS_LIVE=false;
const LIVE_MIN_GAP=400,LIVE_MAX_GAP=800,LIVE_FRAME_TIMEOUT=5000,LIVE_MAX_MISS=4;
// W26: delivered=false = agen sedang menyambung ulang → jeda live, lanjut otomatis saat agent_status online (C4) atau coba lagi tiap 3 dtk s/d 60 dtk
const LIVE_PAUSE_RETRY=3000,LIVE_PAUSE_MAX=60000;
let LIVE_PAUSED=false,LIVE_PAUSED_AT=0;
// W17: event sesi per seq (dedup antara polling/session view dan push session_event)
let EVS=new Map(),EVS_SID=null,EVS_SIG='',RELOAD_TIMER=null;
const POLL_FAST=2500,POLL_SLOW=15000; // polling cepat hanya saat WebSocket mati

async function refreshAll(){
  const [st,ag,au,md,sm]=await Promise.all([api('/api/dlp/remote/state'),api('/api/dlp/remote/agents'),api('/api/dlp/remote/audit?limit=100'),api('/api/dlp/remote/consent-modes'),api('/api/summary')]);
  if(md){MODES=md;renderModes();}
  // CAKRA-41 (U14): only roles with access ask for recordings (no 403 in the console)
  if(MODES&&MODES.can_view_recordings)loadRecordings();else $('#rec-card').classList.add('hidden');
  $('#token-form').classList.toggle('hidden',!(MODES&&MODES.can_edit));
  $('#mode-card').classList.toggle('hidden',!(MODES&&MODES.can_edit));
  if(st){
    const c=st.counts||{};
    $('#s-denied').textContent=c.denied||0;
    SESSIONS=st.sessions||[];
  }
  // CAKRA-41 (U2): PC and session numbers from the shared summary (same as Dashboard and Admin)
  if(sm){
    $('#s-online').textContent=sm.pcs_online;$('#s-active').textContent=sm.remote_active;$('#s-pending').textContent=sm.remote_pending;
    $('#s-online-sub').textContent='dari '+sm.pcs_total+' PC · terlihat 24 jam terakhir';
  }
  if(ag){AGENTS=ag.agents||[];HOSTS=ag.known_hosts||[];}
  renderAgents();renderSessions();renderHostOptions();
  if(au)$('#audit-rows').innerHTML=(au.audit||[]).slice(0,30).map(a=>`<tr><td class="small dim mono">${fmtTime(a.ts)}</td><td>${esc(L('audit',a.action))}</td><td class="small">${window.Cakra?Cakra.detailCell(a.detail||{}):esc(JSON.stringify(a.detail||{}))}</td></tr>`).join('');
  if(au&&!(au.audit||[]).length)CakraState('#audit-rows','empty',{text:'Belum ada audit remote'});
  if(SELECTED)await loadSession(SELECTED);
}

// Nama yang ditampilkan = nama komputer Windows; agent ID hanya cadangan.
const same=(a,b)=>String(a||'').toLowerCase()===String(b||'').toLowerCase();
const agentName=a=>a.host||a.agent_id;
const sessionName=s=>s.host||(AGENTS.find(a=>a.agent_id===s.agent_id)||{}).host||s.agent_id;
const nameCell=(name,id)=>`<div class="ra-host mono">${esc(name)}</div>${same(name,id)?'':`<div class="ra-sub mono">${esc(id)}</div>`}`;
function toggleRevoked(){SHOW_REVOKED=!SHOW_REVOKED;renderAgents();}
function renderAgents(){
  const live=AGENTS.filter(a=>a.status!=='revoked'),revoked=AGENTS.filter(a=>a.status==='revoked');
  live.sort((a,b)=>(b.online-a.online)||agentName(a).localeCompare(agentName(b)));
  $('#revoked-btn').classList.toggle('hidden',!revoked.length);
  $('#revoked-btn').textContent=(SHOW_REVOKED?'Sembunyikan':'Tampilkan')+' yang dicabut ('+revoked.length+')';
  $('#agent-count').textContent=live.length?'('+live.length+')':'';
  const rows=SHOW_REVOKED?live.concat(revoked):live;
  if(!rows.length){CakraState('#agent-rows','empty',{text:'Belum ada PC',detail:`Pasang agen di PC, lalu PC muncul di sini.${MODES&&MODES.can_edit?' Buat token untuk PC itu di bawah.':''}${revoked.length?` (${revoked.length} dicabut)`:''}`});return;}
  $('#agent-rows').innerHTML=rows.map(a=>{
    const off=a.status==='revoked';
    const st=a.online?'<span class="tag ok">online</span>':off?'<span class="tag bad">dicabut</span>':'<span class="tag warn">offline</span>';
    const dup=a.duplicate_agent_warning&&!off?'<div class="ra-sub warn">token dipakai di lebih dari satu PC</div>':'';
    const old=a.outdated_version&&!off?`<div class="ra-sub warn">⚠ agent Python ${esc(a.outdated_version)} terlalu lama: remote tidak bisa dipakai sampai PC ini diperbarui ke ${esc(MIN_AGENT())} atau lebih baru</div>`:(a.agent_version&&a.online&&!off?`<div class="ra-sub">agent Python ${esc(a.agent_version)}</div>`:'');
    const scr=a.screen_unavailable&&a.online&&!off?`<div class="ra-sub warn">⚠ ${esc(a.screen_unavailable)}</div>`:'';
    const req=MODES&&MODES.can_request?`<button class="btn small primary" data-request="${esc(a.agent_id)}" ${!a.online?'disabled title="PC offline"':a.outdated_version?'disabled title="Agent terlalu lama, perbarui dulu"':a.screen_unavailable?'disabled title="Layar PC ini tidak bisa dilihat"':''}>Minta Sesi</button>`:'';
    const act=off?'':req+(MODES&&MODES.can_edit?`<button class="btn small danger" data-revoke="${esc(a.agent_id)}">Cabut</button>`:'');
    return `<tr><td>${nameCell(agentName(a),a.agent_id)}${dup}${old}${scr}</td><td>${st}</td><td class="small dim">${a.last_seen?ago(a.last_seen)+' lalu':'belum pernah'}</td><td><div class="ra-actions">${act}</div></td></tr>`;
  }).join('');
}
$('#agent-rows').addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b||b.disabled)return;
  if(b.dataset.request)requestSession(b.dataset.request);
  else if(b.dataset.revoke)revokeAgent(b.dataset.revoke);
});
// Daftar PC yang sudah dikenal dari event DLP + agent terdaftar.
const OTHER='*'; // bukan nama komputer yang valid
function renderHostOptions(){
  const el=$('#a-pick'),cur=el.value,names=[];
  HOSTS.map(h=>h.host).concat(AGENTS.filter(a=>a.status!=='revoked').map(agentName)).forEach(n=>{if(n&&!names.some(x=>same(x,n)))names.push(n);});
  names.sort((a,b)=>a.localeCompare(b));
  el.replaceChildren(...[['','Pilih PC…'],...names.map(n=>[n,n+(activeFor(n)?' (sudah punya token)':'')]),[OTHER,'PC lain, ketik namanya…']].map(([v,t])=>new Option(t,v)));
  el.value=cur;if(el.selectedIndex<0)el.value='';
  renderPick();
}
const activeFor=n=>AGENTS.find(a=>a.status!=='revoked'&&(same(a.host,n)||same(a.agent_id,n)));
const pickedHost=()=>$('#a-pick').value===OTHER?$('#a-host').value.trim():$('#a-pick').value;
function renderPick(){
  $('#a-host-field').classList.toggle('hidden',$('#a-pick').value!==OTHER);
  $('#a-btn').textContent=pickedHost()&&activeFor(pickedHost())?'Ganti Token':'Buat Token';
}
// CAKRA-38: mode per peran (tanya dulu / langsung)
let MODES=null;
const MIN_AGENT=()=>(MODES&&MODES.min_python_agent)||'2.3.0';
const MODE_LABEL={ask:'Tanya dulu',direct:'Langsung'};
const modeTag=m=>m==='direct'?'<span class="tag warn">Langsung</span>':'<span class="tag info">Tanya dulu</span>';
function renderModes(){
  if(!MODES)return;
  const roles=Object.keys(MODES.modes||{}),can=!!MODES.can_edit,sess=MODES.session_roles||[];
  roles.sort((a,b)=>(sess.includes(b)-sess.includes(a))||a.localeCompare(b));
  $('#mode-min').textContent=MIN_AGENT();
  $('#mode-edit-note').textContent=can?'':'(hanya admin yang bisa mengubah)';
  $('#mode-rows').innerHTML=roles.map(r=>{
    const m=MODES.modes[r]==='direct'?'direct':'ask',u=(MODES.updated||{})[r];
    const sel=can?`<select class="input" data-role="${esc(r)}" aria-label="Mode untuk peran ${esc(L('role',r))}" style="max-width:160px">${['ask','direct'].map(v=>`<option value="${v}" ${v===m?'selected':''}>${MODE_LABEL[v]}</option>`).join('')}</select>`:modeTag(m);
    const note=sess.includes(r)?'':'<div class="ra-sub">peran ini tidak bisa membuka sesi</div>';
    return `<tr><td><b>${esc(L('role',r))}</b>${note}</td><td>${sel}</td><td class="small dim">${u?esc(u.updated_by||'')+' · '+fmtTime(u.updated_at):'bawaan'}</td></tr>`;
  }).join('');
  if(!roles.length)CakraState('#mode-rows','empty',{text:'Belum ada peran'});
}
$('#mode-rows').addEventListener('change',async e=>{
  const el=e.target.closest('select[data-role]');if(!el)return;
  const role=el.dataset.role,mode=el.value,old=(MODES.modes||{})[role]||'ask';
  if(mode==='direct'&&!await Cakra.confirm({title:'Mulai langsung tanpa izin?',text:'Peran '+L('role',role)+' membuka sesi tanpa bertanya ke pengguna. Pengguna tetap melihat bar merah dan bisa mengakhiri sesi.',ok:'Pakai mode Langsung',danger:true})){el.value=old;el.focus();return;}
  const r=await api('/api/dlp/remote/consent-modes',{method:'PUT',body:JSON.stringify({role,mode})});
  if(r){toast('mode '+L('role',role)+': '+MODE_LABEL[mode]);refreshAll();}else el.value=old;
});
// words for server codes: one dictionary in garuda.js (CAKRA-41 U9)
const stLabel=s=>L('status',s);
function renderSessions(){
  if(!SESSIONS.length){CakraState('#session-rows','empty',{text:'Belum ada sesi',retry:refreshAll});$('#session-count').textContent='';return;}
  $('#session-count').textContent='('+SESSIONS.length+')';
  const color=s=>({active:'ok','pending_consent':'warn',denied:'bad',terminated:'bad',expired:'bad'}[s]||'info');
  $('#session-rows').innerHTML=SESSIONS.map(s=>`<tr><td class="small dim mono">${fmtTime(s.ts)}</td><td>${esc(s.actor)}</td><td><span class="mono" style="white-space:nowrap">${esc(sessionName(s))}</span></td><td>${modeTag(s.consent_mode)}</td><td><span class="tag ${color(s.status)}">${esc(stLabel(s.status))}</span></td><td><button class="btn small" data-on-click="openSession" data-args="${CakraAct.args(s.id)}">Buka</button></td></tr>`).join('');
}
async function openSession(sid){stopLive();closeWs();setWsStatus('');VIEW=null;SELECTED=sid;WS_FATAL=false;WS_RETRY=0;WS_AUTH_TRIED=false;EVS=new Map();EVS_SID=sid;EVS_SIG='';$('#sel-id').textContent=sid.slice(0,10)+'…';await loadSession(sid);
  // CAKRA-41 (U14): a finished session gets no live connection and is never shown as "terhubung"
  if(SELECTED!==sid||sessionOver())return;
  connectWs(sid);setPoll(POLL_FAST);}
function setPoll(ms){
  if(POLL&&POLL.ms===ms&&POLL.sid===SELECTED)return;
  if(POLL)clearInterval(POLL.id);POLL=null;
  if(!SELECTED)return;
  const sid=SELECTED;POLL={ms,sid,id:setInterval(()=>{if(SELECTED===sid)loadSession(sid);},ms)};
}
// push WS tanpa bentuk session_view (mis. pesan 'event' lama) → ambil ulang tampilan sesi, di-debounce
function reloadSoon(sid){
  if(RELOAD_TIMER)clearTimeout(RELOAD_TIMER);
  RELOAD_TIMER=setTimeout(()=>{RELOAD_TIMER=null;if(SELECTED===sid)loadSession(sid);},700);
}

async function loadSession(sid){
  const r=await api('/api/dlp/remote/sessions/'+sid);
  if(!r||SELECTED!==sid)return;
  applyView(r);
}
function applyView(r){
  const s=r.session||{};
  if(s.id&&SELECTED&&s.id!==SELECTED)return;
  VIEW=r;
  renderMeta();
  const active=s.status==='active';
  const ctl=active&&!!(MODES&&MODES.can_request); // CAKRA-41: roles that cannot run sessions see no controls
  $('#session-actions').style.display=ctl?'flex':'none';$('#chat-box').style.display=ctl?'block':'none';
  if(!active)stopLive();
  if(sessionOver()){closeWs();setWsStatus('');if(POLL){clearInterval(POLL.id);POLL=null;}}
  if(r.recording)renderRec(r.recording);
  mergeEvents(r.events||[]);
}
function renderMeta(){
  if(!VIEW)return;
  const s=VIEW.session||{},on=VIEW.agent_online;
  $('#session-meta').innerHTML=`<b>${esc(stLabel(s.status))}</b> · operator <b>${esc(s.actor)}</b> · PC <b>${esc(sessionName(s))}</b> · agent ID <span class="mono">${esc(s.agent_id)}</span> · agen ${on?'<span class="tag ok">online</span>':'<span class="tag warn">offline</span>'} · expires ${s.expires_at?fmtTime(s.expires_at):'—'} · mode ${modeTag(s.consent_mode)}${s.actor_role?' <span class="dim small">(peran '+esc(s.actor_role)+')</span>':''}<br>Tujuan: ${esc(s.purpose||'—')}`;
}
const evKey=e=>e.seq!=null?'s'+e.seq:(e.id!=null?'i'+e.id:'t'+e.ts+':'+e.kind);
// Gabungkan event dari session view (otoritatif) dengan event push yang lebih baru dari view.
function mergeEvents(list){
  if(EVS_SID!==SELECTED){EVS=new Map();EVS_SID=SELECTED;}
  const maxSeq=list.reduce((m,e)=>Math.max(m,+e.seq||0),0);
  const newer=[...EVS.values()].filter(e=>(+e.seq||0)>maxSeq);
  EVS=new Map();
  list.concat(newer).forEach(e=>EVS.set(evKey(e),e));
  renderEvents();
}
// session_event (C4): tambahkan sekali; render penuh hanya bila belum ada
function addLiveEvent(e){
  if(!e||EVS_SID!==SELECTED)return false;
  const k=evKey(e);
  if(EVS.has(k))return false;
  EVS.set(k,e);renderEvents();
  return true;
}
function renderEvents(){
  const events=[...EVS.values()].sort((a,b)=>(+a.seq||0)-(+b.seq||0)||(+a.ts||0)-(+b.ts||0));
  const sig=events.map(e=>evKey(e)+(e.payload&&e.payload.artifact_url?'a':'')).join(',');
  if(sig===EVS_SIG&&$('#session-events').innerHTML)return; // tidak berubah: jangan hapus artifact yang sudah dimuat
  EVS_SIG=sig;
  if(!events.length){$('#session-events').innerHTML='<div class="empty">Belum ada event.</div>';return;}
  $('#session-events').innerHTML=events.map(e=>{
    const p=e.payload||{};let body='';
    if(p.artifact_url){
      const id=e.id;
      if(/^image\//.test(p.mime||'')||p.bytes){body=`<div><button class="btn small" data-on-click="showArtifact" data-args="${CakraAct.args(p.artifact_url,"image",id)}">Muat snapshot</button><div id="art-${id}"></div></div>`;}
      else{body=`<button class="btn small" data-on-click="showArtifact" data-args="${CakraAct.args(p.artifact_url,"json",id)}">Lihat data</button><pre id="art-${id}" class="mono tiny" style="white-space:pre-wrap"></pre>`;}
    }else if(p.error){body=`<span class="bad">${esc(p.error)}</span>`;}
    else if(p.text){body=`<span class="mono tiny">${esc(p.text)}</span>`;}
    else if(Object.keys(p).length){body=window.Cakra?Cakra.detailCell(p):`<span class="mono tiny dim">${esc(JSON.stringify(p))}</span>`;}
    return `<div class="card" style="margin:0"><div class="card-b" style="padding:10px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(L('event',e.kind))}</b><span class="dim tiny">${fmtTime(e.ts)} · ${esc(e.actor||'')}</span></div>${body}</div></div>`;
  }).join('');
}
async function showArtifact(url,kind,id){
  if(ART[url]){renderArt(url,kind,ART[url],id);return;}
  let r=await fetch(url);
  if(r.status===401&&await refreshToken())r=await fetch(url);
  if(!r.ok){toast('artifact gagal dimuat',false);return;}
  const blob=await r.blob();ART[url]=blob;renderArt(url,kind,blob,id);
}
async function renderArt(url,kind,blob,id){
  const target=document.getElementById('art-'+id);
  if(!target)return;
  if(kind==='image'){const obj=URL.createObjectURL(blob);target.innerHTML=`<img src="${obj}" style="max-width:100%;border-radius:6px;margin-top:8px">`;}
  else{const txt=await blob.text();target.textContent=txt;}
}

async function provisionAgent(){
  const host=pickedHost();
  if(!host){toast('Pilih PC dulu',false);return;}
  if(!/^[\p{L}\p{N}_][\p{L}\p{N}_.-]{0,62}$/u.test(host)){toast('Nama komputer hanya huruf, angka, titik, - dan _ tanpa spasi',false);return;}
  const cur=activeFor(host);
  if(cur&&!await Cakra.confirm({title:'Ganti token '+agentName(cur)+'?',text:'Token lama langsung tidak berlaku. PC ini harus diisi token baru.',ok:'Ganti token',danger:true}))return;
  const r=await api('/api/dlp/remote/agents',{method:'POST',body:JSON.stringify({agent_id:cur?cur.agent_id:host,host})});
  if(!r)return;
  $('#agent-token-box').innerHTML=`Token <b>${esc(host)}</b>, tampil sekali dan hanya untuk PC ini. Masukkan saat installer meminta <span class="mono">Remote assist token</span>.<div class="mono tiny ra-token">${esc(r.token)}</div>`;
  toast('token dibuat');$('#a-host').value='';$('#a-pick').value='';refreshAll();
}
async function revokeAgent(id){
  const a=AGENTS.find(x=>x.agent_id===id)||{agent_id:id};
  if(!await Cakra.confirm({title:'Cabut akses remote '+agentName(a)+'?',text:'PC ini tidak bisa dibuka dari jarak jauh sampai diberi token baru.',ok:'Cabut akses',danger:true}))return;
  const r=await api('/api/dlp/remote/agents/'+encodeURIComponent(id),{method:'DELETE'});if(r){toast('dicabut');refreshAll();}
}
async function requestSession(id){
  const v=await Cakra.ask({title:'Buka sesi remote',text:'Tujuan sesi terlihat oleh pengguna. Wajib diisi untuk mode Langsung.',
    fields:[{id:'purpose',label:'Tujuan sesi',value:'Troubleshooting DLP endpoint',maxlength:200}],ok:'Buka sesi'});
  if(v)createSession(id,v.purpose);
}
async function createSession(agent_id,purpose){
  const r=await api('/api/dlp/remote/sessions',{method:'POST',body:JSON.stringify({agent_id,purpose,notice_version:'v2'})});
  if(r){toast('sesi remote dibuat');await refreshAll();openSession(r.id);}
}

async function cmd(cmd){
  if(!SELECTED)return;
  const body={cmd};
  if(cmd==='snapshot')body.quality=60;
  const r=await api('/api/dlp/remote/sessions/'+SELECTED+'/command',{method:'POST',body:JSON.stringify(body)});
  if(r)cmdToast(r,'perintah terkirim');
}
// C5: queued=true → perintah diantrekan server dan dikirim saat agen online
function cmdToast(r,okMsg){
  if(r.queued){toast('terkirim saat agen online');return;}
  if(r.delivered===false){toast('agen offline; perintah tidak terkirim',false);return;}
  toast(okMsg);
}

function toggleLive(){
  if(LIVE){stopLive();return;}
  if(!SELECTED){toast('Pilih sesi dulu',false);return;}
  if(!VIEW||!(VIEW.session||{}).status||VIEW.session.status!=='active'){toast('Sesi belum aktif',false);return;}
  LIVE=true;LIVE_STARTED=Date.now();LIVE_LAST=0;LIVE_INFLIGHT=false;LIVE_MISS=0;LIVE_RTT=0;LIVE_PAUSED=false;
  $('#live-wrap').style.display='block';
  $('#live-btn').textContent='Stop Live';
  $('#live-btn').classList.add('danger');
  $('#live-status').textContent='meminta frame…';
  if(!WS||WS.readyState!==1){WS_FATAL=false;connectWs(SELECTED);}
  tickLive();
}
function stopLive(){
  // CAKRA-30: live ditutup → potongan live ini jadi satu rekaman di server
  if(LIVE&&SELECTED)fetch('/api/dlp/remote/sessions/'+SELECTED+'/live/stop',{method:'POST',headers:hdr()}).then(()=>setTimeout(loadRecordings,1500)).catch(()=>{});
  LIVE=false;LIVE_INFLIGHT=false;LIVE_PAUSED=false;
  if(LIVE_TIMER){clearTimeout(LIVE_TIMER);LIVE_TIMER=null;}
  const b=$('#live-btn');if(b){b.textContent='Live Desktop';b.classList.remove('danger');}
  const w=$('#live-wrap');if(w)w.style.display='none';
}
function liveSchedule(ms){
  if(!LIVE)return;
  if(LIVE_TIMER)clearTimeout(LIVE_TIMER);
  LIVE_TIMER=setTimeout(tickLive,ms);
}
// W26: jeda live (toggle tetap ON) sampai agen tersambung lagi
function pauseLive(){
  if(!LIVE)return;
  if(!LIVE_PAUSED){LIVE_PAUSED=true;LIVE_PAUSED_AT=Date.now();}
  LIVE_INFLIGHT=false;LIVE_MISS=0;
  $('#live-status').textContent='agen menyambung ulang…';
  liveSchedule(LIVE_PAUSE_RETRY);
}
function resumeLive(){
  if(!LIVE||!LIVE_PAUSED)return;
  LIVE_PAUSED=false;LIVE_INFLIGHT=false;LIVE_MISS=0;
  $('#live-status').textContent='meminta frame…';
  if(LIVE_BUSY)return; // tickLive yang sedang berjalan menjadwalkan berikutnya
  liveSchedule(0);
}
// Dipanggil saat frame tiba via WebSocket: frame berikutnya diminta setelah jeda minimum (adaptif terhadap RTT).
function onLiveFrame(){
  LIVE_LAST=Date.now();LIVE_MISS=0;
  if(LIVE_PAUSED){LIVE_PAUSED=false;LIVE_INFLIGHT=true;LIVE_SENT=LIVE_LAST;}
  if(LIVE_INFLIGHT){
    LIVE_RTT=LIVE_LAST-LIVE_SENT;LIVE_INFLIGHT=false;
    const gap=Math.min(LIVE_MAX_GAP,Math.max(LIVE_MIN_GAP,LIVE_RTT));
    if(!LIVE_BUSY)liveSchedule(Math.max(0,gap-LIVE_RTT));
  }
}
async function tickLive(){
  if(!LIVE||!SELECTED||LIVE_BUSY)return;
  if(LIVE_INFLIGHT){
    if(!WS||WS.readyState!==1){LIVE_SENT=Date.now();liveSchedule(500);return;} // ws terputus: jangan hitung sebagai timeout
    if(Date.now()-LIVE_SENT<LIVE_FRAME_TIMEOUT){liveSchedule(500);return;}
    LIVE_INFLIGHT=false;LIVE_MISS++;
    if(LIVE_MISS>=LIVE_MAX_MISS){toast('frame tidak diterima setelah '+LIVE_MISS+' percobaan — agent mungkin offline atau masih versi lama',false);stopLive();return;}
    $('#live-status').textContent='menunggu frame… (percobaan '+(LIVE_MISS+1)+'/'+LIVE_MAX_MISS+')';
  }
  LIVE_BUSY=true;LIVE_INFLIGHT=true;LIVE_SENT=Date.now();
  let stop=false,offline=false;
  try{
    const r=await api('/api/dlp/remote/sessions/'+SELECTED+'/command',{method:'POST',body:JSON.stringify({cmd:'frame',quality:45})});
    if(r&&r.delivered===false){LIVE_INFLIGHT=false;offline=true;} // frame tidak pernah diantrekan (C5)
    else if(r){if(LIVE_PAUSED){LIVE_PAUSED=false;LIVE_MISS=0;}}
    else{LIVE_INFLIGHT=false;LIVE_MISS++;if(LIVE_MISS>=LIVE_MAX_MISS)stop=true;}
  }catch(e){LIVE_INFLIGHT=false;LIVE_MISS++;if(LIVE_MISS>=LIVE_MAX_MISS)stop=true;}
  finally{LIVE_BUSY=false;}
  if(!LIVE)return;
  if(offline){
    if(LIVE_PAUSED&&Date.now()-LIVE_PAUSED_AT>=LIVE_PAUSE_MAX){toast('agen tidak tersambung dalam 60 dtk; live dihentikan',false);stopLive();return;}
    pauseLive();return;
  }
  if(stop){stopLive();return;}
  if(LIVE_INFLIGHT){$('#live-status').textContent=LIVE_MISS?('menunggu frame… (percobaan '+(LIVE_MISS+1)+'/'+LIVE_MAX_MISS+')'):'menunggu frame…';liveSchedule(500);}
  else liveSchedule(LIVE_MISS?1000:Math.min(LIVE_MAX_GAP,Math.max(LIVE_MIN_GAP,LIVE_RTT)));
}
async function sendChat(){
  const text=$('#chat-text').value.trim();if(!text||!SELECTED)return;
  const r=await api('/api/dlp/remote/sessions/'+SELECTED+'/command',{method:'POST',body:JSON.stringify({cmd:'chat',text})});
  if(r){$('#chat-text').value='';cmdToast(r,'chat terkirim');}
}
async function extendSession(){
  if(!SELECTED)return;
  const r=await api('/api/dlp/remote/sessions/'+SELECTED+'/command',{method:'POST',body:JSON.stringify({cmd:'extend'})});
  if(r){toast('sesi diperpanjang');loadSession(SELECTED);}
}
async function terminateSession(){
  if(!SELECTED||!await Cakra.confirm({title:'Akhiri sesi remote?',text:'Layar pengguna langsung lepas. Riwayat sesi tetap tersimpan.',ok:'Akhiri sesi',danger:true}))return;
  const r=await api('/api/dlp/remote/sessions/'+SELECTED+'/terminate',{method:'POST'});
  if(r){stopLive();toast('sesi diakhiri');refreshAll();loadSession(SELECTED);}
}

// C4: status online agen dari WebSocket
function onAgentStatus(m){
  const s=(VIEW||{}).session||{};
  if(m.agent_id&&s.agent_id&&m.agent_id!==s.agent_id)return;
  const on=!!m.online;
  if(VIEW){VIEW.agent_online=on;renderMeta();}
  const a=AGENTS.find(x=>x.agent_id===(m.agent_id||s.agent_id));
  if(a){a.online=on;if(on&&m.ts)a.last_seen=m.ts;renderAgents();$('#s-online').textContent=AGENTS.filter(x=>x.online).length;}
  if(on)resumeLive();
  else if(LIVE)pauseLive();
}
function setWsStatus(t){const e=$('#ws-status');if(e)e.textContent=t?'· '+t:'';}
function sessionOver(){const st=((VIEW||{}).session||{}).status;return st==='terminated'||st==='denied'||st==='expired';}
function closeWs(){
  if(WS_TIMER){clearTimeout(WS_TIMER);WS_TIMER=null;}
  WS_LIVE=false;
  if(WS){const old=WS;WS=null;old.onopen=old.onmessage=old.onerror=old.onclose=null;try{old.close()}catch(e){}}
}
function scheduleWsReconnect(sid){
  if(WS_TIMER)clearTimeout(WS_TIMER);
  const base=Math.min(15000,1000*Math.pow(2,WS_RETRY));
  const delay=Math.round(base/2+Math.random()*base/2); // jitter: 50–100% dari base
  WS_RETRY++;
  setWsStatus('menyambung ulang… ('+Math.round(delay/1000)+' dtk)');
  WS_TIMER=setTimeout(()=>{WS_TIMER=null;if(SELECTED===sid&&!WS_FATAL&&!sessionOver())connectWs(sid);else setWsStatus('terputus');},delay);
}
function connectWs(sid){
  closeWs();WS_SID=sid;
  if(!sid||SELECTED!==sid)return;
  const proto=location.protocol==='https:'?'wss:':'ws:';
  let ws;
  try{ws=new WebSocket(`${proto}//${location.host}/ws/dlp/remote/${sid}`);}
  catch(e){setWsStatus('terputus');scheduleWsReconnect(sid);return;}
  WS=ws;WS_AUTH=false;
  if(WS_RETRY)setWsStatus('menyambung ulang…');
  // W18/C3: pesan pertama memulai autentikasi; token-nya ada di cookie sesi
  ws.onopen=()=>{if(ws!==WS)return;WS_RETRY=0;
    try{ws.send(JSON.stringify({type:'auth'}));}catch(e){}
    setWsStatus(sessionOver()?'':'terhubung');};
  // catatan: server menerima (accept) dulu lalu kirim error+close 4401, jadi WS_AUTH_TRIED direset hanya saat frame data pertama tiba
  ws.onmessage=ev=>{if(ws!==WS)return;try{const m=JSON.parse(ev.data);
    if(m.type==='error'){
      if((m.code===4401||m.code==='4401'||m.code==='invalid_token')&&!WS_AUTH_TRIED&&CakraAuth.canRefresh()){
        WS_AUTH=true;setWsStatus('memperbarui sesi login…');return; // token kedaluwarsa → refresh di onclose
      }
      if(m.code===4401||m.code===4403||m.code==='4401'||m.code==='4403'||m.code==='invalid_token'||m.code==='remote_disabled'||m.code==='forbidden'||m.fatal)WS_FATAL=true;
      const msg=m.error||m.message||m.detail||m.reason||('error '+(m.code||''));
      setWsStatus('terputus: '+msg);toast('WebSocket: '+msg,false);return;
    }
    WS_AUTH_TRIED=false; // pesan non-error = autentikasi WS berhasil
    if(!WS_LIVE){WS_LIVE=true;setPoll(POLL_SLOW);}
    if(m.type==='frame'&&m.data_b64){
      onLiveFrame();
      $('#live-img').src='data:'+(m.mime||'image/png')+';base64,'+m.data_b64;
      $('#live-status').textContent='frame '+new Date((m.ts||Date.now()/1000)*1000).toLocaleTimeString('id-ID')+' · '+Math.round((m.bytes||0)/1024)+' KB';
      return;
    }
    if(m.type==='agent_status'){onAgentStatus(m);return;}
    if(m.type==='recording'){onRecording(m);return;}
    if(m.type==='session_event'){
      if(m.session_id&&m.session_id!==sid)return;
      const e=m.event||{};
      addLiveEvent(e);
      if(!/^(chat|chat_delivered|snapshot|processes|connections|command_error|frame)$/.test(e.kind||''))reloadSoon(sid); // status sesi mungkin berubah
      return;
    }
    if(m.type==='event'){ // format lama tanpa artifact_url → ambil ulang view
      if(!m.session_id||m.session_id===sid)reloadSoon(sid);
      return;
    }
    if(m.session)applyView(m);
  }catch(e){}};
  ws.onerror=()=>{};
  ws.onclose=ev=>{
    if(ws!==WS)return; // socket lama yang sudah diganti
    WS=null;WS_LIVE=false;setPoll(POLL_FAST);
    if(LIVE)$('#live-status').textContent='websocket tertutup';
    if(!WS_FATAL&&(WS_AUTH||(ev&&ev.code===4401))&&!WS_AUTH_TRIED&&SELECTED===sid){
      // 4401 = token kedaluwarsa: refresh sekali lalu sambung ulang dengan token baru
      WS_AUTH_TRIED=true;WS_AUTH=false;setWsStatus('memperbarui sesi login…');
      refreshToken().then(ok=>{
        if(SELECTED!==sid||WS)return;
        if(ok&&!sessionOver()){connectWs(sid);return;}
        WS_FATAL=true;setWsStatus('terputus: sesi login kedaluwarsa');
        if(!ok)toast('Sesi login kedaluwarsa — silakan login ulang',false);
      });
      return;
    }
    if(ev&&(ev.code===4401||ev.code===4403))WS_FATAL=true;
    if(WS_FATAL||SELECTED!==sid){if(!(($('#ws-status')||{}).textContent||'').includes('terputus:'))setWsStatus('terputus');return;}
    if(sessionOver()){setWsStatus('terputus (sesi berakhir)');return;}
    scheduleWsReconnect(sid);
  };
}
// ── CAKRA-30: rekaman Live Desktop ─────────────────────────────────────────
const fmtBytes=n=>{n=+n||0;if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(0)+' KB';if(n<1073741824)return (n/1048576).toFixed(1)+' MB';return (n/1073741824).toFixed(2)+' GB';};
const fmtDur=s=>{s=Math.round(+s||0);return Math.floor(s/60)+':'+String(s%60).padStart(2,'0');};
const REC_REASON={live_stopped:'live ditutup',idle:'tidak ada frame',server_restart:'server restart',session_terminated:'sesi diakhiri',session_expired:'sesi habis waktu',session_denied:'sesi ditolak'};
let REC=null,REC_TIMER=null,REC_PLAY=null;
function renderRec(r){
  const el=$('#rec-status');if(!el)return;
  if(!r||!r.enabled){el.className='small mono rec-off';el.textContent='· rekaman mati';return;}
  if(r.on){el.className='small mono rec-on';el.textContent='● REC';return;}
  if(r.stopped_reason){el.className='small mono rec-stop';el.textContent='■ rekaman berhenti: '+r.stopped_reason+' (sesi tetap jalan)';return;}
  el.className='small mono rec-off';el.textContent=r.storage_warn?'· disk rekaman hampir penuh':'';
}
function onRecording(m){
  if(m.session_id&&m.session_id!==SELECTED)return;
  if(m.state==='on')renderRec({enabled:true,on:true});
  else if(m.state==='stopped'){renderRec({enabled:true,stopped_reason:m.reason||'?'});toast('Rekaman berhenti: '+(m.reason||'?')+'. Sesi tetap berjalan.',false);}
  else if(m.state==='unavailable'){const el=$('#rec-status');if(el){el.className='small mono rec-stop';el.textContent='· tidak direkam: '+(m.reason||'');}}
  else if(m.state==='off')renderRec({enabled:true});
  if(m.state==='ready'||m.state==='stopped'||m.state==='off'){clearTimeout(REC_TIMER);REC_TIMER=setTimeout(loadRecordings,800);}
}
async function loadRecordings(){
  const r=await api('/api/dlp/remote/recordings?limit=100');
  const card=$('#rec-card');
  if(!r){card.classList.add('hidden');return;} // peran tanpa akses rekaman
  card.classList.remove('hidden');REC=r;
  const st=r.storage||{},bar=$('#rec-storage');
  const q=st.quota_bytes?(' dari '+fmtBytes(st.quota_bytes)+' ('+(st.percent||0)+'%)'):' (tanpa kuota)';
  let txt='Penyimpanan remote: '+fmtBytes(st.used_bytes)+q+' · retensi '+(r.retention_days||0)+' hari · format '+(st.video==='frames'?'frame (ffmpeg tidak ada)':st.video)+' · akses: '+(r.roles||[]).join(', ');
  bar.className='rec-bar';
  if(!st.enabled){txt+=' · REKAMAN DIMATIKAN';bar.classList.add('warn');}
  if(st.full){txt+=' · PENUH: rekaman baru tidak disimpan'+(st.low_disk?' (disk server hampir habis)':'')+'. Sesi tetap bisa berjalan.';bar.classList.add('bad');}
  else if(st.warn){txt+=' · hampir penuh (≥'+st.warn_percent+'%)';bar.classList.add('warn');}
  bar.textContent=txt;
  const rows=r.sessions||[];
  $('#rec-count').textContent=rows.length?'('+rows.length+' sesi)':'';
  if(!rows.length){CakraState('#rec-rows','empty',{text:'Belum ada rekaman atau snapshot'});return;}
  $('#rec-rows').innerHTML=rows.map(s=>{
    const items=(s.recordings||[]).map((x,i)=>{
      const meta=fmtTime(x.started_at)+' · '+fmtDur(x.seconds)+' · '+fmtBytes(x.bytes)+' · '+x.frames+' frame'+(x.format?' · '+esc(x.format):'');
      const why=x.stop_reason?' · '+esc(REC_REASON[x.stop_reason]||x.stop_reason):'';
      const st=x.purged?'<span class="tag bad">dihapus (retensi)</span>':x.status==='ready'?'':x.status==='failed'?'<span class="tag bad">gagal</span>':`<span class="tag warn">${x.live?'merekam':'diproses'}</span>`;
      const btn=x.playable?`<button class="btn small primary" data-play="${esc(x.id)}">Putar</button><a class="btn small" href="/api/dlp/remote/recordings/${esc(x.id)}/download">Unduh</a>`:'';
      const err=x.error?`<div class="ra-sub warn">${esc(x.error)}</div>`:'';
      return `<div class="rec-item"><span>🎞 Rekaman ${i+1} · ${meta}${why} ${st}${err}</span><span class="ra-actions">${btn}</span></div>`;
    }).concat((s.snapshots||[]).map(x=>{
      const btn=x.available?`<button class="btn small" data-snap="${esc(x.url)}" data-ts="${x.ts}">Lihat</button><a class="btn small" href="${esc(x.url)}?download=1">Unduh</a>`:'<span class="tag bad">dihapus (retensi)</span>';
      return `<div class="rec-item"><span>📷 Snapshot · ${fmtTime(x.ts)} · ${fmtBytes(x.bytes)}</span><span class="ra-actions">${btn}</span></div>`;
    })).join('');
    return `<tr data-sid="${esc(s.id)}"><td class="small dim mono">${fmtTime(s.ts)}</td><td><span class="mono" style="white-space:nowrap">${esc(sessionName(s))}</span></td><td>${esc(s.actor)}${s.actor_role?`<div class="ra-sub">${esc(s.actor_role)}</div>`:''}</td><td>${esc(s.consent_by||'—')}</td><td>${modeTag(s.consent_mode)}</td><td class="small">${esc(s.purpose||'—')}</td><td><div class="rec-items">${items}</div></td></tr>`;
  }).join('');
}
$('#rec-rows').addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;
  const tr=b.closest('tr'),s=(REC&&REC.sessions||[]).find(x=>x.id===(tr&&tr.dataset.sid))||{};
  if(b.dataset.play){const x=(s.recordings||[]).find(r=>r.id===b.dataset.play);if(x)playRecording(x,s);}
  else if(b.dataset.snap)showSnap(b.dataset.snap,s,+b.dataset.ts);
});
function openPlayer(title){
  closePlayer();
  $('#rec-title').textContent=title;$('#rec-player').classList.remove('hidden');
  $('#rec-player').scrollIntoView({behavior:'smooth',block:'nearest'});
}
function closePlayer(){
  if(REC_PLAY&&REC_PLAY.timer)clearTimeout(REC_PLAY.timer);
  if(REC_PLAY&&REC_PLAY.urls)REC_PLAY.urls.forEach(u=>URL.revokeObjectURL(u));
  REC_PLAY=null;$('#rec-stage').innerHTML='';$('#rec-player').classList.add('hidden');
}
async function playRecording(x,s){
  openPlayer('Rekaman '+sessionName(s)+' · '+fmtTime(x.started_at)+' · '+fmtDur(x.seconds)+' · operator '+(s.actor||'')+' · pengguna '+(s.consent_by||'—'));
  if(x.format==='mp4'||x.format==='webm'){
    $('#rec-stage').innerHTML=`<video controls autoplay playsinline src="/api/dlp/remote/recordings/${esc(x.id)}/media"></video>`;
    return;
  }
  // tanpa ffmpeg di server: putar frame satu per satu sesuai waktu aslinya
  const r=await api('/api/dlp/remote/recordings/'+x.id+'/frames');
  if(!r||!(r.frames||[]).length){$('#rec-stage').innerHTML='<div class="empty">Frame tidak tersedia.</div>';return;}
  const F=r.frames,P=REC_PLAY={i:0,on:false,timer:null,urls:[],id:x.id};
  $('#rec-stage').innerHTML=`<img id="rec-img" alt="Rekaman"><div style="display:flex;gap:8px;align-items:center;margin-top:8px"><button class="btn small primary" id="rec-pp">Putar</button><input type="range" id="rec-seek" min="0" max="${F.length-1}" value="0" style="flex:1"><span class="small mono" id="rec-pos"></span></div>`;
  async function show(i){
    if(REC_PLAY!==P)return;
    P.i=i;$('#rec-seek').value=i;$('#rec-pos').textContent=(i+1)+'/'+F.length+' · '+fmtDur(F[i]-F[0]);
    const res=await fetch('/api/dlp/remote/recordings/'+x.id+'/frames/'+i);
    if(!res.ok||REC_PLAY!==P)return;
    const u=URL.createObjectURL(await res.blob());P.urls.push(u);
    const img=$('#rec-img');if(img)img.src=u;
    while(P.urls.length>3)URL.revokeObjectURL(P.urls.shift());
  }
  async function step(){
    if(REC_PLAY!==P||!P.on)return;
    if(P.i>=F.length-1){P.on=false;$('#rec-pp').textContent='Putar';return;}
    const d=(F[P.i+1]-F[P.i])*1000,t0=Date.now();
    await show(P.i+1);
    P.timer=setTimeout(step,Math.max(0,Math.min(5000,d)-(Date.now()-t0)));
  }
  $('#rec-pp').onclick=()=>{P.on=!P.on;$('#rec-pp').textContent=P.on?'Jeda':'Putar';if(P.on){if(P.i>=F.length-1)show(0);step();}else clearTimeout(P.timer);};
  $('#rec-seek').oninput=e=>show(+e.target.value);
  show(0);
}
async function showSnap(url,s,ts){
  openPlayer('Snapshot '+sessionName(s)+' · '+fmtTime(ts));
  const res=await fetch(url);
  if(!res.ok){$('#rec-stage').innerHTML='<div class="empty">Snapshot gagal dimuat.</div>';return;}
  const u=URL.createObjectURL(await res.blob());REC_PLAY={urls:[u]};
  $('#rec-stage').innerHTML=`<img src="${u}" alt="Snapshot">`;
}
refreshAll();

CakraAct.allow("closePlayer", "cmd", "extendSession", "loadRecordings", "openSession", "provisionAgent", "refreshAll", "renderPick", "sendChat", "showArtifact", "terminateSession", "toggleLive", "toggleRevoked");

// CAKRA-80: secondary columns behind "Detail"; the time column stays while scrolling
document.addEventListener('DOMContentLoaded',()=>{Cakra.denseTable('#session-table');Cakra.denseTable('#rec-table');});
