/* akses.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
const themeToggle=document.getElementById('themeToggle');
function syncThemeToggle(){const light=document.documentElement.dataset.theme==='light';themeToggle?.setAttribute('aria-pressed',light?'true':'false');themeToggle?.setAttribute('aria-label',light?'Aktifkan mode gelap':'Aktifkan mode terang');}
themeToggle?.addEventListener('click',()=>{const next=document.documentElement.dataset.theme==='light'?'dark':'light';document.documentElement.dataset.theme=next;localStorage.setItem('cakra-theme',next);syncThemeToggle();});
syncThemeToggle();
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(msg,ok=true){const d=document.createElement('div');d.className='toast '+(ok?'ok':'err');d.textContent=msg;$('#toasts').appendChild(d);setTimeout(()=>d.remove(),4200);}
async function api(path,opt={}){
  const r=await fetch(path,{...opt,headers:{'Content-Type':'application/json',...(opt.headers||{})}});
  if(r.status===401){location.href='index.html?next=/akses.html';return null;}
  const j=await r.json().catch(()=>null);
  if(!r.ok){if(r.status!==403||opt.method)toast((j&&(j.detail||j.error))||('HTTP '+r.status),false);return null;}
  return j;
}
// In-page dialog instead of prompt/confirm: the shared Cakra.ask in garuda.js (CAKRA-41 U10, CAKRA-45).
const ask=o=>Cakra.ask(o);
// Field errors under the field (CAKRA-41 U11); a candidate for garuda.js.
function fieldErr(el,msg){
  if(!el)return;const box=el.closest('.field')||el.parentNode;let m=box.querySelector(':scope>.field-err');
  if(!msg){if(m)m.remove();el.removeAttribute('aria-invalid');if(el.dataset.desc!==undefined){el.dataset.desc?el.setAttribute('aria-describedby',el.dataset.desc):el.removeAttribute('aria-describedby');delete el.dataset.desc;}return;}
  if(!m){m=document.createElement('div');m.className='field-err';m.id=(el.id||'f')+'-err';box.appendChild(m);}
  m.textContent=msg;el.setAttribute('aria-invalid','true');
  if(el.dataset.desc===undefined)el.dataset.desc=el.getAttribute('aria-describedby')||'';
  el.setAttribute('aria-describedby',(el.dataset.desc+' '+m.id).trim());
}
document.addEventListener('input',e=>{if(e.target.matches?.('[aria-invalid="true"]')&&!e.target.closest('#cakra-ask'))fieldErr(e.target,'');});
function showErr(el,msg){fieldErr(el,msg);el.scrollIntoView({block:'center',behavior:'smooth'});el.focus({preventScroll:true});}
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID',{dateStyle:'short',timeStyle:'short'}):'—';
const fmtBytes=n=>{n=Number(n||0);if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(2)+' MB';};
const STATUS={pending:['warn','menunggu lapis 1'],pending_second:['warn','menunggu lapis 2'],approved:['ok','disetujui'],rejected:['bad','ditolak'],expired:['info','kedaluwarsa'],cancelled:['info','dibatalkan'],revoked:['bad','dicabut'],used:['info','sudah dipakai']};
const PHASE={upcoming:['info','belum mulai'],active:['ok','aktif'],in_session:['ok','sedang dipakai'],ended:['info','selesai']};
function statusTag(r){const [c,t]=(r.status==='approved'?PHASE[r.phase]:STATUS[r.status])||['info',r.status];return `<span class="tag ${c}">${esc(t)}</span>`;}
function steps(r){
  const a=(r.approvals||[]).map(x=>x.decision==='direct'?`<span>${esc(x.approver)}: <b class="ok">dibuka langsung</b> (admin)</span>`:`<span>L${x.layer} ${esc(x.approver)}: <b class="${x.decision==='approve'?'ok':'bad'}">${x.decision==='approve'?'setuju':'tolak'}</b>${x.note?' — '+esc(x.note):''}</span>`);
  if(['pending','pending_second'].includes(r.status)){const w=(r.waiting_for||[]);a.push(`<span class="dim">menunggu ${w.length?esc(w.join(', ')):'<b class="bad">belum ada penyetuju di unit ini</b>'}</span>`);}
  if(!a.length)a.push(`<span class="dim">${r.need_second?'2 lapis':'1 lapis'}</span>`);
  return `<div class="ak-steps">${a.join('')}</div>`;
}
// OSC (title, shell integration) ends with BEL or ESC \; CSI with a letter
const ANSI=/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b[=>]/g;
const windowText=r=>`${fmtTime(r.start_at)} – ${fmtTime(r.end_at)}`;
let ME=null,UNITS=[],POSITIONS=[],TARGETS=[],MEMBERS=[],INBOX=[];

function showTab(name){
  document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t.dataset.tab===name));
  document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='panel-'+name));
  history.replaceState({},'','#'+name);
}
document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>showTab(t.dataset.tab)));

async function loadMe(){
  const o=await api('/api/iam/me');if(!o)return;ME=o;
  const p=o.profile;
  document.querySelectorAll('.admin-only').forEach(e=>e.classList.toggle('hidden',!o.is_admin));
  document.querySelectorAll('.staff-only').forEach(e=>e.classList.toggle('hidden',!o.is_staff));
  $('#me-box').innerHTML=`<span>Pengguna <b>${esc(o.user.username)}</b></span><span>Unit <b>${esc(p.unit_name||'—')}</b></span><span>Jabatan <b>${esc(p.position_name||'—')}</b></span>`+
    `<span>${p.can_request?'<span class="tag ok">boleh mengajukan</span>':'<span class="tag info">tidak mengajukan</span>'}</span>`+
    (p.approve_layer?`<span class="tag warn">penyetuju lapis ${p.approve_layer}</span>`:'');
  $('#req-card').classList.toggle('hidden',!p.can_request);
  const s=o.settings;
  $('#rq-hours').placeholder=s.default_hours;
  $('#rq-hint').textContent=`Mulai kosong = sekarang. Durasi kosong = ${s.default_hours} jam (maksimal ${s.max_hours} jam). Permintaan yang belum disetujui dalam ${s.request_ttl_hours} jam kedaluwarsa. Satu persetujuan = satu sesi terminal.`;
  $('#st-default').value=s.default_hours;$('#st-max').value=s.max_hours;$('#st-ttl').value=s.request_ttl_hours;
}

async function loadTargets(){
  const o=await api('/api/pam/targets');if(!o)return;TARGETS=o.targets;
  // only servers that passed Uji koneksi can be chosen; the others are listed, labelled and disabled
  const ready=TARGETS.filter(t=>t.ready),later=TARGETS.filter(t=>!t.ready&&t.enabled);
  $('#rq-target').innerHTML=(ready.length?ready.map(t=>`<option value="${t.id}">${esc(t.name)} (${esc(t.protocol.toUpperCase())} ${esc(t.host)})</option>`).join(''):'<option value="">Belum ada server yang siap</option>')+
    later.map(t=>`<option value="" disabled>${esc(t.name)}: belum siap, hubungi admin</option>`).join('');
  if(!ME?.is_admin)return;
  $('#tg-body').innerHTML=TARGETS.map(t=>`<tr>
    <td>${esc(t.name)}</td><td class="mono tiny">${esc(t.protocol)}://${esc(t.host)}:${t.port}</td>
    <td class="tiny">${osText(t)}</td>
    <td>${esc(t.unit_name||'semua unit')}</td>
    <td class="mono tiny">${esc(t.login_user||'—')} ${t.has_credential?`<span class="tag ok">${t.auth_kind==='key'?'key':'password'}</span>`:'<span class="tag bad">kosong</span>'}</td>
    <td>${t.require_second?'2':'1'}</td>
    <td class="mono tiny">${t.host_key_fp?`<span title="${esc(t.host_key_fp)}">${esc(t.host_key_fp.slice(0,12))}…</span>`:'<span class="tag warn">belum</span>'}</td>
    <td>${!t.enabled?'<span class="tag info">nonaktif</span>':t.ready?'<span class="tag ok">siap</span>':t.protocol!=='ssh'?'<span class="tag info">belum bisa lewat web</span>':!t.has_credential?'<span class="tag bad">kredensial kosong</span>':'<span class="tag warn">belum diuji</span>'}</td>
    <td>${rotCell(t)}</td>
    <td class="ak-actions">${canRotate(t)?`<button class="btn small" data-on-click="rotateNow" data-args="${CakraAct.args(t.id)}"${t.rotate_running?' disabled':''}>Rotasi sekarang</button>`:''}
      ${t.protocol==='ssh'?`<button class="btn small${t.ready?'':' primary'}" data-on-click="testTarget" data-args="${CakraAct.args(t.id)}">Uji</button>`:''}
      ${directBtn(t)}
      ${canDetect(t)?`<button class="btn small" data-on-click="detectOs" data-args="${CakraAct.args(t.id)}">Deteksi OS</button>`:''}
      <button class="btn small" data-on-click="editTarget" data-args="${CakraAct.args(t.id)}">Ubah</button>
      <button class="btn small" data-on-click="toggleTarget" data-args="${CakraAct.args(t.id,t.enabled?0:1)}">${t.enabled?'Nonaktifkan':'Aktifkan'}</button>
      ${t.host_key_fp?`<button class="btn small" data-on-click="resetKey" data-args="${CakraAct.args(t.id)}">Reset key</button>`:''}
      <button class="btn small danger" data-on-click="delTarget" data-args="${CakraAct.args(t.id)}">Hapus</button></td></tr>`).join('');
  $('#tg-empty').classList.toggle('hidden',TARGETS.length>0);
  syncDetectBtn();syncRotate();
}

// CAKRA-61: OS of a target; SSH targets with a pinned host key can read it from the server
const OS_LIST=['Ubuntu','CentOS','Windows'];
function osText(t){const s=[t.os_name,t.os_version].filter(Boolean).join(' ');
  return s?esc(s)+(t.os_detected_at?` <span class="tag info" title="Dideteksi ${esc(fmtTime(t.os_detected_at))}">terdeteksi</span>`:''):'<span class="dim">—</span>';}
const canDetect=t=>t.protocol==='ssh'&&t.has_credential&&!!t.host_key_fp;
function setOsForm(name,ver){
  const known=OS_LIST.includes(name);
  $('#tg-os').value=!name?'':known?name:'__other';$('#tg-os-other').value=known?'':(name||'');$('#tg-os-ver').value=ver||'';syncOsOther();
}
function syncOsOther(){$('#tg-os-other-f').classList.toggle('hidden',$('#tg-os').value!=='__other');}
function osName(){const v=$('#tg-os').value;return v==='__other'?$('#tg-os-other').value.trim():v;}
function syncDetectBtn(){const t=TARGETS.find(x=>x.id==$('#tg-id').value);const b=$('#tg-detect');
  b.disabled=!(t&&canDetect(t)&&$('#tg-proto').value==='ssh');
  b.title=b.disabled?(t&&t.protocol!=='ssh'||$('#tg-proto').value!=='ssh'?'RDP: isi OS secara manual.':'Simpan server dan jalankan Uji dulu. Hanya untuk SSH.'):'Baca /etc/os-release dari server dengan kredensial tersimpan.';}
$('#tg-os').addEventListener('change',()=>{syncOsOther();if($('#tg-os').value==='__other')$('#tg-os-other').focus();});
// a new RDP server is a Windows machine unless the admin says otherwise
$('#tg-proto').addEventListener('change',()=>{if($('#tg-proto').value==='rdp'&&!$('#tg-os').value)setOsForm('Windows','');syncDetectBtn();});
async function runDetect(id){
  toast('membaca OS server…');
  const o=await api(`/api/pam/targets/${id}/detect-os`,{method:'POST'});
  if(!o)return null;
  toast(o.ok?`OS: ${[o.os_name,o.os_version].filter(Boolean).join(' ')}`:'gagal: '+o.error,o.ok);
  await loadTargets();return o.ok?o:null;
}
async function detectOs(id){await runDetect(id);}
async function detectOsForm(){const id=Number($('#tg-id').value);if(!id)return;const o=await runDetect(id);if(o)setOsForm(o.os_name,o.os_version);}

// CAKRA-62: password rotation per target
const ROT={off:'Mati',weekly:'Mingguan',monthly:'Bulanan'};
const canRotate=t=>!t.rotate_reason&&!!t.host_key_fp;
function rotCell(t){
  if(t.rotate_reason)return `<div class="ak-rot"><span class="dim">tidak berlaku</span><span class="dim tiny">${esc(t.rotate_reason)}</span></div>`;
  const a=[`<span>${esc(ROT[t.rotate_schedule]||t.rotate_schedule)}${t.rotate_running?' <span class="tag warn">berjalan</span>':''}</span>`];
  if(t.rotate_schedule!=='off'&&t.rotate_next_at)a.push(`<span class="tiny dim">berikut ${esc(fmtTime(t.rotate_next_at))}</span>`);
  if(t.rotate_last_at)a.push(`<span class="tiny">terakhir ${esc(fmtTime(t.rotate_last_at))} ${t.rotate_last_ok?'<span class="tag ok">berhasil</span>':'<span class="tag bad">gagal</span>'}</span>`+
    (t.rotate_last_ok?'':`<span class="tiny danger-text">${esc(t.rotate_last_error)}</span>`));
  else a.push('<span class="tiny dim">belum pernah</span>');
  return `<div class="ak-rot">${a.join('')}</div>`;
}
function rotWhy(){const proto=$('#tg-proto').value,kind=$('#tg-kind').value,t=TARGETS.find(x=>x.id==$('#tg-id').value);
  if(proto!=='ssh')return 'Rotasi RDP/Windows belum tersedia.';
  if(kind==='key')return 'Login memakai private key: tidak ada password untuk dirotasi.';
  if(t&&!t.has_credential&&!$('#tg-secret').value)return 'Isi kredensial password dulu.';
  return '';}
function syncRotate(){const why=rotWhy(),sel=$('#tg-rotate');sel.disabled=!!why;if(why)sel.value='off';
  $('#tg-rotate-hint').textContent=why||'Berjalan otomatis; jadwal berikut dihitung dari sekarang.';}
['#tg-proto','#tg-kind'].forEach(k=>$(k).addEventListener('change',syncRotate));
$('#tg-secret').addEventListener('input',syncRotate);
async function rotateNow(id){
  const t=TARGETS.find(x=>x.id===id);
  if(!await ask({title:'Rotasi password '+(t?.name||'#'+id)+'?',text:'Cakra membuat password baru untuk akun '+(t?.login_user||'')+', menggantinya di server, mencoba masuk dengan password baru, lalu menyimpannya. Bila gagal, password lama tetap dipakai.',ok:'Rotasi sekarang'}))return;
  toast('rotasi berjalan…');
  const o=await api(`/api/pam/targets/${id}/rotate`,{method:'POST'});
  if(o)toast(o.ok?'password dirotasi dan tersimpan':'rotasi gagal: '+o.error,o.ok);
  loadTargets();loadLog();
}

function actionCell(r,mine){
  const b=[];
  // CAKRA-51: one approval = one session. In use: only re-attach after a dropped connection.
  if(mine&&r.status==='approved'&&r.phase==='active'&&r.protocol==='ssh')b.push(`<button class="btn small primary" data-on-click="openTerminal" data-args="${CakraAct.args(r.id)}">Buka Terminal</button>`);
  if(mine&&r.status==='approved'&&r.phase==='in_session'&&r.protocol==='ssh')b.push(`<button class="btn small" data-on-click="openTerminal" data-args="${CakraAct.args(r.id)}">Sambung lagi</button>`);
  if(mine&&['pending','pending_second','approved'].includes(r.status)&&r.phase!=='ended')b.push(`<button class="btn small" data-on-click="cancelReq" data-args="${CakraAct.args(r.id)}">Batalkan</button>`);
  if(!mine&&ME?.is_admin&&['pending','pending_second','approved'].includes(r.status)&&r.phase!=='ended')b.push(`<button class="btn small danger" data-on-click="revokeReq" data-args="${CakraAct.args(r.id)}">Cabut</button>`);
  return `<div class="ak-actions">${b.join('')}</div>`;
}

async function loadRequests(){
  const [mine,inbox]=await Promise.all([api('/api/pam/requests?scope=mine'),api('/api/pam/requests?scope=approve')]);
  if(mine){
    $('#mine-body').innerHTML=mine.requests.map(r=>`<tr data-req="${r.id}"><td class="mono">${r.id}</td><td>${esc(r.target_name||'—')}</td><td>${esc(r.reason)}</td>
      <td class="tiny">${windowText(r)}</td><td>${statusTag(r)}</td><td>${steps(r)}</td><td>${actionCell(r,true)}</td></tr>`).join('');
    $('#mine-empty').classList.toggle('hidden',mine.requests.length>0);
  }
  if(inbox){
    $('#inbox-body').innerHTML=inbox.requests.map(r=>`<tr data-req="${r.id}"><td class="mono">${r.id}</td><td>${esc(r.username)}</td><td>${esc(r.unit_name||'—')}</td>
      <td>${esc(r.target_name||'—')}${r.target_ready?'':' <span class="tag warn">server belum siap</span>'}</td><td>${esc(r.reason)}</td><td class="tiny">${windowText(r)}</td>
      <td>${r.status==='pending_second'?'2':'1'} dari ${r.need_second?2:1}</td>
      <td class="ak-actions"><button class="btn small primary" data-on-click="decide" data-args="${CakraAct.args(r.id,true)}"${r.target_ready?'':' disabled title="Server belum lulus Uji koneksi. Minta admin mengujinya dulu."'}>Setujui</button><button class="btn small danger" data-on-click="decide" data-args="${CakraAct.args(r.id,false)}">Tolak</button></td></tr>`).join('');
    INBOX=inbox.requests;
    $('#inbox-empty').classList.toggle('hidden',inbox.requests.length>0);
    const n=inbox.requests.length;$('#inbox-count').textContent=n;$('#inbox-count').classList.toggle('hidden',!n);
  }
  if(ME?.is_staff){
    const all=await api('/api/pam/requests?scope=all');
    if(all){
      ALL=all.requests;
      $('#all-body').innerHTML=all.requests.map(r=>`<tr><td class="mono">${r.id}</td><td>${esc(r.username)}</td><td>${esc(r.target_name||'—')}</td>
        <td class="tiny">${windowText(r)}</td><td>${statusTag(r)}</td><td>${steps(r)}</td><td>${actionCell(r,false)}</td></tr>`).join('');
      $('#all-empty').classList.toggle('hidden',all.requests.length>0);
    }
  }
}

async function loadSessions(){
  const o=await api('/api/pam/sessions');if(!o)return;
  $('#ses-body').innerHTML=o.sessions.map(s=>`<tr><td class="mono">${s.id}</td><td>${esc(s.username)}</td><td>${esc(s.target_name||'—')}${s.direct?' <span class="tag info">langsung</span>':''}</td>
    <td class="tiny">${fmtTime(s.started_at)}</td><td class="tiny">${s.ended_at?fmtTime(s.ended_at):'<span class="tag ok">berjalan</span>'}</td>
    <td class="tiny">${esc(s.end_reason||'')}</td><td class="tiny">${fmtBytes(s.bytes_in)} / ${fmtBytes(s.bytes_out)}</td>
    <td class="ak-actions">${ME?.is_staff&&s.has_recording?`<button class="btn small" data-on-click="showRecording" data-args="${CakraAct.args(s.id)}">Rekaman</button>`:''}
      ${ME?.is_admin&&!s.ended_at?`<button class="btn small danger" data-on-click="stopSession" data-args="${CakraAct.args(s.id)}">Hentikan</button>`:''}</td></tr>`).join('');
  $('#ses-empty').classList.toggle('hidden',o.sessions.length>0);
}

const BAD=new Set(['PAM_REJECT','PAM_APPROVE_DENIED','PAM_LOGIN_DENIED','PAM_LOGIN_FAILED','PAM_REVOKE','PAM_SESSION_KILL','PAM_RECORDING_FULL']);
// words and audit detail: one dictionary in garuda.js (CAKRA-41 U9)
const L=(kind,v)=>window.Cakra?Cakra.label(kind,v):(v??'—');
const detailHtml=d=>{const x={...(d||{})};delete x.tenant;delete x.user;return window.Cakra?Cakra.detailCell(x):esc(JSON.stringify(x));};
async function loadLog(){
  const u=$('#log-user').value;
  const o=await api('/api/pam/audit'+(u?'?user='+encodeURIComponent(u):''));if(!o)return;
  $('#log-body').innerHTML=o.audit.map(a=>`<tr><td class="tiny">${fmtTime(a.ts)}</td><td>${esc(a.actor)}</td>
    <td><span class="tag ${BAD.has(a.action)?'bad':'info'}">${esc(L('audit',a.action))}</span></td><td>${esc(a.detail.user||'')}</td>
    <td class="small">${detailHtml(a.detail)}</td><td class="mono tiny">${esc(a.ip||'')}</td></tr>`).join('');
  $('#log-empty').classList.toggle('hidden',o.audit.length>0);
}
$('#log-user').addEventListener('change',loadLog);

// CAKRA-50 (M1): who made whom an approver; staff only (superadmin, admin, auditor)
async function loadApprovers(){
  if(!ME?.is_staff)return;
  const o=await api('/api/iam/approver-changes?days=30');if(!o)return;
  const flagged=o.changes.filter(c=>c.self_change||c.new_account).length;
  $('#approver-flagged').textContent=flagged+' perlu dicek';$('#approver-flagged').classList.toggle('hidden',!flagged);
  $('#approver-rows').innerHTML=Cakra.approverChangeRows(o.changes);
}

async function loadOrg(){
  const [u,p]=await Promise.all([api('/api/iam/units'),api('/api/iam/positions')]);
  if(u)UNITS=u.units;if(p)POSITIONS=p.positions;
  const unitName=id=>(UNITS.find(x=>x.id===id)||{}).name||'—';
  const unitOpts=(sel,none)=>`<option value="">${none}</option>`+UNITS.map(x=>`<option value="${x.id}"${x.id===sel?' selected':''}>${esc(x.name)}</option>`).join('');
  $('#tg-unit').innerHTML=unitOpts(null,'Semua unit');
  $('#un-parent').innerHTML=unitOpts(null,'Tanpa induk');
  if(ME?.is_staff){const m=await api('/api/iam/members');if(m){MEMBERS=m.members;$('#log-user').innerHTML='<option value="">Semua pengguna</option>'+MEMBERS.map(x=>`<option value="${esc(x.username)}">${esc(x.username)}</option>`).join('');}}
  if(!ME?.is_admin)return;
  $('#un-body').innerHTML=UNITS.map(x=>`<tr><td class="mono">${esc(x.code)}</td><td>${esc(x.name)}</td><td>${esc(x.parent_id?unitName(x.parent_id):'—')}</td><td>${x.members}</td>
    <td class="ak-actions"><button class="btn small" data-on-click="renameUnit" data-args="${CakraAct.args(x.id)}">Ubah</button><button class="btn small danger" data-on-click="delUnit" data-args="${CakraAct.args(x.id)}">Hapus</button></td></tr>`).join('');
  $('#un-empty').classList.toggle('hidden',UNITS.length>0);
  $('#ps-body').innerHTML=POSITIONS.map(x=>`<tr><td class="mono">${esc(x.code)}</td><td>${esc(x.name)}</td><td>${x.can_request?'ya':'—'}</td>
    <td>${x.approve_layer?'lapis '+x.approve_layer:'—'}</td><td>${x.members}</td>
    <td class="ak-actions"><button class="btn small" data-on-click="editPosition" data-args="${CakraAct.args(x.id)}">Ubah</button><button class="btn small danger" data-on-click="delPosition" data-args="${CakraAct.args(x.id)}">Hapus</button></td></tr>`).join('');
  const posOpts=sel=>'<option value="">—</option>'+POSITIONS.map(x=>`<option value="${x.id}"${x.id===sel?' selected':''}>${esc(x.name)}</option>`).join('');
  $('#mb-body').innerHTML=MEMBERS.map(x=>`<tr data-user="${esc(x.username)}"><td class="mono">${esc(x.username)}</td><td>${esc(x.full_name)}</td><td class="tiny">${esc(L('role',x.role))}</td>
    <td><select class="input" id="mb-unit-${x.id}" aria-label="Unit ${esc(x.username)}" data-on-change="assign" data-args="${CakraAct.args(x.id,"$el")}">${unitOpts(x.unit_id,'—')}</select></td>
    <td><select class="input" id="mb-pos-${x.id}" aria-label="Jabatan ${esc(x.username)}" data-on-change="assign" data-args="${CakraAct.args(x.id,"$el")}">${posOpts(x.position_id)}</select></td>
    <td><span class="ak-saved" id="mb-saved-${x.id}" role="status"></span></td></tr>`).join('');
  $('#mb-empty').classList.toggle('hidden',MEMBERS.length>0);
}

async function refreshAll(){
  await loadMe();
  await loadOrg();
  await Promise.all([loadTargets(),loadRequests(),loadSessions(),loadLog(),loadApprovers()]);
}

// ── actions: requester ──
async function sendRequest(){
  const target_id=Number($('#rq-target').value);if(!target_id){showErr($('#rq-target'),'Pilih server yang siap dipakai.');return;}
  const reason=$('#rq-reason').value.trim();if(reason.length<5){showErr($('#rq-reason'),'Tulis alasan, minimal 5 karakter.');return;}
  const hrs=$('#rq-hours');if(hrs.value&&!(Number(hrs.value)>=0.25)){showErr(hrs,'Durasi paling sedikit 0,25 jam.');return;}
  const body={target_id,reason};
  if($('#rq-start').value)body.start_at=new Date($('#rq-start').value).getTime()/1000;
  if($('#rq-hours').value)body.hours=Number($('#rq-hours').value);
  const o=await api('/api/pam/requests',{method:'POST',body:JSON.stringify(body)});
  if(o){toast('permintaan #'+o.request.id+' terkirim');$('#rq-reason').value='';$('#rq-start').value='';$('#rq-hours').value='';loadRequests();loadLog();}
}
async function cancelReq(id){if(!await ask({title:'Batalkan permintaan #'+id+'?',text:'Akses yang sudah disetujui ikut berakhir.',ok:'Batalkan permintaan',danger:true}))return;const o=await api(`/api/pam/requests/${id}/cancel`,{method:'POST'});if(o){toast('dibatalkan');loadRequests();}}
// ── actions: approver ──
function reqRows(r){return [['Pemohon',r.username],['Unit',r.unit_name||'—'],['Server',r.target_name||'—'],['Alasan',r.reason],['Jendela',windowText(r)],
  ['Lapis',`${r.status==='pending_second'?2:1} dari ${r.need_second?2:1}`]];}
async function decide(id,approve){
  const r=INBOX.find(x=>x.id===id);if(!r)return;
  const v=await ask({title:(approve?'Setujui':'Tolak')+' permintaan #'+id,rows:reqRows(r),ok:approve?'Setujui':'Tolak',danger:!approve,
    fields:[approve?{id:'note',label:'Catatan (boleh kosong)',type:'textarea'}:{id:'note',label:'Alasan penolakan',type:'textarea',required:true,missing:'Tulis alasan penolakan.'}]});
  if(!v)return;const note=v.note;
  const o=await api(`/api/pam/requests/${id}/decision`,{method:'POST',body:JSON.stringify({approve,note})});
  if(o){toast(approve?(o.request.status==='approved'?'disetujui — akses aktif sesuai jendela':'disetujui — menunggu lapis 2'):'ditolak');loadRequests();loadLog();}
}
let ALL=[];
async function revokeReq(id){const r=ALL.find(x=>x.id===id);
  const v=await ask({title:'Cabut akses #'+id,text:'Sesi yang sedang berjalan langsung dihentikan.',rows:r?reqRows(r).slice(0,5):[],ok:'Cabut akses',danger:true,
    fields:[{id:'note',label:'Alasan',type:'textarea',required:true,missing:'Tulis alasan mencabut akses.'}]});
  if(!v)return;const note=v.note;const o=await api(`/api/pam/requests/${id}/revoke`,{method:'POST',body:JSON.stringify({note})});if(o){toast('akses dicabut');loadRequests();loadSessions();}}
async function stopSession(id){if(!await ask({title:'Hentikan sesi #'+id+'?',text:'Terminal pengguna ditutup. Rekamannya tetap tersimpan.',ok:'Hentikan sesi',danger:true}))return;const o=await api(`/api/pam/sessions/${id}/stop`,{method:'POST'});if(o){toast('sesi akan dihentikan');setTimeout(loadSessions,2500);}}
async function showRecording(id){
  const r=await fetch(`/api/pam/sessions/${id}/recording`);if(!r.ok){toast('rekaman tidak bisa dibuka',false);return;}
  const lines=(await r.text()).trim().split('\n');let head={};try{head=JSON.parse(lines[0]);}catch(e){}
  const out=[];
  for(const l of lines.slice(1)){try{const [t,k,d]=JSON.parse(l);if(k==='o')out.push(d);else if(k==='m')out.push(`\n[${d}]\n`);}catch(e){}}
  const plain=out.join('').replace(ANSI,'').replace(/\r/g,'');
  $('#rec-title').textContent=`Rekaman sesi #${id} — ${head.title||''}`;
  $('#rec-body').textContent=plain||'(kosong)';
  $('#rec-modal').classList.remove('hidden');
  loadLog();
}

// ── terminal ──
let TERM=null,WS=null,TERM_ID=null;const TERM_TITLES={};
function reopenTerminal(){openTerminal(TERM_ID);}
// CAKRA-73: admins open a tested SSH server here without a request. The server makes an
// approved request for them (reason kept, default duration, recorded like any session).
const DIRECT_RDP='Desktop RDP di browser belum tersedia';
function directBtn(t){
  if(!t.enabled)return '';
  if(t.protocol!=='ssh')return `<button class="btn small" type="button" disabled title="${DIRECT_RDP}">Buka terminal</button><span class="tiny dim">${DIRECT_RDP}</span>`;
  // CAKRA-84: two-layer / unit servers keep the request flow
  if(t.direct_block)return `<button class="btn small" type="button" disabled title="${esc(t.direct_block)}">Buka terminal</button><span class="tiny dim">${esc(t.direct_block)}</span>`;
  return t.ready?`<button class="btn small primary" data-on-click="openDirect" data-args="${CakraAct.args(t.id)}">Buka terminal</button>`:'';
}
async function openDirect(id){
  const t=TARGETS.find(x=>x.id===id);if(!t)return;
  const hours=Number($('#rq-hours')?.placeholder)||0; // saved default duration (loadMe)
  const v=await ask({title:'Buka terminal '+t.name,
    text:'Terminal langsung masuk ke server tanpa permintaan akses. Sesi direkam'+(hours?' dan berakhir otomatis setelah '+hours+' jam':' dan berakhir otomatis sesuai durasi bawaan')+'. Satu kali buka = satu sesi. Super Admin mendapat alert setiap kali terminal dibuka langsung.',
    rows:[['Server',t.name],['Alamat',t.host+':'+t.port],['Akun login',t.login_user||'—']],
    fields:[{id:'note',label:'Alasan',type:'textarea',required:true,maxlength:1000,placeholder:'contoh: cek log layanan setelah gangguan',missing:'Tulis alasan membuka terminal.',check:x=>String(x||'').trim().length<5?'Alasan minimal 5 huruf.':''}],
    ok:'Buka terminal'});
  if(!v)return;
  const note=String(v.note||'').trim();
  if(note.length<5){toast('Alasan minimal 5 huruf.',false);return;}
  const o=await api(`/api/pam/targets/${id}/direct`,{method:'POST',body:JSON.stringify({note})});
  if(!o)return;
  TERM_TITLES[o.request.id]=`${t.name} — dibuka langsung (#${o.request.id})`;
  openTerminal(o.request.id);loadRequests();
}
function openTerminal(id,title){
  closeTerminal();TERM_ID=id;$('#term-again').classList.add('hidden');
  const r=[...document.querySelectorAll('#mine-body tr')].find(x=>x.dataset.req==id);
  $('#term-title').textContent=title||(TERM_TITLES[id])||`Permintaan #${id} — ${r?r.children[1].textContent:''}`;
  $('#term-state').className='tag warn';$('#term-state').textContent='menghubungkan';
  $('#term-back').classList.remove('hidden');
  const box=$('#term-box');box.innerHTML='';
  let write,size={cols:120,rows:32};
  if(window.Terminal){
    const term=new Terminal({cursorBlink:true,fontSize:13,convertEol:false,theme:{background:'#05090d'}});
    const fit=window.FitAddon?new FitAddon.FitAddon():null;if(fit)term.loadAddon(fit);
    term.open(box);if(fit)try{fit.fit();}catch(e){}
    // xterm adds an off-screen font-measure div to <body>: hide it from screen readers (axe region)
    document.querySelectorAll('body>div[style*="-50000px"]').forEach(d=>d.setAttribute('aria-hidden','true'));
    size={cols:term.cols,rows:term.rows};
    write=d=>term.write(d);term.onData(d=>WS&&WS.readyState===1&&WS.send(new TextEncoder().encode(d)));
    term.focus();TERM={dispose:()=>term.dispose(),fit,term};
  }else{ // offline network: plain fallback
    const pre=document.createElement('pre');pre.className='ak-plain';pre.tabIndex=0;box.appendChild(pre);
    const dec=new TextDecoder();
    write=d=>{pre.textContent+=(typeof d==='string'?d:dec.decode(d,{stream:true})).replace(ANSI,'').replace(/\r/g,'');pre.scrollTop=pre.scrollHeight;};
    pre.addEventListener('keydown',e=>{if(!WS||WS.readyState!==1)return;let s=null;
      if(e.key==='Enter')s='\r';else if(e.key==='Backspace')s='\x7f';else if(e.key==='Tab')s='\t';else if(e.key==='Escape')s='\x1b';
      else if(e.ctrlKey&&e.key.length===1)s=String.fromCharCode(e.key.toUpperCase().charCodeAt(0)-64);else if(e.key.length===1)s=e.key;
      if(s!==null){e.preventDefault();WS.send(new TextEncoder().encode(s));}});
    pre.focus();TERM={dispose:()=>{}};
  }
  const proto=location.protocol==='https:'?'wss':'ws';
  WS=new WebSocket(`${proto}://${location.host}/ws/pam/${id}?cols=${size.cols}&rows=${size.rows}`);
  WS.binaryType='arraybuffer';
  WS.onopen=()=>{$('#term-state').className='tag ok';$('#term-state').textContent='terhubung';};
  let heard=false;
  WS.onmessage=e=>{heard=true;write(typeof e.data==='string'?e.data:new Uint8Array(e.data));};
  const sock=WS;
  WS.onclose=e=>{loadSessions();loadLog();loadRequests();if(sock!==WS)return;$('#term-state').className='tag info';$('#term-state').textContent='terputus';if(e.code>=4400&&e.reason&&!heard)write(`\r\n[cakra] ${e.reason}\r\n`);
    // dropped without a normal close: the session waits a short while for this user
    if(e.code!==1000&&e.code<4000){const s=Math.round(ME?.reattach_seconds||0);if(s>0){write(`\r\n[cakra] Koneksi terputus. Tekan Sambung lagi dalam ${s} detik agar sesi tidak hilang.\r\n`);$('#term-again').classList.remove('hidden');}}};
}
async function endTerminal(){
  const again=TERM_TITLES[TERM_ID]?'Untuk masuk lagi, tekan Buka terminal di tab Server.':'Untuk masuk lagi, ajukan permintaan baru.';
  if(WS&&WS.readyState===1&&!await ask({title:'Tutup terminal?',text:'Sesi berakhir dan akses ini sudah terpakai. '+again,ok:'Tutup terminal',danger:true}))return;
  closeTerminal();
}
function closeTerminal(){
  if(WS){try{WS.close(1000,'tutup');}catch(e){}WS=null;setTimeout(()=>{loadSessions();loadRequests();},1500);}
  if(TERM){TERM.dispose();TERM=null;}
  $('#term-back').classList.add('hidden');
}
window.addEventListener('resize',()=>{if(TERM?.fit&&WS?.readyState===1){try{TERM.fit.fit();WS.send(`\x00resize:${TERM.term.cols}x${TERM.term.rows}`);}catch(e){}}});

// ── actions: admin ──
function targetBody(){
  const b={name:$('#tg-name').value.trim(),host:$('#tg-host').value.trim(),protocol:$('#tg-proto').value,
    unit_id:$('#tg-unit').value?Number($('#tg-unit').value):null,login_user:$('#tg-user').value.trim(),
    require_second:$('#tg-second').value==='1',note:$('#tg-note').value,os_name:osName(),os_version:$('#tg-os-ver').value.trim(),rotate_schedule:$('#tg-rotate').disabled?'off':$('#tg-rotate').value};
  if($('#tg-port').value)b.port=Number($('#tg-port').value);
  if($('#tg-secret').value){b.secret=$('#tg-secret').value;b.auth_kind=$('#tg-kind').value;}
  return b;
}
async function saveTarget(){
  const id=$('#tg-id').value,b=targetBody();
  if(!b.name){showErr($('#tg-name'),'Isi nama server.');return;}
  if(!b.host){showErr($('#tg-host'),'Isi alamat server.');return;}
  if($('#tg-os').value==='__other'&&!b.os_name){showErr($('#tg-os-other'),'Isi nama OS, atau pilih dari daftar.');return;}
  const port=$('#tg-port');if(port.value&&!(Number(port.value)>=1&&Number(port.value)<=65535)){showErr(port,'Port 1 sampai 65535.');return;}
  if(id){const t=TARGETS.find(x=>x.id==id);
    if(t&&(t.host!==b.host||(b.port&&Number(t.port)!==b.port)||t.login_user!==b.login_user)&&!await ask({title:'Server berpindah',
      text:b.secret?'Alamat, port atau akun login berubah. Server perlu diuji lagi sebelum bisa dipakai.':'Alamat, port atau akun login berubah. Kredensial tersimpan dihapus dan harus diisi ulang, lalu server diuji lagi.',ok:'Simpan perubahan'}))return;}
  const o=await api(id?`/api/pam/targets/${id}`:'/api/pam/targets',{method:id?'PUT':'POST',body:JSON.stringify(b)});
  if(o){toast(id?'server diubah':'server didaftarkan');resetTarget();loadTargets();}
}
function resetTarget(){
  ['tg-id','tg-name','tg-host','tg-port','tg-user','tg-secret','tg-note'].forEach(k=>$('#'+k).value='');
  $('#tg-unit').value='';$('#tg-second').value='0';$('#tg-proto').value='ssh';setOsForm('','');syncDetectBtn();$('#tg-rotate').value='off';syncRotate();
  $('#tg-title').textContent='Daftarkan Server';$('#tg-save').textContent='Simpan Server';$('#tg-cancel').classList.add('hidden');
}
function editTarget(id){
  const t=TARGETS.find(x=>x.id===id);if(!t)return;
  $('#tg-id').value=t.id;$('#tg-name').value=t.name;$('#tg-host').value=t.host;$('#tg-port').value=t.port;$('#tg-proto').value=t.protocol;
  $('#tg-unit').value=t.unit_id||'';$('#tg-user').value=t.login_user;$('#tg-kind').value=t.auth_kind||'password';$('#tg-second').value=t.require_second?'1':'0';
  $('#tg-note').value=t.note||'';$('#tg-secret').value='';setOsForm(t.os_name,t.os_version);syncDetectBtn();$('#tg-rotate').value=t.rotate_schedule||'off';syncRotate();
  $('#tg-title').textContent='Ubah Server '+t.name;$('#tg-save').textContent='Simpan Perubahan';$('#tg-cancel').classList.remove('hidden');
  $('#tg-name').focus();
}
async function testTarget(id){toast('menguji koneksi…');const o=await api(`/api/pam/targets/${id}/test`,{method:'POST'});if(o){toast(o.ok?('berhasil masuk'+(o.pinned_now?' — host key disematkan':'')+'. Tekan Buka terminal untuk masuk.'):('gagal: '+o.error),o.ok);loadTargets();}}
async function toggleTarget(id,on){const o=await api(`/api/pam/targets/${id}`,{method:'PUT',body:JSON.stringify({enabled:!!on})});if(o)loadTargets();}
async function resetKey(id){if(!await ask({title:'Lupakan host key?',text:'Kredensial tersimpan ikut dihapus dan harus diisi ulang. Uji koneksi berikutnya menyematkan key baru.',ok:'Lupakan host key',danger:true}))return;const o=await api(`/api/pam/targets/${id}`,{method:'PUT',body:JSON.stringify({reset_host_key:true})});if(o)loadTargets();}
async function delTarget(id){const t=TARGETS.find(x=>x.id===id);if(!await ask({title:'Hapus server '+(t?.name||'#'+id)+'?',text:'Permintaan yang masih berjalan ikut dicabut.',ok:'Hapus server',danger:true}))return;const o=await api(`/api/pam/targets/${id}`,{method:'DELETE'});if(o){toast('server dihapus');loadTargets();loadRequests();}}
async function addUnit(){
  const body={code:$('#un-code').value.trim(),name:$('#un-name').value.trim(),parent_id:$('#un-parent').value?Number($('#un-parent').value):null};
  const o=await api('/api/iam/units',{method:'POST',body:JSON.stringify(body)});if(o){toast('unit ditambah');$('#un-code').value='';$('#un-name').value='';loadOrg();}
}
async function renameUnit(id){const u=UNITS.find(x=>x.id===id);
  const v=await ask({title:'Ubah unit '+(u?.code||''),fields:[{id:'name',label:'Nama unit',value:u?.name||'',required:true,maxlength:100}],ok:'Simpan'});if(!v)return;const name=v.name;const o=await api(`/api/iam/units/${id}`,{method:'PUT',body:JSON.stringify({name})});if(o)loadOrg();}
async function delUnit(id){const u=UNITS.find(x=>x.id===id);if(!await ask({title:'Hapus unit '+(u?.name||'')+'?',ok:'Hapus unit',danger:true}))return;const o=await api(`/api/iam/units/${id}`,{method:'DELETE'});if(o){toast('unit dihapus');loadOrg();}}
async function addPosition(){
  const body={code:$('#ps-code').value.trim(),name:$('#ps-name').value.trim(),can_request:$('#ps-req').value==='1',approve_layer:Number($('#ps-layer').value)};
  const o=await api('/api/iam/positions',{method:'POST',body:JSON.stringify(body)});if(o){toast('jabatan ditambah');$('#ps-code').value='';$('#ps-name').value='';loadOrg();}
}
async function editPosition(id){
  const p=POSITIONS.find(x=>x.id===id);if(!p)return;
  const v=await ask({title:'Ubah jabatan '+p.code,ok:'Simpan',fields:[{id:'name',label:'Nama',value:p.name,required:true,maxlength:100},
    {id:'req',label:'Boleh mengajukan',type:'select',value:p.can_request?'1':'0',options:[['1','Ya'],['0','Tidak']]},
    {id:'layer',label:'Penyetuju',type:'select',value:String(p.approve_layer||0),options:[['0','Bukan penyetuju'],['1','Lapis 1'],['2','Lapis 2']]}]});
  if(!v)return;const name=v.name,layer=v.layer,req=v.req==='1';
  const o=await api(`/api/iam/positions/${id}`,{method:'PUT',body:JSON.stringify({name,approve_layer:Number(layer),can_request:req})});if(o)loadOrg();loadApprovers();
}
async function delPosition(id){const p=POSITIONS.find(x=>x.id===id);if(!await ask({title:'Hapus jabatan '+(p?.name||'')+'?',ok:'Hapus jabatan',danger:true}))return;const o=await api(`/api/iam/positions/${id}`,{method:'DELETE'});if(o){toast('jabatan dihapus');loadOrg();}}
// U24: a change saves at once; the row shows "tersimpan" or the error, and a failed change goes back.
async function assign(uid,sel){
  const m=MEMBERS.find(x=>x.id===uid),mark=$('#mb-saved-'+uid);
  const unit_id=$('#mb-unit-'+uid).value,position_id=$('#mb-pos-'+uid).value;
  mark.className='ak-saved';mark.textContent='menyimpan…';
  const r=await fetch(`/api/iam/members/${uid}`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({unit_id:unit_id?Number(unit_id):null,position_id:position_id?Number(position_id):null})});
  const j=await r.json().catch(()=>null);
  if(!r.ok){
    if(m){$('#mb-unit-'+uid).value=m.unit_id??'';$('#mb-pos-'+uid).value=m.position_id??'';}
    mark.className='ak-saved bad';mark.textContent='gagal: '+((j&&j.detail)||('HTTP '+r.status));return;}
  if(m){m.unit_id=unit_id?Number(unit_id):null;m.position_id=position_id?Number(position_id):null;}
  mark.className='ak-saved ok';mark.textContent='✓ tersimpan';
  clearTimeout(mark._t);mark._t=setTimeout(()=>{mark.textContent='';},4000);
  refreshCounts();if(uid===ME?.user.id)loadMe();
  // CAKRA-50: an approver change is not blocked, but it is shown to admins and auditors
  const ch=j&&j.profile&&j.profile.approver_change;
  if(ch){toast(ch.self_change||ch.new_account?'Perubahan penyetuju dicatat dan ditandai untuk dicek':'Perubahan penyetuju dicatat');loadApprovers();}
}
// member counts of units and positions, without redrawing the member table (keeps focus)
async function refreshCounts(){
  const [u,p]=await Promise.all([api('/api/iam/units'),api('/api/iam/positions')]);
  if(u)u.units.forEach(x=>{const row=[...$('#un-body').rows].find(tr=>tr.cells[0].textContent===x.code);if(row)row.cells[3].textContent=x.members;});
  if(p)p.positions.forEach(x=>{const row=[...$('#ps-body').rows].find(tr=>tr.cells[0].textContent===x.code);if(row)row.cells[4].textContent=x.members;});
}
async function saveSettings(){
  let bad=null;for(const id of ['st-default','st-max','st-ttl']){const el=$('#'+id),n=Number(el.value);
    const msg=el.value===''?'Wajib diisi.':!(n>=0.25)?'Paling sedikit 0,25 jam.':'';fieldErr(el,msg);if(msg&&!bad)bad=el;}
  if(bad){showErr(bad,bad.parentNode.querySelector('.field-err').textContent);return;}
  const body={default_hours:Number($('#st-default').value),max_hours:Number($('#st-max').value),request_ttl_hours:Number($('#st-ttl').value)};
  const o=await api('/api/pam/settings',{method:'PUT',body:JSON.stringify(body)});if(o){toast('pengaturan disimpan');loadMe();}
}

const first=location.hash.slice(1);
refreshAll().then(()=>{if(first&&document.getElementById('panel-'+first)&&!document.querySelector(`.tab[data-tab="${first}"]`).classList.contains('hidden'))showTab(first);});
setInterval(()=>{if(!document.hidden&&!WS)loadRequests();},30000);

CakraAct.allow("openDirect", "rotateNow", "detectOs", "detectOsForm", "reopenTerminal", "addPosition", "addUnit", "assign", "cancelReq", "decide", "delPosition", "delTarget", "delUnit", "editPosition", "editTarget", "endTerminal", "openTerminal", "refreshAll", "renameUnit", "resetKey", "resetTarget", "revokeReq", "saveSettings", "saveTarget", "sendRequest", "showRecording", "stopSession", "testTarget", "toggleTarget");
