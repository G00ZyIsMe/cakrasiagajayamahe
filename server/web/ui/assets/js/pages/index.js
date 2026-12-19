/* index.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
const themeToggle=document.getElementById('themeToggle');
function syncThemeToggle(){const light=document.documentElement.dataset.theme==='light';themeToggle?.setAttribute('aria-pressed',String(light));themeToggle?.setAttribute('aria-label',light?'Aktifkan mode gelap':'Aktifkan mode terang');}
themeToggle?.addEventListener('click',()=>{const next=document.documentElement.dataset.theme==='light'?'dark':'light';document.documentElement.dataset.theme=next;localStorage.setItem('cakra-theme',next);syncThemeToggle();});
syncThemeToggle();
const esc = CakraEsc;  // CAKRA-84 (N27): shared, escapes ' too
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID',{dateStyle:'short',timeStyle:'short'}):'—';
const num=n=>Number(n||0).toLocaleString('id-ID');
// words for server codes: one dictionary in garuda.js (CAKRA-41 U9)
const L=(kind,v)=>window.Cakra?Cakra.label(kind,v):(v??'—');
const SEV={critical:'bad',high:'bad',medium:'warn',low:'info',info:'info'};
const sevTag=s=>{const v=String(s||'').toLowerCase();return `<span class="tag ${SEV[v]||'info'}">${esc(L('severity',v))}</span>`;};
const DET={open:'warn',ack:'info',closed:'ok',false_positive:'ok'};
const detTag=s=>`<span class="tag ${DET[s]||'info'}">${esc(L('status',s))}</span>`;
const PLACE={local:'Folder di PC',network:'Folder jaringan',removable:'USB / media lepas',cloud:'Cloud',web:'Situs web',email:'Email',print:'Printer',clipboard:'Clipboard',chatapp:'Aplikasi chat',app:'Aplikasi',unknown:'Tidak diketahui'};

// ── login (overlay hanya di halaman ini; halaman lain dialihkan ke sini) ──
if(CakraAuth.nextPage()&&CakraAuth.active())fetch('/api/me').then(r=>{if(r.ok)location.replace(CakraAuth.nextPage());});
if(window.CAKRA_BRAND)CAKRA_BRAND.fill($('#loginLogo'),'logoFull');
function showLogin(){$('#loginOv').classList.remove('hidden');setTimeout(()=>$('#pw').focus(),60);}
// CAKRA-80: a real <form> (password managers, Enter submits); the login itself is unchanged
$('#loginForm').addEventListener('submit',e=>{e.preventDefault();doLogin();});
$('#u').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();$('#pw').focus();}});
let loginBusy=false;  // Enter in the MFA field clicks submit and submits the form: run once
async function doLogin(){
  if(loginBusy)return;
  loginBusy=true;
  let r;
  try{r=await CakraAuth.submitLogin();}finally{loginBusy=false;}
  if(r.ok){$('#loginOv').classList.add('hidden');if(r.user&&r.user.role==='user'){location.href='my.html';return;}
    if(CakraAuth.nextPage()){location.href=CakraAuth.nextPage();return;}window.refreshCurrentUser?.();load();}
  else $('#pwErr').textContent=r.detail||'Login gagal.';
}

// ── data ──
class Unauthorized extends Error{}
async function get(path){
  const r=await fetch(path);
  if(r.status===401)throw new Unauthorized();
  if(!r.ok){const j=await r.json().catch(()=>null);throw new Error((j&&(j.detail||j.error))||('HTTP '+r.status));}
  return r.json();
}
function setVal(id,v){const el=$(id);el.textContent=v;el.classList.remove('loading');}
function bars(id,rows,label){
  const max=Math.max(1,...rows.map(r=>Number(r.n)||0));
  $(id).innerHTML=rows.length?rows.map(r=>`<div class="bar-row"><span class="name">${esc(label(r))}</span><b>${num(r.n)}</b>
    <span class="bar" aria-hidden="true"><i style="width:${Math.round(100*(Number(r.n)||0)/max)}%"></i></span></div>`).join('')
    :'<div class="dim small">Belum ada event dalam 24 jam.</div>';
}
let loading=false;
async function load(){
  if(loading)return;loading=true;$('#refreshBtn').disabled=true;
  const [sum,dlp,flow,pol]=await Promise.allSettled([get('/api/summary'),get('/api/dlp/state'),get('/api/dlp/flow?days=1&limit=500'),get('/api/dlp/agent/policy/status')]);
  loading=false;$('#refreshBtn').disabled=false;
  if([sum,dlp,flow].some(x=>x.status==='rejected'&&x.reason instanceof Unauthorized)){showLogin();return;}
  const fail=[sum,dlp,flow].map(x=>x.status==='rejected'?x.reason.message:'').find(Boolean)||'';
  $('#err').classList.toggle('hidden',!fail);
  $('#err-text').textContent=fail?'Sebagian data gagal dimuat: '+fail:'';
  if(dlp.status==='fulfilled'){
    const d=dlp.value;
    const dets=(d.detections||[]).slice(0,8);
    $('#det-empty').textContent='Belum ada alert DLP.';$('#det-empty').classList.toggle('hidden',dets.length>0);
    $('#det-body').innerHTML=dets.map(x=>`<tr><td class="dim tiny">${fmtTime(x.ts)}</td><td class="mono tiny">${esc(x.rule_id)}</td>
      <td class="mono">${esc(x.entity||'—')}</td><td>${sevTag(x.severity)}</td><td>${detTag(x.status)}</td></tr>`).join('');
    const acts=(d.actions||[]).slice(0,8);
    $('#act-empty').textContent='Belum ada tindakan otomatis.';$('#act-empty').classList.toggle('hidden',acts.length>0);
    $('#act-body').innerHTML=acts.map(a=>`<tr><td class="dim tiny">${fmtTime(a.ts)}</td><td class="mono tiny">${esc(a.kind)}</td>
      <td class="mono">${esc(a.entity||'—')}</td><td><span class="tag ${a.status==='ok'?'ok':a.status==='skipped'?'info':'bad'}">${esc(L('status',a.status))}</span></td></tr>`).join('');
  }else{
    $('#det-empty').textContent='Alert tidak bisa dimuat.';$('#act-empty').textContent='Tindakan tidak bisa dimuat.';
  }
  if(flow.status==='fulfilled'){
    const f=flow.value,evs=f.events||[];
    bars('#people',f.people||[],r=>r.name);
    bars('#dests',f.destinations||[],r=>`${r.name} · ${PLACE[r.type]||PLACE.unknown}`);
  }else{
    for(const id of ['#people','#dests'])$(id).innerHTML='<div class="dim small">Tidak bisa dimuat.</div>';
  }
  // CAKRA-41 (U2): every headline number comes from /api/summary (same source as Admin, DLP, Remote)
  if(sum.status==='fulfilled'){
    const m=sum.value;
    setVal('#k-events',num(m.events_24h));setVal('#k-blocked',num(m.blocked_24h));$('#k-blocked-sub').textContent=m.encrypted_24h?`24 jam terakhir · ${num(m.encrypted_24h)} dienkripsi`:'24 jam terakhir';setVal('#k-reported',num(m.reported_24h));
    setVal('#k-open',num(m.alerts_open));
    setVal('#k-malware',num(m.malware_24h));$('#k-malware-sub').textContent=`${num(m.malware_quarantined_24h)} dikarantina · 24 jam terakhir`;
    setVal('#k-pcs',num(m.pcs_online));$('#k-pcs-sub').textContent=`dari ${num(m.pcs_total)} PC · terlihat 24 jam terakhir`;
    setVal('#k-remote',m.remote_enabled?num(m.remote_active):'—');
    $('#k-remote-sub').textContent=!m.remote_enabled?'Remote Assist tidak aktif':m.remote_pending?`${num(m.remote_pending)} menunggu izin`:'sekarang';
  }else{
    for(const id of ['#k-events','#k-blocked','#k-reported','#k-open','#k-malware','#k-pcs','#k-remote'])setVal(id,'—');
  }
  renderPolicy(pol);
  $('#updated').textContent='diperbarui '+new Date().toLocaleTimeString('id-ID',{timeStyle:'short'});
}
// CAKRA-35: which PCs run the current agent policy; behind ones first
let ME=null;
const POL_TAG={current:'<span class="tag ok">terbaru</span>',behind:'<span class="tag warn">tertinggal</span>',local:'<span class="tag info">file lokal</span>'};
function renderPolicy(pol){
  if(pol.status!=='fulfilled'){$('#pol-sum').textContent='Status kebijakan tidak bisa dimuat.';$('#pol-body').innerHTML='';return;}
  const f=pol.value,c=f.counts||{},hosts=f.hosts||[];
  if(!ME)ME=get('/api/me').then(me=>{if(['superadmin','admin'].includes(me.role))$('#pol-link').classList.remove('hidden');}).catch(()=>{});
  $('#pol-ver').textContent=f.current_version?'versi '+f.current_version:'belum diatur';
  $('#pol-sum').textContent=!hosts.length?'Belum ada PC dengan agent 2.5.0 yang melapor.'
    :f.current_version?`${num(c.current)} PC memakai versi terbaru, ${num(c.behind)} tertinggal${c.offline?`, ${num(c.offline)} tidak terlihat lebih dari sehari`:''}.`
    :`Kebijakan belum diatur di panel; ${num(hosts.length)} PC memakai file lokalnya.`;
  const order={behind:0,local:1,current:2};
  const rows=[...hosts].sort((a,b)=>(order[a.status]??3)-(order[b.status]??3)).slice(0,10);
  $('#pol-body').innerHTML=rows.map(h=>`<tr><td class="mono">${esc(h.host)}</td><td class="mono tiny">${esc(h.agent_version||'—')}${h.agent_os?`<div class="dim">${esc(h.agent_os)}</div>`:''}${h.desktop_note?`<div class="dim">${esc(h.desktop_note)}</div>`:''}</td>
    <td class="mono">${h.policy_version||'lokal'}${h.policy_state==='rejected'?' <span class="tag bad">ditolak</span>':''}</td>
    <td>${POL_TAG[h.status]||esc(h.status)}</td><td class="dim tiny">${fmtTime(h.last_seen)}</td></tr>`).join('');
}
$('#refreshBtn').onclick=load;
CakraAuth.ready.then(load);
setInterval(()=>{if(!CakraAuth.dead()&&!document.hidden&&$('#loginOv').classList.contains('hidden'))load();},60000);

CakraAct.allow("load");
