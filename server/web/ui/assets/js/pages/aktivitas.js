/* aktivitas.html page script (CAKRA-64): endpoint activity from the PC agents. */
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
CakraAuth.autoRefresh();
function toast(msg,ok=true){const d=document.createElement('div');d.className='toast '+(ok?'ok':'err');d.textContent=msg;$('#toasts').appendChild(d);setTimeout(()=>d.remove(),4200);}
async function api(path,opt={},retried=false){
  const r=await fetch(path,{...opt,headers:{'Content-Type':'application/json',...(opt.headers||{})}});
  if(r.status===401){
    if(!retried&&await CakraAuth.refresh())return api(path,opt,true);
    location.href='index.html';return null;
  }
  const j=await r.json().catch(()=>null);
  if(!r.ok){toast((j&&(j.detail||j.error))||('HTTP '+r.status),false);return null;}
  return j;
}
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID'):'—';
const TYPE_LABEL={
  'process.start':'Proses mulai','process.stop':'Proses berhenti',
  'file.create':'File dibuat','file.modify':'File diubah','file.delete':'File dihapus','file.rename':'File diganti nama',
  'clipboard.change':'Clipboard berubah','clipboard.clear':'Clipboard dikosongkan',
  'user.activity':'Jendela aktif','user.active':'Pengguna aktif','user.idle':'Pengguna diam',
  'usb.connect':'USB dipasang','usb.disconnect':'USB dicabut'
};
const GROUP_LABEL={process:'Semua proses',file:'Semua file',clipboard:'Semua clipboard',user:'Semua aktivitas pengguna',usb:'Semua USB'};
const typeLabel=t=>TYPE_LABEL[t]||t;
const PAGE=50;
let OFFSET=0,ROLE='',FILTER={};

function fillSelect(sel,items,first,label){
  const cur=sel.value;
  sel.innerHTML=`<option value="">${esc(first)}</option>`+items.map(v=>`<option value="${esc(v)}">${esc(label?label(v):v)}</option>`).join('');
  if([...sel.options].some(o=>o.value===cur))sel.value=cur;
}

async function loadFacets(){
  const f=await api('/api/dlp/activity/facets');
  if(!f)return;
  const d=f.last_24h||{};
  ['process','file','clipboard','usb'].forEach(k=>{$('#s-'+k).textContent=d[k]||0;});
  $('#s-hosts').textContent=(f.hosts||[]).length;
  $('#s-last').textContent=f.last_received?'terakhir '+fmtTime(f.last_received):'belum ada kiriman';
  fillSelect($('#f-host'),f.hosts||[],'Semua PC');
  fillSelect($('#f-user'),f.users||[],'Semua pengguna');
  const groups=[...new Set((f.types||[]).map(t=>t.split('.')[0]))];
  const types=[...groups.map(g=>g+'.*'),...(f.types||[])];
  fillSelect($('#f-type'),types,'Semua jenis',t=>t.endsWith('.*')?(GROUP_LABEL[t.slice(0,-2)]||t):'  '+typeLabel(t));
}

function toggleRange(){$('#f-range').classList.toggle('hidden',$('#f-time').value!=='custom');}

function readFilter(){
  const f={host:$('#f-host').value,user:$('#f-user').value,type:$('#f-type').value,q:$('#f-q').value.trim()};
  const t=$('#f-time').value;
  if(t==='custom'){
    const s=$('#f-since').value,u=$('#f-until').value;
    if(s)f.since=String(Math.floor(new Date(s).getTime()/1000));
    if(u)f.until=String(Math.floor(new Date(u).getTime()/1000));
  }else if(Number(t)>0){
    f.since=String(Math.floor(Date.now()/1000)-Number(t));
  }
  return f;
}
const query=f=>Object.entries(f).filter(([,v])=>v).map(([k,v])=>k+'='+encodeURIComponent(v)).join('&');

function pathCell(e){
  const x=e.extra||{};
  const main=e.event_type==='file.rename'&&e.old_path?`${esc(e.old_path)} → ${esc(e.path)}`
    :e.event_type==='user.activity'?esc(x.title||e.detail||''):esc(e.path||e.destination||e.detail||'');
  const sub=[];
  if(e.event_type.startsWith('process.')&&e.process_path&&e.process_path!==e.path)sub.push(esc(e.process_path));
  if(e.destination&&e.destination!==e.path&&!e.event_type.startsWith('process.'))sub.push('tujuan: '+esc(e.destination));
  if(e.size)sub.push(Number(e.size).toLocaleString('id-ID')+' B');
  if(e.event_type.startsWith('user.')&&x.idle_seconds!=null)sub.push('diam '+Math.round(x.idle_seconds)+' dtk');
  if(e.event_type.startsWith('clipboard.')&&e.detail)sub.push(esc(e.detail));
  if(e.sha256)sub.push('sha256 '+esc(e.sha256.slice(0,16))+'…');
  return `<div class="act-path mono">${main||'—'}</div>${sub.length?`<div class="act-sub">${sub.join(' · ')}</div>`:''}`;
}

async function load(){
  CakraState('#ev-rows','loading');
  const j=await api('/api/dlp/activity?'+query({...FILTER,limit:String(PAGE),offset:String(OFFSET)}));
  if(!j){CakraState('#ev-rows','error',{retry:load});return;}
  const rows=j.events||[];
  $('#ev-rows').innerHTML=rows.map(e=>`<tr>
    <td class="small mono act-nowrap">${esc(fmtTime(e.ts))}</td>
    <td class="mono act-nowrap">${esc(e.host||'—')}</td>
    <td>${esc(e.user||'—')}</td>
    <td>${esc(typeLabel(e.event_type))}${e.severity&&e.severity!=='info'?` <span class="tag warn">${esc(e.severity)}</span>`:''}</td>
    <td class="mono small">${esc(e.process_name||'—')}${e.pid!=null?`<div class="act-sub">pid ${esc(e.pid)}</div>`:''}</td>
    <td>${pathCell(e)}</td></tr>`).join('');
  if(!rows.length)CakraState('#ev-rows','empty',{text:'Belum ada event untuk filter ini',retry:load});
  $('#ev-count').textContent=rows.length?`${OFFSET+1}–${OFFSET+rows.length}`:'';
  $('#pg-info').textContent=rows.length?`baris ${OFFSET+1}–${OFFSET+rows.length}`:'';
  $('#pg-prev').disabled=OFFSET===0;
  $('#pg-next').disabled=!j.has_more;
}

function applyFilter(){FILTER=readFilter();OFFSET=0;load();}
function resetFilter(){
  ['#f-host','#f-user','#f-type','#f-q','#f-since','#f-until'].forEach(s=>{$(s).value='';});
  $('#f-time').value='86400';toggleRange();applyFilter();
}
function page(dir){OFFSET=Math.max(0,OFFSET+dir*PAGE);load();}
function exportCsv(){
  // a normal download: the session cookie goes along, the server audits the export
  const a=document.createElement('a');
  a.href='/api/dlp/activity/export?'+query(readFilter());
  a.download='';document.body.appendChild(a);a.click();a.remove();
}

async function loadRetention(){
  const s=await api('/api/dlp/activity/settings');
  if(!s)return;
  $('#ret-days').value=s.retention_days;
  $('#ret-hint').textContent=`Event yang lebih tua dari ${s.retention_days} hari dihapus otomatis (${s.min_days}–${s.max_days} hari).`;
}
async function saveRetention(){
  const days=Number($('#ret-days').value);
  const j=await api('/api/dlp/activity/settings',{method:'PUT',body:JSON.stringify({retention_days:days})});
  if(j){toast('Retensi disimpan: '+j.retention_days+' hari');loadRetention();}
}

async function reloadAll(){await loadFacets();await load();}

(async()=>{
  const me=await api('/api/me');
  ROLE=(me&&me.role)||'';
  const admin=['superadmin','admin'].includes(ROLE);
  $('#ret-days').disabled=!admin;
  $('#ret-save').classList.toggle('hidden',!admin);
  // CSV export: incident and investigation roles (not the auditor)
  $('#export-btn').classList.toggle('hidden',!['superadmin','admin','operator','supervisor','investigator'].includes(ROLE));
  FILTER=readFilter();
  await Promise.all([loadFacets(),load(),loadRetention()]);
})();

// CAKRA-80: Pengguna and Proses behind "Detail"; Waktu stays while scrolling sideways
document.addEventListener('DOMContentLoaded',()=>Cakra.denseTable('#ev-table'));

CakraAct.allow("applyFilter","resetFilter","page","exportCsv","saveRetention","reloadAll","toggleRange");
