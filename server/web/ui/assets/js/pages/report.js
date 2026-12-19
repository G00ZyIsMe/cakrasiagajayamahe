/* report.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const num=n=>Number(n||0).toLocaleString('id-ID');
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID',{dateStyle:'short',timeStyle:'short'}):'—';
const PLACE={removable:'USB / media lepas',network:'Folder jaringan',cloud:'Cloud',print:'Printer',clipboard:'Clipboard',chatapp:'Aplikasi chat',local:'Folder di PC',email:'Email',web:'Situs web',app:'Aplikasi',unknown:'Tidak diketahui'};
const ACTION={block:['bad','diblokir'],quarantine:['bad','dikarantina'],report:['warn','dilaporkan'],allow:['ok','diizinkan']};
const actTag=a=>{const [c,t]=ACTION[a]||['info',a||'—'];return `<span class="tag ${c}">${esc(t)}</span>`;};
if(window.CAKRA_BRAND)$('#repLogo').src=window.CAKRA_BRAND.logoPrint;
else document.addEventListener('DOMContentLoaded',()=>{if(window.CAKRA_BRAND)$('#repLogo').src=window.CAKRA_BRAND.logoPrint;});

async function get(path){
  const r=await fetch(path);
  if(r.status===401){location.href='/?next='+encodeURIComponent(location.pathname);throw new Error('sesi habis');}
  if(!r.ok){const j=await r.json().catch(()=>null);throw new Error((j&&(j.detail||j.error))||('HTTP '+r.status));}
  return r.json();
}
function bars(id,rows,label,extra){
  const max=Math.max(1,...rows.map(r=>Number(r.n)||0));
  $(id).innerHTML=rows.length?rows.map(r=>`<div class="bar-row"><span class="name">${esc(label(r))}${extra?extra(r):''}</span><b>${num(r.n)}</b>
    <span class="bar" aria-hidden="true"><i style="width:${Math.round(100*(Number(r.n)||0)/max)}%"></i></span></div>`).join('')
    :'';
  if(!rows.length)Cakra.state(id,'empty',{compact:true});
}
const blockedNote=r=>r.blocked?` <small class="dim">· ${num(r.blocked)} diblokir</small>`:'';

let seq=0;
const KPI=['#k-total','#k-blocked','#k-reported','#k-out'];
function loading(){
  for(const id of KPI)$(id).classList.add('loading');
  for(const id of ['#channels','#people','#pcs'])Cakra.state(id,'loading',{compact:true});
  $('#ev-body').innerHTML='';$('#ev-count').textContent='';
  Cakra.state('#ev-state','loading');
}
// CAKRA-80: one request (GET /api/dlp/report) instead of one per channel; every
// number counts all events of the period, only the table shows the newest ones.
async function load(){
  const my=++seq,days=$('#f-days').value,person=$('#f-person').value.trim();
  const p=new URLSearchParams({days});if(person)p.set('person',person);
  $('#refreshBtn').disabled=true;$('#err').classList.add('hidden');loading();
  try{
    const o=await get('/api/dlp/report?'+p);
    if(my!==seq)return;
    const evs=o.events||[],dir=o.directions||{};
    const end=new Date(),start=new Date(Date.now()-days*86400000);
    const period=`${start.toLocaleDateString('id-ID',{dateStyle:'medium'})} – ${end.toLocaleDateString('id-ID',{dateStyle:'medium'})}${person?' · '+person:''}`;
    $('#period').textContent=period;
    $('#rep-meta').textContent=`Periode ${period} · dicetak ${end.toLocaleString('id-ID',{dateStyle:'medium',timeStyle:'short'})}`;
    $('#k-total').textContent=num(o.total);
    $('#k-total-sub').textContent=`${num(dir.in)} masuk · ${num(dir.internal)} internal`;
    $('#k-blocked').textContent=num(o.blocked);
    $('#k-reported').textContent=num(o.reported);
    $('#k-out').textContent=num(dir.out);
    $('#sample-note').textContent=o.total>evs.length?`Tabel event menampilkan ${num(evs.length)} event terbaru dari ${num(o.total)}. Angka di atas dihitung dari semua event.`:'';
    bars('#channels',(o.channels||[]).filter(x=>x.n),r=>PLACE[r.type]||PLACE.unknown);
    bars('#people',o.people||[],r=>r.name,blockedNote);
    bars('#pcs',o.pcs||[],r=>r.name,blockedNote);
    $('#ev-count').textContent=o.total>evs.length?`(${num(evs.length)} terbaru dari ${num(o.total)})`:`(${num(evs.length)})`;
    if(evs.length)Cakra.state('#ev-state',null);else Cakra.state('#ev-state','empty',{retry:load});
    $('#ev-body').innerHTML=evs.map(e=>`<tr><td class="dim tiny">${fmtTime(e.ts)}</td><td>${esc(e.user||'—')}</td><td class="mono">${esc(e.host||'—')}</td>
      <td>${esc(PLACE[e.dest_type]||PLACE.unknown)}</td><td class="mono tiny">${esc(e.dest||'—')}</td><td class="mono tiny">${esc(e.file_name||'—')}</td>
      <td>${actTag(e.action)}</td><td class="mono">${esc(e.risk_score??'—')}</td></tr>`).join('');
  }catch(err){
    if(my!==seq)return;
    $('#err-text').textContent='Laporan gagal dimuat: '+err.message;$('#err').classList.remove('hidden');
    for(const id of KPI)$(id).textContent='—';
    for(const id of ['#channels','#people','#pcs'])Cakra.state(id,null);
    Cakra.state('#ev-state','error',{detail:err.message,retry:load});
  }finally{
    if(my===seq){$('#refreshBtn').disabled=false;for(const id of KPI)$(id).classList.remove('loading');}
  }
}
$('#refreshBtn').onclick=load;
$('#f-days').addEventListener('change',load);
CakraAuth.ready.then(()=>window.Cakra?load():document.addEventListener('DOMContentLoaded',load));

CakraAct.allow("load");
