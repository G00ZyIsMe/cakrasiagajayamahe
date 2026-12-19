/* report.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const num=n=>Number(n||0).toLocaleString('id-ID');
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID',{dateStyle:'short',timeStyle:'short'}):'—';
const PLACE={removable:'USB / media lepas',network:'Folder jaringan',cloud:'Cloud',print:'Printer',clipboard:'Clipboard',local:'Folder di PC',email:'Email',web:'Situs web',app:'Aplikasi',unknown:'Tidak diketahui'};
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
    :'<div class="dim small">Tidak ada event pada periode ini.</div>';
}
function count(evs,key){
  const m=new Map();
  for(const e of evs){const k=e[key];if(!k)continue;const o=m.get(k)||{name:k,n:0,blocked:0};o.n++;if(['block','quarantine','encrypt'].includes(e.action))o.blocked++;m.set(k,o);}
  return [...m.values()].sort((a,b)=>b.n-a.n||String(a.name).localeCompare(b.name)).slice(0,8);
}
const blockedNote=r=>r.blocked?` <small class="dim">· ${num(r.blocked)} diblokir</small>`:'';

let seq=0;
async function load(){
  const my=++seq,days=$('#f-days').value,person=$('#f-person').value.trim();
  const q=t=>{const p=new URLSearchParams({days,limit:String(t)});if(person)p.set('person',person);return p;};
  $('#refreshBtn').disabled=true;$('#ev-empty').textContent='Memuat…';$('#ev-empty').classList.remove('hidden');
  for(const id of ['#k-total','#k-blocked','#k-reported','#k-out'])$(id).classList.add('loading');
  try{
    const types=Object.keys(PLACE);
    // per-channel totals are exact (one count per destination type); the event list is the newest 500
    const [main,...per]=await Promise.all([get('/api/dlp/flow?'+q(500)),
      ...types.map(t=>{const p=q(1);p.set('dest_type',t);return get('/api/dlp/flow?'+p).then(o=>({type:t,n:o.total||0}));})]);
    if(my!==seq)return;
    const evs=main.events||[],sampled=main.total>evs.length;
    const end=new Date(),start=new Date(Date.now()-days*86400000);
    const period=`${start.toLocaleDateString('id-ID',{dateStyle:'medium'})} – ${end.toLocaleDateString('id-ID',{dateStyle:'medium'})}${person?' · '+person:''}`;
    $('#period').textContent=period;
    $('#rep-meta').textContent=`Periode ${period} · dicetak ${end.toLocaleString('id-ID',{dateStyle:'medium',timeStyle:'short'})}`;
    $('#k-total').textContent=num(main.total);
    $('#k-total-sub').textContent=`${num((main.directions||{}).in)} masuk · ${num((main.directions||{}).internal)} internal`;
    $('#k-blocked').textContent=num(evs.filter(e=>['block','quarantine','encrypt'].includes(e.action)).length);
    $('#k-reported').textContent=num(evs.filter(e=>e.action==='report').length);
    $('#k-out').textContent=num((main.directions||{}).out);
    $('#sample-note').textContent=sampled?`Diblokir, dilaporkan, PC teratas, dan tabel event dihitung dari ${num(evs.length)} event terbaru (dari ${num(main.total)}). Total, data keluar, saluran, dan orang dihitung dari semua event.`:'';
    bars('#channels',per.filter(x=>x.n).sort((a,b)=>b.n-a.n),r=>PLACE[r.type]);
    bars('#people',main.people||[],r=>r.name,blockedNote);
    bars('#pcs',count(evs,'host'),r=>r.name,blockedNote);
    $('#ev-count').textContent=sampled?`(${num(evs.length)} terbaru dari ${num(main.total)})`:`(${num(evs.length)})`;
    $('#ev-empty').textContent='Tidak ada event pada periode ini.';$('#ev-empty').classList.toggle('hidden',evs.length>0);
    $('#ev-body').innerHTML=evs.map(e=>`<tr><td class="dim tiny">${fmtTime(e.ts)}</td><td>${esc(e.user||'—')}</td><td class="mono">${esc(e.host||'—')}</td>
      <td>${esc(PLACE[e.dest_type]||PLACE.unknown)}</td><td class="mono tiny">${esc(e.dest||'—')}</td><td class="mono tiny">${esc(e.file_name||'—')}</td>
      <td>${actTag(e.action)}</td><td class="mono">${esc(e.risk_score??'—')}</td></tr>`).join('');
    $('#err').classList.add('hidden');
  }catch(err){
    if(my!==seq)return;
    $('#err-text').textContent='Laporan gagal dimuat: '+err.message;$('#err').classList.remove('hidden');
    $('#ev-empty').textContent='Laporan tidak bisa dimuat.';
  }finally{
    if(my===seq){$('#refreshBtn').disabled=false;for(const id of ['#k-total','#k-blocked','#k-reported','#k-out'])$(id).classList.remove('loading');}
  }
}
$('#refreshBtn').onclick=load;
$('#f-days').addEventListener('change',load);
CakraAuth.ready.then(load);

CakraAct.allow("load");
