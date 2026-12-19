/* Pengaturan > Kebijakan > Watermark layar (CAKRA-68).
   Loaded after pengaturan.js and uses its helpers ($, api, esc, toast, ago, fieldErr,
   focusErr, checkNumbers, refreshAll). Saving bumps the agent policy version. */
let WM=null;
const WM_FIELDS=['#wm-template','#wm-opacity','#wm-size','#wm-angle','#wm-density','#wm-enabled','#wm-scope','#wm-hosts'];
async function loadWm(){
  const o=await api('/api/dlp/agent/watermark',{quiet:true});
  if(o){WM=o;renderWm();}
}
function renderWm(){
  const w=WM.watermark||WM.defaults;
  $('#wm-version').textContent=WM.version?'(kebijakan versi '+WM.version+')':'';
  $('#wm-enabled').checked=!!w.enabled;
  $('#wm-scope').value=w.scope||'all';
  $('#wm-template').value=w.template||'';
  $('#wm-opacity').value=w.opacity;$('#wm-size').value=w.font_size;$('#wm-angle').value=w.angle;$('#wm-density').value=String(w.density);
  $('#wm-hosts').value=(w.hosts||[]).join('\n');
  const units=WM.units||[],on=(w.units||[]).map(Number);
  $('#wm-units').innerHTML=units.map(u=>`<label class="chk"><input type="checkbox" data-unit="${Number(u.id)}" ${on.includes(Number(u.id))?'checked':''}>${esc(u.name)}</label>`).join('');
  $('#wm-units-none').classList.toggle('hidden',units.length>0);
  wmScope();wmPreview();wmStatus();
}
const WM_TAG={on:s=>`<span class="tag ok">tampil</span> <span class="dim tiny">${s.screens||1} layar</span>`,
  off:s=>`<span class="tag info">mati</span> <span class="dim tiny">${esc(s.detail||'')}</span>`,
  error:s=>`<span class="tag bad">galat</span> <span class="dim tiny">${esc(s.detail||'')}</span>`,
  unsupported:s=>`<span class="tag warn">tidak didukung</span> <span class="dim tiny">${esc(s.detail||'')}</span>`};
function wmStatus(){
  const rows=WM.status||[];
  $('#wm-empty').classList.toggle('hidden',rows.length>0);
  $('#wm-body').innerHTML=rows.map(s=>{
    const rep=!s.reporting?'<span class="tag warn">tidak melapor</span>':(WM_TAG[s.state]||WM_TAG.off)(s);
    const bad=s.reporting&&s.state!=='unsupported'&&s.expected!==(s.state==='on');
    return `<tr><td class="mono" data-label="PC">${esc(s.host)}</td><td data-label="Seharusnya">${s.expected?'tampil':'tidak'}${bad?' <span class="tag warn">belum sesuai</span>':''}</td><td class="card-first" data-label="Laporan agen">${rep}</td><td class="dim tiny" data-label="Terakhir lapor">${ago(s.last_seen)}</td></tr>`;}).join('');
}
function wmScope(){
  const v=$('#wm-scope').value;
  $('#wm-units-f').classList.toggle('hidden',v!=='units');
  $('#wm-hosts-f').classList.toggle('hidden',v!=='hosts');
}
// same tiling as agent/python/cakra_watermark.py layout()
const WM_GX={1:1.5,2:1.0,3:0.6,4:0.35,5:0.15},WM_GY={1:8,2:6,3:4.5,4:3,5:1.8};
function wmLayout(W,H,tw,th,angle,d){
  const t=angle*Math.PI/180,ux=Math.cos(t),uy=-Math.sin(t),vx=Math.sin(t),vy=Math.cos(t);
  const su=tw*(1+WM_GX[d])+th,sv=th*(1+WM_GY[d]),cx=W/2,cy=H/2,reach=Math.hypot(W,H)/2+Math.hypot(tw,th),r=Math.hypot(tw,th)/2;
  const nj=Math.ceil(reach/sv)+1,ni=Math.ceil(reach/su)+2,out=[];
  for(let j=-nj;j<=nj;j++){const sh=j%2?su/2:0;for(let i=-ni;i<=ni;i++){
    const a=i*su+sh,b=j*sv,px=cx+a*ux+b*vx,py=cy+a*uy+b*vy;
    if(px<-r||px>W+r||py<-r||py>H+r)continue;out.push([px,py]);}}
  return out;
}
function wmSample(tpl){
  const d=new Date(),p=n=>String(n).padStart(2,'0');
  const ctx={nama:'Budi Santoso',user:'budi.s',pc:'PC-KEU-01',domain:'KANTOR',unit:'Keuangan',
    tanggal:`${p(d.getDate())}-${p(d.getMonth()+1)}-${d.getFullYear()}`,jam:`${p(d.getHours())}:${p(d.getMinutes())}`};
  return String(tpl||'').replace(/\{([a-z]+)\}/g,(m,k)=>k in ctx?ctx[k]:m).replace(/\s+/g,' ').trim();
}
function wmPreview(){
  const c=$('#wm-preview');if(!c)return;
  const dpr=window.devicePixelRatio||1,W=c.clientWidth||720,H=c.clientHeight||200;
  c.width=Math.round(W*dpr);c.height=Math.round(H*dpr);
  const g=c.getContext('2d');g.setTransform(dpr,0,0,dpr,0,0);
  const light=document.documentElement.dataset.theme==='light';
  g.fillStyle=light?'#ffffff':'#162235';g.fillRect(0,0,W,H);
  g.fillStyle=light?'#1f2937':'#cbd5e1';g.font='12px system-ui';g.fillText('Contoh layar kerja',12,20);
  const text=wmSample($('#wm-template').value),op=Math.min(40,Math.max(3,Number($('#wm-opacity').value)||12));
  const size=Math.min(48,Math.max(10,Number($('#wm-size').value)||16))*96/72*0.75,angle=Math.min(90,Math.max(-90,Number($('#wm-angle').value)||0));
  const dens=Math.min(5,Math.max(1,Number($('#wm-density').value)||3));
  c.setAttribute('aria-label','Pratinjau watermark: '+(text||'(kosong)'));
  if(!text)return;
  g.font=`600 ${size}px "Segoe UI",system-ui,sans-serif`;g.textBaseline='middle';g.textAlign='center';
  g.globalAlpha=op/100;g.fillStyle='#808080';
  const tw=g.measureText(text).width;
  for(const [x,y] of wmLayout(W,H,tw,size*1.25,angle,dens)){g.save();g.translate(x,y);g.rotate(-angle*Math.PI/180);g.fillText(text,0,0);g.restore();}
  g.globalAlpha=1;
}
function wmCollect(){
  return {enabled:$('#wm-enabled').checked,scope:$('#wm-scope').value,
    units:[...$('#wm-units').querySelectorAll('input:checked')].map(e=>Number(e.dataset.unit)),
    hosts:$('#wm-hosts').value.split(/[\s,;]+/).map(x=>x.trim()).filter(Boolean),
    template:$('#wm-template').value.trim(),opacity:Number($('#wm-opacity').value),font_size:Number($('#wm-size').value),
    angle:Number($('#wm-angle').value),density:Number($('#wm-density').value)};
}
function wmErr(msg){
  const m=String(msg||'').replace(/^Watermark layar:\s*/,''),t=m.charAt(0).toUpperCase()+m.slice(1);
  const el=/departemen/i.test(m)?$('#wm-units input')||$('#wm-scope'):/PC/.test(m)?$('#wm-hosts'):/kepekatan/i.test(m)?$('#wm-opacity'):
    /ukuran/i.test(m)?$('#wm-size'):/sudut/i.test(m)?$('#wm-angle'):/kerapatan/i.test(m)?$('#wm-density'):/teks|isian|kurung/i.test(m)?$('#wm-template'):null;
  if(!el){toast(t,false);return;}
  fieldErr(el,t);focusErr($('#wm-card'));
}
async function wmSave(){
  const card=$('#wm-card');
  card.querySelectorAll('[aria-invalid="true"]').forEach(el=>fieldErr(el,''));
  if(!checkNumbers(card))return;
  const w=wmCollect();
  if(!/\{(nama|user)\}/.test(w.template)){fieldErr($('#wm-template'),'Teks harus memuat {nama} atau {user}.');focusErr(card);return;}
  if(w.enabled&&w.scope==='units'&&!w.units.length){wmErr('Pilih minimal satu departemen.');return;}
  if(w.enabled&&w.scope==='hosts'&&!w.hosts.length){fieldErr($('#wm-hosts'),'Isi minimal satu nama PC.');focusErr(card);return;}
  const was=!!(WM&&WM.watermark&&WM.watermark.enabled);
  if(was&&!w.enabled&&!await Cakra.confirm({title:'Matikan watermark?',text:'Watermark hilang dari layar semua PC dalam 2 menit.',ok:'Matikan'})){$('#wm-enabled').checked=true;return;}
  const o=await api('/api/dlp/agent/watermark',{method:'PUT',quiet:true,body:JSON.stringify({watermark:w,expected_version:WM?WM.version:0})});
  if(!o){wmErr(api.err||'gagal menyimpan');return;}
  WM=o;renderWm();
  toast(o.changed?`watermark disimpan (kebijakan versi ${o.saved_version})`:'tidak ada perubahan');
  if(o.changed)refreshAll();
}
WM_FIELDS.forEach(id=>{const el=$(id);if(el){el.addEventListener('input',wmPreview);el.addEventListener('change',wmPreview);}});
new MutationObserver(wmPreview).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
window.addEventListener('resize',wmPreview);
document.querySelector('.tab[data-tab="kebijakan"]')?.addEventListener('click',loadWm);
loadWm();
CakraAct.allow("wmSave","wmScope");
