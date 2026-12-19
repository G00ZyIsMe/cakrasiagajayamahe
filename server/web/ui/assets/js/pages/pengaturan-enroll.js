/* Pengaturan > Koneksi > Kode pendaftaran (CAKRA-91): pasang agen di banyak PC.
   Loaded after pengaturan.js and uses its helpers ($, api, esc, toast, fmtTime, fieldErr,
   focusErr, checkNumbers, refreshAll, OV, DEPTS, DLP). The code is shown once. */
let ENR={codes:[],log:[]};
const ENR_STATE={active:'<span class="tag ok">aktif</span>',used_up:'<span class="tag info">kuota habis</span>',
  expired:'<span class="tag">kedaluwarsa</span>',revoked:'<span class="tag bad">dicabut</span>'};
const ENR_RESULT={ok:'<span class="tag ok">terdaftar</span>',again:'<span class="tag info">daftar ulang</span>',
  reinstall:'<span class="tag info">pasang ulang</span>',exists:'<span class="tag warn">PC sudah terdaftar</span>',
  used_up:'<span class="tag">kuota habis</span>',expired:'<span class="tag">kode kedaluwarsa</span>',revoked:'<span class="tag bad">kode dicabut</span>'};
async function loadEnroll(){
  const o=await api('/api/dlp/enroll-codes',{quiet:true});
  if(o){ENR=o;renderEnroll();}
}
function renderEnrollDepts(){
  const sel=$('#enr-dept'),cur=sel.value,list=(typeof DEPTS!=='undefined'&&DEPTS)||[];
  sel.innerHTML='<option value="">Tanpa departemen</option>'+list.map(d=>`<option value="${Number(d.id)}">${esc(d.name)} (${esc(d.code)})</option>`).join('');
  if(list.some(d=>String(d.id)===cur))sel.value=cur;
}
function renderEnroll(){
  const codes=ENR.codes||[],log=ENR.log||[];
  $('#enr-count').textContent=codes.length?`(${codes.filter(c=>c.status==='active').length} aktif)`:'';
  $('#enr-empty').classList.toggle('hidden',codes.length>0);
  $('#enr-body').innerHTML=codes.map(c=>{
    const where=[c.unit_name?esc(c.unit_name):'',c.ring?`<span class="mono">${esc(c.ring)}</span>`:''].filter(Boolean).join(' · ')||'<span class="dim tiny">—</span>';
    return `<tr><td data-label="Nama">${esc(c.name)} <span class="dim tiny mono" title="5 karakter terakhir kode">…${esc(c.hint||'')}</span>${c.issue_remote?' <span class="tag info">+ remote</span>':''}</td>
      <td class="mono" data-label="Dipakai">${Number(c.used)} / ${Number(c.max_pcs)}</td>
      <td class="tiny" data-label="Berlaku sampai">${fmtTime(c.expires_at)}</td>
      <td data-label="Departemen / gelombang">${where}</td>
      <td class="card-first" data-label="Status">${ENR_STATE[c.status]||esc(c.status)}</td>
      <td class="actions-cell">${c.status==='active'?`<button class="btn small danger" type="button" data-on-click="revokeEnroll" data-args="${CakraAct.args(c.id)}">Cabut</button>`:''}</td></tr>`;}).join('');
  $('#enr-log-box').classList.toggle('hidden',!log.length);
  $('#enr-log-body').innerHTML=log.slice(0,30).map(l=>`<tr><td class="dim tiny" data-label="Waktu">${fmtTime(l.ts)}</td><td class="mono" data-label="PC">${esc(l.host)}</td>
    <td class="tiny" data-label="OS">${esc(l.os||'—')}</td><td data-label="Kode">${esc(l.code_name||'#'+l.code_id)}</td>
    <td class="card-first" data-label="Hasil">${ENR_RESULT[l.result]||esc(l.result)}${l.remote?' <span class="dim tiny">+ remote</span>':''}</td><td class="mono tiny" data-label="Alamat IP">${esc(l.ip||'')}</td></tr>`).join('');
  const remoteOn=!!(typeof OV!=='undefined'&&OV.remote&&OV.remote.enabled);
  $('#enr-remote-off').classList.toggle('hidden',remoteOn);
  document.querySelectorAll('.enr-url').forEach(e=>{e.textContent=location.origin;});
}
async function createEnroll(){
  const card=$('#enr-card');
  card.querySelectorAll('[aria-invalid="true"]').forEach(el=>fieldErr(el,''));
  const name=$('#enr-name').value.trim();
  if(!name){fieldErr($('#enr-name'),'Isi nama kode.');focusErr(card);return;}
  if(!checkNumbers(card))return;
  const body={name,max_pcs:Number($('#enr-max').value),expires_days:Number($('#enr-days').value),
    unit_id:$('#enr-dept').value?Number($('#enr-dept').value):null,issue_remote:$('#enr-remote').checked,ring:$('#enr-ring').value.trim()};
  const o=await api('/api/dlp/enroll-codes',{method:'POST',body:JSON.stringify(body),quiet:true});
  if(!o){const m=api.err||'gagal membuat kode';
    const el=/hari/i.test(m)?$('#enr-days'):/PC/.test(m)?$('#enr-max'):/epartemen/.test(m)?$('#enr-dept'):/nama/i.test(m)?$('#enr-name'):null;
    if(el){fieldErr(el,m);focusErr(card);}else toast(m,false);return;}
  $('#enr-out').textContent=o.code;$('#enr-copied').textContent='';
  $('#enr-box').classList.remove('hidden');$('#enr-name').value='';$('#enr-ring').value='';
  toast('kode pendaftaran dibuat — salin sekarang');loadEnroll();
}
async function copyEnroll(){
  const t=$('#enr-out').textContent;if(!t)return;
  try{await navigator.clipboard.writeText(t);$('#enr-copied').textContent='Tersalin.';}
  catch(e){const r=document.createRange();r.selectNodeContents($('#enr-out'));const s=getSelection();s.removeAllRanges();s.addRange(r);$('#enr-copied').textContent='Tekan Ctrl+C untuk menyalin.';}
}
const ENR_WHY=[['Gelombang selesai','Gelombang pemasangan selesai'],['Kode bocor','Kode bocor / tersebar'],['Salah buat','Salah buat'],['Uji coba','Uji coba']];
async function revokeEnroll(id){
  const c=(ENR.codes||[]).find(x=>x.id===id);if(!c)return;
  const v=await Cakra.ask({title:'Cabut kode pendaftaran?',text:'PC baru tidak bisa mendaftar lagi dengan kode ini. PC yang sudah terdaftar tetap jalan dengan tokennya sendiri.',
    rows:[['Kode',c.name+' (…'+(c.hint||'')+')'],['Dipakai',c.used+' / '+c.max_pcs+' PC']],
    fields:[{id:'reason',label:'Alasan',type:'select',options:ENR_WHY,value:ENR_WHY[0][0]}],ok:'Cabut kode',danger:true});
  if(!v)return;
  const o=await api('/api/dlp/enroll-codes/'+id+'?reason='+encodeURIComponent(v.reason||''),{method:'DELETE'});
  if(o){toast('kode dicabut');loadEnroll();}
}
// a button in the "Token terdaftar" row of a PC token (pengaturan.js renderTokens)
function enrollTokBtn(t){
  if(t.binding!=='pc'||!t.bound_host)return '';
  if(t.reenroll_until&&t.reenroll_until*1000>Date.now())return '<span class="tag info" title="PC ini boleh mendaftar ulang dengan kode pendaftaran">boleh daftar ulang</span> ';
  return `<button class="btn small" type="button" data-on-click="allowReenroll" data-args="${CakraAct.args(t.id)}">Izinkan daftar ulang</button> `;
}
async function allowReenroll(id){
  const t=(DLP.tokens||[]).find(x=>x.id===id);if(!t)return;
  const ok=await Cakra.confirm({title:'Izinkan PC '+t.bound_host+' mendaftar ulang?',
    text:'Selama 3 hari PC ini boleh dipasang lagi dengan kode pendaftaran. Saat PC mendaftar ulang, token lamanya langsung dicabut. Tercatat di audit atas nama Anda.',ok:'Izinkan'});
  if(!ok)return;
  const o=await api('/api/dlp/tokens/'+id+'/allow-reenroll',{method:'POST'});
  if(o){toast('PC '+o.host+' boleh mendaftar ulang');refreshAll();}
}
document.querySelector('.tab[data-tab="koneksi"]')?.addEventListener('click',()=>{renderEnrollDepts();loadEnroll();});
api('/api/dlp/departments',{quiet:true}).then(o=>{if(o&&o.departments&&typeof DEPTS!=='undefined')DEPTS=o.departments;renderEnrollDepts();});
loadEnroll();
CakraAct.allow("createEnroll","copyEnroll","revokeEnroll","allowReenroll");
