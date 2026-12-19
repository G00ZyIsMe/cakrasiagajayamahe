/* Pengaturan > Cadangan (CAKRA-31): password-protected export of a period.
   Loaded after pengaturan.js and uses its helpers ($, api, esc, toast, fmtTime).
   The password is asked with Cakra.ask (type password), sent once in the POST body
   and never kept in a variable after that. CAKRA-84: by default the server makes the
   password and returns it once; it is shown with a copy button and then cleared. */
let BX={},bxTimer=null;
const bxSize=n=>{n=Number(n||0);return n>=1073741824?(n/1073741824).toFixed(1).replace('.',',')+' GB':n>=1048576?(n/1048576).toFixed(1).replace('.',',')+' MB':n>=1024?Math.round(n/1024)+' KB':n+' B';};
const bxDay=d=>{const x=new Date(d);return x.getFullYear()+'-'+String(x.getMonth()+1).padStart(2,'0')+'-'+String(x.getDate()).padStart(2,'0');};
const bxDate=s=>s?new Date(s+'T00:00:00').toLocaleDateString('id-ID',{day:'numeric',month:'short',year:'numeric'}):'—';
const BX_STATUS={running:['warn','sedang dibuat'],ready:['ok','siap diunduh'],failed:['bad','gagal'],expired:['','sudah dihapus'],deleted:['','dihapus']};
function bxCounts(c){
  c=c||{};
  const parts=[];
  if(c.remote_sessions)parts.push(c.remote_sessions+' sesi remote');
  if(c.recordings)parts.push(c.recordings+' rekaman');
  if(c.snapshots)parts.push(c.snapshots+' snapshot');
  if(c.pam_recordings)parts.push(c.pam_recordings+' rekaman terminal');
  const audit=c.audit_rows??c.audit_rows_in_period;
  if(audit)parts.push(audit+' baris audit');
  return parts.join(', ')||'kosong';
}
function bxDefaults(){
  if($('#bx-from').value)return;
  const end=new Date();end.setDate(end.getDate()-1);
  const start=new Date(end);start.setMonth(start.getMonth()-3);start.setDate(start.getDate()+1);
  $('#bx-from').value=bxDay(start);$('#bx-to').value=bxDay(end);
  $('#bx-to').max=bxDay(new Date());$('#bx-from').max=bxDay(new Date());
}
async function loadBackup(){
  const j=await api('/api/backup/exports',{quiet:true});
  if(!j){Cakra.state('#bx-body','error',{detail:api.err||'',retry:loadBackup,compact:true});return;}
  BX=j;
  const last=j.last_backup||{};
  $('#bx-last').innerHTML=last.at
    ?`${esc(fmtTime(last.at))} <span class="dim">(periode ${esc(bxDate(last.day_from))} s.d. ${esc(bxDate(last.day_to))})</span> ${last.due?`<span class="tag warn">lewat ${last.reminder_days} hari, saatnya mencadangkan lagi</span>`:'<span class="tag ok">masih baru</span>'}`
    :`belum pernah <span class="tag warn">buat cadangan pertama</span>`;
  $('#bx-retention').textContent=j.retention_days
    ?`rekaman dan snapshot Remote Assist dihapus otomatis ${j.retention_days} hari setelah sesi selesai. Cadangkan sebelum itu.`
    :'rekaman Remote Assist tidak dihapus otomatis.';
  $('#bx-keep').textContent=`Arsip dihapus dari server ${j.keep_hours} jam setelah selesai dibuat. Batas ukuran satu ekspor ${j.max_gb} GB. Unduh lalu simpan di tempat cadangan Anda.`;
  $('#bx-denied').classList.toggle('hidden',j.can_export);
  $('#bx-denied').textContent=j.can_export?'':'Ekspor cadangan hanya untuk '+(j.roles||[]).map(r=>r==='superadmin'?'Super Admin':r==='admin'?'Admin':r).join(' dan ')+'.';
  $('#bx-form').classList.toggle('hidden',!j.can_export);
  $('#bx-scope-f').classList.toggle('hidden',!j.is_super);
  $('#bx-scope').options[0].textContent='Tenant '+(j.tenant||'default')+' saja';
  bxDefaults();
  renderBackup();
}
function renderBackup(){
  const rows=BX.exports||[];
  const run=rows.find(x=>x.status==='running');
  $('#bx-run').classList.toggle('hidden',!run);
  $('#bx-start').disabled=!!run;
  if(run){
    $('#bx-progress').value=run.percent||0;
    $('#bx-run-text').textContent=`Sedang dibuat: ${bxDate(run.day_from)} s.d. ${bxDate(run.day_to)}, ${run.percent||0}%`;
    clearTimeout(bxTimer);bxTimer=setTimeout(loadBackup,2000);
  }
  if(!rows.length){Cakra.state('#bx-body','empty',{text:'Belum ada ekspor',compact:true});return;}
  $('#bx-body').innerHTML=rows.map(x=>{
    const [cls,txt]=BX_STATUS[x.status]||['',x.status];
    const acts=x.downloadable
      ?`<a class="btn small primary" href="/api/backup/exports/${encodeURIComponent(x.id)}/download" data-on-click="bxDownloaded">Unduh</a> <button class="btn small danger" type="button" data-on-click="bxDelete" data-args="${CakraAct.args(x.id)}">Hapus</button>`:'';
    return `<tr><td>${esc(bxDate(x.day_from))} s.d. ${esc(bxDate(x.day_to))}<div class="tiny dim">tenant ${esc(x.tenant_id||'semua')}</div></td>
      <td class="tiny">${esc(fmtTime(x.created_at))}<div class="dim">${esc(x.created_by)}${x.source==='cli'?' (skrip)':''}</div></td>
      <td class="tiny">${esc(bxCounts(x.counts))}</td>
      <td class="tiny">${x.bytes?esc(bxSize(x.bytes)):'—'}${x.sha256?`<div class="mono dim" title="SHA-256 arsip: ${esc(x.sha256)}">${esc(x.sha256.slice(0,12))}…</div>`:''}</td>
      <td><span class="tag ${cls}">${esc(txt)}</span>${x.error?`<div class="tiny dim">${esc(x.error)}</div>`:''}${x.downloads?`<div class="tiny dim">diunduh ${x.downloads}×</div>`:''}</td>
      <td class="actions-cell">${acts}</td></tr>`;
  }).join('');
}
function bxRange(){
  const from=$('#bx-from').value,to=$('#bx-to').value;
  if(!from||!to){toast('Isi tanggal awal dan akhir',false);return null;}
  if(to<from){toast('Tanggal akhir sebelum tanggal awal',false);return null;}
  return {from,to,scope:BX.is_super?$('#bx-scope').value:'tenant'};
}
async function bxEstimate(){
  const r=bxRange();if(!r)return;
  $('#bx-estimate').textContent='Menghitung…';
  const j=await api('/api/backup/exports/estimate?'+new URLSearchParams(r));
  if(!j){$('#bx-estimate').textContent='';return;}
  $('#bx-estimate').textContent=`Isi periode ini: ${bxCounts(j.counts)}. Perkiraan ukuran ${bxSize(j.est_bytes)}.`+(j.too_big?' Terlalu besar, pilih periode lebih pendek.':'')+(j.counts.skipped?` ${j.counts.skipped} file sudah terhapus (retensi) dan tidak ikut.`:'');
}
async function bxStart(){
  const r=bxRange();if(!r)return;
  const min=BX.password_min||12,words=BX.generated_words||6;
  // CAKRA-84: the archive is only as strong as its password. Default: the server makes
  // a random passphrase and shows it once; typing your own is allowed if it is strong.
  const how=await Cakra.ask({title:'Kunci arsip dengan kata sandi',
    text:`Periode ${bxDate(r.from)} s.d. ${bxDate(r.to)}${r.scope==='all'?', semua tenant':''}.\n\nArsip hanya sekuat kata sandinya. Kata sandi tidak disimpan di server dan tidak bisa dipulihkan: tanpa kata sandi arsip tidak bisa dibuka.`,
    ok:'Lanjut',
    fields:[{id:'how',label:'Kata sandi',type:'select',value:'auto',
             options:[['auto',`Dibuat sistem: ${words} kata acak (disarankan)`],['own','Saya ketik sendiri']]}]});
  if(!how)return;
  let payload;
  if(how.how==='own'){
    const v=await Cakra.ask({title:'Kata sandi sendiri',
      text:`Minimal ${min} karakter dan harus sulit ditebak: bukan kata sandi umum, tanpa nama produk, tenant, atau nama Anda. Contoh yang kuat: 5-6 kata acak. Kata sandi yang lemah ditolak.`,
      ok:'Buat ekspor',
      fields:[{id:'pw',label:'Kata sandi',type:'password',required:true,maxlength:128,
               check:x=>x.length<min?`Minimal ${min} karakter.`:/[^\x20-\x7e]/.test(x)?'Pakai huruf, angka, dan tanda baca biasa saja.':x!==x.trim()?'Jangan diawali atau diakhiri spasi.':''},
              {id:'pw2',label:'Ulangi kata sandi',type:'password',required:true,maxlength:128,
               check:x=>x!==document.getElementById('cakra-ask-f-pw').value?'Kata sandi tidak sama.':''}]});
    if(!v)return;
    payload=JSON.stringify({...r,password:v.pw});
    v.pw=v.pw2='';
  }else payload=JSON.stringify({...r,generate:true});
  $('#bx-start').disabled=true;
  let j=await api('/api/backup/exports',{method:'POST',body:payload});
  payload='';
  $('#bx-start').disabled=false;
  if(!j)return;
  if(j.password){
    await Cakra.ask({title:'Simpan kata sandi arsip sekarang',
      text:'Kata sandi ini hanya tampil sekali. Catat atau salin ke pengelola kata sandi, terpisah dari file arsip. Tanpa kata sandi ini arsip tidak bisa dibuka.',
      html:`<div class="mono secret-out" id="bx-pw-out">${esc(j.password)}</div><button class="btn small" type="button" data-on-click="bxCopyPw">Salin</button> <span class="tiny dim" id="bx-pw-copied" role="status"></span>`,
      ok:'Sudah saya simpan',cancel:false});
    const out=document.getElementById('bx-pw-out');if(out)out.textContent='';
    j.password='';
  }
  j=null;
  toast('Ekspor dimulai. Tunggu sampai statusnya siap diunduh.');
  loadBackup();
}
async function bxCopyPw(){
  const out=document.getElementById('bx-pw-out'),note=document.getElementById('bx-pw-copied');
  if(!out)return;
  try{await navigator.clipboard.writeText(out.textContent);if(note)note.textContent='Tersalin.';}
  catch(e){const sel=window.getSelection(),rg=document.createRange();rg.selectNodeContents(out);sel.removeAllRanges();sel.addRange(rg);if(note)note.textContent='Tekan Ctrl+C untuk menyalin.';}
}
function bxDownloaded(){setTimeout(loadBackup,1500);}
async function bxDelete(id){
  if(!await Cakra.confirm({title:'Hapus arsip dari server?',text:'Arsip yang sudah Anda unduh tidak ikut terhapus. Data asli di server tetap ada.',ok:'Hapus',danger:true}))return;
  const j=await api('/api/backup/exports/'+encodeURIComponent(id),{method:'DELETE'});
  if(j){toast('Arsip dihapus dari server');loadBackup();}
}
document.addEventListener('DOMContentLoaded',()=>{
  Cakra.state('#bx-body','loading',{compact:true});
  loadBackup();
});

CakraAct.allow("bxEstimate","bxStart","bxDelete","bxDownloaded","bxCopyPw");
