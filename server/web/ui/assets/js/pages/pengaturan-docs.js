/* Pengaturan > Kebijakan > Dokumen dilindungi (CAKRA-80). Replaces "Fingerprint file"
   of the old playbook page: an uploaded document becomes a SHA-256 fingerprint
   rule that agents pull with the signed playbooks. Loaded after pengaturan.js and uses
   its helpers ($, api, esc, toast, fmtTime). */
let DOCS=[],DOCS_MAX=64;
const docSize=n=>{n=Number(n||0);return n>=1048576?(n/1048576).toFixed(1).replace('.',',')+' MB':n>=1024?Math.round(n/1024)+' KB':n+' B';};
async function loadDocs(){
  Cakra.state('#docs-body','loading',{compact:true});
  const r=await fetch('/api/dlp/protected-docs').catch(()=>null);
  const j=r?await r.json().catch(()=>null):null;
  if(!r||!r.ok){Cakra.state('#docs-body','error',{detail:(j&&j.detail)||'',retry:loadDocs,compact:true});return;}
  DOCS=j.docs||[];DOCS_MAX=j.max_mb||64;renderDocs();
}
function renderDocs(){
  $('#docs-count').textContent='('+DOCS.length+')';
  if(!DOCS.length){Cakra.state('#docs-body','empty',{text:'Belum ada dokumen yang dilindungi',compact:true});return;}
  $('#docs-body').innerHTML=DOCS.map(d=>`<tr><td><b>${esc(d.filename||d.name||'—')}</b>${d.playbook&&d.playbook!=='Dokumen dilindungi'?`<div class="tiny dim">dari playbook ${esc(d.playbook)}</div>`:''}</td>
    <td class="mono tiny" title="${esc(d.sha256)}">${esc(String(d.sha256).slice(0,16))}…</td><td class="tiny">${d.size?docSize(d.size):'—'}</td>
    <td>${d.active?'<span class="tag ok">dikirim ke PC</span>':'<span class="tag warn">belum aktif</span>'}</td>
    <td class="actions-cell"><button class="btn small danger" type="button" data-on-click="docsRemove" data-args="${CakraAct.args(d.sha256,d.playbook_id,d.filename||d.name||'')}">Lepas</button></td></tr>`).join('');
}
function docsPick(){$('#docs-file').click();}
async function docsUpload(input){
  const f=input.files&&input.files[0];if(!f)return;
  input.value='';
  if(f.size>DOCS_MAX*1048576){toast('Dokumen maksimal '+DOCS_MAX+' MB',false);return;}

  $('#docs-pick').disabled=true;$('#docs-busy').textContent='Menghitung sidik jari '+f.name+'…';
  try{
    // raw body: the server hashes it while it streams in, no temp file (CAKRA-84 N8)
    const r=await fetch('/api/dlp/protected-docs?name='+encodeURIComponent(f.name),{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:f});
    const j=await r.json().catch(()=>null);
    if(!r.ok){toast((j&&j.detail)||'Dokumen gagal disimpan',false);return;}
    toast(f.name+' dilindungi. File asli tidak disimpan.');
    await loadDocs();
  }finally{$('#docs-pick').disabled=false;$('#docs-busy').textContent='';}
}
async function docsRemove(sha,pid,name){
  if(!await Cakra.confirm({title:'Lepas perlindungan?',text:(name||'Dokumen ini')+' tidak lagi dikenali agen PC setelah tarikan berikutnya.',ok:'Lepas',danger:true}))return;
  const r=await fetch('/api/dlp/protected-docs/'+encodeURIComponent(sha)+'?playbook_id='+encodeURIComponent(pid),{method:'DELETE'});
  const j=await r.json().catch(()=>null);
  if(!r.ok){toast((j&&j.detail)||'Gagal melepas',false);return;}
  toast('Perlindungan dilepas');loadDocs();
}
document.addEventListener('DOMContentLoaded',loadDocs);

CakraAct.allow("docsPick","docsUpload","docsRemove");
