/* playbooks.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
// words for server codes: one dictionary in garuda.js (CAKRA-41 U9)
const L=(kind,v)=>window.Cakra?Cakra.label(kind,v):(v??'—');
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const hdr=()=>({'Content-Type':'application/json'});
function toast(msg,ok=true){const d=document.createElement('div');d.className='toast '+(ok?'ok':'err');d.textContent=msg;$('#toasts').appendChild(d);setTimeout(()=>d.remove(),4200);}
async function api(path,opt={}){
  const r=await fetch(path,{...opt,headers:{...hdr(),...(opt.headers||{})}});
  if(r.status===401){location.href='index.html';return null;}
  const j=await r.json().catch(()=>null);
  if(!r.ok){if(r.status!==403||opt.method)toast((j&&(j.detail||j.error))||('HTTP '+r.status),false);return null;}
  return j;
}
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID'):'—';
let PBS=[], CURRENT=null, RULES=[], EDIT_INDEX=-1, FP_SIZE=0;

async function refreshAll(){
  const r=await api('/api/dlp/playbooks');
  if(!r)return;
  PBS=r.playbooks||[];
  $('#flag-badge').textContent='playbook aktif';
  $('#s-total').textContent=PBS.length;
  $('#s-active').textContent=PBS.filter(p=>p.status==='active').length;
  $('#s-draft').textContent=PBS.filter(p=>p.status!=='active'&&p.status!=='archived').length;
  $('#s-rules').textContent=PBS.reduce((n,p)=>n+(p.rule_count||0),0);
  $('#pb-count').textContent='('+PBS.length+')';
  renderList();
  if(CURRENT){CURRENT=PBS.find(p=>p.id===CURRENT.id)||CURRENT;}
  const me=await api('/api/me');  // the audit chain is closed for auditor and investigator
  const a=me&&['superadmin','admin','operator','supervisor'].includes(me.role)?await api('/api/dlp/playbooks/audit?limit=5'):null;
  const k=await api('/api/dlp/playbooks/agent-key');
  if(k)$('#key-fp').textContent=k.key_sha256||'—';
  if(a)$('#chain-badge').textContent=(a.chain&&a.chain.ok)?'OK / utuh':'RUSAK';
}

function renderList(){
  if(!PBS.length){$('#pb-rows').innerHTML='<tr><td colspan="5" class="empty">Belum ada playbook.</td></tr>';return;}
  $('#pb-rows').innerHTML=PBS.map(p=>{
    const st=p.status==='active'?'<span class="tag ok">aktif</span>':p.status==='archived'?'<span class="tag bad">arsip</span>':'<span class="tag warn">draf</span>';
    return `<tr><td><b>${esc(p.name)}</b><div class="dim tiny">${esc(p.label||'—')}</div></td><td>${esc(L('mode',p.active_mode||p.mode))}</td><td class="mono">v${esc(p.active_version||p.current_version)}</td><td>${st}${p.active_version&&p.active_version!==p.current_version?` <span class="tag warn">draft v${esc(p.current_version)} belum aktif</span>`:''}</td><td><button class="btn small" data-on-click="openPlaybook" data-args="${CakraAct.args(p.id)}">Buka</button></td></tr>`;
  }).join('');
}

async function openPlaybook(id){
  const r=await api('/api/dlp/playbooks/'+id);
  if(!r)return;
  CURRENT=r.playbook; RULES=(CURRENT.rules||[]).map(x=>({...x}));
  $('#editor-title').textContent='Editor — '+CURRENT.name;
  $('#pb-name').value=CURRENT.name||''; $('#pb-label').value=CURRENT.label||'';
  $('#pb-mode').value=CURRENT.mode||'warn'; $('#pb-desc').value=CURRENT.description||'';
  $('#pb-note').value=''; renderRules(); await loadHistory();
}

function newPlaybook(){
  CURRENT=null; RULES=[];
  $('#editor-title').textContent='Editor — playbook baru';
  ['pb-name','pb-label','pb-desc','pb-note'].forEach(x=>$('#'+x).value='');
  $('#pb-mode').value='warn'; renderRules();
  $('#hist-rows').innerHTML='<tr><td colspan="6" class="empty">Simpan playbook dulu.</td></tr>';
}

function ruleSummary(r){
  const c=r.config||{};
  if(r.rule_type==='keyword')return (c.keywords||[]).join(', ');
  if(r.rule_type==='regex'||r.rule_type==='custom')return c.pattern||'';
  if(r.rule_type==='fingerprint')return (c.sha256||'').slice(0,24)+'…';
  if(r.rule_type==='folder_scope')return (c.paths||[]).join('; ');
  if(r.rule_type==='classification')return c.label||'';
  return JSON.stringify(c);
}
function renderRules(){
  if(!RULES.length){$('#rule-list').innerHTML='<div class="empty">Belum ada rule.</div>';return;}
  $('#rule-list').innerHTML=RULES.map((r,i)=>`<div class="card" style="margin:8px 0"><div class="card-b" style="display:flex;gap:10px;align-items:center;justify-content:space-between"><div><b>${esc(r.name||L('rule',r.rule_type))}</b> <span class="tag info">${esc(L('rule',r.rule_type))}</span><div class="mono tiny dim">${esc(ruleSummary(r))}</div></div><div><button class="btn small" data-on-click="openRuleModal" data-args="${CakraAct.args(i)}">Ubah</button> <button class="btn small danger" data-on-click="removeRule" data-args="${CakraAct.args(i)}">Hapus</button></div></div></div>`).join('');
}
function removeRule(i){RULES.splice(i,1);renderRules();}

function openRuleModal(i){
  EDIT_INDEX=i;
  const r=i>=0?RULES[i]:{rule_type:'keyword',name:'',config:{},positive_examples:[],negative_examples:[],enabled:true};
  $('#rule-modal-title').textContent=i>=0?'Ubah Rule':'Tambah Rule';
  $('#r-type').value=r.rule_type||'keyword'; $('#r-name').value=r.name||'';
  $('#r-pos').value=(r.positive_examples||[]).join('\n'); $('#r-neg').value=(r.negative_examples||[]).join('\n');
  renderRuleConfig(r.config||{});
  $('#rule-modal').classList.remove('hidden');
}
function closeRuleModal(){$('#rule-modal').classList.add('hidden');}
function renderRuleConfig(c={}){
  const t=$('#r-type').value;
  let html='';
  if(t==='keyword'){
    html=`<div class="field"><label>Keywords (pisahkan koma)</label><input class="input" id="rc-keywords" value="${esc((c.keywords||[]).join(', '))}"></div>
    <div class="form-row"><div class="field"><label for="rc-match">Cocok bila</label><select class="input" id="rc-match"><option value="any">salah satu kata ada</option><option value="all">semua kata ada</option></select></div><div class="field"><label for="rc-case">Beda huruf besar/kecil</label><select class="input" id="rc-case"><option value="0">tidak</option><option value="1">ya</option></select></div></div>`;
  }else if(t==='regex'||t==='custom'){
    html=`<div class="field"><label>Pattern</label><input class="input mono" id="rc-pattern" value="${esc(c.pattern||'')}" placeholder="(?i)\\b\\d{16}\\b"></div>
    <div class="form-row"><div class="field"><label>Flags</label><input class="input" id="rc-flags" value="${esc((c.flags||[]).join(','))}" placeholder="i,m,s"></div><div class="field"><label>Timeout ms</label><input class="input" id="rc-timeout" type="number" value="${esc(c.timeout_ms||250)}"></div></div>`;
  }else if(t==='fingerprint'){
    html=`<div class="form-row"><div class="field"><label>SHA-256</label><input class="input mono" id="rc-sha" value="${esc(c.sha256||'')}"></div><div class="field"><label>Size (opsional)</label><input class="input" id="rc-size" type="number" value="${esc(c.size||0)}"></div></div>`;
  }else if(t==='folder_scope'){
    html=`<div class="field"><label>Path scope (satu per baris)</label><textarea class="input mono" id="rc-paths" rows="3">${esc((c.paths||[]).join('\n'))}</textarea></div>`;
  }else{
    html=`<div class="field"><label>Label klasifikasi</label><input class="input" id="rc-label" value="${esc(c.label||'')}"></div><div class="field"><label>Pattern banner (satu per baris, opsional)</label><textarea class="input mono" id="rc-patterns" rows="3">${esc((c.patterns||[]).join('\n'))}</textarea></div>`;
  }
  $('#r-cfg').innerHTML=html;
  if(t==='keyword'){$('#rc-match').value=c.match||'any';$('#rc-case').value=c.case_sensitive?'1':'0';}
}
function lines(id){return $('#'+id).value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);}
function saveRule(){
  const t=$('#r-type').value; const c={};
  if(t==='keyword'){c.keywords=$('#rc-keywords').value.split(',').map(x=>x.trim()).filter(Boolean);c.match=$('#rc-match').value;c.case_sensitive=$('#rc-case').value==='1';}
  else if(t==='regex'||t==='custom'){c.pattern=$('#rc-pattern').value;c.flags=$('#rc-flags').value.split(',').map(x=>x.trim()).filter(Boolean);c.timeout_ms=Number($('#rc-timeout').value||250);}
  else if(t==='fingerprint'){c.sha256=$('#rc-sha').value.trim();c.size=Number($('#rc-size').value||0);}
  else if(t==='folder_scope'){c.paths=lines('rc-paths');}
  else {c.label=$('#rc-label').value.trim();c.patterns=lines('rc-patterns');}
  if(!$('#r-name').value.trim()){toast('Nama rule wajib',false);return;}
  const r={rule_type:t,name:$('#r-name').value.trim(),config:c,positive_examples:lines('r-pos'),negative_examples:lines('r-neg'),enabled:true};
  if(EDIT_INDEX>=0)RULES[EDIT_INDEX]=r;else RULES.push(r);
  closeRuleModal();renderRules();
}

function payload(){return {name:$('#pb-name').value.trim(),label:$('#pb-label').value.trim(),mode:$('#pb-mode').value,description:$('#pb-desc').value.trim(),note:$('#pb-note').value.trim(),rules:RULES};}
async function savePlaybook(){
  if(!$('#pb-name').value.trim()){toast('Nama playbook wajib',false);return;}
  if(!RULES.length){toast('Minimal satu rule',false);return;}
  const body=JSON.stringify(payload());
  const r=CURRENT?await api('/api/dlp/playbooks/'+CURRENT.id,{method:'PUT',body}):await api('/api/dlp/playbooks',{method:'POST',body});
  if(r){toast('versi tersimpan');await refreshAll();await openPlaybook(r.id);}
}
async function activateCurrent(){
  if(!CURRENT){toast('Simpan dulu',false);return;}
  const r=await api('/api/dlp/playbooks/'+CURRENT.id+'/activate',{method:'POST',body:JSON.stringify({version:CURRENT.current_version,note:'activate dari UI'})});
  if(r){toast('playbook aktif');await refreshAll();await openPlaybook(CURRENT.id);}
}
async function archiveCurrent(){
  if(!CURRENT)return; if(!await Cakra.confirm({title:'Arsipkan playbook?',text:'Playbook berhenti dipakai. Riwayat versinya tetap tersimpan.',ok:'Arsipkan',danger:true}))return;
  const r=await api('/api/dlp/playbooks/'+CURRENT.id+'/archive',{method:'POST',body:'{}'});
  if(r){toast('diarsipkan');await refreshAll();}
}

async function loadHistory(){
  if(!CURRENT)return;
  const r=await api('/api/dlp/playbooks/'+CURRENT.id+'/history');
  if(!r)return;
  $('#hist-count').textContent='('+(r.versions||[]).length+')';
  $('#hist-rows').innerHTML=(r.versions||[]).map(v=>`<tr><td class="mono">v${esc(v.version)}</td><td>${esc(L('status',v.status))}</td><td>${esc(v.rule_count)}</td><td>${esc(v.created_by||'—')}</td><td class="small dim">${fmtTime(v.created_at)}</td><td><button class="btn small" data-on-click="rollbackTo" data-args="${CakraAct.args(v.version)}">Rollback</button></td></tr>`).join('')||'<tr><td colspan="6" class="empty">Belum ada versi.</td></tr>';
  const vs=r.versions||[]; if(vs.length>1){$('#d-a').value=vs[1].version;$('#d-b').value=vs[0].version;}
}
async function rollbackTo(v){
  if(!CURRENT||!await Cakra.confirm({title:'Rollback ke v'+v+'?',text:'Isi v'+v+' disalin jadi versi baru. Versi yang ada tidak dihapus.',ok:'Rollback ke v'+v}))return;
  const r=await api('/api/dlp/playbooks/'+CURRENT.id+'/rollback',{method:'POST',body:JSON.stringify({target_version:v})});
  if(r){toast('rollback selesai');await refreshAll();await openPlaybook(CURRENT.id);}
}
async function runDiff(){
  if(!CURRENT)return;
  const r=await api('/api/dlp/playbooks/'+CURRENT.id+'/diff?a='+$('#d-a').value+'&b='+$('#d-b').value);
  if(r)$('#diff-out').textContent=JSON.stringify(r,null,2);
}
function testBody(){return {text:$('#t-text').value,filename:$('#t-file').value,path:$('#t-path').value,sha256:$('#t-sha').value.trim(),size:FP_SIZE};}
async function runTestAll(){
  const r=await api('/api/dlp/playbooks/test-all',{method:'POST',body:JSON.stringify(testBody())});
  if(r)$('#test-out').textContent=JSON.stringify(r,null,2);
}
async function runTestCurrent(){
  if(!CURRENT){toast('Pilih playbook',false);return;}
  const r=await api('/api/dlp/playbooks/'+CURRENT.id+'/test',{method:'POST',body:JSON.stringify({...testBody(),version:CURRENT.current_version})});
  if(r)$('#test-out').textContent=JSON.stringify(r,null,2);
}
async function fingerprintFile(input){
  const f=input.files&&input.files[0]; if(!f)return;
  const fd=new FormData();fd.append('file',f);
  const r=await fetch('/api/dlp/playbooks/fingerprint',{method:'POST',body:fd});
  const j=await r.json().catch(()=>null);
  if(!r.ok){toast((j&&j.detail)||'fingerprint gagal',false);return;}
  $('#t-sha').value=j.sha256;$('#t-file').value=j.filename||f.name;FP_SIZE=Number(j.size||0);toast('SHA-256 dihitung; file tidak disimpan');
}
refreshAll();

CakraAct.allow("activateCurrent", "archiveCurrent", "closeRuleModal", "fingerprintFile", "newPlaybook", "openPlaybook", "openRuleModal", "refreshAll", "removeRule", "renderRuleConfig", "rollbackTo", "runDiff", "runTestAll", "runTestCurrent", "savePlaybook", "saveRule");
