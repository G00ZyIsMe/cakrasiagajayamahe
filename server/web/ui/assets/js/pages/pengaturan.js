/* pengaturan.html page script (moved out of the template for the CSP, CAKRA-56). */
const $=s=>document.querySelector(s);
const themeToggle=document.getElementById('themeToggle');
function syncThemeToggle(){const light=document.documentElement.dataset.theme==='light';themeToggle?.setAttribute('aria-pressed',light?'true':'false');themeToggle?.setAttribute('aria-label',light?'Aktifkan mode gelap':'Aktifkan mode terang');}
themeToggle?.addEventListener('click',()=>{const next=document.documentElement.dataset.theme==='light'?'dark':'light';document.documentElement.dataset.theme=next;localStorage.setItem('cakra-theme',next);syncThemeToggle();});
syncThemeToggle();
const esc = CakraEsc;  // CAKRA-84 (N27): shared, escapes ' too
function toast(msg,ok=true){const d=document.createElement('div');d.className='toast '+(ok?'ok':'err');d.textContent=msg;$('#toasts').appendChild(d);setTimeout(()=>d.remove(),4200);}
async function api(path,opt={}){
  const r=await fetch(path,{...opt,headers:{'Content-Type':'application/json',...(opt.headers||{})}});
  if(r.status===401){location.href='index.html';return null;}
  const j=await r.json().catch(()=>null);
  if(!r.ok){api.err=(j&&(j.detail||j.error))||('HTTP '+r.status);api.field=(j&&j.field)||'';if(!opt.quiet)toast(api.err,false);return null;}
  return j;
}
const fmtTime=t=>t?new Date(t*1000).toLocaleString('id-ID'):'—';
const ago=t=>{if(!t)return '—';const d=Math.max(0,Date.now()/1000-t);if(d<60)return Math.floor(d)+' dtk';if(d<3600)return Math.floor(d/60)+' mnt';if(d<86400)return Math.floor(d/3600)+' jam';return Math.floor(d/86400)+' hari';};

function showTab(name){
  document.querySelectorAll('.tab').forEach(t=>{t.classList.toggle('active',t.dataset.tab===name);t.setAttribute('aria-selected',String(t.dataset.tab===name));});
  document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='panel-'+name));
  history.replaceState({},'','#'+name);
}
document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>showTab(t.dataset.tab));
if(location.hash&&document.getElementById('panel-'+location.hash.slice(1)))showTab(location.hash.slice(1));

let OV={},POL={},DLP={},SOAR={},MODES=null,polDirty=false,domDirty=false;
const CH_LABEL={clipboard:'Clipboard',removable:'USB / media lepas',print:'Printer',cloud:'Sinkron cloud',network:'Folder jaringan',local:'Folder di PC'};

async function refreshAll(){
  const ov=await api('/api/settings/overview');
  if(!ov)return;
  OV=ov;$('#tenant-badge').textContent='tenant: '+ov.tenant;
  const jobs=[api('/api/dlp/agent/policy'),api('/api/dlp/agent/policy/status'),api('/api/dlp/state'),api('/api/dlp/mode')];
  api('/api/dlp/departments',{quiet:true}).then(o=>{DEPTS=(o&&o.departments)||[];renderDepts();});
  jobs.push(ov.platform?api('/api/soar/state'):Promise.resolve(null));
  jobs.push(ov.remote.enabled?api('/api/dlp/remote/consent-modes'):Promise.resolve(null));
  const [pol,fleet,st,md,soar,modes]=await Promise.all(jobs);
  if(pol)POL=pol; if(st)DLP=st; if(md){DLP.settings=md.settings;DLP.mode=md.mode;} if(soar)SOAR=soar; MODES=modes;
  renderPolicy();renderBlock();renderFleet(fleet);renderDomains();renderRemote();renderLdap();renderTokens();renderHubs();
  loadRefuse();loadUninstall();
}

// ── agent policy ──
const lines=id=>$(id).value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
['#pol-watch','#pol-allowed','#pol-cloud','#pol-network','#pol-types','#pol-size','#pol-interval',
 '#pol-src-exts','#pol-src-reason','#pol-conf-min','#pol-conf-strong','#pol-dedup','#pol-timeout','#pol-cpu','#pol-audit-hosts','#pol-chat-procs'].forEach(id=>$(id).addEventListener('input',()=>{polDirty=true;}));
['#pol-src-on','#pol-audit'].forEach(id=>$(id).addEventListener('change',()=>{polDirty=true;}));
$('#pol-excl').addEventListener('input',()=>{polDirty=true;});
const exclRow=(e={})=>`<div class="excl-row"><input class="input mono" data-x="path" placeholder="C:\\Publik" maxlength="260" value="${esc(e.path)}"><input class="input" data-x="reason" placeholder="Alasan (wajib)" maxlength="200" value="${esc(e.reason)}"><button class="btn" type="button" title="Hapus" data-on-click="removeExclRow" data-args="${CakraAct.args('$el')}">✕</button></div>`;
function removeExclRow(btn){btn.parentNode.remove();polDirty=true;}
function addExcl(){$('#pol-excl').insertAdjacentHTML('beforeend',exclRow());polDirty=true;}
const FAIL_OPT=[['open','Lanjut (fail-open)'],['closed','Tahan (fail-closed)']];
function renderPolicy(){
  if(!POL.policy)return;
  const p=POL.policy;
  $('#f-version').textContent=POL.version||'—';
  $('#pol-meta').textContent=POL.version?`versi ${POL.version} · ${POL.updated_by||'—'} · ${fmtTime(POL.updated_at)}`:'belum pernah disimpan';
  $('#pol-local').textContent=POL.version?'':'Belum ada kebijakan dari panel: setiap PC memakai file lokalnya. Isian di bawah adalah nilai bawaan; simpan untuk mulai mengatur dari panel.';
  $('#pol-key').textContent=POL.key_sha256||'—';
  const hist=POL.history||[];
  $('#hist-empty').classList.toggle('hidden',hist.length>0);
  $('#hist-body').innerHTML=hist.map(h=>`<tr><td class="mono">${h.version}</td><td>${esc(h.actor)}</td><td class="dim tiny">${fmtTime(h.ts)}</td></tr>`).join('');
  if(polDirty)return;
  $('#pol-channels').innerHTML=POL.channels.map(c=>`<label class="chk"><input type="checkbox" data-ch="${c}" ${p.channels[c]?'checked':''}>${esc(CH_LABEL[c]||c)}</label>`).join('');
  $('#pol-channels').querySelectorAll('input').forEach(e=>e.addEventListener('change',()=>{polDirty=true;}));
  $('#pol-watch').value=p.watch_paths.join('\n');$('#pol-allowed').value=p.allowed_paths.join('\n');
  $('#pol-cloud').value=p.cloud_paths.join('\n');$('#pol-network').value=p.network_paths.join('\n');
  $('#pol-types').value=p.file_types.join(' ');$('#pol-size').value=p.max_file_mb;$('#pol-interval').value=p.scan_interval;
  const encDests=p.encrypt_destinations||[],encable=POL.encryptable||[];
  $('#pol-dests').innerHTML=POL.channels.map(c=>{
    const v=encDests.includes(c)?'encrypt':p.prevent_destinations.includes(c)?'prevent':p.report_destinations.includes(c)?'report':'none';
    const opt=[['prevent','Blokir (mode prevent)'],['encrypt','Enkripsi (mode prevent)'],['report','Laporkan'],['none','Hanya catat di PC']].filter(o=>(o[0]!=='prevent'||POL.blockable.includes(c))&&(o[0]!=='encrypt'||encable.includes(c)));
    return `<div><label for="dest-${c}">${esc(CH_LABEL[c]||c)}</label><select class="input" id="dest-${c}" data-dest="${c}">${opt.map(o=>`<option value="${o[0]}" ${o[0]===v?'selected':''}>${o[1]}</option>`).join('')}</select></div>`;}).join('')+chatRow(p);
  $('#pol-dests').querySelectorAll('select').forEach(e=>e.addEventListener('change',()=>{polDirty=true;}));
  $('#pol-chat-procs').value=((p.chat_apps||{}).processes||[]).join('\n');
  renderEncLabels(p);
  $('#pol-excl').innerHTML=(p.path_exclusions||[]).map(exclRow).join('');
  const sk=p.source_code_skip||{};
  $('#pol-src-on').checked=!!sk.enabled;$('#pol-src-exts').value=(sk.extensions||[]).join(' ');$('#pol-src-reason').value=sk.reason||'';
  $('#pol-conf-min').value=p.confidence_min;$('#pol-conf-strong').value=p.confidence_strong;$('#pol-dedup').value=p.dedup_window_seconds;
  $('#pol-timeout').value=p.per_file_timeout_seconds;$('#pol-cpu').value=p.cpu_max_percent;
  $('#pol-audit').checked=!!p.audit_mode;$('#pol-audit-hosts').value=(p.audit_hosts||[]).join('\n');
  const fm=p.fail_mode||{default:'open'};
  $('#pol-fail').innerHTML=['default',...POL.channels].map(c=>{
    const opt=c==='default'?FAIL_OPT:[['','Ikut bawaan'],...FAIL_OPT];const v=fm[c]||(c==='default'?'open':'');
    return `<div><label for="fail-${c}">${c==='default'?'Bawaan':esc(CH_LABEL[c]||c)}</label><select class="input" id="fail-${c}" data-fail="${c}">${opt.map(o=>`<option value="${o[0]}" ${o[0]===v?'selected':''}>${o[1]}</option>`).join('')}</select></div>`;}).join('');
  $('#pol-fail').querySelectorAll('select').forEach(e=>e.addEventListener('change',()=>{polDirty=true;}));
}
// ── CAKRA-67: desktop chat apps, a destination of their own (chat_apps) ──
const CHAT_OPT=[['block','Blokir (mode prevent)'],['report','Laporkan'],['local','Hanya catat di PC'],['off','Tidak dipantau']];
function chatRow(p){
  const v=(p.chat_apps||{}).action||'report';
  return `<div><label for="dest-chatapp">Aplikasi chat (WhatsApp, Zoom)</label><select class="input" id="dest-chatapp" data-chat="1">${CHAT_OPT.map(o=>`<option value="${o[0]}" ${o[0]===v?'selected':''}>${o[1]}</option>`).join('')}</select></div>`;
}
// ── field errors under the field (CAKRA-41 U11); a candidate for garuda.js ──
function fieldErr(el,msg){
  if(!el)return;const box=el.closest('.field')||el.parentNode;let m=box.querySelector(':scope>.field-err');
  if(!msg){if(m)m.remove();el.removeAttribute('aria-invalid');el.removeAttribute('aria-describedby');return;}
  if(!m){m=document.createElement('div');m.className='field-err';m.id=(el.id||'f')+'-err';box.appendChild(m);}
  m.textContent=msg;el.setAttribute('aria-invalid','true');el.setAttribute('aria-describedby',m.id);
}
document.addEventListener('input',e=>{if(e.target.matches?.('[aria-invalid="true"]'))fieldErr(e.target,'');});
function focusErr(scope){const el=scope.querySelector('[aria-invalid="true"]');if(el){el.scrollIntoView({block:'center',behavior:'smooth'});el.focus({preventScroll:true});}return !!el;}
const num=x=>String(x).replace('.',',');
// min, max, step and required from the input itself, checked before anything is sent
function checkNumbers(scope){
  scope.querySelectorAll('input[type=number]').forEach(el=>{
    const v=el.validity;let msg='';
    if(el.value===''&&!v.badInput)msg='Wajib diisi.';
    else if(v.badInput)msg='Isi dengan angka.';
    else if(v.rangeUnderflow||v.rangeOverflow)msg=`Isi antara ${num(el.min)} dan ${num(el.max)}.`;
    else if(v.stepMismatch)msg=el.step&&el.step!=='1'?`Pakai kelipatan ${num(el.step)}.`:'Isi bilangan bulat.';
    fieldErr(el,msg);});
  return !focusErr(scope);
}
// a server error names the policy key: show it under that field, without the key
const POL_FIELD={watch_paths:'pol-watch',allowed_paths:'pol-allowed',cloud_paths:'pol-cloud',network_paths:'pol-network',file_types:'pol-types',
  max_file_mb:'pol-size',scan_interval:'pol-interval',source_code_skip:'pol-src-exts',confidence_min:'pol-conf-min',confidence_strong:'pol-conf-strong',
  dedup_window_seconds:'pol-dedup',per_file_timeout_seconds:'pol-timeout',cpu_max_percent:'pol-cpu',audit_hosts:'pol-audit-hosts',chat_apps:'pol-chat-procs'};
function policyErr(msg,field){
  // the server names the field as it is on screen and sends its key in `field`
  if(field){let el=POL_FIELD[field]?$('#'+POL_FIELD[field]):field==='path_exclusions'?$('#pol-excl .input'):null;
    if(field==='source_code_skip'&&/alasan/.test(msg))el=$('#pol-src-reason');
    if(el){fieldErr(el,msg.replace(/(\d+)\.00\b/g,'$1'));focusErr($('#panel-kebijakan'));return;}}
  const key=Object.keys(POL_FIELD).find(k=>msg.startsWith(k));
  let el=key?$('#'+POL_FIELD[key]):/^jenis file/.test(msg)?$('#pol-types'):/^path_exclusions/.test(msg)?$('#pol-excl .input'):null;
  if(key==='source_code_skip'&&/alasan|reason/.test(msg))el=$('#pol-src-reason');
  if(!el){toast(msg,false);return;}
  let text=key?msg.slice(key.length).replace(/^[.:\s]+/,'').replace(/^[a-z_]+:?\s*/,m=>/^(enabled|extensions|reason)/.test(m)?'':m):msg.replace(/^path_exclusions[.:\s]+/,'');
  text=text.replace(/(\d+)\.00\b/g,'$1');text=text.charAt(0).toUpperCase()+text.slice(1);
  fieldErr(el,text);focusErr($('#panel-kebijakan'));
}
async function savePolicy(){
  const panel=$('#panel-kebijakan');
  panel.querySelectorAll('[aria-invalid="true"]').forEach(el=>fieldErr(el,''));
  if(!checkNumbers(panel))return;
  if(Number($('#pol-conf-strong').value)<Number($('#pol-conf-min').value)){fieldErr($('#pol-conf-strong'),'Skor kuat tidak boleh di bawah skor minimum.');focusErr(panel);return;}
  const channels={};$('#pol-channels').querySelectorAll('input').forEach(e=>channels[e.dataset.ch]=e.checked);
  const prevent=[],report=[],encrypt=[];
  $('#pol-dests').querySelectorAll('select[data-dest]').forEach(e=>{if(e.value==='prevent')prevent.push(e.dataset.dest);else if(e.value==='report')report.push(e.dataset.dest);else if(e.value==='encrypt')encrypt.push(e.dataset.dest);});
  const encLabels=[...$('#pol-enc-labels').querySelectorAll('input:checked')].map(e=>e.dataset.label);
  if(encrypt.length&&!encLabels.length){const first=$('#pol-enc-labels input');if(first)fieldErr(first,'Pilih minimal satu label untuk tujuan Enkripsi.');focusErr(panel);return;}
  const policy={channels,watch_paths:lines('#pol-watch'),allowed_paths:lines('#pol-allowed'),cloud_paths:lines('#pol-cloud'),network_paths:lines('#pol-network'),
    file_types:$('#pol-types').value.split(/[\s,;]+/).filter(Boolean),max_file_mb:Number($('#pol-size').value),scan_interval:Number($('#pol-interval').value),
    prevent_destinations:prevent,report_destinations:report,encrypt_destinations:encrypt,encrypt_labels:encLabels.length?encLabels:['Rahasia'],
    path_exclusions:[...$('#pol-excl').querySelectorAll('.excl-row')].map(r=>({path:r.querySelector('[data-x=path]').value.trim(),reason:r.querySelector('[data-x=reason]').value.trim()})).filter(e=>e.path||e.reason),
    source_code_skip:{enabled:$('#pol-src-on').checked,extensions:$('#pol-src-exts').value.split(/[\s,;]+/).filter(Boolean),reason:$('#pol-src-reason').value.trim()},
    confidence_min:Number($('#pol-conf-min').value),confidence_strong:Number($('#pol-conf-strong').value),
    dedup_window_seconds:Number($('#pol-dedup').value),per_file_timeout_seconds:Number($('#pol-timeout').value),cpu_max_percent:Number($('#pol-cpu').value),
    audit_mode:$('#pol-audit').checked,audit_hosts:lines('#pol-audit-hosts'),fail_mode:{},
    chat_apps:{action:$('#dest-chatapp').value,processes:lines('#pol-chat-procs')}};
  $('#pol-fail').querySelectorAll('select').forEach(e=>{if(e.value)policy.fail_mode[e.dataset.fail]=e.value;});
  const o=await api('/api/dlp/agent/policy',{method:'PUT',quiet:true,body:JSON.stringify({policy,expected_version:POL.version||0})});
  if(!o){policyErr(api.err||'gagal menyimpan',api.field);return;}
  if(o){polDirty=false;toast(Object.keys(o.changed||{}).length?`kebijakan versi ${o.version} disimpan`:'tidak ada perubahan');refreshAll();}
}
// ── CAKRA-81: encryption labels and opening a .cakra file ──
function renderEncLabels(p){
  const on=p.encrypt_labels||['Rahasia'];
  $('#pol-enc-labels').innerHTML=(POL.encrypt_labels_all||['Rahasia','Internal']).map(l=>`<label class="chk"><input type="checkbox" data-label="${esc(l)}" ${on.includes(l)?'checked':''}>${esc(l)}</label>`).join('');
  $('#pol-enc-labels').querySelectorAll('input').forEach(e=>e.addEventListener('change',()=>{polDirty=true;}));
  const k=(POL.encryption||{}).active;
  $('#enc-kid').textContent=k?k.kid:'belum ada';$('#enc-created').textContent=k?`${fmtTime(k.created_at)} · ${k.created_by||'—'}`:'—';
}
async function openCakra(){
  const inp=$('#enc-file'),f=inp.files&&inp.files[0];
  if(!f){fieldErr(inp,'Pilih file .cakra dulu.');inp.focus();return;}
  fieldErr(inp,'');
  if(!await Cakra.confirm({title:'Buka '+f.name+'?',text:'Isi file asli akan diunduh ke komputer ini. Pembukaan ini tercatat di audit atas nama Anda.',ok:'Buka dan unduh'}))return;
  const fd=new FormData();fd.append('file',f);
  const r=await fetch('/api/dlp/encrypt/decrypt',{method:'POST',body:fd});
  if(r.status===401){location.href='index.html';return;}
  if(!r.ok){const j=await r.json().catch(()=>null);fieldErr(inp,(j&&j.detail)||('Gagal dibuka (HTTP '+r.status+').'));return;}
  const name=decodeURIComponent(r.headers.get('X-Cakra-Name')||'')||f.name.replace(/\.cakra$/i,'');
  const url=URL.createObjectURL(await r.blob()),a=document.createElement('a');
  a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);
  inp.value='';toast('file dibuka: '+name);
}
const ST_TAG={current:'<span class="tag ok">terbaru</span>',behind:'<span class="tag warn">tertinggal</span>',local:'<span class="tag info">file lokal</span>'};
function renderFleet(f){
  if(!f)return;
  const rows=f.hosts||[];
  $('#f-current').textContent=f.counts.current;$('#f-behind').textContent=f.counts.behind;$('#f-offline').textContent=f.counts.offline;
  $('#fleet-count').textContent=`(${rows.length})`;
  $('#fleet-empty').classList.toggle('hidden',rows.length>0);
  $('#fleet-body').innerHTML=rows.map(h=>`<tr><td class="mono">${esc(h.host)}</td><td class="mono tiny">${esc(h.agent_version||'—')}${h.agent_os?`<div class="dim">${esc(h.agent_os)}</div>`:''}${h.desktop_note?`<div class="dim">${esc(h.desktop_note)}</div>`:''}</td>
    <td class="mono">${h.policy_version||'lokal'}${h.policy_state==='rejected'?` <span class="tag bad" title="${esc(h.policy_error)}">ditolak</span>`:''}</td>
    <td>${ST_TAG[h.status]||esc(h.status)}</td><td class="dim tiny">${ago(h.last_seen)}${h.online?'':' · offline'}</td></tr>`).join('');
}

// ── DLP mode: one switch, detect (report only) or prevent (block). PUT /api/dlp/mode is for admins of the installation ──
function renderBlock(){
  const edit=!!OV.platform,box=$('#dlp-block');
  box.checked=(DLP.mode||'detect')==='prevent';box.disabled=!edit;
  if(!edit)$('#dlp-block-hint').textContent='Hanya bisa dilihat. Mode blokir berlaku untuk seluruh instalasi; hanya admin tenant utama yang mengubahnya. Mode audit tetap menang: PC yang kena mode audit hanya melapor.';
}
async function setBlock(box){
  const on=box.checked;
  if(on&&!await Cakra.confirm({title:'Nyalakan blokir?',text:'File yang melanggar diblokir di semua PC, kecuali PC yang kena mode audit. Pastikan masa uji coba sudah selesai.',ok:'Nyalakan blokir',danger:true})){box.checked=!on;box.focus();return;}
  box.disabled=true;
  const o=await api('/api/dlp/mode',{method:'PUT',body:JSON.stringify({mode:on?'prevent':'detect'})});
  if(o){toast(on?'blokir aktif (prevent)':'blokir mati (detect, hanya lapor)');}else box.checked=!on;
  box.disabled=false;refreshAll();
}

// ── internal domains: PUT /api/dlp/settings is for admins of the installation ──
$('#dom-list').addEventListener('input',()=>{domDirty=true;});
function renderDomains(){
  const s=DLP.settings||{};if(!s.internal_domains)return;
  const edit=!!OV.platform;
  $('#dom-list').readOnly=!edit;$('#dom-save').classList.toggle('hidden',!edit);
  if(!edit)$('#dom-hint').textContent='Domain internal berlaku untuk seluruh instalasi; hanya admin tenant utama yang mengubahnya.';
  if(!domDirty)$('#dom-list').value=s.internal_domains.join('\n');
}
async function saveDomains(){
  const internal_domains=$('#dom-list').value.split(/[\s,;]+/).filter(Boolean);
  const o=await api('/api/dlp/settings',{method:'PUT',body:JSON.stringify({internal_domains})});
  if(o){domDirty=false;toast('domain internal disimpan');refreshAll();}
}

// ── remote assist: consent mode per role (CAKRA-38 API), the rest read-only ──
const MODE_LABEL={ask:'Tanya dulu',direct:'Langsung (bar merah)'};
function renderRemote(){
  const r=OV.remote||{};
  $('#ra-off').classList.toggle('hidden',!!r.enabled);$('#ra-on').classList.toggle('hidden',!r.enabled||!MODES);
  $('#ra-retention').textContent=r.retention_days?r.retention_days+' hari':'tidak dihapus otomatis';
  $('#ra-consent').textContent=(r.consent_timeout||'—')+' detik';$('#ra-ttl').textContent=r.session_ttl?Math.round(r.session_ttl/60)+' menit':'—';
  if(!MODES)return;
  const roles=MODES.session_roles||Object.keys(MODES.modes||{});
  $('#ra-modes').innerHTML=roles.map(role=>{const m=(MODES.modes||{})[role]||'ask';
    return `<tr><td>${esc(window.Cakra?Cakra.label('role',role):role)}</td><td>${MODES.can_edit?`<select class="input" data-role="${esc(role)}" aria-label="Mode untuk peran ${esc(window.Cakra?Cakra.label('role',role):role)}" data-on-change="setMode" data-args="${CakraAct.args("$el")}">${['ask','direct'].map(x=>`<option value="${x}" ${x===m?'selected':''}>${MODE_LABEL[x]}</option>`).join('')}</select>`:esc(MODE_LABEL[m])}</td></tr>`;}).join('');
}
async function setMode(el){
  const role=el.dataset.role,mode=el.value,old=(MODES.modes||{})[role]||'ask';
  if(mode==='direct'&&!await Cakra.confirm({title:'Mulai langsung tanpa izin?',text:'Peran '+Cakra.label('role',role)+' membuka sesi tanpa bertanya ke pengguna. Pengguna tetap melihat bar merah dan bisa mengakhiri sesi.',ok:'Pakai mode Langsung',danger:true})){el.value=old;el.focus();return;}
  const r=await api('/api/dlp/remote/consent-modes',{method:'PUT',body:JSON.stringify({role,mode})});
  if(r){toast('mode '+role+': '+MODE_LABEL[mode]);refreshAll();}else el.value=old;
}

// ── connections ──
function renderLdap(){
  const l=OV.ldap||{};
  const rows=[['Status',l.configured?'<span class="tag ok">terhubung (dikonfigurasi)</span>':'<span class="tag info">belum dikonfigurasi</span>'],
    ['Mode',esc(l.mode)],['Server',esc(l.url||'—')],['Base DN',esc(l.base_dn||'—')],['Bind DN',esc(l.bind_dn||'—')],
    ['Atribut user',esc(l.user_attr||'—')],['StartTLS',l.starttls?'ya':'tidak'],['Kata sandi bind',l.password_set?'tersimpan (disembunyikan)':'belum diisi']];
  $('#ldap-kv').innerHTML=rows.map(r=>`<dt>${r[0]}</dt><dd>${r[1]}</dd>`).join('');
}
function tokenExpiry(t){
  if(!t.expires_at)return '—';
  const d=Math.floor((t.expires_at-Date.now()/1000)/86400);
  if(d<0)return '<span class="tag bad">kedaluwarsa</span>';
  return d<14?`<span class="tag warn">${d} hari lagi</span>`:`<span class="dim">${d} hari lagi</span>`;
}
// CAKRA-53: an endpoint token belongs to one PC
const CH_TOK={endpoint:'agen DLP',web:'ekstensi browser',email:'email (lama)'};
function tokPc(t){
  if(t.binding==='shared'){
    const names=(t.hosts||[]).map(h=>h.host);
    return `<span class="tag warn">Bersama (lama)</span> <span class="dim tiny" title="${esc(names.join(', '))}">${t.host_count} PC</span>`;
  }
  // CAKRA-91: PCs that came in with an enrollment code show the code (and unit / ring)
  const enr=t.enroll_code?` <span class="tag info" title="didaftarkan dengan kode pendaftaran">kode: ${esc(t.enroll_code)}</span>${t.unit?` <span class="dim tiny">${esc(t.unit.name)}</span>`:''}${t.ring?` <span class="dim tiny mono">${esc(t.ring)}</span>`:''}`:'';
  if(t.binding==='pc')return t.bound_host?`<span class="mono">${esc(t.bound_host)}</span>${enr}`:'<span class="dim tiny">belum dipakai — dikunci ke PC pertama</span>';
  // CAKRA-54: a web token belongs to one department
  if(t.binding==='dept')return `${esc(t.department?.name||t.dept_name||'')} <span class="dim tiny mono">${esc(t.department?.code||t.dept_code||'')}</span>`;
  if(t.binding==='nodept')return '<span class="tag warn">Tanpa departemen (lama)</span>';
  return '<span class="dim tiny">—</span>';
}
function tokRefused(t){
  const un=(UNINST.refused_30d||{})[t.id]||0;  // CAKRA-66
  const u=un?` <span class="tag bad" title="uninstall ditolak dalam 30 hari terakhir">uninstall ditolak ${un}×</span>`:'';
  if(!t.mismatch_count)return (un?'':'<span class="dim tiny">0</span>')+u;
  return `<span class="tag bad" title="terakhir ${esc(fmtTime(t.last_mismatch_at))}">${t.mismatch_count}× dari ${esc(t.last_mismatch_host||'?')}</span>`+u;
}
function renderTokens(){
  const toks=DLP.tokens||[];$('#tok-count').textContent=`(${toks.length})`;
  $('#tok-empty').classList.toggle('hidden',toks.length>0);
  $('#tok-body').innerHTML=toks.map(t=>`<tr><td class="mono dim">#${t.id}</td><td>${esc(t.name||'—')}</td><td>${esc(CH_TOK[t.channel]||t.channel)}</td>
    <td>${tokPc(t)}</td><td class="dim tiny">${t.last_used?ago(t.last_used):'belum'}</td><td class="tiny">${tokenExpiry(t)}</td><td>${tokRefused(t)}</td>
    <td class="actions-cell">${t.binding==='shared'?`<button class="btn small" data-on-click="replaceShared" data-args="${CakraAct.args(t.id)}">Ganti per PC</button> `:''}${t.binding==='nodept'?`<button class="btn small" data-on-click="replaceNoDept">Ganti per departemen</button> `:''}${t.binding==='pc'&&t.bound_host?`<button class="btn small" data-on-click="uninstallCode" data-args="${CakraAct.args(t.id)}">Kode uninstall</button> `:''}${typeof enrollTokBtn==='function'?enrollTokBtn(t):''}<button class="btn small danger" data-on-click="revokeToken" data-args="${CakraAct.args(t.id)}">Cabut</button></td></tr>`).join('');
  const shared=toks.filter(t=>t.binding==='shared').length;
  $('#tok-shared-warn').classList.toggle('hidden',!shared&&!TOK_REFUSE);$('#tok-shared-n').textContent=shared;
  $('#tok-refuse').checked=!!TOK_REFUSE;
  const nodept=toks.filter(t=>t.binding==='nodept').length;
  $('#tok-nodept-box').classList.toggle('hidden',!nodept);$('#tok-nodept-n').textContent=nodept;
  $('#tok-shared-box').classList.toggle('hidden',!shared&&!TOK_REFUSE&&!nodept);
}
let TOK_REFUSE=false,BULK=[],DEPTS=[],UNINST={codes:[],attempts:[],refused_30d:{}};
function renderDepts(){
  const sel=$('#tok-dept'),cur=sel.value;
  sel.innerHTML='<option value="">Pilih departemen</option>'+DEPTS.map(d=>`<option value="${Number(d.id)}">${esc(d.name)} (${esc(d.code)})</option>`).join('');
  if(DEPTS.some(d=>String(d.id)===cur))sel.value=cur;
  $('#tok-dept-none').classList.toggle('hidden',DEPTS.length>0);
}
function replaceNoDept(){
  $('#tok-channel').value='web';tokChannel();
  $('#tok-dept').focus();$('#tok-dept').scrollIntoView({block:'center'});
}
async function loadRefuse(){const o=await api('/api/dlp/tokens/shared-policy',{quiet:true});TOK_REFUSE=!!(o&&o.refuse_shared);renderTokens();}
function tokChannel(){
  const pc=$('#tok-channel').value==='endpoint';
  $('#tok-name-lbl').textContent=pc?'Nama PC':'Nama sumber';
  $('#tok-name').placeholder=pc?'PC-KEU-01':'ekstensi-kantor-pusat';
  $('#tok-hint').classList.toggle('hidden',!pc);
  $('#tok-hint-web').classList.toggle('hidden',pc);$('#tok-dept-f').classList.toggle('hidden',pc);
  $('#tok-bulk-btn').classList.toggle('hidden',!pc);if(!pc)toggleBulk(false);
}
function toggleBulk(open){
  const box=$('#tok-bulk'),show=open===undefined?box.classList.contains('hidden'):open;
  box.classList.toggle('hidden',!show);$('#tok-bulk-btn').setAttribute('aria-expanded',String(show));
  if(show)$('#tok-hosts').focus();
}
async function createToken(){
  const ch=$('#tok-channel').value,v=$('#tok-name').value.trim();
  const dept=$('#tok-dept').value;
  if(ch==='web'&&!dept){toast('Pilih departemen dulu',false);$('#tok-dept').focus();return;}
  const body=ch==='endpoint'?{channel:ch,host:v,name:v}:{channel:ch,name:v,unit_id:Number(dept)};
  const o=await api('/api/dlp/tokens',{method:'POST',body:JSON.stringify(body)});
  if(o){$('#tok-out').textContent=o.token;$('#tok-box').classList.remove('hidden');$('#tok-bulk-box').classList.add('hidden');toast('token dibuat — salin sekarang');$('#tok-name').value='';refreshAll();}
}
function loadHostsCsv(inp){
  const f=inp.files&&inp.files[0];if(!f)return;
  if(f.size>512*1024){toast('Berkas CSV terlalu besar (maks 512 KB)',false);inp.value='';return;}
  const r=new FileReader();r.onload=()=>{$('#tok-hosts').value=String(r.result||'');inp.value='';};r.readAsText(f);
}
async function createTokensBulk(){
  const text=$('#tok-hosts').value;
  if(!text.trim()){toast('Isi minimal satu nama PC',false);$('#tok-hosts').focus();return;}
  const o=await api('/api/dlp/tokens/bulk',{method:'POST',body:JSON.stringify({hosts:text})});
  if(!o)return;
  BULK=o.tokens||[];
  $('#tok-bulk-body').innerHTML=BULK.map(t=>`<tr><td class="mono">${esc(t.host)}${t.already_had_token?' <span class="tag info">sudah punya token</span>':''}</td><td class="mono tiny secret-out">${esc(t.token)}</td></tr>`).join('');
  $('#tok-bulk-box').classList.remove('hidden');$('#tok-box').classList.add('hidden');
  $('#tok-hosts').value='';toast(BULK.length+' token dibuat — unduh CSV sekarang');refreshAll();
}
function downloadBulk(){
  if(!BULK.length)return;
  const q=v=>'"'+String(v).replace(/"/g,'""')+'"';
  const csv='pc,token\r\n'+BULK.map(t=>q(t.host)+','+q(t.token)).join('\r\n')+'\r\n';
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
  a.download='token-pc-'+new Date().toISOString().slice(0,10)+'.csv';document.body.appendChild(a);a.click();
  setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1000);
}
function replaceShared(id){
  const t=(DLP.tokens||[]).find(x=>x.id===id);if(!t)return;
  $('#tok-channel').value='endpoint';tokChannel();
  $('#tok-hosts').value=(t.hosts||[]).map(h=>h.host).join('\n');
  toggleBulk(true);
  toast((t.hosts||[]).length?'Daftar PC dari token lama sudah diisi; periksa lalu buat token':'Token lama belum mencatat PC; isi nama PC sendiri');
  $('#tok-bulk').scrollIntoView({block:'center'});
}
async function setRefuseShared(box){
  const on=box.checked;
  if(on&&!await Cakra.confirm({title:'Tolak token bersama (lama)?',text:'PC yang masih memakai token lama langsung tidak bisa mengirim data sampai diberi token per PC.',rows:[['Token bersama',String((DLP.tokens||[]).filter(t=>t.binding==='shared').length)]],ok:'Tolak token lama',danger:true})){box.checked=false;return;}
  const o=await api('/api/dlp/tokens/shared-policy',{method:'PUT',body:JSON.stringify({refuse_shared:on})});
  if(!o){box.checked=!on;return;}
  TOK_REFUSE=on;toast(on?'Token bersama (lama) sekarang ditolak':'Token bersama (lama) diterima lagi');renderTokens();
}
const REVOKE_WHY=[['PC hilang','PC hilang / dicuri'],['PC diganti','PC diganti / dipindah'],['Token bocor','Token bocor'],['Tidak dipakai','Tidak dipakai lagi']];
async function revokeToken(id){
  const t=(DLP.tokens||[]).find(x=>x.id===id)||{id};
  const where=t.binding==='dept'?[['Departemen',t.department?.name||t.dept_name||'']]:t.bound_host?[['PC',t.bound_host]]:[];
  const v=await Cakra.ask({title:'Cabut token?',text:'Sumber yang memakai token ini langsung tidak bisa mengirim data sampai diberi token baru.',
    rows:[['Token',(t.name||'tanpa nama')+' (#'+t.id+')'],...(t.channel?[['Saluran',CH_TOK[t.channel]||t.channel]]:[]),...where],
    fields:[{id:'reason',label:'Alasan',type:'select',options:REVOKE_WHY,value:REVOKE_WHY[0][0]}],ok:'Cabut token',danger:true});
  if(!v)return;
  const o=await api('/api/dlp/tokens/'+id+'?reason='+encodeURIComponent(v.reason||''),{method:'DELETE'});
  if(o){toast('token dicabut');refreshAll();}
}
// ── CAKRA-66: kode uninstall agen (satu PC, 24 jam, sekali pakai) ──
const UNINST_WHY=[['PC diganti','PC diganti / dipindah'],['Pegawai keluar','Pegawai keluar, PC dikembalikan'],['Pasang ulang agen','Pasang ulang agen'],['Uji coba','Uji coba']];
const UNINST_STATE={live:'<span class="tag ok">aktif</span>',used:'<span class="tag info">terpakai</span>',expired:'<span class="tag">kedaluwarsa</span>',replaced:'<span class="tag">diganti kode baru</span>'};
async function loadUninstall(){const o=await api('/api/dlp/uninstall',{quiet:true});if(o){UNINST=o;renderUninstall();renderTokens();}}
function renderUninstall(){
  const codes=UNINST.codes||[],tries=(UNINST.attempts||[]).filter(a=>a.result==='refused'||a.result==='unproven');
  $('#uninst-count').textContent=codes.length?'('+codes.length+')':'';
  $('#uninst-empty').classList.toggle('hidden',codes.length>0);
  $('#uninst-body').innerHTML=codes.map(c=>`<tr><td class="dim tiny">${esc(fmtTime(c.issued_at))}</td><td class="mono">${esc(c.host)}</td><td class="tiny">${esc(c.issued_by)}</td><td class="tiny">${esc(c.reason)}</td>
    <td>${UNINST_STATE[c.state]||esc(c.state)}${c.state==='used'?` <span class="dim tiny">${esc(fmtTime(c.used_at))}${c.used_via==='offline'?' · offline':''}</span>`:c.state==='live'?` <span class="dim tiny">s.d. ${esc(fmtTime(c.expires_at))}</span>`:''}</td></tr>`).join('');
  $('#uninst-try-box').classList.toggle('hidden',!tries.length);
  $('#uninst-try-body').innerHTML=tries.map(a=>`<tr><td class="dim tiny">${esc(fmtTime(a.ts))}</td><td class="mono">${esc(a.host)}</td><td class="tiny">${esc(a.user||'—')}</td><td>${a.result==='unproven'?'<span class="tag warn">tidak terbukti</span>':'<span class="tag bad">ditolak</span>'}${a.via==='offline'?' <span class="dim tiny">offline</span>':''}</td><td class="tiny">${esc(a.reason)}</td></tr>`).join('');
}
async function uninstallCode(id){
  const t=(DLP.tokens||[]).find(x=>x.id===id);if(!t||!t.bound_host)return;
  const v=await Cakra.ask({title:'Buat kode uninstall?',text:'Kode ini mengizinkan agen DLP dicopot dari PC di bawah. Berlaku 24 jam, sekali pakai. Kode lama PC ini tidak berlaku lagi. Tercatat di audit atas nama Anda.',
    rows:[['PC',t.bound_host],['Token',(t.name||'tanpa nama')+' (#'+t.id+')']],
    fields:[{id:'reason',label:'Alasan',type:'select',options:UNINST_WHY,value:UNINST_WHY[0][0]}],ok:'Buat kode',danger:true});
  if(!v)return;
  const o=await api('/api/dlp/tokens/'+id+'/uninstall-code',{method:'POST',body:JSON.stringify({reason:v.reason})});
  if(!o)return;
  loadUninstall();
  await Cakra.ask({title:'Kode uninstall '+o.host,text:'Kode hanya tampil sekali. Berikan ke petugas yang mencopot agen di PC ini.',
    html:`<div class="mono secret-out uninst-code">${esc(o.code)}</div><div class="hint">Di PC: <span class="mono">.\\Install-PythonAgent.ps1 -Uninstall -UninstallCode ${esc(o.code)}</span></div>`,
    rows:[['Berlaku sampai',fmtTime(o.expires_at)]],ok:'Sudah dicatat',cancel:false});
}
function renderHubs(){
  const show=!!OV.platform;
  $('#hub-card').classList.toggle('hidden',!show);$('#hub-platform').classList.toggle('hidden',show);
  if(!show)return;
  const hubs=SOAR.hubs||[];
  $('#hub-empty').classList.toggle('hidden',hubs.length>0);
  $('#hub-body').innerHTML=hubs.map(h=>`<tr><td>${esc(h.name)}</td><td class="mono">${esc(h.kind)}</td>
    <td class="mono tiny">${esc(h.config?.url||h.config?.host||'—')}</td>
    <td>${h.last_status?`<span class="tag ${h.last_status==='ok'?'ok':'bad'}">${esc(h.last_status)}</span>`:'<span class="dim tiny">—</span>'}</td>
    <td class="actions-cell">${['smtp','graph','gmail'].includes(h.kind)?(h.is_default?'<span class="tag ok">utama</span> ':`<button class="btn small" type="button" data-on-click="defaultHub" data-args="${CakraAct.args(h.id)}">Jadikan utama</button> `):''}<button class="btn small" type="button" data-on-click="testHub" data-args="${CakraAct.args(h.id)}">Test</button> <button class="btn small danger" type="button" data-on-click="delHub" data-args="${CakraAct.args(h.id)}">Hapus</button></td></tr>`).join('');
}
async function addHub(){
  const kind=$('#hub-kind').value,port=Number($('#hub-port').value)||0,host=$('#hub-target').value.trim();
  if(!$('#hub-name').value.trim()||!host){toast('nama dan URL/host wajib diisi',false);return;}
  let config;
  if(kind==='webhook')config={url:host};
  else if(kind==='syslog')config={host,port:port||514};
  else if(kind==='imap')config={host,port:port||993,user:$('#hub-user').value,password:$('#hub-pass').value,mailbox:'INBOX',quarantine:'Quarantine',ssl:true};
  else config={host,port:port||587,user:$('#hub-user').value,password:$('#hub-pass').value,from:$('#hub-user').value,tls:true};
  const o=await api('/api/soar/hubs',{method:'POST',body:JSON.stringify({name:$('#hub-name').value.trim(),kind,config})});
  if(o){toast('hub ditambah');for(const k of ['name','target','port','user','pass'])$('#hub-'+k).value='';refreshAll();}
}
async function testHub(id){const o=await api('/api/soar/hubs/'+id+'/test',{method:'POST'});if(o){toast(o.ok?'hub OK: '+o.detail:'hub gagal: '+o.detail,!!o.ok);refreshAll();}}
async function defaultHub(id){const o=await api('/api/soar/hubs/'+id+'/default',{method:'POST'});if(o){toast('hub utama disimpan');refreshAll();}}
async function delHub(id){const h=(SOAR.hubs||[]).find(x=>x.id===id);if(!await Cakra.confirm({title:'Hapus hub '+(h?.name||'#'+id)+'?',text:'Notifikasi yang memakai hub ini berhenti terkirim.',ok:'Hapus hub',danger:true}))return;const o=await api('/api/soar/hubs/'+id,{method:'DELETE'});if(o){toast('hub dihapus');refreshAll();}}

refreshAll();

CakraAct.allow("removeExclRow", "addExcl", "openCakra", "addHub", "createToken", "createTokensBulk", "defaultHub", "delHub", "downloadBulk", "loadHostsCsv", "refreshAll", "replaceNoDept", "replaceShared", "revokeToken", "saveDomains", "savePolicy", "setBlock", "setMode", "setRefuseShared", "testHub", "toggleBulk", "tokChannel", "uninstallCode");
