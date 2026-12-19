/* Pengaturan > Kontrol USB (CAKRA-63): USB policies, PCs per department, API keys.
   Loaded after pengaturan.js and uses its helpers ($, api, esc, toast, fmtTime, ago). */
let USB={policies:[],hosts:[],units:[],history:[]},KEYS={keys:[]};
const USB_ACT={block:'<span class="tag bad">Blokir</span>',allow:'<span class="tag ok">Pengecualian</span>'};
const USB_SHOULD={block:'<span class="tag bad">blokir</span>',allow:'<span class="tag ok">boleh</span>',none:'<span class="tag info">tanpa kebijakan</span>'};
const USB_STATE={blocked:'terblokir',allowed:'boleh',none:'tanpa kebijakan',error:'gagal'};
const USB_CHANGE={create:'dibuat',enable:'dinyalakan',disable:'dimatikan',delete:'dihapus',host_unit:'departemen PC'};
const usbWhere=p=>p.scope==='tenant'?'Seluruh tenant':p.scope==='unit'?'Departemen '+esc(p.unit?.name||''):'PC <span class="mono">'+esc(p.host||p.scope_ref)+'</span>';

async function loadUsb(){
  const [o,k]=await Promise.all([api('/api/dlp/device-policies'),api('/api/dlp/api-keys',{quiet:true})]);
  if(o)USB=o; if(k)KEYS=k;
  renderUsb();renderKeys();
}
function usbScope(){const s=$('#usb-scope').value;$('#usb-unit-f').classList.toggle('hidden',s!=='unit');$('#usb-host-f').classList.toggle('hidden',s!=='host');}
function renderUsb(){
  const ps=USB.policies||[];
  $('#usb-version').textContent=USB.version?'(versi '+USB.version+')':'';
  $('#usb-empty').classList.toggle('hidden',ps.length>0);
  $('#usb-unit').innerHTML=(USB.units||[]).map(u=>`<option value="${u.id}">${esc(u.name)}</option>`).join('')||'<option value="">Belum ada unit</option>';
  $('#usb-host-list').innerHTML=(USB.hosts||[]).map(h=>`<option value="${esc(h.host)}"></option>`).join('');
  $('#usb-body').innerHTML=ps.map(p=>`<tr><td>${esc(p.name)}<div class="mono tiny dim">${esc(p.policy_id)}</div></td><td>${USB_ACT[p.action]||esc(p.action)}</td><td>${usbWhere(p)}</td>
    <td><label class="chk"><input type="checkbox" ${p.enabled?'checked':''} aria-label="Aktifkan ${esc(p.name)}" data-on-change="usbToggle" data-args="${CakraAct.args(p.policy_id,'$el')}"> ${p.enabled?'aktif':'mati'}</label></td>
    <td class="dim tiny">${esc(p.updated_by||'—')} · ${fmtTime(p.updated_at)}${p.reason?'<div>'+esc(p.reason)+'</div>':''}</td>
    <td class="actions-cell"><button class="btn small danger" type="button" data-on-click="usbDelete" data-args="${CakraAct.args(p.policy_id)}">Hapus</button></td></tr>`).join('');
  const hs=USB.hosts||[];
  $('#usb-host-count').textContent='('+hs.length+')';
  $('#usb-hosts-empty').classList.toggle('hidden',hs.length>0);
  const unitOpts=sel=>'<option value="">— tanpa departemen —</option>'+(USB.units||[]).map(u=>`<option value="${u.id}" ${sel===u.id?'selected':''}>${esc(u.name)}</option>`).join('');
  $('#usb-hosts').innerHTML=hs.map(h=>`<tr><td class="mono">${esc(h.host)}<div class="tiny dim">${esc([h.agent_version,h.agent_os].filter(Boolean).join(' · '))}${h.desktop_note?`<br>${esc(h.desktop_note)}`:''}</div></td>
    <td><select class="input" aria-label="Departemen ${esc(h.host)}" data-on-change="usbHostUnit" data-args="${CakraAct.args(h.host,'$el')}">${unitOpts(h.unit?h.unit.id:null)}</select></td>
    <td>${USB_SHOULD[h.should]||esc(h.should)}</td>
    <td>${h.set_version==null?'<span class="dim tiny">agen lama (belum melapor)</span>':`<span class="tag ${h.applied?'ok':'warn'}">${h.applied?'terbaru':'tertinggal'}</span> <span class="tiny">${esc(USB_STATE[h.usb_state]||h.usb_state||'')}</span>${h.detail?`<div class="tiny dim">${esc(h.detail)}</div>`:''}`}</td>
    <td class="dim tiny">${ago(h.last_seen)}</td></tr>`).join('');
  const log=USB.history||[];
  $('#usb-log-empty').classList.toggle('hidden',log.length>0);
  $('#usb-log').innerHTML=log.map(r=>`<tr><td class="tiny">${fmtTime(r.ts)}</td><td class="mono tiny">${esc(r.actor)}</td><td>${r.via==='api'?'API':'panel'}</td>
    <td class="mono tiny">${esc(r.policy_id||(r.after&&r.after.host)||(r.before&&r.before.host)||'')}</td><td>${esc(USB_CHANGE[r.change]||r.change)}</td><td class="tiny">${esc(r.reason||'')}</td></tr>`).join('');
}
async function usbCreate(){
  const scope=$('#usb-scope').value;
  const body={name:$('#usb-name').value.trim(),action:$('#usb-action').value,scope,enabled:$('#usb-enabled').checked};
  if(scope==='unit')body.unit_id=Number($('#usb-unit').value)||null;
  if(scope==='host')body.host=$('#usb-host').value.trim();
  const o=await api('/api/dlp/device-policies',{method:'POST',body:JSON.stringify(body)});
  if(o){toast('kebijakan '+o.policy.policy_id+' ditambah');$('#usb-name').value='';$('#usb-host').value='';loadUsb();}
}
async function usbToggle(pid,box){
  const on=box.checked,p=(USB.policies||[]).find(x=>x.policy_id===pid)||{name:pid};
  const v=await Cakra.ask({title:(on?'Nyalakan ':'Matikan ')+p.name+'?',text:on?'PC dalam cakupan ini menerapkannya pada tarikan konfigurasi berikutnya (sekitar satu menit).':'Selama mati, file boleh disalin ke USB di PC dalam cakupan ini. Nyalakan lagi setelah selesai.',
    fields:[{id:'reason',label:'Alasan',type:'text',value:''}],ok:on?'Nyalakan':'Matikan',danger:!on});
  if(!v){box.checked=!on;return;}
  box.disabled=true;
  const o=await api('/api/dlp/device-policies/'+encodeURIComponent(pid)+'/state',{method:'PUT',body:JSON.stringify({enabled:on,reason:v.reason||''})});
  if(o)toast(on?'kebijakan dinyalakan':'kebijakan dimatikan');else box.checked=!on;
  box.disabled=false;loadUsb();
}
async function usbDelete(pid){
  const p=(USB.policies||[]).find(x=>x.policy_id===pid)||{name:pid};
  if(!await Cakra.confirm({title:'Hapus '+p.name+'?',text:'PC dalam cakupan ini tidak lagi menerima kebijakan ini.',ok:'Hapus',danger:true}))return;
  const o=await api('/api/dlp/device-policies/'+encodeURIComponent(pid),{method:'DELETE'});
  if(o){toast('kebijakan dihapus');loadUsb();}
}
async function usbHostUnit(host,sel){
  const o=await api('/api/dlp/device-policies/hosts/'+encodeURIComponent(host)+'/unit',{method:'PUT',body:JSON.stringify({unit_id:Number(sel.value)||null})});
  if(o)toast('departemen '+host+' disimpan');loadUsb();
}

function renderKeys(){
  const ks=KEYS.keys||[];
  $('#key-count').textContent='('+ks.filter(k=>k.enabled).length+' aktif)';
  $('#key-empty').classList.toggle('hidden',ks.length>0);
  $('#key-body').innerHTML=ks.map(k=>`<tr${k.enabled?'':' class="dim"'}><td>${esc(k.name)}</td><td class="mono tiny">${esc(k.prefix)}…</td><td class="mono tiny">${esc(k.scopes.join(', '))}</td><td class="mono">${k.rate_per_min}</td>
    <td class="dim tiny">${k.last_used?ago(k.last_used)+(k.last_ip?' · '+esc(k.last_ip):''):'—'}</td>
    <td class="actions-cell">${k.enabled?`<button class="btn small danger" type="button" data-on-click="keyRevoke" data-args="${CakraAct.args(k.id)}">Cabut</button>`:'<span class="tag">dicabut</span>'}</td></tr>`).join('');
}
async function keyCreate(){
  const scopes=['policy:read',...($('#key-write').checked?['policy:write']:[])];
  const o=await api('/api/dlp/api-keys',{method:'POST',body:JSON.stringify({name:$('#key-name').value.trim(),scopes,rate_per_min:Number($('#key-rate').value)||60})});
  if(o){$('#key-out').textContent=o.key;$('#key-box').classList.remove('hidden');$('#key-name').value='';toast('kunci API dibuat');loadUsb();}
}
async function keyRevoke(id){
  const k=(KEYS.keys||[]).find(x=>x.id===id)||{name:'#'+id};
  if(!await Cakra.confirm({title:'Cabut kunci '+k.name+'?',text:'Sistem yang memakai kunci ini langsung ditolak (401).',ok:'Cabut kunci',danger:true}))return;
  const o=await api('/api/dlp/api-keys/'+id,{method:'DELETE'});
  if(o){toast('kunci API dicabut');loadUsb();}
}

document.querySelector('.tab[data-tab="usb"]')?.addEventListener('click',loadUsb);
loadUsb();
CakraAct.allow("usbScope","usbCreate","usbToggle","usbDelete","usbHostUnit","keyCreate","keyRevoke");
