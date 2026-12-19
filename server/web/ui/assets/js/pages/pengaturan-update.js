/* Pengaturan > Update agen (CAKRA-90): packages on the panel, rollouts, maintenance window,
   PCs per version and update results. Loaded after pengaturan.js (uses $, api, esc, toast,
   ago, fmtTime). Superadmin and admin only (the API refuses everyone else). */
let UP={packages:[],versions:[],hosts:[],counts:{},window:{},rollouts:[],units:[],log:[]};
const UP_STATE={idle:'',waiting:'<span class="tag">menunggu jendela</span>',downloading:'<span class="tag info">mengunduh</span>',
  staged:'<span class="tag info">siap pasang</span>',applying:'<span class="tag info">memasang</span>',ok:'<span class="tag ok">berhasil</span>',
  failed:'<span class="tag bad">gagal</span>',rolled_back:'<span class="tag bad">dikembalikan</span>',refused:'<span class="tag warn">ditolak agen</span>'};
const UP_STAGE={pilot:'PC pilihan (pilot)',units:'PC pilihan + departemen',all:'Semua PC'};
const UP_STATUS={running:'berjalan',paused:'dijeda',stopped:'dihentikan',done:'selesai'};
const UP_OS={windows:'Windows',linux:'Linux',macos:'macOS'};
async function loadUpdate(){
  const o=await api('/api/dlp/agent-update');
  if(o){UP=o;renderUpdate();}
}
function upPkgCell(v,os){
  const p=(UP.packages||[]).find(x=>x.version===v&&x.os===os);
  if(!p)return '<span class="dim tiny">—</span>';
  if(p.broken)return `<span class="tag bad" title="${esc(p.broken)}">rusak</span>`;
  return `<span class="mono tiny" title="SHA-256 ${esc(p.sha256)}">${esc(p.sha256.slice(0,12))}…</span> <span class="dim tiny">${Math.ceil(p.size/1048576)} MB</span>`;
}
function renderUpdate(){
  const c=UP.counts||{};
  $('#up-latest').textContent=UP.latest||'—';
  $('#up-current').textContent=c.current||0;
  $('#up-outdated').textContent=c.outdated||0;
  $('#up-manual').textContent=c.manual||0;
  $('#up-updating').textContent=c.updating||0;
  $('#up-failed').textContent=(c.failed||0)+(c.rolled_back||0);
  $('#up-min').textContent=UP.min_auto||'2.14.0';
  // packages
  const vers=UP.versions||[];
  $('#up-pkgs-empty').classList.toggle('hidden',vers.length>0);
  $('#up-pkgs').innerHTML=vers.map(v=>`<tr><td class="mono">${esc(v.version)}${v.auto?'':' <span class="tag warn">manual</span>'}</td>
    <td>${upPkgCell(v.version,'windows')}</td><td>${upPkgCell(v.version,'linux')}</td><td>${upPkgCell(v.version,'macos')}</td></tr>`).join('');
  const sel=$('#up-version'),cur=sel.value;
  sel.innerHTML=vers.filter(v=>v.auto&&Object.keys(v.os).length).map(v=>`<option value="${esc(v.version)}">${esc(v.version)} (${Object.keys(v.os).map(k=>UP_OS[k]).join(', ')})</option>`).join('')||'<option value="">Belum ada paket 2.14.0 ke atas</option>';
  if(cur&&[...sel.options].some(o=>o.value===cur))sel.value=cur;
  // units
  const box=$('#up-units'),checked=new Set([...box.querySelectorAll('input:checked')].map(i=>i.value));
  box.innerHTML=(UP.units||[]).map(u=>`<label class="chk"><input type="checkbox" value="${esc(u.id)}" ${checked.has(String(u.id))?'checked':''}> ${esc(u.name)}</label>`).join('')||'<span class="dim tiny">Belum ada departemen (atur di Akses).</span>';
  // active rollout
  const ro=UP.active;
  $('#up-active').classList.toggle('hidden',!ro);
  $('#up-new').classList.toggle('hidden',!!ro);
  $('#up-ro-meta').textContent=ro?('#'+ro.id+' · '+UP_STATUS[ro.status]):'';
  if(ro){
    const unitNames=(ro.unit_ids||[]).map(id=>((UP.units||[]).find(u=>u.id===id)||{}).name||('#'+id));
    const inRing=(UP.hosts||[]).filter(h=>h.in_ring).length;
    $('#up-active-kv').innerHTML=`<dt>Versi</dt><dd class="mono">${esc(ro.version)}${ro.action==='rollback'?' <span class="tag warn">rollback</span>':''}</dd>
      <dt>Untuk</dt><dd>${esc(UP_STAGE[ro.stage]||ro.stage)} · ${inRing} PC</dd>
      <dt>PC pilot</dt><dd class="mono tiny">${esc((ro.pilot_hosts||[]).join(', ')||'—')}</dd>
      <dt>Departemen</dt><dd>${esc(unitNames.join(', ')||'—')}</dd>
      <dt>Status</dt><dd>${esc(UP_STATUS[ro.status]||ro.status)}</dd>
      <dt>Dibuat</dt><dd>${esc(ro.created_by||'')} · ${fmtTime(ro.created_at)}</dd>
      ${ro.note?`<dt>Catatan</dt><dd>${esc(ro.note)}</dd>`:''}`;
    const wb=$('#up-widen-units'),wchk=new Set([...wb.querySelectorAll('input:checked')].map(i=>i.value));
    const free=(UP.units||[]).filter(u=>!(ro.unit_ids||[]).includes(u.id));
    $('#up-widen-f').classList.toggle('hidden',ro.stage==='all'||!free.length);
    wb.innerHTML=free.map(u=>`<label class="chk"><input type="checkbox" value="${esc(u.id)}" ${wchk.has(String(u.id))?'checked':''}> ${esc(u.name)}</label>`).join('');
    $('#up-pause').textContent=ro.status==='paused'?'Lanjutkan':'Jeda';
    $('#up-widen').disabled=ro.stage==='all';
    $('#up-widen').textContent='Perluas';
  }
  // window
  const w=UP.window||{};
  if(!upWinDirty){
    $('#up-mode-window').checked=w.mode!=='now';$('#up-mode-now').checked=w.mode==='now';
    $('#up-start').value=w.start||'19:00';$('#up-end').value=w.end||'06:00';
    $('#up-weekends').checked=!!w.weekends;$('#up-jitter').value=w.jitter_minutes??30;$('#up-kbps').value=w.max_kbps??0;
  }
  // per version
  $('#up-per-version').innerHTML=(UP.per_version||[]).map(r=>`<tr><td class="mono">${esc(r.version)}</td><td>${r.windows}</td><td>${r.linux}</td><td>${r.macos}</td><td>${r.total}</td></tr>`).join('');
  // hosts
  const hs=UP.hosts||[];
  $('#up-host-count').textContent='('+hs.length+')';
  $('#up-hosts-empty').classList.toggle('hidden',hs.length>0);
  $('#up-hosts').innerHTML=hs.map(h=>{
    const ver=h.agent_version?`<span class="mono">${esc(h.agent_version)}</span>`:'<span class="dim tiny">—</span>';
    const tag=h.outdated?(h.auto?' <span class="tag warn">tertinggal</span>':' <span class="tag warn">pasang manual</span>'):'';
    const st=UP_STATE[h.upd_state]||'';
    const det=h.upd_detail?`<div class="dim tiny">${esc(h.upd_detail)}</div>`:'';
    const tgt=h.upd_target&&h.upd_state&&h.upd_state!=='idle'?` <span class="mono tiny">${esc(h.upd_target)}</span>`:'';
    return `<tr><td class="mono">${esc(h.host)}${h.in_ring?' <span class="tag info">rollout</span>':''}</td><td>${esc(UP_OS[h.os]||h.agent_os||'—')}</td>
      <td>${ver}${tag}</td><td>${esc(h.unit||'—')}</td><td>${st}${tgt}${det}</td><td class="dim tiny">${h.online?ago(h.last_seen):'offline · '+ago(h.last_seen)}</td></tr>`;}).join('');
  // log
  const lg=UP.log||[];
  $('#up-log-empty').classList.toggle('hidden',lg.length>0);
  $('#up-log').innerHTML=lg.map(l=>`<tr><td class="dim tiny">${fmtTime(l.ts)}</td><td class="mono">${esc(l.host)}</td><td>${UP_STATE[l.state]||esc(l.state)}</td>
    <td class="mono tiny">${esc(l.target||'')}</td><td class="tiny">${esc(l.detail||'')}</td></tr>`).join('');
  upStage();
}
let upWinDirty=false;
['#up-start','#up-end','#up-weekends','#up-jitter','#up-kbps','#up-mode-window','#up-mode-now'].forEach(s=>$(s)?.addEventListener('input',()=>{upWinDirty=true;}));
function upStage(){
  const st=$('#up-stage').value;
  $('#up-units-f').classList.toggle('hidden',st!=='units');
  $('#up-pilot-f').classList.toggle('hidden',st==='all');
}
async function upCreate(){
  const version=$('#up-version').value;
  if(!version){toast('belum ada paket yang bisa dipasang',false);return;}
  const action=$('#up-action').value,stage=$('#up-stage').value;
  const pilot_hosts=stage==='all'?[]:$('#up-pilot').value.split(/[\n,]/).map(s=>s.trim()).filter(Boolean);
  const unit_ids=stage==='units'?[...$('#up-units').querySelectorAll('input:checked')].map(i=>Number(i.value)):[];
  const who=stage==='all'?'semua PC':(pilot_hosts.length+' PC pilot'+(unit_ids.length?' dan '+unit_ids.length+' departemen':''));
  const ok=await Cakra.confirm({title:(action==='rollback'?'Kembalikan ':'Update ')+who+' ke '+version+'?',
    text:'PC memasang paket di jendela pemeliharaan. Bila agen baru tidak sehat dalam 10 menit, PC kembali ke versi lama.',ok:'Mulai rollout',danger:action==='rollback'});
  if(!ok)return;
  const o=await api('/api/dlp/agent-update/rollouts',{method:'POST',body:JSON.stringify({version,action,stage,pilot_hosts,unit_ids,note:$('#up-note').value.trim()})});
  if(o){UP=o;$('#up-note').value='';renderUpdate();toast('rollout dimulai');}
}
async function upChange(body,msg){
  const ro=UP.active;if(!ro)return;
  const o=await api('/api/dlp/agent-update/rollouts/'+ro.id,{method:'PUT',body:JSON.stringify(body)});
  if(o){UP=o;renderUpdate();toast(msg);}else loadUpdate();
}
async function upPause(){
  const ro=UP.active;if(!ro)return;
  if(ro.status==='paused')return upChange({status:'running'},'rollout dilanjutkan');
  return upChange({status:'paused'},'rollout dijeda; PC yang sedang memasang tetap selesai');
}
async function upWiden(){
  const ro=UP.active;if(!ro||ro.stage==='all')return;
  const unit_ids=[...$('#up-widen-units').querySelectorAll('input:checked')].map(i=>Number(i.value));
  if(unit_ids.length)return upChange({stage:'units',unit_ids},'rollout diperluas ke departemen');
  if(!await Cakra.confirm({title:'Perluas ke semua PC?',text:'Tidak ada departemen dipilih. Semua PC tenant ini ikut update di jendela pemeliharaan berikutnya.',ok:'Perluas ke semua PC'}))return;
  return upChange({stage:'all'},'rollout diperluas ke semua PC');
}
async function upStop(){
  if(!await Cakra.confirm({title:'Hentikan rollout?',text:'PC yang belum mulai tidak akan update. PC yang sudah update tetap di versi baru; untuk kembali, buat rollout rollback.',ok:'Hentikan',danger:true}))return;
  return upChange({status:'stopped'},'rollout dihentikan');
}
async function upWindow(){
  const w={mode:$('#up-mode-now').checked?'now':'window',start:$('#up-start').value,end:$('#up-end').value,weekends:$('#up-weekends').checked,
    jitter_minutes:Number($('#up-jitter').value||0),max_kbps:Number($('#up-kbps').value||0)};
  const o=await api('/api/dlp/agent-update/window',{method:'PUT',body:JSON.stringify({window:w})});
  if(o){UP=o;upWinDirty=false;renderUpdate();toast('jendela pemeliharaan disimpan');}
}
document.querySelector('.tab[data-tab="update"]')?.addEventListener('click',loadUpdate);
if(location.hash==='#update')loadUpdate();
CakraAct.allow("upCreate","upPause","upWiden","upStop","upWindow","upStage");
