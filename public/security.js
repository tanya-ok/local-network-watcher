const securityMarkers = document.querySelector('#security-markers');
const securityProcess = document.querySelector('#security-process');
const securityDetail = document.querySelector('#security-detail');
const investigationsList = document.querySelector('#investigations-list');
let investigationCases = [];
let inspectedPid = '';
const securityEsc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function renderSecurityMarkers() {
  if (!securityMarkers) return;
  const all = (markers || []).map((m, i) => [m, i]);
  const items = all.filter(([m]) => !isRoutine(m));
  const routineCount = all.length - items.length;
  const routineNote = routineCount ? `<p class="security-routine">${routineCount} routine ${routineCount === 1 ? 'event' : 'events'} from macOS system services are folded on the Map tab.</p>` : '';
  if (!items.length) {
    const learning = Date.now() < (learningUntil || 0);
    securityMarkers.innerHTML = `${aiToolbar()}<div class="security-quiet"><span>NO CURRENT MARKERS</span><p>${learning ? 'The local baseline is still learning this Mac’s usual network activity.' : 'No attention markers are active. That is not a certificate that every connection is safe.'}</p></div>${routineNote}`;
    return;
  }
  securityMarkers.innerHTML = aiToolbar() + items.slice(0, 12).map(([m, i]) => `<article class="security-marker" data-index="${i}" data-sev="${securityEsc(sevOf(m))}"><div><span>${securityEsc(KIND_LABEL[m.kind] || m.kind)} · ${securityEsc(SEV_LABEL[sevOf(m)])}</span><small>${securityEsc(new Date(m.at).toLocaleString([], {month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit'}))}</small></div><p>${securityEsc(m.text)}</p>${m.reason ? `<p class="security-reason">${securityEsc(m.reason)}</p>` : ''}${aiNote(m)}<div class="security-marker-actions"><button type="button" data-action="map">Show on Map</button><button type="button" data-action="investigate">${investigationCases.some((c)=>c.marker.key===m.key)?'Open case':'Investigate'}</button><button type="button" data-action="accept">Looks normal</button></div></article>`).join('') + routineNote;
}

async function loadInvestigations() {
  try { const r=await fetch('/api/investigations',{cache:'no-store'}); const data=await r.json(); if(!r.ok) throw new Error(data.error||'Could not load cases'); investigationCases=data.cases||[]; renderInvestigations(); renderSecurityMarkers(); }
  catch(e){if(investigationsList) investigationsList.innerHTML=`<p class="error-state">${securityEsc(e.message)}</p>`;}
}
function renderInvestigations(){
 if(!investigationsList)return;
 if(!investigationCases.length){investigationsList.innerHTML='<p class="attention-quiet">No cases yet. Choose Investigate on an event to save it for follow-up.</p>';return;}
 investigationsList.innerHTML=investigationCases.map(c=>`<article class="investigation-case"><header><div><span class="investigation-status">${securityEsc(c.status.replace('-',' '))}</span><h4>${securityEsc(c.marker.app)} → ${securityEsc(c.marker.dest||c.marker.ip||'destination unavailable')}</h4><small>Opened ${securityEsc(new Date(c.createdAt).toLocaleString())} · event observed ${securityEsc(new Date(c.marker.at).toLocaleString())}</small></div><label>Status <select data-case-status="${securityEsc(c.id)}"><option value="needs-review" ${c.status==='needs-review'?'selected':''}>Needs review</option><option value="watching" ${c.status==='watching'?'selected':''}>Watching</option><option value="resolved" ${c.status==='resolved'?'selected':''}>Resolved</option></select></label></header><p>${securityEsc(c.marker.text)}</p><div class="investigation-evidence"><b>Original event</b><span>${securityEsc(c.marker.ip||'IP unavailable')}${c.marker.port?` · port ${securityEsc(c.marker.port)}`:''}</span>${c.process?`<b>Process snapshot</b><span>${securityEsc(c.process.executable)} · PID ${securityEsc(c.process.pid)} · parent PID ${securityEsc(c.process.ppid)} · ${securityEsc(c.process.user)} · ${securityEsc(c.process.signature||'signature unavailable')}</span><span>Started ${securityEsc(c.process.started)} · captured ${securityEsc(new Date(c.process.capturedAt).toLocaleString())}</span><span>Parent chain: ${securityEsc((c.process.parents||[]).join(' ← ')||'unavailable')}</span>`:'<span>Process facts unavailable: no matching live socket was present when this case was opened.</span>'}</div><details><summary>Connection chronology (${(c.observations||[]).length} sampled observations)</summary><small>Sampled every 15 seconds; short connections can be missed. This is not a packet trace.</small><ol>${(c.observations||[]).map(o=>`<li><time>${securityEsc(new Date(o.at).toLocaleString())}</time> · ${securityEsc(o.process)} PID ${securityEsc(o.pid)} · ${securityEsc(o.protocol)} ${securityEsc(o.local)} → ${securityEsc(o.remote)} · ${securityEsc(o.state)}</li>`).join('')}</ol></details><div class="investigation-notes">${(c.notes||[]).map(n=>`<p><small>${securityEsc(new Date(n.at).toLocaleString())}</small><br>${securityEsc(n.text)}</p>`).join('')}<form data-case-note="${securityEsc(c.id)}"><textarea name="note" maxlength="2000" placeholder="Add a local note…" required></textarea><button type="submit">Save note</button><button type="button" data-export-case="${securityEsc(c.id)}">Export JSON</button></form></div></article>`).join('');
}

function renderSecurityProcesses() {
  if (!securityProcess) return;
  const rows = [...new Map((activeRows || []).filter((r) => r.pid).map((r) => [String(r.pid), r])).values()]
    .sort((a,b) => String(a.process).localeCompare(String(b.process)) || Number(a.pid)-Number(b.pid));
  const keep = rows.some((r) => String(r.pid) === securityProcess.value) ? securityProcess.value : '';
  securityProcess.innerHTML = rows.length ? `<option value="">Choose a connected process</option>${rows.map((r) => `<option value="${securityEsc(r.pid)}" ${String(r.pid)===keep?'selected':''}>${securityEsc(r.process)} · PID ${securityEsc(r.pid)} · ${securityEsc(r.protocol||'network')} · ${securityEsc(r.remote)}</option>`).join('')}` : '<option value="">No live network processes</option>';
}

async function inspectSecurityProcess(pid) {
  if (!pid) return;
  inspectedPid = String(pid);
  securityDetail.innerHTML = '<div class="loading-state">Reading local process facts…</div>';
  try {
    const response = await fetch(`/api/process?pid=${encodeURIComponent(pid)}`, {cache:'no-store'});
    const facts = await response.json();
    if (!response.ok) throw new Error(facts.error || 'Process not found.');
    const liveSockets = (activeRows || []).filter((r) => String(r.pid) === String(pid));
    securityDetail.innerHTML = `<div class="security-facts"><div class="security-executable"><span>EXECUTABLE</span><strong>${securityEsc(facts.command)}</strong></div><div><span>PID / parent</span><strong>${securityEsc(facts.pid)} / ${securityEsc(facts.ppid)}</strong></div><div><span>Account</span><strong>${securityEsc(facts.user)}</strong></div><div><span>Started</span><strong>${securityEsc(facts.started || 'Unknown')}</strong></div><div><span>Code signature</span><strong>${securityEsc(facts.signature || 'Unknown')}</strong></div><div><span>Working folder</span><strong>${securityEsc(facts.cwd || 'Not visible')}</strong></div><div class="security-executable"><span>Parent chain</span><strong>${securityEsc((facts.parents||[]).map((p)=>`${p.command} (${p.pid})`).join(' ← ') || 'No parent details available')}</strong></div><div class="security-executable"><span>Live socket endpoints</span><strong>${liveSockets.length ? liveSockets.map((r)=>`${r.protocol} ${r.local} → ${r.remote} · ${r.state}`).map(securityEsc).join('<br>') : 'No longer present in the latest connection snapshot.'}</strong></div><div class="security-trust security-executable" id="security-trust"><span>TRUST CARD</span><strong>Reading signature and Gatekeeper facts…</strong></div><div class="security-risk-note"><b>How to read this</b><p>A signature, parent and folder are clues to verify together. “Unsigned” or “unknown” alone does not prove a process is harmful.</p></div><div class="security-actions"><span>State</span><strong>${facts.paused ? 'Paused (SIGSTOP)' : 'Running'}</strong></div><button class="security-stop" data-act="stop" data-pid="${securityEsc(pid)}" type="button">Stop process (SIGTERM)</button><button class="security-stop" data-act="tree" data-pid="${securityEsc(pid)}" type="button">Preview and stop tree</button><button class="security-stop" data-act="${facts.paused ? 'resume' : 'pause'}" data-pid="${securityEsc(pid)}" type="button">${facts.paused ? 'Resume (SIGCONT)' : 'Pause (SIGSTOP)'}</button>${facts.launchd?.managed ? `<button class="security-stop" data-act="restart" data-pid="${securityEsc(pid)}" type="button">Restart launchd job</button>` : ''}<small class="security-stop-note">Restart: ${securityEsc(facts.launchd?.managed ? `launchd job ${facts.launchd.label}` : `unavailable. ${facts.launchd?.reason || ''}`)} These actions do not block or isolate network access.</small></div>`;
    loadTrustCard(pid, liveSockets[0]?.process || '');
  } catch (error) {
    securityDetail.innerHTML = `<p class="error-state">${securityEsc(error.message)}</p>`;
  }
}

async function loadTrustCard(pid, app) {
  const box = document.querySelector('#security-trust');
  if (!box) return;
  try {
    const response = await fetch(`/api/process/trust?pid=${encodeURIComponent(pid)}&app=${encodeURIComponent(app)}`, {cache:'no-store'});
    const t = await response.json();
    if (!response.ok) throw new Error(t.error || 'Trust facts unavailable.');
    if (String(pid) !== inspectedPid) return;
    const row = (k, v) => `<div><span>${securityEsc(k)}</span><strong>${securityEsc(v)}</strong></div>`;
    box.innerHTML = `<span>TRUST CARD</span><div class="security-trust-grid">${row('Binary', t.path)}${row('Code signature', t.signature)}${row('Signing authority', t.authority.join(' > ') || 'None reported')}${row('Team ID', t.teamId || 'None')}${row('Gatekeeper (execute)', `${t.gatekeeper}${t.gatekeeperSource ? ` · ${t.gatekeeperSource}` : ''}`)}${row('Notarized', t.notarized)}${row('First seen here', t.firstSeen ? new Date(t.firstSeen).toLocaleString() : 'Not in local history yet')}</div>${t.notes.length ? `<ul class="security-trust-notes">${t.notes.map((n) => `<li>${securityEsc(n)}</li>`).join('')}</ul>` : ''}<small>These are facts reported by codesign and spctl. They do not say whether the program is safe or harmful.</small>`;
  } catch (error) {
    box.innerHTML = `<span>TRUST CARD</span><strong>${securityEsc(error.message)}</strong>`;
  }
}

securityProcess.addEventListener('change', () => inspectSecurityProcess(securityProcess.value));
document.querySelector('#security-inspect').addEventListener('click', () => inspectSecurityProcess(securityProcess.value));
securityMarkers.addEventListener('click', async (event) => {
  const card = event.target.closest('.security-marker');
  if (!card) return;
  const marker = markers[Number(card.dataset.index)];
  if (!marker) return;
  const action = event.target.dataset.action;
  if(action==='investigate'){
    const existing=investigationCases.find((c)=>c.marker.key===marker.key);
    if(existing){document.querySelector(`[data-case-status="${CSS.escape(existing.id)}"]`)?.scrollIntoView({behavior:'smooth',block:'center'});return;}
    const response=await fetch('/api/investigations',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({markerKey:marker.key})});
    const result=await response.json(); if(!response.ok){window.alert(result.error||'Could not create case.');return;} investigationCases=result.cases||[]; renderInvestigations();renderSecurityMarkers(); document.querySelector('#investigations-heading').scrollIntoView({behavior:'smooth'});return;
  }
  if (action === 'accept') {
    await fetch('/api/markers/accept', {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({key:marker.key})});
    await loadMarkers();
    return;
  }
  if (action === 'map') {
    document.querySelector('.nav-item[href="#map"]').click();
    setTimeout(() => {
      const found = marker.ip && mapModel.dests.includes(marker.ip);
      selectOnMap(found ? {app:marker.app,ip:marker.ip} : {app:marker.app});
      mapDetail.insertAdjacentHTML('afterbegin', `<p class="attention-why"><b>${securityEsc(KIND_LABEL[marker.kind] || marker.kind)}:</b> ${securityEsc(marker.text)}${found?'':' The exact destination is not open now.'}</p>`);
      mapDetail.scrollIntoView({block:'nearest',behavior:'smooth'});
    }, 0);
  }
});
investigationsList?.addEventListener('change',async(e)=>{const s=e.target.closest('[data-case-status]');if(!s)return;await updateCase({id:s.dataset.caseStatus,status:s.value});});
investigationsList?.addEventListener('submit',async(e)=>{const f=e.target.closest('[data-case-note]');if(!f)return;e.preventDefault();const note=new FormData(f).get('note');await updateCase({id:f.dataset.caseNote,note});});
investigationsList?.addEventListener('click',(e)=>{const b=e.target.closest('[data-export-case]');if(!b)return;const c=investigationCases.find(x=>x.id===b.dataset.exportCase);if(!c)return;if(!window.confirm('Export this case as a local JSON file? It can include IP addresses, local socket endpoints, process paths, timestamps and your notes. Review the file before sharing it. Nothing will be sent automatically.'))return;const data=JSON.stringify(c,null,2);const url=URL.createObjectURL(new Blob([data],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download=`local-watch-${c.id}.json`;a.click();URL.revokeObjectURL(url);});
async function updateCase(body){try{const r=await fetch('/api/investigations/update',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});const d=await r.json();if(!r.ok)throw new Error(d.error||'Could not update case');investigationCases=d.cases||[];renderInvestigations();renderSecurityMarkers();}catch(e){window.alert(e.message);loadInvestigations();}}
async function processAction(act, pid) {
  const facts = await fetch(`/api/process?pid=${pid}`, {cache:'no-store'}).then((r)=>r.json());
  if (!facts || facts.error) throw new Error('That process is no longer running.');
  const name = facts.command.split(' ')[0];
  const gui = /\.app\/Contents\/MacOS\//.test(facts.command);
  const body = {pid, confirm:true};
  let question;
  if (act === 'stop') question = `Send SIGTERM to ${name} (PID ${pid})? It may close unsaved work. This will not block network access.`;
  if (act === 'pause') question = `Pause ${name} (PID ${pid}) with SIGSTOP? It stays in memory and can be resumed.${gui ? ' This is a GUI app: its windows will freeze and macOS may show it as not responding until you resume it.' : ''}`;
  if (act === 'resume') question = `Resume ${name} (PID ${pid}) with SIGCONT?`;
  if (act === 'restart') question = `Restart launchd job ${facts.launchd?.label} (PID ${pid}) with launchctl kickstart -k? The running instance is killed and launchd starts a new one.`;
  if (act === 'tree') {
    const preview = await fetch(`/api/process/tree?pid=${pid}`, {cache:'no-store'}).then((r)=>r.json());
    if (preview.error) throw new Error(preview.error);
    if (preview.refused.length) throw new Error(`Tree stop unavailable: ${preview.refused.length} child process(es) belong to another account or the monitor.`);
    const list = preview.children.map((c)=>`  ${c.pid}  ${c.command.slice(0,80)}`).join('\n') || '  (no child processes)';
    question = `Send SIGTERM to ${name} (PID ${pid}) and ${preview.children.length} child process(es)? Children are signalled first.\n${list}`;
    body.tree = true;
    body.children = preview.children.map((c)=>c.pid);
  }
  if (!window.confirm(question)) return null;
  const response = await fetch(`/api/process/${act === 'tree' ? 'stop' : act}`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'The action failed.');
  return result;
}

securityDetail.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-act]');
  if (!button) return;
  const pid = Number(button.dataset.pid);
  button.disabled = true;
  try {
    const result = await processAction(button.dataset.act, pid);
    if (!result) { button.disabled = false; return; }
    const what = result.status === 'kickstarted' ? `launchd restarted ${result.label}` : `${result.signal} sent to ${(result.pids || [pid]).length} process(es)`;
    button.insertAdjacentHTML('afterend',`<p class="security-stop-note">${securityEsc(what)}. Inspect again to see the current state.</p>`);
  } catch (error) {
    button.disabled = false;
    button.insertAdjacentHTML('afterend',`<p class="error-state">${securityEsc(error.message)}</p>`);
  }
});
window.addEventListener('lw:view-changed', (e) => {
  if (e.detail?.view === '#security') {
    renderSecurityProcesses();
    renderSecurityMarkers();
    loadInvestigations();
  }
});
window.addEventListener('lw:snapshot', () => {
  if (document.querySelector('#security')?.classList.contains('active-view')) renderSecurityProcesses();
});
window.addEventListener('markers-updated', () => {
  if (document.querySelector('#security')?.classList.contains('active-view')) renderSecurityMarkers();
});
if (document.querySelector('#security')?.classList.contains('active-view')) {
  renderSecurityProcesses();
  renderSecurityMarkers();
  loadInvestigations();
}
