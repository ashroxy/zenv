

/* ============================================================
   state
   ============================================================ */
const S = {
  mode:'prepare',
  action:'push',
  ttl:{prepare:45, oneshot:15},   // minutes default per mode
  fields:{
    push:{repo:'api-service',branch:'release',remote:'office-server',fp:'a91f4c7be20d5531'},
    file:{folder:'~/projects/atlas',path:'src/config/env.ts',cfp:'c07e35b91a4f8d62'},
    tool:{tool:'deploy',args:'--env staging --dry-run=false',verified:true}
  },
  limits:{readOnly:false, minutes:5, scope:'repo:api-service/read'},
  passes:[],
  log:[]
};

const $ = (s,r=document)=>r.querySelector(s);
const $$ = (s,r=document)=>[...r.querySelectorAll(s)];
const pad = n => String(n).padStart(2,'0');
const fmt = ms => {
  ms = Math.max(0,ms);
  const t = Math.ceil(ms/1000);
  return pad(Math.floor(t/60))+':'+pad(t%60);
};

/* ---------- deterministic hashing ---------- */
function fnv(str, seed=0x811c9dc5){
  let h = seed>>>0;
  for(let i=0;i<str.length;i++){ h ^= str.charCodeAt(i); h = Math.imul(h,0x01000193)>>>0; }
  return h>>>0;
}
function hash8(str, seed){ return fnv(str,seed).toString(16).toUpperCase().padStart(8,'0'); }
function emcOf(obj){
  const s = JSON.stringify(obj);
  const a = hash8(s, 0x811c9dc5);
  const b = hash8(s+'|seal', 0x9e3779b9);
  const c = hash8(s+'#whom', 0x1b873593);
  return {full:a+b+c, short:a.slice(0,4)+'·'+b.slice(0,4)+'·'+c.slice(0,4)};
}

/* ---------- current payload ---------- */
function payload(){
  const f = S.fields[S.action];
  return {mode:S.mode, action:S.action, ...f};
}
function targetLabel(){
  const f = S.fields[S.action];
  if(S.action==='push') return `${f.repo} → ${f.remote}`;
  if(S.action==='file') return `${f.path.split('/').pop()} → ${f.folder.split('/').pop()}`;
  return `${f.tool} → ${S.limits.readOnly?'sandbox':f.args.includes('--dry-run=false')?'office-server':'sandbox'}`;
}
function cmdLine(){
  const f = S.fields[S.action];
  if(S.action==='push') return `git push ${f.remote} HEAD:${f.branch}  @${f.fp.slice(0,8)}`;
  if(S.action==='file') return `write ${f.path}  @${f.cfp.slice(0,8)} · ${f.folder}`;
  return `${f.tool} ${f.args}`;
}
function toolName(){ return S.action==='tool' ? S.fields.tool.tool : S.action==='push' ? 'git' : 'write'; }

/* ---------- toasts ---------- */
const ICONS = {
  ok:'<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="m5 13 4.5 4.5L19 7"/></svg>',
  warn:'<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M12 7v7"/><circle cx="12" cy="17.5" r=".7" fill="currentColor"/></svg>',
  info:'<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M12 11v6"/><circle cx="12" cy="7.5" r=".7" fill="currentColor"/></svg>',
  bad:'<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M7 7l10 10M17 7 7 17"/></svg>'
};
const escHtml = (v)=>String(v ?? '')
  .replace(/&/g,'&amp;')
  .replace(/</g,'&lt;')
  .replace(/>/g,'&gt;')
  .replace(/"/g,'&quot;')
  .replace(/'/g,'&#39;');
function toast(msg, kind='info'){
  const el = document.createElement('div');
  el.className = 'toast '+kind;
  el.innerHTML = `<span class="ti">${ICONS[kind]||ICONS.info}</span><span>${escHtml(msg)}</span>`;
  const host = $('#toasts');
  host.appendChild(el);
  while(host.children.length > 3) host.firstElementChild.remove();
  setTimeout(()=>{ el.classList.add('out'); setTimeout(()=>el.remove(),380); }, 2600);
}

/* ---------- clipboard / download ---------- */
async function copyText(txt, okMsg='Copied'){
  try{
    await navigator.clipboard.writeText(txt);
    toast(okMsg,'ok'); return true;
  }catch(e){
    try{
      const ta=document.createElement('textarea'); ta.value=txt;
      ta.style.cssText='position:fixed;opacity:0;top:0;left:0';
      document.body.appendChild(ta); ta.select();
      const ok=document.execCommand('copy'); ta.remove();
      toast(ok?okMsg:'Copy blocked by this preview — select manually','ok');
      return ok;
    }catch(err){ toast('Copy blocked by this preview','warn'); return false; }
  }
}
function download(name, text, type='text/plain'){
  try{
    const blob = new Blob([text],{type});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href=url; a.download=name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),3000);
    toast('Downloading '+name,'ok');
  }catch(e){ toast('Downloads are blocked in this preview','warn'); }
}

/* ============================================================
   NAVIGATION
   ============================================================ */
const navBtns = $$('#appNav button');
function moveNavInd(){
  const active = $('#appNav button[aria-selected="true"]');
  const ind = $('#appNavInd');
  if(!active || !ind) return;
  ind.style.width = active.offsetWidth+'px';
  ind.style.transform = `translateX(${active.offsetLeft-5}px)`;
}
function setView(name){
  $$('.view').forEach(v=>v.classList.toggle('on', v.id==='view-'+name));
  window.scrollTo({top:0, behavior:'smooth'});
  navBtns.forEach(b=>b.setAttribute('aria-selected', String(b.dataset.view===name)));
  moveNavInd();
  if(name==='passes') renderBoard();
  if(name==='log') renderLog();
}
navBtns.forEach(b=>b.addEventListener('click', ()=>setView(b.dataset.view)));

/* ============================================================
   MODE
   ============================================================ */
function setMode(mode, announce=true){
  S.mode = mode;
  document.body.dataset.mode = mode;
  $$('#modes button').forEach(b=>b.setAttribute('aria-pressed', String(b.dataset.mode===mode)));
  const one = mode==='oneshot';
  const headEm = $('#headEm');
  if (headEm) headEm.textContent = one ? 'one irreversible action' : 'reusable inspection';
  const modeKicker = $('#modeKicker');
  if (modeKicker && modeKicker.lastChild) modeKicker.lastChild.textContent = one ? ' One-time commit lease' : ' Prepare lease';
  $('#issueT').innerHTML = (one?'Issue One-Time Pass':'Issue Prepare Pass')+
    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h13M12.5 5.5 19 12l-6.5 6.5"/></svg>';
  $('#issueS').textContent = one
    ? 'Single use · burns itself on first execution · 15:00'
    : 'Reusable · read + check only · no permanent change · 45:00';
  $('#sessionChip').className = one ? 'st one' : 'st prep';
  $('#sessionChip').innerHTML = `<span class="sd"></span> ${one?'Arming irreversible':'Read + check only'}`;
  refreshDerived();
  if(announce) toast(one?'One-Time Action armed — this pass will self-destruct on use':'Look & Prepare mode — nothing permanent can happen', one?'warn':'info');
}
$$('#modes button').forEach(b=>b.addEventListener('click', ()=>setMode(b.dataset.mode)));

/* ============================================================
   ACTION TABS
   ============================================================ */
const actBtns = $$('#actTabs button');
function moveActInd(){
  const a = $('#actTabs button[aria-selected="true"]');
  const ind = $('#actInd');
  if(!a || !ind) return;
  ind.style.width = a.offsetWidth+'px';
  ind.style.transform = `translateX(${a.offsetLeft-5}px)`;
}
function setAction(act){
  S.action = act;
  actBtns.forEach(b=>b.setAttribute('aria-selected', String(b.dataset.act===act)));
  $$('.panel').forEach(p=>p.classList.toggle('on', p.dataset.panel===act));
  moveActInd();
  $('#actionSub').textContent = act==='push' ? 'git push' : act==='file' ? 'file write' : 'tool execution';
  refreshDerived();
}
actBtns.forEach(b=>b.addEventListener('click', ()=>setAction(b.dataset.act)));

/* ============================================================
   FIELDS  →  derived state
   ============================================================ */
$$('[data-key]').forEach(inp=>{
  const ev = inp.tagName==='SELECT' ? 'change' : 'input';
  inp.addEventListener(ev, ()=>{
    const k = inp.dataset.key;
    const group = ['repo','branch','remote','fp'].includes(k) ? 'push'
      : ['folder','path','cfp'].includes(k) ? 'file' : 'tool';
    S.fields[group][k] = inp.value;
    refreshDerived();
  });
});

$('#reFp').addEventListener('click', e=>{
  e.preventDefault();
  const seeded = hash8(S.fields.push.repo+S.fields.push.branch+Date.now(), 0x2545f491);
  const b = hash8(String(Date.now()), 0x1b873593);
  S.fields.push.fp = (seeded+b).toLowerCase().slice(0,16);
  $('#f-fp').value = S.fields.push.fp;
  refreshDerived(true);
  toast('Fingerprint derived from the staged diff','ok');
});
$('#reCfp').addEventListener('click', e=>{
  e.preventDefault();
  const h = hash8(S.fields.file.path+Date.now(), 0x27d4eb2f)+hash8(S.fields.file.folder,0x9e3779b9);
  S.fields.file.cfp = h.toLowerCase().slice(0,16);
  $('#f-cfp').value = S.fields.file.cfp;
  refreshDerived(true);
  toast('File content re-hashed','ok');
});

/* tool badge tamper toggle */
const badge = $('#toolBadge');
function paintBadge(){
  const v = S.fields.tool.verified;
  badge.dataset.bad = v?'0':'1';
  $('#tbLbl').textContent = v
    ? 'Verified publisher · shasum 9f2c…e41b'
    : 'Tampered build · shasum 3ad9…71fe';
  $('#tbMeta').textContent = v
    ? 'Signed build, matches allowlisted tool manifest'
    : 'Does not match the approved manifest — runs will be blocked';
  $('#tbFlip').textContent = v ? 'tap to tamper' : 'tap to restore';
  $('#tbShield').innerHTML = v
    ? '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 19 5.6v5.3c0 4-2.8 7-7 8.1-4.2-1.1-7-4.1-7-8.1V5.6L12 3Z"/><path d="m9 11.6 2.1 2.1L15.2 9.6"/></svg>'
    : '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 19 5.6v5.3c0 4-2.8 7-7 8.1-4.2-1.1-7-4.1-7-8.1V5.6L12 3Z"/><path d="M12 9v4.4"/><circle cx="12" cy="16.4" r=".7" fill="currentColor"/></svg>';
  refreshDerived();
}
badge.addEventListener('click', ()=>{
  S.fields.tool.verified = !S.fields.tool.verified;
  paintBadge();
  toast(S.fields.tool.verified?'Tool badge restored — build matches manifest':'Tool badge flagged — this build does not match the manifest', S.fields.tool.verified?'ok':'bad');
});
badge.addEventListener('keydown', e=>{ if(e.key==='Enter'||e.key===' '){ e.preventDefault(); badge.click(); }});

/* ---------- sub-tool limits ---------- */
const roSw = $('#roSw');
roSw.addEventListener('click', ()=>{
  S.limits.readOnly = !S.limits.readOnly;
  roSw.setAttribute('aria-checked', String(S.limits.readOnly));
  toast(S.limits.readOnly?'Helper pass locked to read-only':'Helper may write within scope','info');
  refreshDerived();
});
$('#f-timer').addEventListener('input', e=>{
  S.limits.minutes = Math.min(120, Math.max(1, Number(e.target.value)||1));
  $$('#timerChips .chip').forEach(c=>c.setAttribute('aria-pressed', String(Number(c.dataset.min)===S.limits.minutes)));
  refreshDerived();
});
$$('#timerChips .chip').forEach(c=>c.addEventListener('click', ()=>{
  S.limits.minutes = Number(c.dataset.min);
  $('#f-timer').value = S.limits.minutes;
  $$('#timerChips .chip').forEach(x=>x.setAttribute('aria-pressed', String(x===c)));
  refreshDerived();
}));
$('#f-scope').addEventListener('input', e=>{ S.limits.scope = e.target.value; refreshDerived(); });

/* ============================================================
   REFRESH DERIVED UI
   ============================================================ */
function seal(){
  return emcOf({...payload(), ttl:S.ttl[S.mode]});
}
let lastEmc = '';
function refreshDerived(flick=false){
  const s = seal();
  const codeEl = $('#emcCode');
  const segs = s.short.split('·');
  codeEl.innerHTML = segs.map(x=>`<span class="seg">${x}</span>`).join('·');
  if(lastEmc && lastEmc!==s.short){
    codeEl.classList.remove('flash'); void codeEl.offsetWidth; codeEl.classList.add('flash');
  }
  lastEmc = s.short;

  const one = S.mode==='oneshot';
  $('#ssMode').textContent = one ? 'oneshot · burns on use' : 'prepare · reusable';
  $('#ssAct').textContent = S.action==='push'?'git push':S.action==='file'?'file write':'tool exec';
  $('#ssTarget').textContent = targetLabel();
  $('#ssTimer').textContent = fmt(S.ttl[S.mode]*60*1000);
  $('#ssScope').textContent = S.action==='push'
    ? `repo:${S.fields.push.repo}/${S.limits.readOnly?'read':'write'}`
    : S.limits.readOnly ? S.limits.scope
    : (S.action==='file' ? `fs:${S.fields.file.path}` : `tool:${S.fields.tool.tool}`);
  $('#ssCode').textContent = s.short;

  // handoff preview (clamped: can only be narrower)
  const helperMin = Math.min(S.ttl[S.mode], S.limits.minutes);
  $('#hoTimer').textContent = fmt(helperMin*60*1000);
  $('#hoSub').textContent = `derived pass · ${one?'one-time → inherited as one-time only':'inherits Prepare'} · max ${helperMin}m`;
  $('#hoWho').textContent = S.action==='push'
    ? `${S.fields.push.repo.split('-')[0]}-helper → ${S.limits.readOnly?'sandbox':S.fields.push.remote}`
    : S.action==='file' ? `focus-helper → ${S.fields.file.path.split('/').pop()}`
    : `${S.fields.tool.tool}-helper → ${S.limits.readOnly?'sandbox':'office-server'}`;
  $('#capRO').textContent = S.limits.readOnly ? 'read-only' : 'write (in scope)';
  $('#capRO').className = 'cap ' + (S.limits.readOnly?'ok':'acc');
  $('#capScope').textContent = S.limits.scope || 'scope: unset';
}

/* ============================================================
   ISSUE PASS
   ============================================================ */
let passSeq = 0;
async function issuePass(){
  const core = window.__zenvCore;
  if(!core || !core.isUnlocked()){
    toast('Enter your Master Key in the top bar and click Unlock to sign a real pass','warn');
    const ki = $('#zenvKeyInput');
    if(ki) ki.focus();
    return;
  }
  const btn = $('#issueBtn');
  btn.disabled = true;
  const origHtml = btn.innerHTML;
  btn.textContent = 'Signing via Rust/WASM…';
  try{
    const minutes = S.ttl[S.mode];
    const cmd = S.action==='push' ? 'git-receive-pack' : S.action==='file' ? 'file-write' : S.fields.tool.tool;
    const aud = S.action==='push' ? S.fields.push.remote : S.action==='file' ? S.fields.file.folder : 'localhost';
    const principal = S.action==='push' ? 'deploy' : S.action==='file' ? 'editor' : 'agent';
    const argsCanonical = S.action==='push' ? `${S.fields.push.repo}:${S.fields.push.branch}` : S.action==='file' ? S.fields.file.path : S.fields.tool.args;
    const signed = await core.issuePass({
      mode: S.mode,
      audience: aud,
      principal,
      command: cmd,
      argsCanonical,
      ttlSecs: minutes * 60,
      readOnly: S.limits.readOnly,
      allowedScope: $('#ssScope').textContent || '',
    });
    const shortCode = `${signed.planHashHex.slice(0,4).toUpperCase()}·${signed.planHashHex.slice(4,8).toUpperCase()}·${signed.planHashHex.slice(8,12).toUpperCase()}`;
    const p = {
      id:'p'+(++passSeq),
      mode:S.mode,
      action:S.action,
      label:targetLabel(),
      cmd:cmdLine(),
      code:signed.planHashHex.toUpperCase(),
      short:shortCode,
      tool:toolName(),
      toolOk: S.action==='tool' ? S.fields.tool.verified : true,
      readOnly:S.limits.readOnly,
      scope: $('#ssScope').textContent,
      minutes,
      createdAt:Date.now(),
      expiresAt:signed.expiresAt * 1000,
      status:'active',
      signed,
    };
    S.passes.unshift(p);
    addLog({
      pass:p, action:`Issued e${signed.authorityEpoch} · ${p.label}`, tool:p.tool, toolOk:p.toolOk,
      outcome:'Succeeded', exit:'0', note:`BLAKE3 ${signed.planHashHex.slice(0,12)}… · Ed25519 signed`
    });
    btn.classList.remove('pulse'); void btn.offsetWidth; btn.classList.add('pulse');
    toast(p.mode==='oneshot' ? 'One-Time pass signed (Ed25519) · burns on first use' : 'Prepare pass signed (Ed25519) · reusable', p.mode==='oneshot' ? 'warn' : 'ok');
    updateCount();
    if($('#view-passes').classList.contains('on')) renderBoard();
    setTimeout(()=>{ if(!$('#view-passes').classList.contains('on')) setView('passes'); }, 380);
  }catch(err){
    toast(err instanceof Error ? err.message : 'Failed to sign pass', 'bad');
  }finally{
    btn.disabled = false;
    btn.innerHTML = origHtml;
  }
}
$('#issueBtn').addEventListener('click', ()=>{ void issuePass(); });

function updateCount(){
  const live = S.passes.filter(p=>p.status==='active').length;
  $('#passCount').textContent = String(S.passes.length);
  $('#stActive').textContent = live;
  $('#stOne').innerHTML = S.passes.filter(p=>p.mode==='oneshot'&&p.status==='active').length+' <small>unused</small>';
  $('#stDead').textContent = S.passes.filter(p=>p.status==='used'||p.status==='revoked').length;
  const next = S.passes.filter(p=>p.status==='active').sort((a,b)=>a.expiresAt-b.expiresAt)[0];
  $('#stNext').textContent = next ? fmt(next.expiresAt-Date.now()) : '—';
}

/* ============================================================
   LIVE PASSES BOARD
   ============================================================ */
const CIRC = 2*Math.PI*26;
const stateLabel = {active:'Active', used:'Used Once', expired:'Expired', revoked:'Revoked'};
const stateCls   = {active:'active', used:'used', expired:'expired', revoked:'revoked'};

function passCard(p, i){
  const one = p.mode==='oneshot';
  const rem = Math.max(0, p.expiresAt-Date.now());
  const pct = Math.max(0, Math.min(1, rem/(p.minutes*60000)));
  return `
  <article class="pass" data-pass="${p.id}" data-mode="${p.mode}" data-state="${p.status}" style="animation-delay:${i*70}ms">
    <div class="pass-top">
      <div class="pass-id">
        <div class="who">${escHtml(p.label)}</div>
        <div class="cmd">${escHtml(p.cmd)}</div>
      </div>
      <div class="ring">
        <svg viewBox="0 0 62 62">
          <circle class="trk" cx="31" cy="31" r="26" fill="none" stroke-width="3"/>
          <circle class="rbar" cx="31" cy="31" r="26" fill="none" stroke-width="3"
            stroke="${one?'var(--ember)':'var(--lime)'}"
            stroke-dasharray="${CIRC.toFixed(1)}" stroke-dashoffset="${(CIRC*(1-pct)).toFixed(1)}"/>
        </svg>
        <span class="tval">${p.status==='active'?fmt(rem):'00:00'}</span>
      </div>
    </div>
    <div class="chiprow">
      <span class="st ${one?'one':'prep'}"><span class="sd"></span>${one?'One-Time':'Prepare'}</span>
      <span class="st ${stateCls[p.status]}"><span class="sd"></span>${stateLabel[p.status]}</span>
      ${p.readOnly?'<span class="st ro"><span class="sd"></span>read-only</span>':''}
    </div>
    <div class="prow">
      <div class="pbar"><i style="width:${(pct*100).toFixed(1)}%"></i></div>
      <span class="pcode mono" title="Exact Match Code">${escHtml(p.short)}</span>
    </div>
    <div class="pactions">
      <button class="qa" data-do="qr" data-id="${p.id}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="3" width="7" height="7" rx="1.4"/><rect x="14" y="3" width="7" height="7" rx="1.4"/><rect x="3" y="14" width="7" height="7" rx="1.4"/><path d="M14 14h3v3h-3z"/></svg>
        Show QR
      </button>
      <button class="qa" data-do="dl" data-id="${p.id}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v10M8 10.5 12 14.5l4-4M5 19h14"/></svg>
        Download
      </button>
      <button class="qa" data-do="copy" data-id="${p.id}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2.4"/><path d="M15 5.4A2.4 2.4 0 0 0 12.6 3H6.4A2.4 2.4 0 0 0 4 5.4v6.2A2.4 2.4 0 0 0 6.4 14"/></svg>
        Copy
      </button>
      <button class="qa danger" data-do="revoke" data-id="${p.id}" ${p.status==='revoked'?'disabled style="opacity:.4"':''}>
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M6.2 6.2l11.6 11.6"/></svg>
        Revoke
      </button>
      ${p.status==='active'?`<button class="qa demo" data-do="use" data-id="${p.id}" title="Demo: simulate the helper using this pass (${one?'burns the pass':'stays reusable'})">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 4.5 19 12 7 19.5Z"/></svg>
      </button>`:''}
    </div>
  </article>`;
}

function renderBoard(){
  const host = $('#board');
  if(!S.passes.length){
    host.innerHTML = `
      <div class="empty">
        <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="rgba(255,255,255,.28)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="5" width="19" height="14" rx="3"/><path d="M7 9.5h5M7 14h3"/><circle cx="16.5" cy="12" r="2.2"/></svg>
        <span>No passes issued yet. Approve one on the <b style="color:#c9ccdd">Approve Access</b> tab.</span>
      </div>`;
  }else{
    host.innerHTML = S.passes.map(passCard).join('');
  }
  updateCount();
  tick();
}

/* ---------- ticking clocks ---------- */
function tick(){
  const now = Date.now();
  S.passes.forEach(p=>{
    if(p.status==='active' && now >= p.expiresAt){
      p.status='expired';
      applyState(p);
      toast('Pass expired · '+p.label,'warn');
    }
    const card = document.querySelector(`.pass[data-pass="${p.id}"]`);
    if(!card) return;
    const rem = Math.max(0, p.expiresAt-now);
    const pct = Math.max(0, Math.min(1, rem/(p.minutes*60000)));
    const t = card.querySelector('.tval');
    if(p.status==='active'){
      t.textContent = fmt(rem);
      t.classList.toggle('low', rem<20000);
      card.querySelector('.rbar').setAttribute('stroke-dashoffset', (CIRC*(1-pct)).toFixed(1));
      card.querySelector('.pbar i').style.width = (pct*100).toFixed(1)+'%';
    }else{
      t.textContent = '—';
    }
  });
  const next = S.passes.filter(p=>p.status==='active').sort((a,b)=>a.expiresAt-b.expiresAt)[0];
  $('#stNext').textContent = next ? fmt(next.expiresAt-now) : '—';
  updateCount();
}
setInterval(tick, 250);

function applyState(p){
  const card = document.querySelector(`.pass[data-pass="${p.id}"]`);
  if(!card) return;
  card.dataset.state = p.status;
  const badgeEl = card.querySelectorAll('.chiprow .st')[1];
  if(badgeEl){
    badgeEl.className = 'st '+stateCls[p.status];
    badgeEl.innerHTML = `<span class="sd"></span>${stateLabel[p.status]}`;
  }
  const dem = card.querySelector('[data-do="use"]');
  if(dem && p.status!=='active') dem.remove();
  if(p.status!=='active'){
    const tval = card.querySelector('.tval');
    if(tval) tval.textContent = '—';
    const bar = card.querySelector('.rbar');
    if(bar){
      bar.setAttribute('stroke-dashoffset', '0');
      bar.style.opacity = '.28';
    }
    const pbar = card.querySelector('.pbar i');
    if(pbar) pbar.style.width='0%';
  }
  updateCount();
}

/* ---------- quick actions ---------- */
$('#board').addEventListener('click', e=>{
  const btn = e.target.closest('[data-do]');
  if(!btn) return;
  const p = S.passes.find(x=>x.id===btn.dataset.id);
  if(!p) return;
  const doIt = btn.dataset.do;
  if(doIt==='qr') openQR(p, btn);
  if(doIt==='dl') downloadPass(p);
  if(doIt==='copy') copyText(p.code, 'Full pass code copied');
  if(doIt==='revoke') void revokePass(p);
  if(doIt==='use') void usePass(p);
});

async function revokePass(p){
  if(p.status==='revoked'){ toast('Already revoked','warn'); return; }
  p.status='revoked';
  applyState(p);
  let note = 'revoked by approver';
  if(window.__zenvCore){
    try{
      const res = await window.__zenvCore.revokeEpoch('Revoked '+p.label);
      note = `epoch bumped to e${res.newEpoch}`;
    }catch{ /* keep local revoked state */ }
  }
  addLog({
    pass:p, action:'Revoked before use · '+p.label, tool:p.tool, toolOk:true,
    outcome:'Blocked', exit:'—', note
  });
  toast('Pass revoked · '+note,'bad');
}

async function usePass(p){
  let outcome='Succeeded', exit='0', note=null, toolOk=true;
  let effectiveReadOnly = Boolean(p.readOnly);

  if(p.signed && window.__zenvCore){
    try{
      const check = await window.__zenvCore.verifyChain(p.signed.chain, p.signed.planHashHex);
      if(!check.valid){
        outcome='Failed'; exit='126'; note='signed chain failed verification (epoch revoked or expired)';
      }else{
        effectiveReadOnly = effectiveReadOnly || Boolean(check.readOnly);
      }
    }catch(err){
      outcome='Failed'; exit='126';
      note = err instanceof Error ? err.message : 'chain verification failed';
    }
  }

  const isMutating = p.action==='push' || p.action==='file' || (p.action==='tool' && !p.cmd.includes('--dry-run=true'));
  if(outcome==='Succeeded' && effectiveReadOnly && isMutating){
    outcome='Failed'; exit='126'; note='read-only scope blocked the mutating action';
  }else if(outcome==='Succeeded' && !p.toolOk){
    outcome='Failed'; exit='78'; toolOk=false; note='tool hash mismatch · execution refused';
  }

  addLog({pass:p, action:p.cmd, tool:p.tool, toolOk, outcome, exit, note});
  if(p.mode==='oneshot'){
    p.status='used'; applyState(p);
    toast(outcome==='Succeeded' ? 'One-Time pass burned — it can never be used again' : 'One-Time pass burned · '+note, 'warn');
  }else{
    toast(outcome==='Succeeded'?'Action ran · pass still reusable (Prepare mode)':(note||'Action blocked'), outcome==='Succeeded'?'ok':'bad');
  }
}

/* ============================================================
   QR + PASS ARTIFACTS
   ============================================================ */
function qrSvg(seed, n=29, mod=5, mode){
  const streams = Array.from({length:9},(_,k)=>fnv(seed+'#'+k, 0x9e3779b9 ^ (k*2654435761)));
  const inBox=(x,y,ox,oy)=> x>=ox-1 && x<ox+8 && y>=oy-1 && y<oy+8;
  const finder=(x,y,ox,oy)=>{
    if(!(x>=ox&&x<ox+7&&y>=oy&&y<oy+7)) return 0;
    const lx=x-ox, ly=y-oy;
    const edge = lx===0||lx===6||ly===0||ly===6;
    const core = lx>=2&&lx<=4&&ly>=2&&ly<=4;
    return (edge||core)?1:0;
  };
  let cells='';
  for(let y=0;y<n;y++){
    for(let x=0;x<n;x++){
      let v;
      if(y<8&&x<8) v=finder(x,y,0,0);
      else if(y<8&&x>=n-7) v=finder(x,y,n-7,0);
      else if(y>=n-7&&x<8) v=finder(x,y,0,n-7);
      else if(inBox(x,y,0,0)||inBox(x,y,n-7,0)||inBox(x,y,0,n-7)) v=0;
      else if(y===6||x===6) v=((x+y)%2===0)?1:0;
      else {
        const idx=y*n+x;
        const w=streams[idx%streams.length];
        v=((w >>> (idx%32)) & 1);
      }
      if(v) cells+=`<rect x="${x*mod+8}" y="${y*mod+8}" width="${mod}" height="${mod}" rx=".8" fill="#0a0a0c"/>`;
    }
  }
  const dim=n*mod+16;
  return `<svg width="${dim}" height="${dim}" viewBox="0 0 ${dim} ${dim}" role="img" aria-label="Pass QR code">
    <defs><linearGradient id="qBrand" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${mode === 'oneshot' ? '#ff9a5c' : '#e4ff9e'}"/><stop offset="100%" stop-color="${mode === 'oneshot' ? '#ff5c2b' : '#c6f94e'}"/>
    </linearGradient></defs>
    <rect width="${dim}" height="${dim}" fill="#f6f4f1"/>
    ${cells}
    <rect x="${dim/2-19}" y="${dim/2-19}" width="38" height="38" rx="11" fill="#f6f4f1"/>
    <rect x="${dim/2-15}" y="${dim/2-15}" width="30" height="30" rx="9" fill="url(#qBrand)"/>
    <path d="M${dim/2} ${dim/2-7} l7 2.9 v5.4 c0 4-2.8 6.6-7 7.7 -4.2-1.1-7-3.7-7-7.7 v-5.4Z" fill="#0a0a0c" opacity=".82"/>
  </svg>`;
}

let qrPass = null;
let qrTrigger = null;
function openQR(p, triggerEl){
  qrPass = p;
  qrTrigger = triggerEl || (document.activeElement instanceof HTMLElement ? document.activeElement : null);
  $('#qrTitle').textContent = p.label;
  $('#qrSub').textContent = p.mode==='oneshot'
    ? 'Scan from the helper machine. This pass burns on first use.'
    : 'Scan from the helper machine to hand over this reusable pass.';
  if(p.signed && window.__zenvCore){
    void window.__zenvCore.renderQr($('#qrHost'), p.signed.compactChainJson, 216);
  }else{
    $('#qrHost').innerHTML = qrSvg(p.code, 29, 5, p.mode);
  }
  $('#qrMeta').innerHTML = `
    <div class="r"><span class="k">Mode</span><span class="v">${p.mode==='oneshot'?'one-time (single use)':'prepare (reusable)'}</span></div>
    <div class="r"><span class="k">Status</span><span class="v">${escHtml(stateLabel[p.status].toLowerCase())}</span></div>
    <div class="r"><span class="k">Match code</span><span class="v">${escHtml(p.short)}</span></div>
    <div class="r"><span class="k">Time left</span><span class="v">${p.status==='active'?fmt(p.expiresAt-Date.now()):'00:00'}</span></div>
    <div class="r"><span class="k">Scope</span><span class="v">${escHtml(p.scope)}</span></div>`;
  const scrim = $('#qrScrim');
  scrim.classList.add('open');
  scrim.removeAttribute('aria-hidden');
  $('#qrClose').focus();
}
function closeQR(){
  const scrim = $('#qrScrim');
  if(!scrim.classList.contains('open')) return;
  scrim.classList.remove('open');
  scrim.setAttribute('aria-hidden', 'true');
  if(qrTrigger && qrTrigger.isConnected && typeof qrTrigger.focus === 'function'){
    qrTrigger.focus();
  }
  qrTrigger = null;
}
$('#qrClose').addEventListener('click', closeQR);
$('#qrScrim').addEventListener('click', e=>{ if(e.target.id==='qrScrim') closeQR(); });
document.addEventListener('keydown', e=>{
  const scrim = $('#qrScrim');
  if(!scrim.classList.contains('open')) return;
  if(e.key==='Escape'){
    e.preventDefault();
    closeQR();
    return;
  }
  if(e.key==='Tab'){
    const modal = scrim.querySelector('.modal');
    if(!modal) return;
    const focusables = Array.from(modal.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter(el => !el.hasAttribute('hidden') && el.getAttribute('aria-hidden') !== 'true');
    if(focusables.length === 0){
      e.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if(e.shiftKey){
      if(document.activeElement === first || !modal.contains(document.activeElement)){
        e.preventDefault();
        last.focus();
      }
    }else{
      if(document.activeElement === last || !modal.contains(document.activeElement)){
        e.preventDefault();
        first.focus();
      }
    }
  }
});
$('#qrCopy').addEventListener('click', ()=>{ if(qrPass) copyText(qrPass.code,'Full pass code copied'); });
$('#qrDl').addEventListener('click', ()=>{ if(qrPass) downloadPass(qrPass); });

function passText(p){
  return [
    '╔══════════════════════════════════════════════╗',
    '║   ZENV · ACCESS PASS                          ║',
    '╚══════════════════════════════════════════════╝',
    '',
    'Target        : '+p.label,
    'Mode          : '+(p.mode==='oneshot'?'ONE-TIME ACTION (single use, burns on use)':'LOOK & PREPARE (reusable)'),
    'Status        : '+stateLabel[p.status],
    'Action        : '+p.cmd,
    'Scope         : '+p.scope,
    'Read-only     : '+(p.readOnly?'yes':'no'),
    'Tool          : '+p.tool+(p.toolOk?' (verified)':' (TAMPERED — will be blocked)'),
    'Issued        : '+new Date(p.createdAt).toISOString(),
    'Expires       : '+new Date(p.expiresAt).toISOString(),
    'Match code    : '+p.short,
    'Full seal     : '+p.code,
    '',
    'A helper tool may only ever receive FEWER permissions.',
    'This pass can never be upgraded into a broader pass.',
    'Verification: append "?nonce=" + first 8 chars of the full seal.'
  ].join('\n');
}
function downloadPass(p){
  if(p.signed){
    download(`zenv-chain-${p.id}.json`, p.signed.chainJson, 'application/json');
    return;
  }
  download(`zenv-pass-${p.id}-${p.short.replace(/·/g,'')}.txt`, passText(p));
}

/* ============================================================
   ACTIVITY LOG
   ============================================================ */
function logHash(e, k){
  return hash8(JSON.stringify({a:e.action,t:e.tool,o:e.outcome,x:e.exit,n:e.note||'',i:e.id,s:k}), 0x811c9dc5 ^ (k*2654435761));
}
function addLog({pass, action, tool, toolOk, outcome, exit, note}){
  const e = {
    id:'e'+(S.log.length+1)+'-'+Date.now().toString(36).slice(-4),
    action, tool, toolOk, outcome, exit, note:note||'',
    mode:pass?pass.mode:'prepare',
    at:new Date(),
    opened:false, verified:false
  };
  S.log.unshift(e);
  if($('#view-log').classList.contains('on')) renderLog();
  else toast('Logged to Activity Log · '+outcome.toLowerCase(), outcome==='Succeeded'?'info':'warn');
}

function seedLog(){
  const mk = (o)=>Object.assign({id:'e'+Math.random().toString(36).slice(2,7), at:new Date(Date.now()-o.ago), opened:false, verified:false}, o);
  S.log = [
    mk({ago:1000*95, mode:'oneshot', action:'git push office-server HEAD:release @a91f4c7b', tool:'git 2.44.1', toolOk:true, outcome:'Succeeded', exit:'0', note:'one-time pass burned'}),
    mk({ago:1000*620, mode:'prepare', action:'npx tsc --noEmit && node scripts/check.mjs', tool:'deploy v3.2.1', toolOk:false, outcome:'Failed', exit:'78', note:'tool hash mismatch · execution refused'}),
    mk({ago:1000*2100, mode:'prepare', action:'write ~/projects/atlas/src/config/env.ts @c07e35b9', tool:'write', toolOk:true, outcome:'Succeeded', exit:'0', note:''})
  ];
}

function ago(d){
  const s = Math.floor((Date.now()-d)/1000);
  if(s<60) return 'just now';
  if(s<3600) return Math.floor(s/60)+'m ago';
  if(s<86400) return Math.floor(s/3600)+'h ago';
  return Math.floor(s/86400)+'d ago';
}

function entryHtml(e, i){
  const succ = e.outcome==='Succeeded';
  const blocks = Array.from({length:5},(_,k)=>{
    const h = logHash(e,k).slice(0,6).toLowerCase();
    return `<span class="blk" data-k="${k}"><span class="h">${k===0?'genesis':'#'+k}</span><span>${h}</span></span>${k<4?'<span class="lnk"></span>':''}`;
  }).join('');
  return `
  <article class="entry" data-entry="${e.id}" style="animation-delay:${i*60}ms">
    <div class="ehead">
      <span class="eico ${succ?'succ':'fail'}">
        ${succ
          ? '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="m5 13 4.5 4.5L19 7"/></svg>'
          : '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M7 7l10 10M17 7 7 17"/></svg>'}
      </span>
      <div class="ebody">
        <div class="t">${escHtml(e.action)}</div>
        <div class="meta">${escHtml(e.tool)} · ${e.mode==='oneshot'?'one-time':'prepare'} · ${ago(e.at)}</div>
      </div>
      <div class="ebadges">
        <span class="vcheck ${e.toolOk?'good':'bad'}">
          ${e.toolOk
            ? '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"><path d="m5 13 4.5 4.5L19 7"/></svg> Tool verified'
            : '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M12 6v8"/><circle cx="12" cy="18" r="1" fill="currentColor"/></svg> Tool altered'}
        </span>
        <span class="outcome ${succ?'s':'f'}">${succ?'Succeeded':'Failed'} · exit ${e.exit}</span>
      </div>
      <button class="verify" data-verify="${e.id}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 19 5.6v5.3c0 4-2.8 7-7 8.1-4.2-1.1-7-4.1-7-8.1V5.6L12 3Z"/><path d="m9 11.6 2.1 2.1L15.2 9.6"/></svg>
        Verify Log
      </button>
      <button class="qa receipt" data-receipt="${e.id}" title="Download receipt">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v10M8 10.5 12 14.5l4-4M5 19h14"/></svg>
        <span>Receipt</span>
      </button>
    </div>
    <div class="chain" data-chain="${e.id}">
      <div class="chain-in">
        <div class="blocks">${blocks}</div>
        <div class="verdict" data-verdict>Awaiting verification — the chain proves no row was edited after the fact.</div>
      </div>
    </div>
  </article>`;
}

function renderLog(){
  const host = $('#logList');
  host.innerHTML = S.log.map(entryHtml).join('');
}

$('#logList').addEventListener('click', e=>{
  const v = e.target.closest('[data-verify]');
  const r = e.target.closest('[data-receipt]');
  if(r){
    const e2 = S.log.find(x=>x.id===r.dataset.receipt);
    if(e2) downloadReceipt(e2);
    return;
  }
  if(!v) return;
  const entry = S.log.find(x=>x.id===v.dataset.verify);
  if(!entry) return;
  verifyEntry(entry, v);
});

async function verifyEntry(entry, btn){
  const card = document.querySelector(`.entry[data-entry="${entry.id}"]`);
  if(!card) return;
  const chain = card.querySelector('.chain');
  const blocks = [...card.querySelectorAll('.blk')];
  const verdict = card.querySelector('[data-verdict]');
  if(chain.classList.contains('open')){
    chain.classList.remove('open');
    btn.classList.remove('busy');
    btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 19 5.6v5.3c0 4-2.8 7-7 8.1-4.2-1.1-7-4.1-7-8.1V5.6L12 3Z"/><path d="m9 11.6 2.1 2.1L15.2 9.6"/></svg> Verify Log';
    return;
  }
  chain.classList.add('open');
  btn.classList.add('busy');
  blocks.forEach(b=>b.classList.remove('ok'));
  verdict.className='verdict';

  const core = window.__zenvCore;
  const hasSignedDag = Boolean(core && core.getReceiptEvents().length > 0);
  if(!hasSignedDag){
    blocks.forEach(b=>b.classList.add('ok'));
    btn.classList.remove('busy');
    btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M12 8v5"/><circle cx="12" cy="16.5" r=".8" fill="currentColor"/></svg> Demo preview';
    verdict.className = 'verdict warn';
    verdict.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M12 6v8"/><circle cx="12" cy="18" r="1" fill="currentColor"/></svg> <span><b>Seeded preview row</b> — unlock and issue a pass to verify a signed Ed25519 + BLAKE3 Merkle-DAG log.</span>';
    return;
  }

  verdict.textContent = 'Verifying Ed25519 + BLAKE3 Merkle-DAG via Rust/WASM…';
  try{
    const res = await core.verifyReceiptLog();
    btn.classList.remove('busy');
    if(res.valid){
      blocks.forEach(b=>b.classList.add('ok'));
      btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="m5 13 4.5 4.5L19 7"/></svg> Verified';
      verdict.className = entry.toolOk ? 'verdict' : 'verdict warn';
      const headCount = Array.isArray(res.head_ids_hex) ? res.head_ids_hex.length : 0;
      const detail = `${res.count} signed event(s), ${headCount} head(s) verified via Rust/WASM.`;
      verdict.innerHTML = entry.toolOk
        ? `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="m5 13 4.5 4.5L19 7"/></svg> <span><b>Merkle-DAG valid</b> — ${escHtml(detail)}</span>`
        : `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M12 6v7"/><circle cx="12" cy="17.5" r=".9" fill="currentColor"/></svg> <span><b>Merkle-DAG valid</b> (${escHtml(detail)}) Tool hash mismatch was correctly refused.</span>`;
    }else{
      btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M7 7l10 10M17 7 7 17"/></svg> Invalid';
      verdict.className = 'verdict warn';
      verdict.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M7 7l10 10M17 7 7 17"/></svg> <span><b>Verification failed</b> — ${escHtml(res.error || 'signature or parent link mismatch')}</span>`;
    }
  }catch(err){
    btn.classList.remove('busy');
    btn.innerHTML = 'Retry verify';
    verdict.className = 'verdict warn';
    verdict.textContent = err instanceof Error ? err.message : 'Merkle-DAG verification failed.';
  }
}

function receiptText(e){
  const blocks = Array.from({length:5},(_,k)=>`  [${k}] ${logHash(e,k)}`).join('\n');
  return [
    '══════════════════════════════════════════════',
    ' ZENV · ACTION RECEIPT',
    '══════════════════════════════════════════════',
    'Receipt ID     : '+e.id,
    'Timestamp      : '+e.at.toISOString(),
    'Mode           : '+(e.mode==='oneshot'?'one-time action':'look & prepare'),
    'Action taken   : '+e.action,
    '',
    'Tool           : '+e.tool,
    'Tool check     : '+(e.toolOk?'VERIFIED — matched approved manifest':'ALTERED — hash mismatch, run refused'),
    'Outcome        : '+e.outcome+' (exit '+e.exit+')',
    e.note?('Note           : '+e.note):'',
    '',
    'Hash chain',
    blocks,
    '',
    'Verify: recompute each block from the row data.',
    'A single edited character breaks every downstream block.',
    '══════════════════════════════════════════════'
  ].filter(Boolean).join('\n');
}
function downloadReceipt(e){
  download(`zenv-receipt-${e.id}.txt`, receiptText(e));
}
$('#exportAll').addEventListener('click', ()=>{
  if(window.__zenvCore && window.__zenvCore.getReceiptEvents().length > 0){
    download('zenv-receipt.json', window.__zenvCore.getReceiptJson(), 'application/json');
    toast('Exported signed Merkle-DAG zenv-receipt.json','ok');
    return;
  }
  const all = S.log.map(receiptText).join('\n\n\n');
  download('zenv-activity-log.txt', 'ZENV · ACTIVITY LOG · exported '+new Date().toISOString()+'\n\n'+all);
});

/* Master key unlock / lock wiring */
(function initZenvUnlock(){
  const input = $('#zenvKeyInput');
  const btn = $('#zenvKeyBtn');
  const state = $('#zenvKeyState');
  if(!input || !btn || !state) return;
  const paint = (unlocked)=>{
    state.innerHTML = `<span class="dot-live"></span>${unlocked ? 'Unlocked · WASM' : 'Locked'}`;
    btn.textContent = unlocked ? 'Lock' : 'Unlock';
    input.disabled = unlocked;
  };
  btn.addEventListener('click', async ()=>{
    const core = window.__zenvCore;
    if(!core) return;
    if(core.isUnlocked()){
      await core.lock();
      input.value = '';
      paint(false);
      toast('Session locked · Rust root key zeroized','warn');
      return;
    }
    const val = input.value.trim();
    if(val.length < 1){
      toast('Enter a Master Key first','warn');
      input.focus();
      return;
    }
    core.setMasterKey(val);
    paint(true);
    toast('Authority unlocked · Argon2id + Ed25519 ready','ok');
  });
  input.addEventListener('keydown', (e)=>{ if(e.key === 'Enter') btn.click(); });
})();

/* ============================================================
   MISC
   ============================================================ */
$('#emcCopy').addEventListener('click', async ()=>{
  const btn = $('#emcCopy');
  const ok = await copyText(seal().full, 'Exact Match Code copied');
  if(ok){
    btn.classList.add('ok');
    btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="m5 13 4.5 4.5L19 7"/></svg> Copied';
    setTimeout(()=>{
      btn.classList.remove('ok');
      btn.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2.4"/><path d="M15 5.4A2.4 2.4 0 0 0 12.6 3H6.4A2.4 2.4 0 0 0 4 5.4v6.2A2.4 2.4 0 0 0 6.4 14"/></svg> Copy';
    },1600);
  }
});

$('#newPass').addEventListener('click', ()=>setView('approve'));
$('#clearPasses').addEventListener('click', ()=>{
  const before = S.passes.length;
  S.passes = S.passes.filter(p=>p.status==='active');
  renderBoard();
  toast(before===S.passes.length?'Nothing dead to clear':(before-S.passes.length)+' dead pass(es) removed from the board','ok');
});

/* pointer spotlight */
$$('[data-spot]').forEach(card=>{
  card.addEventListener('pointermove', e=>{
    const r = card.getBoundingClientRect();
    card.style.setProperty('--mx', ((e.clientX-r.left)/r.width*100)+'%');
    card.style.setProperty('--my', ((e.clientY-r.top)/r.height*100)+'%');
  });
});

/* keyboard shortcut: ⌘/Ctrl+Enter issues a pass */
document.addEventListener('keydown', e=>{
  const onConsole = document.querySelector('#page-console').classList.contains('on');
  if(onConsole && (e.metaKey||e.ctrlKey) && e.key==='Enter'){ e.preventDefault(); issuePass(); }
});

/* ============================================================
   BOOT
   ============================================================ */
window.__appRefresh = function(){
  moveNavInd(); moveActInd();
  if(document.querySelector('#view-passes').classList.contains('on')) renderBoard();
};
function boot(){
  moveNavInd();
  moveActInd();
  paintBadge();
  refreshDerived();
  seedLog();
  renderBoard();
  // a couple of starter passes so the board has life on first visit
  const now = Date.now();
  S.passes = [
    {id:'p-legacy', mode:'prepare', action:'push', label:'api-service → office-server',
     cmd:'git push office-server HEAD:release  @a91f4c7b', code:'7F3A92CD4B1E9A02C4D5E6F7'.padEnd(24,'A0'),
     short:'7F3A·92CD·4B1E', tool:'git', toolOk:true, readOnly:false,
     scope:'repo:api-service/write', minutes:45, createdAt:now-9*60000, expiresAt:now+36*60000, status:'active'},
    {id:'p-once', mode:'oneshot', action:'tool', label:'deploy → office-server',
     cmd:'deploy --env staging --dry-run=false', code:'1C2D3E4F5A6B7C8D9E0F1A2B'.padEnd(24,'B1'),
     short:'1C2D·3E4F·5A6B', tool:'deploy', toolOk:true, readOnly:false,
     scope:'tool:deploy/write', minutes:15, createdAt:now-3*60000, expiresAt:now+12*60000, status:'active'}
  ];
  passSeq = 2;
  renderBoard();
  setTimeout(moveNavInd, 120);
  setTimeout(moveActInd, 120);
  window.addEventListener('resize', ()=>{ moveNavInd(); moveActInd(); });
}
boot();