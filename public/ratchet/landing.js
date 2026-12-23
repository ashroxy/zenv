/* ============================================================================
   ZENV v5 — motion system
   Lenis (inertia) + GSAP + ScrollTrigger
   ========================================================================== */
(function(){
'use strict';

const $  = (s,c)=> (c||document).querySelector(s);
const $$ = (s,c)=> Array.from((c||document).querySelectorAll(s));
const clamp=(v,a,b)=>Math.min(b,Math.max(a,v));
const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const coarse = window.matchMedia('(hover: none), (pointer: coarse)').matches;
const fine   = !coarse && !reduce;

const root = document.documentElement;
const body = document.body;

/* ---------------------------------------------------------------- lenis */
const Lenis = window.Lenis;
let lenis = null;
if(Lenis && !reduce){
  lenis = new Lenis({lerp:.085, wheelMultiplier:1, touchMultiplier:1.4, smoothTouch:false});
  lenis.on('scroll', ()=>{ if(window.ScrollTrigger) ScrollTrigger.update(); });
  gsap.ticker.add(t=> lenis.raf(t*1000));
  gsap.ticker.lagSmoothing(0);
}
const scrollToY = (y, opts)=>{
  if(lenis) lenis.scrollTo(y, Object.assign({duration:1.35, easing:t=>1-Math.pow(1-t,4)}, opts||{}));
  else window.scrollTo({top:y, behavior: reduce?'auto':'smooth'});
};
const scrollToSel = (sel)=>{
  const el = sel==='#top' ? document.body : $(sel);
  if(!el) return;
  const y = sel==='#top' ? 0 : el.getBoundingClientRect().top + window.scrollY - 40;
  scrollToY(y);
};

/* ---------------------------------------------------------------- boot */
(function boot(){
  const el = $('#boot'), pct = $('#bootPct'), bar = $('#bootBar'), txt = $('#bootTxt');
  const notes = ['Initialising seal engine','Loading pass grammar','Warming clocks','Ready'];
  let v = 0, done = false;
  const tick = setInterval(()=>{
    v = Math.min(100, v + Math.random()*13 + 5);
    if(pct) pct.textContent = String(Math.floor(v)).padStart(2,'0');
    if(bar) bar.style.right = (100-v)+'%';
    if(txt) txt.textContent = notes[Math.min(3,Math.floor(v/30))];
    if(v>=100) finish();
  }, 110);
  function finish(){
    if(done) return; done = true;
    clearInterval(tick);
    if(pct) pct.textContent = '100';
    if(bar) bar.style.right = '0%';
    setTimeout(()=>{
      if(el) el.classList.add('done');
      setTimeout(()=> body.classList.add('ready'), 340);
      setTimeout(()=>{ if(el) el.remove(); ScrollTrigger.refresh(); }, 1100);
    }, 240);
  }
  setTimeout(finish, 2400); // failsafe: never trap the page behind the boot card
})();

/* ---------------------------------------------------------------- clock */
(function clock(){
  const el = $('#clock');
  if(!el) return;
  const pad = n=>String(n).padStart(2,'0');
  const run = ()=>{ const d=new Date(); el.innerHTML = '<b>'+pad(d.getHours())+':'+pad(d.getMinutes())+'</b>:'+pad(d.getSeconds()); };
  run(); setInterval(run, 1000);
})();

/* ---------------------------------------------------------------- cursor */
(function cursor(){
  const c = $('#cur');
  if(!c || !fine) return;
  body.classList.add('has-cur');
  c.classList.add('hide');
  const ring = $('.ring', c), dot = $('.dot', c), lbl = $('#curLbl', c);
  const rx = gsap.quickTo(ring,'x',{duration:.28,ease:'power3.out'});
  const ry = gsap.quickTo(ring,'y',{duration:.28,ease:'power3.out'});
  const dx = gsap.quickTo(dot,'x',{duration:.08,ease:'power2.out'});
  const dy = gsap.quickTo(dot,'y',{duration:.08,ease:'power2.out'});
  let positioned = false;
  window.addEventListener('pointermove', e=>{
    if(!positioned){
      positioned = true;
      gsap.set([ring, dot], {x:e.clientX, y:e.clientY});
    } else {
      rx(e.clientX); ry(e.clientY); dx(e.clientX); dy(e.clientY);
    }
    const target = e.target;
    const isText = target && target.closest && target.closest('input, textarea, [contenteditable="true"]');
    c.classList.toggle('text', Boolean(isText));
    c.classList.remove('hide');
  }, {passive:true});
  document.addEventListener('pointerleave', ()=> c.classList.add('hide'));
  window.addEventListener('pointerdown', ()=> c.classList.add('down'), {passive:true});
  window.addEventListener('pointerup', ()=> c.classList.remove('down'), {passive:true});

  const interactiveSel = 'a, button, [data-cur], [role="tab"], [role="button"]';
  document.addEventListener('pointerover', e=>{
    const el = e.target && e.target.closest ? e.target.closest(interactiveSel) : null;
    if(!el) return;
    c.classList.add('on');
    const showLbl = el.dataset.cur === 'view';
    c.dataset.showLbl = showLbl ? '1' : '0';
    if(lbl && showLbl) lbl.textContent = 'VIEW';
  }, {passive:true});
  document.addEventListener('pointerout', e=>{
    const el = e.target && e.target.closest ? e.target.closest(interactiveSel) : null;
    if(!el) return;
    const next = e.relatedTarget && e.relatedTarget.closest ? e.relatedTarget.closest(interactiveSel) : null;
    if(!next){
      c.classList.remove('on');
      c.dataset.showLbl = '0';
    }
  }, {passive:true});

  window.__bindCursor = ()=>{};
})();

/* ---------------------------------------------------------------- magnetic */
function magnetize(){
  if(!fine) return;
  $$('.btn').forEach(el=>{
    if(el.__mag) return; el.__mag = 1;
    el.addEventListener('pointermove', e=>{
      const r = el.getBoundingClientRect();
      const x = (e.clientX - r.left - r.width/2)/r.width;
      const y = (e.clientY - r.top - r.height/2)/r.height;
      gsap.to(el,{x:x*9, y:y*7, duration:.5, ease:'power3.out'});
    });
    el.addEventListener('pointerleave', ()=> gsap.to(el,{x:0,y:0,duration:.7,ease:'elastic.out(1,.5)'}));
  });
}
magnetize();

/* ---------------------------------------------------------------- scroll velocity skew */
if(fine){
  let lastY = window.scrollY, skewEls = () => $$('.hero-grid, .guard-head, .en-in, .sf-head, .pt-head');
  let els = skewEls();
  let raf = null;
  lenis && lenis.on('scroll', ({velocity})=>{
    if(raf) return;
    raf = requestAnimationFrame(()=>{
      raf = null;
      const s = clamp((velocity||0)*0.09, -2.4, 2.4);
      els.forEach(el=> gsap.to(el,{skewY:s, duration:.5, ease:'power2.out', overwrite:'auto'}));
    });
  });
}

/* ---------------------------------------------------------------- seal canvas */
(function seal(){
  const cv = $('#sealCv');
  if(!cv) return;
  const ctx = cv.getContext('2d');
  let W=0,H=0,DPR=1,R=0,cx=0,cy=0;
  const N = window.innerWidth < 760 ? 900 : 2100;
  const TAU = Math.PI*2;
  const pts = [];
  const pointer = {x:-9999,y:-9999,px:-9999,py:-9999};

  function mk(i){
    const band = i % 3;                       // 0 core halo, 1 mid, 2 outer
    const rBase = band===0 ? 0.30+Math.random()*0.06
                : band===1 ? 0.44+Math.random()*0.05
                :            0.545+Math.random()*0.045;
    const a0 = Math.random()*TAU;
    return {
      a: a0,
      a0,
      r: rBase,
      rj: (Math.random()-.5)*0.028,
      band,
      sp: (0.05 + Math.random()*0.10) * (band===0?1.5:band===1?1:-.7),
      s: Math.random()*1.5 + 0.5,
      ph: Math.random()*TAU,
      w: Math.random()*TAU,
      ox:0, oy:0, vx:0, vy:0,
      col: band===0 ? 1 : (Math.random()<0.12 ? 2 : 0)
    };
  }
  function build(){ pts.length = 0; for(let i=0;i<N;i++) pts.push(mk(i)); }

  function size(){
    DPR = Math.min(2, window.devicePixelRatio||1);
    const r = cv.getBoundingClientRect();
    W = Math.max(1, r.width); H = Math.max(1, r.height);
    cv.width = W*DPR; cv.height = H*DPR;
    ctx.setTransform(DPR,0,0,DPR,0,0);
    cx = W/2; cy = H/2; R = Math.min(W,H)/2;
  }
  size(); build();
  window.addEventListener('resize', ()=>{ size(); build(); }, {passive:true});

  window.addEventListener('pointermove', e=>{
    const r = cv.getBoundingClientRect();
    pointer.x = e.clientX - (r.left + r.width/2);
    pointer.y = e.clientY - (r.top + r.height/2);
  }, {passive:true});

  const COL = [
    [204,255,77],   // lime
    [244,243,236],  // bone
    [109,240,207]   // aqua
  ];

  let t = 0, alive = true, visible = true;
  new IntersectionObserver(es=>{ visible = es[0].isIntersecting; }, {threshold:.02}).observe(cv);
  document.addEventListener('visibilitychange', ()=> alive = !document.hidden);

  function drawStatic(){
    ctx.clearRect(0,0,W,H);
    ctx.save(); ctx.translate(cx,cy);
    // core
    const g = ctx.createRadialGradient(0,0,0,0,0,R*0.26);
    g.addColorStop(0,'rgba(204,255,77,.55)'); g.addColorStop(.35,'rgba(204,255,77,.12)');
    g.addColorStop(1,'rgba(204,255,77,0)');
    ctx.fillStyle=g; ctx.beginPath(); ctx.arc(0,0,R*0.26,0,TAU); ctx.fill();
    ctx.globalCompositeOperation='lighter';
    pts.forEach(p=>{
      const a = p.a, rr = (p.r+p.rj)*R;
      ctx.fillStyle = 'rgba('+COL[p.col].join(',')+','+(p.col?0.5:0.42)+')';
      ctx.beginPath(); ctx.arc(Math.cos(a)*rr, Math.sin(a)*rr, p.s*0.8, 0, TAU); ctx.fill();
    });
    ctx.restore();
  }

  function frame(){
    requestAnimationFrame(frame);
    if(!alive || !visible) return;
    t += 0.016;
    ctx.clearRect(0,0,W,H);
    ctx.save(); ctx.translate(cx,cy);

    /* --- core glow --- */
    const pulse = 1 + Math.sin(t*1.15)*0.045;
    const core = ctx.createRadialGradient(0,0,0,0,0,R*0.28*pulse);
    core.addColorStop(0,'rgba(232,255,171,.52)');
    core.addColorStop(.18,'rgba(204,255,77,.17)');
    core.addColorStop(.55,'rgba(204,255,77,.045)');
    core.addColorStop(1,'rgba(204,255,77,0)');
    ctx.fillStyle = core;
    ctx.beginPath(); ctx.arc(0,0,R*0.28*pulse,0,TAU); ctx.fill();

    ctx.globalCompositeOperation='lighter';

    /* --- inner pearl --- */
    const pearl = ctx.createRadialGradient(0,0,0,0,0,R*0.075);
    pearl.addColorStop(0,'rgba(255,255,240,.95)');
    pearl.addColorStop(.28,'rgba(232,255,171,.55)');
    pearl.addColorStop(1,'rgba(204,255,77,0)');
    ctx.fillStyle = pearl;
    ctx.beginPath(); ctx.arc(0,0,R*0.075,0,TAU); ctx.fill();

    /* --- guide rings --- */
    [0.315,0.455,0.565].forEach((rr,i)=>{
      ctx.beginPath();
      ctx.strokeStyle = 'rgba(244,243,236,'+(0.055 - i*0.008)+')';
      ctx.lineWidth = 1;
      ctx.arc(0,0,R*rr,0,TAU); ctx.stroke();
    });

    /* --- outer ticks --- */
    const ticks = 120, rt = R*0.60;
    for(let i=0;i<ticks;i++){
      const a = (i/ticks)*TAU + t*0.012;
      const long = i%10===0;
      const len = long ? R*0.030 : R*0.014;
      ctx.beginPath();
      ctx.strokeStyle = long ? 'rgba(204,255,77,.42)' : 'rgba(244,243,236,.13)';
      ctx.lineWidth = long ? 1.4 : 1;
      ctx.moveTo(Math.cos(a)*rt, Math.sin(a)*rt);
      ctx.lineTo(Math.cos(a)*(rt+len), Math.sin(a)*(rt+len));
      ctx.stroke();
    }

    /* --- spokes --- */
    const spokes = 26;
    for(let i=0;i<spokes;i++){
      const a = (i/spokes)*TAU + t*0.035;
      const inner = R*0.335, outer = R*(0.50 + (i%7===0?0.055:0));
      const grad = ctx.createLinearGradient(Math.cos(a)*inner,Math.sin(a)*inner,Math.cos(a)*outer,Math.sin(a)*outer);
      grad.addColorStop(0,'rgba(204,255,77,.30)');
      grad.addColorStop(1,'rgba(204,255,77,0)');
      ctx.beginPath(); ctx.strokeStyle = grad; ctx.lineWidth = 1;
      ctx.moveTo(Math.cos(a)*inner, Math.sin(a)*inner);
      ctx.lineTo(Math.cos(a)*outer, Math.sin(a)*outer);
      ctx.stroke();
      if(i%7===0){
        ctx.beginPath();
        ctx.fillStyle='rgba(232,255,171,.9)';
        ctx.arc(Math.cos(a)*outer, Math.sin(a)*outer, 2.1, 0, TAU);
        ctx.fill();
        ctx.beginPath();
        ctx.fillStyle='rgba(204,255,77,.13)';
        ctx.arc(Math.cos(a)*outer, Math.sin(a)*outer, 8, 0, TAU);
        ctx.fill();
      }
    }

    /* --- labels --- */
    const labels = [['PREPARE', -Math.PI/2], ['SEAL', Math.PI/6], ['PROVE', Math.PI*5/6]];
    ctx.font = '500 9px ui-monospace, Menlo, monospace';
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    labels.forEach(([txt, ang])=>{
      const a = ang + t*0.035;
      const rr = R*0.485;
      ctx.save();
      ctx.translate(Math.cos(a)*rr, Math.sin(a)*rr);
      ctx.fillStyle = 'rgba(204,255,77,.66)';
      ctx.letterSpacing = '2px';
      ctx.fillText(txt, 0, 0);
      ctx.restore();
    });

    /* --- particles --- */
    const near = R*0.55;
    for(let i=0;i<pts.length;i++){
      const p = pts[i];
      p.a += p.sp*0.0055;
      p.w += 0.02;
      const wob = Math.sin(p.w + p.ph)*0.006;
      let rr = (p.r + p.rj + wob)*R;
      let x = Math.cos(p.a)*rr;
      let y = Math.sin(p.a)*rr;

      // pointer repulsion with spring return
      const ddx = x - pointer.x, ddy = y - pointer.y;
      const d2 = ddx*ddx + ddy*ddy;
      if(d2 < near*near){
        const d = Math.sqrt(d2) || 1;
        const f = (1 - d/near) * 22;
        p.vx += (ddx/d)*f*0.06;
        p.vy += (ddy/d)*f*0.06;
      }
      p.vx += (-p.ox)*0.06; p.vy += (-p.oy)*0.06;
      p.vx *= 0.90; p.vy *= 0.90;
      p.ox += p.vx; p.oy += p.vy;
      x += p.ox; y += p.oy;

      const c = COL[p.col];
      const tw = 0.42 + 0.35*Math.sin(t*1.6 + p.ph);
      const alpha = (p.band===0?0.55:0.42) * tw;
      ctx.fillStyle = 'rgba('+c[0]+','+c[1]+','+c[2]+','+alpha.toFixed(3)+')';
      ctx.beginPath(); ctx.arc(x, y, p.s, 0, TAU); ctx.fill();
    }

    /* --- expanding seal pulse --- */
    const cyc = (t % 6.5)/6.5;
    ctx.beginPath();
    ctx.strokeStyle = 'rgba(204,255,77,'+(0.22*(1-cyc)).toFixed(3)+')';
    ctx.lineWidth = 1;
    ctx.arc(0,0,R*(0.30 + cyc*0.34), 0, TAU);
    ctx.stroke();

    ctx.restore();
    ctx.globalCompositeOperation = 'source-over';
  }

  if(reduce){ drawStatic(); }
  else requestAnimationFrame(frame);
})();

/* ---------------------------------------------------------------- reveals */
function initReveals(){
  $$('[data-fx]').forEach(el=>{
    if(el.__fx) return; el.__fx = 1;
    ScrollTrigger.create({
      trigger: el, start: 'top 88%', once: true,
      onEnter: ()=> el.classList.add('in')
    });
  });
}
initReveals();

/* ---------------------------------------------------------------- bar + hero reveal */
(function bar(){
  const el = $('#bar');
  if(!el) return;
  let last = window.scrollY;
  const upd = y=>{
    el.classList.toggle('solid', y > 30);
    const dy = y - last;
    if(y > 260 && dy > 4) el.classList.add('up');
    else if(dy < -2) el.classList.remove('up');
    last = y;
  };
  if(lenis) lenis.on('scroll', ({scroll})=> upd(scroll));
  else window.addEventListener('scroll', ()=> upd(window.scrollY), {passive:true});
  upd(window.scrollY);
})();
window.addEventListener('load', ()=>{
  $$('.hero [data-fx]').forEach(el=> el.classList.add('in'));
});
setTimeout(()=>{ $$('.hero [data-fx]').forEach(el=> el.classList.add('in')); }, 1400);

/* ---------------------------------------------------------------- chapters + spine */
const CHAPTERS = $$('[data-ch]');
const chName = $('#chName');
const spBar = $('#spBar');
const spDot = $('#spDot');
const spineBtns = $$('#spine button');

const landingTriggers = [];

CHAPTERS.forEach((sec, i)=>{
  ScrollTrigger.create({trigger:sec, start:'top 92%', once:true, onEnter:()=> sec.classList.add('seen')});
  const st = ScrollTrigger.create({
    trigger: sec, start: 'top 55%', end: 'bottom 55%',
    onToggle: self=>{
      if(!self.isActive) return;
      if(chName) chName.innerHTML = '<b>'+sec.dataset.ch+'</b> · '+sec.dataset.name;
      spineBtns.forEach((b,j)=> b.classList.toggle('on', j===i));
    }
  });
  landingTriggers.push(st);
});

const progST = ScrollTrigger.create({
  trigger: '#page-landing', start: 'top top', end: 'bottom bottom',
  onUpdate: self=>{
    const p = self.progress;
    if(spBar) spBar.style.height = (p*100)+'%';
    if(spDot) spDot.style.top = (p*100)+'%';
  }
});
landingTriggers.push(progST);

spineBtns.forEach(b=>{
  b.addEventListener('click', ()=> scrollToSel(b.dataset.to));
});

/* ---------------------------------------------------------------- premise scrub */
(function premise(){
  const words = $$('#stmt w');
  if(!words.length) return;
  const st = ScrollTrigger.create({
    trigger:'#premise', start:'top top', end:'bottom bottom',
    onUpdate: self=>{
      const p = self.progress;
      const upto = p * (words.length + 4) - 2;
      words.forEach((w,i)=>{
        const on = i <= upto;
        if(w.__on === on) return;
        w.__on = on;
        w.classList.toggle('hi', on);
      });
    }
  });
  landingTriggers.push(st);
})();

/* ---------------------------------------------------------------- mode flip */
const mdState = {m:'prepare'};
function setMode(m){
  if(mdState.m === m) return;
  mdState.m = m;
  const sw = $('#mdSwitch');
  if(sw){
    sw.dataset.m = m;
    $$('button', sw).forEach(b=> b.classList.toggle('on', b.dataset.m===m));
  }
  const card = $('#mdWrap');
  if(card) $$('.md-card', card).forEach(c=>{ if(c.dataset.m===m) c.classList.add('front'); else c.classList.remove('front'); });
  const pill = $('#mdPill'), swd = $('#mdSwitch');
  if(pill && swd){
    const btn = swd.querySelector('button.on');
    if(btn){ pill.style.width = btn.offsetWidth+'px'; pill.style.transform = 'translateX('+(btn.offsetLeft-4)+'px)'; }
  }
}
(function mode(){
  const wrap = $('#mdWrap'), sw = $('#mdSwitch');
  if(!wrap) return;
  const pill = $('#mdPill');
  const placePill = ()=>{
    const btn = sw && sw.querySelector('button.on');
    if(!btn || !pill) return;
    pill.style.width = btn.offsetWidth+'px';
    pill.style.transform = 'translateX('+(btn.offsetLeft-4)+'px)';
  };
  placePill(); window.addEventListener('resize', placePill);

  gsap.set(wrap, {transformStyle:'preserve-3d'});
  gsap.set($$('.md-card', wrap), {backfaceVisibility:'hidden', transformStyle:'preserve-3d'});
  gsap.set($$('.md-card', wrap)[1], {rotateY:-180});

  const st = ScrollTrigger.create({
    trigger:'#mode', start:'top top', end:'bottom bottom',
    onUpdate: self=>{
      const p = self.progress;
      const q = clamp((p-0.30)/0.40, 0, 1);
      const e = q<0.5 ? 2*q*q : 1-Math.pow(-2*q+2,2)/2;
      gsap.set(wrap, {rotateY: -180*e});
      setMode(e > 0.5 ? 'oneshot' : 'prepare');
      const off = (175.9*p).toFixed(1);
      ['#mdRingA','#mdRingB'].forEach(sel=>{
        const ring = $(sel); if(ring) ring.setAttribute('stroke-dashoffset', off);
      });
    }
  });
  landingTriggers.push(st);

  sw && $$('button', sw).forEach(b=>{
    b.addEventListener('click', ()=>{
      const to = b.dataset.m;
      const target = st.start + (st.end-st.start) * (to==='oneshot' ? 0.80 : 0.12);
      scrollToY(target);
    });
  });
})();

/* ---------------------------------------------------------------- anatomy build */
(function anatomy(){
  const card = $('#anCard'), rows = $$('#anRows .pc-row'), steps = $$('#anSteps li');
  const ring = $('#anRing'), clockEl = $('#anClock'), bar = $('#anBar');
  const emc = $('#anEmc'), pctEl = $('#anPct'), stateEl = $('#anState');
  if(!card) return;
  const C = 163.4;
  const STATES = ['Issued by you','Target bound','Fingerprint sealed','Clock running','Tool verified'];
  const st = ScrollTrigger.create({
    trigger:'#anatomy', start:'top top', end:'bottom bottom',
    onUpdate: self=>{
      const p = self.progress;
      const n = rows.length;
      const loop = ['Mode','Target','Fingerprint','Clock','Tool'];
      for(let i=0;i<n;i++){
        const on = p > (i + 0.10)/n;
        rows[i].classList.toggle('on', on);
        if(steps[i]) steps[i].classList.toggle('on', on);
      }
      if(ring) ring.setAttribute('stroke-dashoffset', (C*p).toFixed(1));
      if(clockEl){
        const s = Math.round(45*60*(1-p));
        clockEl.textContent = String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0');
      }
      if(bar) bar.style.width = (p*100)+'%';
      if(emc) emc.classList.toggle('on', p>0.84);
      const sealed = Math.min(n, Math.floor(p*n + 0.4));
      if(pctEl) pctEl.textContent = sealed+' / '+n+' sealed';
      if(stateEl) stateEl.textContent = STATES[clamp(Math.floor(p*n),0,4)];
      gsap.set(card, {y: -14 + p*28, rotateX: 5 - p*5, scale: 0.975 + p*0.025});
    }
  });
  landingTriggers.push(st);
})();

/* ---------------------------------------------------------------- surfaces track */
(function surfaces(){
  const track = $('#sfTrack'), rail = $('#sfRail'), now = $('#sfNow');
  if(!track) return;
  const st = ScrollTrigger.create({
    trigger:'#surfaces', start:'top top', end:'bottom bottom',
    onUpdate: self=>{
      const p = self.progress;
      const dist = Math.max(0, track.scrollWidth - window.innerWidth + 80);
      gsap.set(track, {x: -dist*p});
      if(rail) rail.style.width = (p*100)+'%';
      if(now){
        const i = clamp(Math.round(p*4)+1, 1, 5);
        now.textContent = String(i).padStart(2,'0');
      }
    }
  });
  landingTriggers.push(st);
})();

/* ---------------------------------------------------------------- protocol deck */
(function deck(){
  const cards = $$('#deck .pt-card');
  if(!cards.length) return;
  gsap.set(cards, {transformStyle:'preserve-3d'});
  const st = ScrollTrigger.create({
    trigger:'#proto', start:'top top', end:'bottom bottom',
    onUpdate: self=>{
      const p = self.progress;
      const n = cards.length;
      const t = p*(n-1);
      const H = (document.querySelector('#deck').clientHeight || 430) + 24;
      cards.forEach((c,i)=>{
        const r = t - i;
        if(r <= 0){
          const k = Math.min(1, -r);
          gsap.set(c,{y:k*H, scale:1, opacity:1, rotateX:0, zIndex:100+i});
        } else {
          const k = Math.min(1, r);
          gsap.set(c,{y:-k*34, scale:1-k*0.07, opacity:1-k*0.88, rotateX:k*3, zIndex:100+i});
        }
      });
    }
  });
  landingTriggers.push(st);
})();

/* ---------------------------------------------------------------- proof log */
(function proof(){
  const rows = $$('.ldrow'), blocks = $$('.chainrow .b');
  if(!rows.length) return;
  const st = ScrollTrigger.create({
    trigger:'.logdemo', start:'top 78%', once:true,
    onEnter: ()=>{
      rows.forEach((r,i)=> setTimeout(()=> r.classList.add('in'), 140*i));
      blocks.forEach((b,i)=> setTimeout(()=>{
        b.classList.add(i===2 ? 'brk' : 'on');
      }, 420 + 90*i));
    }
  });
  landingTriggers.push(st);
})();

/* ---------------------------------------------------------------- iris + routes */
(function routes(){
  const iris = $('#iris');
  let page = 'landing';
  let busy = false;

  function toConsole(){
    body.dataset.page = 'console';
    $('#page-landing').style.display = 'none';
    const con = $('#page-console');
    if(con) con.classList.add('on');
    landingTriggers.forEach(t=> t.disable());
    if(lenis) lenis.scrollTo(0,{immediate:true}); else window.scrollTo(0,0);
    const t = $('#topCtaT'); if(t) t.textContent = 'Back to site';
    const cta = $('#topCta'); if(cta) cta.dataset.go = 'landing';
    const pl = $('#prodLabel'); if(pl) pl.textContent = 'access console';
    const ch = $('#chName'); if(ch) ch.innerHTML = '<b>—</b> Console';
    if(window.__appRefresh) window.__appRefresh();
  }
  function toLanding(){
    body.dataset.page = 'landing';
    const con = $('#page-console');
    if(con) con.classList.remove('on');
    $('#page-landing').style.display = '';
    if(lenis) lenis.scrollTo(0,{immediate:true}); else window.scrollTo(0,0);
    const t = $('#topCtaT'); if(t) t.textContent = 'Open console';
    const cta = $('#topCta'); if(cta) cta.dataset.go = 'console';
    const pl = $('#prodLabel'); if(pl) pl.textContent = 'access broker';
    const ch = $('#chName'); if(ch) ch.innerHTML = '<b>01</b> · Threshold';
    requestAnimationFrame(()=>{
      landingTriggers.forEach(t=> t.enable());
      ScrollTrigger.refresh();
    });
  }

  function go(to, origin){
    to = (to==='console'||to==='landing') ? to : (to==='site'?'landing':'landing');
    if(busy || to===page) return;
    busy = true;
    const x = origin && origin.x!=null ? origin.x : window.innerWidth/2;
    const y = origin && origin.y!=null ? origin.y : window.innerHeight/2;
    body.classList.add('exiting','locked');
    if(iris){
      iris.style.setProperty('--ox', x+'px');
      iris.style.setProperty('--oy', y+'px');
      iris.classList.add('on');
    }
    setTimeout(()=>{
      if(to==='console') toConsole(); else toLanding();
      page = to;
    }, 560);
    setTimeout(()=>{
      if(iris) iris.classList.remove('on');
      body.classList.remove('exiting','locked');
      busy = false;
    }, 980);
  }

  // every [data-go] element
  $$('[data-go]').forEach(el=>{
    el.addEventListener('click', e=>{
      e.preventDefault();
      go(el.dataset.go, {x:e.clientX, y:e.clientY});
    });
  });
  // in-page jumps
  $$('[data-to]').forEach(el=>{
    el.addEventListener('click', e=>{
      e.preventDefault();
      if(page!=='landing') go('landing');
      setTimeout(()=> scrollToSel(el.dataset.to), page==='landing'?0:700);
    });
  });

  window.__go = go;
  window.__motion = {go, reduce, coarse, fine, get page(){return page;}, scrollToY, scrollToSel, lenis, ST:ScrollTrigger};
})();

/* ---------------------------------------------------------------- refresh hooks */
window.__bindCursor && window.__bindCursor();
window.addEventListener('resize', ()=>{
  clearTimeout(window.__rsz);
  window.__rsz = setTimeout(()=> ScrollTrigger.refresh(), 220);
});

})();
