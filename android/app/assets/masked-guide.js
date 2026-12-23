(function () {
// Masked Group starting guide: a short walkthrough shown once, right after someone signs in.
// No dependencies. Works in any page: import { startGuide } from './masked-guide.js'.
// © Masked Group 2026. All rights reserved.
//
// startGuide({
//   id: 'open-chair:USER_ID',          // remembered per id on this device, so each person sees it once
//   accent: '#2b0f3d',                  // the app's main colour (buttons and the highlight ring)
//   steps: [{ title, body, target? }],  // target: a CSS selector to point at, if it's on screen
//   force: false,                       // true shows it again even if it was finished before
// }) -> Promise that resolves when the guide closes ('done' | 'skipped' | 'seen')

const KEY = id => `masked-guide:${id}`;
const seen = id => { try { return localStorage.getItem(KEY(id)) === '1'; } catch { return false; } };
const remember = id => { try { localStorage.setItem(KEY(id), '1'); } catch { /* storage is off: it may show again */ } };
const guideSeen = seen;
const forgetGuide = id => { try { localStorage.removeItem(KEY(id)); } catch { /* nothing to forget */ } };

const CSS = `
.mg-shade{position:fixed;inset:0;z-index:2147483000;background:rgba(10,8,16,.42);animation:mg-in .18s ease-out}
.mg-ring{position:fixed;z-index:2147483001;border-radius:14px;box-shadow:0 0 0 3px var(--mg-accent),0 0 0 9999px rgba(10,8,16,.42);pointer-events:none;transition:all .22s ease}
.mg-card{position:fixed;z-index:2147483002;width:min(360px,calc(100vw - 24px));padding:20px 20px 16px;border-radius:18px;background:#fff;color:#1b1722;
  font:400 15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;box-shadow:0 18px 60px rgba(0,0,0,.28);animation:mg-up .2s ease-out}
.mg-card:focus{outline:none}.mg-card h2{margin:0 0 6px;font:700 19px/1.25 inherit;letter-spacing:-.01em;color:inherit}.mg-card p{margin:0 0 14px;color:#4a4453}
.mg-foot{display:flex;align-items:center;gap:8px}.mg-dots{display:flex;gap:5px;flex:1}.mg-dots i{width:7px;height:7px;border-radius:50%;background:#d9d4df}.mg-dots i.on{background:var(--mg-accent);width:18px;border-radius:4px}
.mg-card button{min-height:44px;padding:0 16px;border-radius:12px;border:1.5px solid transparent;font:600 15px/1 inherit;cursor:pointer}
.mg-next{background:var(--mg-accent);color:var(--mg-on,#fff)}.mg-back{background:none;border-color:#d9d4df !important;color:inherit}
.mg-skip{position:absolute;top:10px;right:10px;min-height:36px !important;padding:0 10px !important;background:none;color:#6d6677;font-weight:500 !important}
.mg-card :focus-visible{outline:3px solid var(--mg-accent);outline-offset:2px}.mg-count{font-size:13px;color:#6d6677;margin-bottom:4px}
@media (prefers-color-scheme:dark){.mg-card{background:#1e1b24;color:#f2eff6}.mg-card p{color:#c9c2d3}.mg-dots i{background:#4a4453}.mg-back{border-color:#4a4453 !important}.mg-skip,.mg-count{color:#a9a1b4}}
@media (max-width:560px){.mg-card{left:12px !important;right:12px;bottom:max(12px,env(safe-area-inset-bottom,0px)) !important;top:auto !important;width:auto}}
@media (prefers-reduced-motion:reduce){.mg-shade,.mg-card{animation:none}.mg-ring{transition:none}}
@keyframes mg-in{from{opacity:0}}@keyframes mg-up{from{opacity:0;transform:translateY(8px)}}`;

let open = null;
/** The first match that is actually on screen (apps often render a link twice: desktop bar and phone bar). */
const find = sel => { if (!sel) return null; for (const e of document.querySelectorAll(sel)) { const r = e.getBoundingClientRect(); if (r.width && r.height && r.right > 0 && r.left < innerWidth && r.bottom > 0 && r.top < innerHeight && getComputedStyle(e).visibility !== 'hidden') return e; } return null; };

/** Any button can reopen the guide: window.dispatchEvent(new Event('masked-guide:replay')). */
function startGuide({ id, steps, accent = '#222', onAccent = '#fff', force = false }) {
  if (!steps?.length || open || (!force && seen(id))) return Promise.resolve('seen');
  if (!document.getElementById('mg-style')) { const s = document.createElement('style'); s.id = 'mg-style'; s.textContent = CSS; document.head.append(s); }
  const back = document.activeElement;
  const shade = Object.assign(document.createElement('div'), { className: 'mg-shade' });
  const ring = Object.assign(document.createElement('div'), { className: 'mg-ring' });
  const card = Object.assign(document.createElement('div'), { className: 'mg-card', tabIndex: -1 });
  card.setAttribute('role', 'dialog'); card.setAttribute('aria-modal', 'true'); card.setAttribute('aria-labelledby', 'mg-title');
  for (const el of [shade, ring, card]) el.style.setProperty('--mg-accent', accent), el.style.setProperty('--mg-on', onAccent);
  let i = 0, done;
  const finished = new Promise(r => { done = r; });

  const place = () => {
    const step = steps[i], el = find(step.target), r = el?.getBoundingClientRect();
    const visible = r && r.width && r.height && r.bottom > 0 && r.top < innerHeight;
    shade.style.display = visible ? 'none' : ''; ring.style.display = visible ? '' : 'none';
    if (visible) Object.assign(ring.style, { left: r.left - 6 + 'px', top: r.top - 6 + 'px', width: r.width + 12 + 'px', height: r.height + 12 + 'px' });
    const w = card.offsetWidth, h = card.offsetHeight, m = 12;
    let x = (innerWidth - w) / 2, y = (innerHeight - h) / 2;
    if (visible) {
      x = Math.min(Math.max(m, r.left + r.width / 2 - w / 2), innerWidth - w - m);
      y = r.bottom + 14 + h < innerHeight ? r.bottom + 14 : r.top - 14 - h > 0 ? r.top - 14 - h : Math.max(m, innerHeight - h - m);
    }
    card.style.left = x + 'px'; card.style.top = y + 'px';
  };
  const render = () => {
    const step = steps[i], last = i === steps.length - 1;
    card.innerHTML = '';
    const skip = btn('mg-skip', 'Skip', () => close('skipped')); skip.setAttribute('aria-label', 'Skip the guide');
    const count = el('p', 'mg-count', `Step ${i + 1} of ${steps.length}`);
    const h = el('h2', '', step.title); h.id = 'mg-title';
    const p = el('p', '', step.body);
    const dots = el('div', 'mg-dots'); dots.setAttribute('aria-hidden', 'true'); steps.forEach((_, k) => dots.append(el('i', k === i ? 'on' : '')));
    const foot = el('div', 'mg-foot'); foot.append(dots);
    if (i) foot.append(btn('mg-back', 'Back', () => { i--; render(); }));
    const next = btn('mg-next', last ? 'Get started' : 'Next', () => last ? close('done') : (i++, render()));
    foot.append(next); card.append(skip, count, h, p, foot);
    const t = find(steps[i].target);
    if (t?.scrollIntoView) t.scrollIntoView({ block: 'nearest' });
    requestAnimationFrame(place); next.focus();
  };
  const keys = e => {
    if (e.key === 'Escape') { e.preventDefault(); close('skipped'); }
    else if (e.key === 'Tab') { const f = [...card.querySelectorAll('button')]; const a = f[0], z = f.at(-1); if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); } }
  };
  function close(why) {
    remember(id); removeEventListener('keydown', keys, true); removeEventListener('resize', place); removeEventListener('scroll', place, true);
    shade.remove(); ring.remove(); card.remove(); open = null; back?.focus?.(); done(why);
  }
  addEventListener('keydown', keys, true); addEventListener('resize', place); addEventListener('scroll', place, true);
  shade.addEventListener('click', () => close('skipped'));
  document.body.append(shade, ring, card); open = close; render();
  return finished;
}

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function btn(cls, text, on) { const b = el('button', cls, text); b.type = 'button'; b.addEventListener('click', on); return b; }

window.MaskedGuide = { startGuide, guideSeen, forgetGuide };
})();
