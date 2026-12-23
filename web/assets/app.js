/* SPDX-License-Identifier: AGPL-3.0-only */
/* Bifröst – view, search and server status. No innerHTML: all text via textContent. Author: Capri */
'use strict';
(() => {
const $ = id => document.getElementById(id);
const I = window.BifI18n, t = (k, v) => I.t(k, v), tn = (k, n, v) => I.tn(k, n, v);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
const svg = (paths, vb = '0 0 24 24') => {
  const ns = 'http://www.w3.org/2000/svg', s = document.createElementNS(ns, 'svg');
  s.setAttribute('viewBox', vb); s.setAttribute('fill', 'none'); s.setAttribute('stroke', 'currentColor');
  s.setAttribute('stroke-width', '2'); s.setAttribute('stroke-linecap', 'round'); s.setAttribute('stroke-linejoin', 'round');
  for (const d of paths) { const p = document.createElementNS(ns, 'path'); p.setAttribute('d', d); s.append(p); }
  return s;
};
async function api(path, opts = {}) {
  const r = await fetch(path, Object.assign({credentials: 'same-origin', cache: 'no-store'}, opts));
  if (r.status === 401) { location.href = '/auth/login'; throw new Error(t('app.session_expired')); }
  let body = null;
  try { body = await r.json(); } catch (e) { /* empty */ }
  if (!r.ok) { const e = new Error((body && body.error) || t('app.http_error', {status: r.status})); e.status = r.status; throw e; }
  return {body, etag: r.headers.get('ETag')};
}
let flashT;
function flash(msg, err) {
  const f = $('flash'); f.textContent = msg; f.className = 'flash' + (err ? ' err' : ''); f.hidden = false;
  clearTimeout(flashT); flashT = setTimeout(() => { f.hidden = true; }, err ? 7000 : 3200);
}

const S = {cfg: null, me: null, status: null, edit: false, mon: {}};
const HOST = u => { try { return new URL(u).host.replace(/^www\./, ''); } catch (e) { return u; } };
const catName = id => ((S.cfg.categories.find(c => c.id === id) || {}).name) || id;
function hashColor(s) {
  let x = 0; for (const ch of s) x = (x * 31 + ch.codePointAt(0)) >>> 0;
  return 'hsl(' + (x % 360) + ' 55% 48%)';
}
function iconEl(l) {
  if (l.icon) {
    const img = h('img', {src: '/icons/' + encodeURIComponent(l.icon), alt: '', loading: 'lazy', decoding: 'async'});
    img.addEventListener('error', () => img.replaceWith(letterEl(l)), {once: true});
    return img;
  }
  return letterEl(l);
}
function letterEl(l) {
  const d = h('span', {class: 'letter', text: (l.title || '?').trim().charAt(0) || '?'});
  d.style.background = l.color || hashColor(l.title || '');
  return d;
}
function tileEl(l) {
  const ico = h('span', {class: 'ico'}, iconEl(l));
  if (l.status && l.status.source) ico.append(h('i', {class: 'st none', 'data-src': l.status.source, 'data-mon': l.status.monitor}));
  const a = h('a', {class: 'tile', href: l.url, target: '_blank', rel: 'noopener noreferrer', 'data-id': l.id,
    'data-q': (l.title + ' ' + HOST(l.url) + ' ' + catName(l.category)).toLowerCase(), title: l.title + ' – ' + HOST(l.url)},
    ico, h('span', {class: 'n', text: l.title.replace(/-/g, '\u2011')}));
  return a;
}
function render() {
  const G = $('groups');
  G.replaceChildren();
  for (const c of S.cfg.categories) {
    const links = S.cfg.links.filter(l => l.category === c.id);
    const h2 = h('h2', {}, h('span', {class: 'gname', text: c.name}));
    const tiles = h('div', {class: 'tiles', 'data-cat': c.id}, links.map(tileEl));
    const sec = h('section', {class: 'group' + (links.length || S.edit ? '' : ' is-empty'), 'data-cat': c.id}, h2, tiles);
    G.append(sec);
  }
  if (window.BifEdit) window.BifEdit.decorate();
  applyStatus();
  if (S.search) S.search();
}

/* ---------- clock + search ---------- */
function greeting(name) {
  const hr = new Date().getHours(), v = name ? {name} : null;
  if (hr < 5) return name ? t('app.greet_night_name', v) : t('app.greet_night');
  if (hr < 11) return name ? t('app.greet_morning_name', v) : t('app.greet_morning');
  if (hr < 18) return name ? t('app.greet_day_name', v) : t('app.greet_day');
  return name ? t('app.greet_evening_name', v) : t('app.greet_evening');
}
function tick() {
  const n = new Date();
  const tm = I.fmt(n, {hour: '2-digit', minute: '2-digit'}), d = I.fmt(n, {weekday: 'long', day: 'numeric', month: 'long'});
  const g = greeting(S.me && S.me.name);
  document.querySelectorAll('[data-time]').forEach(e => { if (e.textContent !== tm) e.textContent = tm; });
  document.querySelectorAll('[data-date]').forEach(e => { if (e.textContent !== d) e.textContent = d; });
  document.querySelectorAll('[data-greet]').forEach(e => { if (e.textContent !== g) e.textContent = g; });
}
function setupSearch() {
  const input = $('q');
  if (matchMedia('(max-width:720px)').matches) input.placeholder = t('app.search_short');
  const tiles = () => [...document.querySelectorAll('.tile[data-q]')];
  const apply = () => {
    const q = S.edit ? '' : input.value.trim().toLowerCase();
    let first = null, n = 0;
    tiles().forEach(t => {
      const hit = !q || t.dataset.q.includes(q);
      t.classList.toggle('is-hidden', !hit); t.classList.remove('is-first');
      if (hit) { n++; if (!first && q) first = t; }
    });
    if (first) first.classList.add('is-first');
    document.querySelectorAll('.group').forEach(g => g.classList.toggle('is-empty', !S.edit && !g.querySelector('.tile[data-q]:not(.is-hidden)')));
    $('empty').style.display = n || !tiles().length ? 'none' : 'block';
  };
  input.addEventListener('input', apply);
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter' && input.value.trim()) {
      const f = document.querySelector('.tile.is-first') || tiles().find(t => !t.classList.contains('is-hidden'));
      if (f) window.open(f.href, '_blank', 'noopener,noreferrer');
    }
    if (e.key === 'Escape') { input.value = ''; apply(); input.blur(); }
  });
  document.addEventListener('keydown', e => {
    if (S.edit || document.querySelector('dialog[open]')) return;
    if (document.activeElement === input || e.metaKey || e.ctrlKey || e.altKey) return;
    if (document.activeElement && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) return;
    const open = () => { document.body.classList.add('search-open'); input.focus(); }; // "off": shown while in use
    if (e.key === '/') { e.preventDefault(); open(); return; }
    if (e.key.length === 1 && /\S/.test(e.key)) open();
  });
  input.addEventListener('focus', () => document.body.classList.add('search-open'));
  input.addEventListener('blur', () => { if (!input.value) document.body.classList.remove('search-open'); });
  S.search = apply;
}

/* ---------- status ---------- */
// UI text of the status column: getters/functions call t() at use time
const TS = {
  get label() { return t('status.label'); }, get loading() { return t('status.loading'); }, get none() { return t('status.none'); },
  get off() { return t('status.off'); }, bad: (b, n) => t('status.bad', {bad: I.num(b), n: I.num(n)}), allOk: n => tn('status.all_ok', n),
  at: tt => t('status.at', {date: fmtD(tt), time: fmtT(tt)}), lastAt: (tt, now) => t('status.last_at', {time: fmtT(tt), ago: ago(tt, now)}),
  get openPage() { return t('status.open_page'); }, get staleTag() { return t('status.stale_tag'); }, srcOff: n => t('status.src_off', {name: n}),
  get srcOffText() { return t('status.src_off_text'); }, get noData() { return t('status.no_data'); },
  get noSources() { return t('status.no_sources'); }, checks: n => t('status.checks', {n}),
  get ok() { return t('status.legend_ok'); }, get outage() { return t('status.legend_outage'); }, get mnt() { return t('status.legend_maintenance'); },
  get incident() { return t('status.incident'); }, maint: title => t('status.maintenance_title', {title}),
  downSince: (tt, now) => t('status.down_since', {time: fmtT(tt), ago: ago(tt, now)}),
  last: n => tn('status.last_checks', n), get unknownSt() { return t('status.unknown'); }, get pill() { return t('status.pill'); },
  get pillOff() { return t('status.unknown'); }, pillBad: n => t('status.pill_bad', {n: I.num(n)}),
  get pillAll() { return t('status.pill_all'); }, get pillSvc() { return t('status.pill_services'); }, get pillOn() { return t('status.pill_online'); },
  get up24() { return t('status.up24'); }, get offline() { return t('status.offline'); }, get jumpDown() { return t('status.jump_down'); },
};
const stTxt = st => st === 'down' ? t('status.st_down') : st === 'up' ? t('status.st_up') : st === 'pending' ? t('status.st_pending') : st === 'maintenance' ? t('status.st_maintenance') : t('status.st_unknown');
const ST_ROW = {down: 's0', up: 's1', pending: 's2', maintenance: 's3'};
const ST_BAR = {down: 'b0', up: 'b1', pending: 'b2', maintenance: 'b3'};
const fmtT = x => I.fmt(new Date(x * 1000), {hour: '2-digit', minute: '2-digit'});
const fmtD = x => I.fmt(new Date(x * 1000), {day: '2-digit', month: '2-digit'});
const fmtPct = v => v >= 100 ? I.pct(100) : I.pct(v, 2);
const ago = (x, now) => { const m = Math.max(0, Math.round((now - x) / 60)); return m < 60 ? t('status.minutes', {m}) : t('status.hours', {h: Math.floor(m / 60), m: m % 60}); };
function downSince(m) { let t = null; for (let i = m.history.length - 1; i >= 0 && m.history[i][0] === 'down'; i--) t = m.history[i][1]; return t; }
const isBad = m => m.status !== 'up' && m.status !== 'maintenance';

/* Incremental rendering (flicker fix): the status column is built once; every poll only patches text,
   classes and titles that actually changed. Nodes stay in place, so hover, tooltips and scroll are kept.
   Keys: source id, source id + group name, source id + monitor key. */
const setText = (el, t) => { if (el.textContent !== t) el.textContent = t; };
const setCls = (el, c) => { if (el.className !== c) el.className = c; };
const setAttr = (el, k, v) => { if (v == null || v === '') { if (el.hasAttribute(k)) el.removeAttribute(k); } else if (el.getAttribute(k) !== v) el.setAttribute(k, v); };
const sameOrder = (parent, want, skip = 0) => want.length === parent.children.length - skip && want.every((n, i) => parent.children[i + skip] === n);
const BARS = 50;
const linkIcon = () => svg(['M7 17 17 7', 'M8 7h9v9']);
let KS = null;
function statusSkel(el) {
  if (KS && KS.el === el && el.contains(KS.head)) return KS;
  const sumTxt = h('span'), at = h('div', {class: 'at'});
  const link = h('a', {target: '_blank', rel: 'noopener noreferrer', title: TS.openPage, 'aria-label': TS.openPage}, linkIcon());
  const sum = h('div', {class: 'sum'}, h('i', {class: 'o'}), sumTxt);
  sum.addEventListener('click', () => { if (sum.dataset.jump) jumpToDown(); });
  sum.addEventListener('keydown', e => { if (sum.dataset.jump && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); jumpToDown(); } });
  const head = h('div', {class: 'k-head'}, h('div', {}, h('div', {class: 'lbl', text: TS.label}), sum, at), link);
  const srcs = h('div', {class: 'k-srcs'}), empty = h('div', {class: 'k-empty'});
  const foot = h('div', {class: 'k-foot'}, h('span', {text: TS.checks(BARS)}),
    h('span', {class: 'lg'}, h('span', {}, h('i', {class: 'up'}), TS.ok), h('span', {}, h('i', {class: 'down'}), TS.outage), h('span', {}, h('i', {class: 'mnt'}), TS.mnt)));
  el.replaceChildren(head, srcs, foot);
  KS = {el, head, sum, sumTxt, at, link, srcs, empty, src: new Map(), groups: new Map(), mons: new Map(), pill: null};
  return KS;
}
function srcSec(id) {
  let S2 = KS.src.get(id);
  if (S2) return S2;
  const name = h('span', {class: 'n'}), tag = h('span', {class: 'tag'});
  const link = h('a', {target: '_blank', rel: 'noopener noreferrer', title: TS.openPage, 'aria-label': TS.openPage}, linkIcon());
  const head = h('h3', {class: 'k-srch'}, name, tag, link), notes = h('div', {class: 'k-notes'}), grps = h('div', {class: 'k-grps'});
  S2 = {sec: h('section', {class: 'k-src'}, head, notes, grps), name, tag, link, notes, grps, notesSig: null};
  KS.src.set(id, S2);
  return S2;
}
function monRow(id) {
  let r = KS.mons.get(id);
  if (r) return r;
  const d = h('i', {class: 'd'}), nm = h('span', {class: 'nm'}), ms = h('span'), mb = h('b'), bar = h('span', {class: 'bar'});
  for (let i = 0; i < BARS; i++) bar.append(h('i', {class: 'bn'}));
  const row = h('div', {class: 'mon'}, d, nm, h('span', {class: 'mt'}, ms, mb), bar);
  r = {row, nm, ms, mb, bar, why: null, whySig: null};
  KS.mons.set(id, r);
  return r;
}
function patchMon(m, now, off, key) {
  const r = monRow(key), since = m.status === 'down' ? downSince(m) : null;
  setCls(r.row, 'mon ' + (off ? 'su' : ST_ROW[m.status] || 'su'));
  setAttr(r.row, 'title', m.name + ' – ' + (off ? TS.unknownSt : stTxt(m.status)));
  setText(r.nm, m.name);
  setText(r.ms, m.status === 'down' && !off ? TS.offline : m.ping != null ? m.ping + ' ms' : '');
  setText(r.mb, m.uptime != null ? fmtPct(m.uptime) : '');
  const hb = m.history.slice(-BARS), pad = BARS - hb.length, bars = r.bar.children;
  setAttr(r.bar, 'aria-label', TS.last(hb.length));
  for (let i = 0; i < BARS; i++) {
    const b = i < pad ? null : hb[i - pad];
    setCls(bars[i], b ? ST_BAR[b[0]] || 'bn' : 'bn');
    setAttr(bars[i], 'title', b ? fmtT(b[1]) + ' · ' + stTxt(b[0]) + (b[2] != null ? ' · ' + b[2] + ' ms' : '') : null);
  }
  const msg = m.msg || '';
  if (since && !off) {
    const sig = TS.downSince(since, now) + '\n' + msg;
    if (!r.why) { r.why = h('span', {class: 'why'}); r.row.append(r.why); }
    if (r.whySig !== sig) {
      r.whySig = sig; setAttr(r.why, 'title', msg);
      r.why.replaceChildren(TS.downSince(since, now), msg ? h('small', {text: msg}) : '');
    }
  } else if (r.why) { r.why.remove(); r.why = null; r.whySig = null; }
  return r.row;
}
function note(cls, title, text, small) {
  return h('div', {class: 'note ' + cls}, h('b', {text: title}), text || '', small ? h('br') : null, small ? h('small', {text: small}) : null);
}
function renderStatus() {
  const st = S.status, el = $('kuma'), k = statusSkel(el);
  const srcs = st && st.sources ? st.sources : [];
  const live = srcs.filter(s => s.ok), allOff = !st || (srcs.length > 0 && !live.length);
  const all = live.flatMap(s => s.groups.flatMap(g => g.monitors)), bad = all.filter(isBad);
  el.classList.toggle('is-bad', !allOff && bad.length > 0);
  el.classList.toggle('is-off', allOff);
  el.classList.toggle('k-multi', srcs.length > 1);
  const now = st ? st.now : Math.floor(Date.now() / 1000), newest = Math.max(0, ...srcs.map(s => s.at || 0));
  setText(k.sumTxt, !st ? TS.loading : !srcs.length ? TS.none : allOff ? TS.off : bad.length ? TS.bad(bad.length, all.length) : TS.allOk(all.length));
  setText(k.at, !newest ? '' : allOff ? TS.lastAt(newest, now) : TS.at(newest));
  // "n down" is a button that scrolls to the first down monitor (it may be below the fold); attributes only
  // change when the state flips, so a poll with the same state touches nothing
  const jump = !allOff && bad.length > 0;
  setAttr(k.sum, 'data-jump', jump ? '1' : null);
  setAttr(k.sum, 'role', jump ? 'button' : null);
  setAttr(k.sum, 'tabindex', jump ? '0' : null);
  setAttr(k.sum, 'title', jump ? TS.jumpDown : null);
  const withUrl = srcs.find(s => s.url);
  setAttr(k.link, 'href', srcs.length === 1 && withUrl ? withUrl.url : null);
  k.link.hidden = !(srcs.length === 1 && withUrl);
  // sources -> groups -> monitors: keyed, patched in place, reordered only if the order changed
  const want = [], seenS = new Set(), seenG = new Set(), seenM = new Set();
  for (const s of srcs) {
    const X = srcSec(s.id), off = !s.ok;
    seenS.add(s.id);
    setCls(X.sec, 'k-src' + (off ? ' is-off' : ''));
    setText(X.name, s.name);
    setText(X.tag, s.stale ? TS.staleTag : '');
    setAttr(X.link, 'href', s.url || null); X.link.hidden = !s.url;
    const nd = [];
    if (s.stale) nd.push(['warn', TS.srcOff(s.name), TS.srcOffText]);
    for (const n of s.notices || []) {
      if (n.kind === 'maintenance') nd.push(['mnt', TS.maint(n.title || ''), n.text || '']);
      else nd.push([n.style === 'danger' ? 'danger' : n.style === 'warning' ? 'warn' : '', n.title || TS.incident, n.text || '', n.time]);
    }
    if (!s.at) nd.push(['', TS.noData, '']);
    const nsig = JSON.stringify(nd);
    if (nsig !== X.notesSig) { X.notesSig = nsig; X.notes.replaceChildren(...nd.map(x => note(...x))); }
    const gw = [];
    for (const g of s.groups) {
      const gk = s.id + '\u0000' + g.name;
      let G = KS.groups.get(gk);
      if (!G) {
        const name = document.createTextNode(''), cnt = h('span');
        G = {sec: h('section', {class: 'k-grp'}, h('h3', {}, name, cnt)), name, cnt};
        KS.groups.set(gk, G);
      }
      seenG.add(gk);
      G.sec.classList.toggle('k-nogrp', !g.name);
      const ok = g.monitors.filter(m => m.status === 'up').length;
      if (G.name.data !== g.name + ' ') G.name.data = g.name + ' ';
      setText(G.cnt, off ? '–' : ok + '/' + g.monitors.length);
      const rows = g.monitors.map(m => { const key = s.id + '\u0000' + m.key; seenM.add(key); return patchMon(m, now, off, key); });
      if (!sameOrder(G.sec, rows, 1)) G.sec.replaceChildren(G.sec.firstChild, ...rows);
      gw.push(G.sec);
    }
    if (!sameOrder(X.grps, gw)) X.grps.replaceChildren(...gw);
    want.push(X.sec);
  }
  for (const id of [...KS.src.keys()]) if (!seenS.has(id)) KS.src.delete(id);
  for (const id of [...KS.groups.keys()]) if (!seenG.has(id)) KS.groups.delete(id);
  for (const id of [...KS.mons.keys()]) if (!seenM.has(id)) KS.mons.delete(id);
  if (!want.length) { setText(k.empty, !st ? TS.loading : TS.noSources); want.push(k.empty); }
  if (!sameOrder(k.srcs, want)) k.srcs.replaceChildren(...want);
  const pd = document.querySelector('#stpill .d'), pt = $('stpilltxt');
  setCls(pd, 'd' + (allOff || !all.length ? ' unk' : bad.length ? ' down' : ''));
  const psig = !st ? TS.pill : allOff || !srcs.length ? TS.pillOff : bad.length ? TS.pillBad(bad.length) : '#' + all.length;
  if (k.pill !== psig) {
    k.pill = psig;
    if (psig.charAt(0) !== '#') pt.replaceChildren(psig);
    else pt.replaceChildren(h('span', {class: 'long', text: TS.pillAll}), String(all.length), h('span', {class: 'long', text: TS.pillSvc}), TS.pillOn);
  }
  setAttr($('stpill'), 'href', withUrl ? withUrl.url : null);
  setAttr($('stpill'), 'title', jump ? TS.jumpDown : null);
}
// Scroll the first down monitor into view and highlight it briefly (data-hl, so patchMon's class updates never
// fight with it). Returns false if there is none (e.g. the column is hidden).
let hlT;
function jumpToDown() {
  const row = KS && KS.el.querySelector('.mon.s0');
  if (!row || !statusOn()) return false;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  row.scrollIntoView({block: 'center', behavior: calm ? 'auto' : 'smooth'});
  for (const x of KS.el.querySelectorAll('.mon[data-hl]')) delete x.dataset.hl;
  clearTimeout(hlT);
  void row.offsetWidth; // restart the animation when clicked twice
  row.dataset.hl = '1';
  setAttr(row, 'tabindex', '-1');
  row.focus({preventScroll: true});
  hlT = setTimeout(() => { delete row.dataset.hl; }, 2400);
  return true;
}
function applyStatus() {
  const st = S.status;
  S.mon = {};
  if (st && st.sources) st.sources.forEach(s => s.groups.forEach(g => g.monitors.forEach(m => { S.mon[s.id + '\u0000' + m.key] = {m, off: !s.ok}; })));
  document.querySelectorAll('.st[data-mon]').forEach(d => {
    const x = S.mon[d.dataset.src + '\u0000' + d.dataset.mon];
    // a monitor the user cannot see (or that is gone) shows no dot at all
    setCls(d, 'st' + (!x ? ' none' : x.off ? ' unk' : x.m.status === 'down' ? ' down' : x.m.status === 'up' || x.m.status === 'maintenance' ? '' : ' unk'));
    setAttr(d, 'title', !x ? null : x.off ? TS.unknownSt : x.m.name + ': ' + stTxt(x.m.status) + (x.m.uptime != null ? ' · ' + fmtPct(x.m.uptime) + TS.up24 : ''));
  });
}
let pollT;
const statusOn = () => !document.body.classList.contains('no-status');
async function pollStatus() {
  clearTimeout(pollT);
  if (!statusOn()) return; // switched off by the user: no requests at all
  let changed = true;
  try {
    const nx = (await api('/api/status')).body, sig = JSON.stringify(Object.assign({}, nx, {now: 0}));
    changed = sig !== S.statusSig || (nx.sources || []).some(s => !s.ok || s.groups.some(g => g.monitors.some(m => m.status === 'down')));
    S.status = nx; S.statusSig = sig;
  } catch (e) { /* keep last */ }
  if (changed) { renderStatus(); applyStatus(); }
  if (!document.hidden && statusOn()) pollT = setTimeout(pollStatus, 30000);
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) pollStatus(); else clearTimeout(pollT); });

async function loadLinks() {
  const r = await api('/api/links');
  S.cfg = {categories: r.body.categories, links: r.body.links};
  render();
}

async function logout() {
  if (window.BifEdit && window.BifEdit.dirty() && !confirm(t('app.logout_unsaved'))) return;
  try {
    const r = await api('/auth/logout', {method: 'POST', headers: {'X-CSRF-Token': S.me.csrf, 'Content-Type': 'application/json'}, body: '{}'});
    location.href = (r.body && r.body.redirect) || '/auth/logged-out';
  } catch (e) { flash(t('app.logout_fail', {msg: e.message}), true); }
}


/* Darstellung: theme choice (themes.js) + circuit/status switches. Applied without re-render: theme = CSS variables,
   switches = body classes. Saved server-side in ui.json; the server renders the body classes into index.html and the
   chosen theme into /theme.css, so the next load starts in the chosen look. */
const UI = {saved: null, cur: null, busy: false, again: false};
function applyUI(p) {
  const b = document.body;
  b.classList.toggle('bg-circuit', !!p.circuit);
  const wasOn = statusOn();
  b.classList.toggle('no-status', p.show_status === false);
  b.classList.toggle('no-clock', p.show_clock === false);
  const sm = p.search || 'full';
  b.classList.toggle('search-compact', sm === 'compact');
  b.classList.toggle('search-off', sm === 'off');
  b.classList.toggle('search-header', sm === 'header');
  if (sm === 'full' || sm === 'compact') b.classList.remove('search-open');
  const box = document.querySelector('.search'), top = document.querySelector('.top'); // one search box, two places
  if (sm === 'header' && box.parentNode !== top) top.insertBefore(box, top.querySelector('.top-r'));
  if (sm !== 'header' && box.parentNode === top) { const m = document.querySelector('.main'); m.parentNode.insertBefore(box, m); }
  $('q').placeholder = sm !== 'full' || matchMedia('(max-width:720px)').matches ? t('app.search_short') : t('search.placeholder');
  $('uiCircuit').checked = !!p.circuit;
  $('uiStatus').checked = p.show_status !== false;
  $('uiClock').checked = p.show_clock !== false;
  $('uiSearch').value = sm;
  $('uiLang').value = p.lang || 'auto';
  if (statusOn() && !wasOn) pollStatus(); else if (!statusOn()) clearTimeout(pollT);
  if (window.BifThemes) window.BifThemes.mark(p.theme);
}
async function saveUI() {
  if (UI.busy) { UI.again = true; return; }
  UI.busy = true;
  try {
    do {
      UI.again = false;
      // the theme is sent only after an explicit choice: otherwise the instance default would get pinned
      const want = {circuit: UI.cur.circuit, show_status: UI.cur.show_status !== false, show_clock: UI.cur.show_clock !== false, search: UI.cur.search || 'full', lang: UI.cur.lang || 'auto'};
      if (UI.themePicked) want.theme = UI.cur.theme;
      const r = await api('/api/ui', {method: 'PUT', headers: {'X-CSRF-Token': S.me.csrf, 'Content-Type': 'application/json'}, body: JSON.stringify(want)});
      UI.saved = {theme: r.body.theme, circuit: r.body.circuit, show_status: r.body.show_status, show_clock: r.body.show_clock, search: r.body.search, lang: r.body.lang};
      if (r.body.lang_effective !== I.lang) UI.reload = true;
      $('uiErr').textContent = '';
    } while (UI.again);
    if (UI.reload) location.reload(); // new language: the server renders the page in it
  } catch (e) {
    UI.cur = Object.assign({}, UI.saved); applyUI(UI.cur);
    if (window.BifThemes) window.BifThemes.applyId(UI.cur.theme);
    $('uiErr').textContent = t('app.save_fail', {msg: e.message});
  } finally { UI.busy = false; }
}
function setUI(ch) { if ('theme' in ch) UI.themePicked = true; UI.cur = Object.assign({}, UI.cur, ch); applyUI(UI.cur); saveUI(); }
function setupUI(ui) {
  if (!ui) return;
  UI.saved = {theme: ui.theme, circuit: ui.circuit, show_status: ui.show_status, show_clock: ui.show_clock, search: ui.search, lang: ui.lang || 'auto'}; UI.cur = Object.assign({}, UI.saved);
  $('uiCircuit').addEventListener('change', e => setUI({circuit: e.target.checked}));
  $('uiStatus').addEventListener('change', e => setUI({show_status: e.target.checked}));
  $('uiClock').addEventListener('change', e => setUI({show_clock: e.target.checked}));
  $('uiSearch').addEventListener('change', e => setUI({search: e.target.value}));
  $('uiLang').addEventListener('change', e => setUI({lang: e.target.value}));
  $('uiBtn').addEventListener('click', async () => {
    $('uiErr').textContent = ''; $('uiDlg').showModal();
    if (window.BifThemes) await window.BifThemes.open();
  });
  $('uiClose').addEventListener('click', () => $('uiDlg').close());
  applyUI(UI.cur);
}

window.Bif = {S, UI, setUI, h, api, flash, render, tileEl, iconEl, letterEl, hashColor, catName, renderStatus, applyStatus, $};

async function init() {
  await I.ready;
  setupSearch(); tick(); setInterval(tick, 10000); renderStatus();
  try { S.me = (await api('/api/me')).body; tick(); } catch (e) { /* redirected */ }
  if (S.me) { $('who').textContent = S.me.name || S.me.user || ''; $('who').title = S.me.user || ''; }
  if (S.me && S.me.admin && window.BifAdmin) window.BifAdmin.enable();
  $('logoutBtn').addEventListener('click', logout);
  // with something down, the header pill jumps to the first down monitor instead of opening the status page
  $('stpill').addEventListener('click', e => { if (document.querySelector('#stpill .d.down') && jumpToDown()) e.preventDefault(); });
  if (S.me) setupUI(S.me.ui);
  try { await loadLinks(); } catch (e) { flash(t('app.links_fail', {msg: e.message}), true); }
  document.addEventListener('click', e => { if (S.edit && e.target.closest('a.tile')) e.preventDefault(); });
  pollStatus();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
