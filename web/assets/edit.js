/* SPDX-License-Identifier: AGPL-3.0-only */
/* Bifröst – edit mode (links, categories, icons, versions). Author: Capri */
'use strict';
(() => {
const t = (k, v) => window.BifI18n.t(k, v), tn = (k, n, v) => window.BifI18n.tn(k, n, v);
const B = () => window.Bif;
const E = {work: null, saved: '', etag: '', monitors: null, editing: null, dragId: null, dragCat: null};
const clone = o => JSON.parse(JSON.stringify(o));
const dirty = () => !!E.work && JSON.stringify(E.work) !== E.saved;

function slug(s) {
  const m = {'ä': 'ae', 'ö': 'oe', 'ü': 'ue', 'ß': 'ss'};
  const out = String(s).toLowerCase().replace(/[äöüß]/g, c => m[c]).replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
  return out || 'link';
}
function uniqueId(base, list) { let id = base, i = 2; while (list.some(x => x.id === id)) id = base + '-' + (i++); return id; }

function ask(title, text, yes) {
  const d = B().$('askDlg');
  B().$('askTitle').textContent = title; B().$('askText').textContent = text; B().$('askYes').textContent = yes || t('edit.ok');
  return new Promise(res => {
    const done = v => { B().$('askYes').onclick = B().$('askNo').onclick = d.oncancel = null; if (d.open) d.close(); res(v); };
    B().$('askYes').onclick = () => done(true);
    B().$('askNo').onclick = () => done(false);
    d.oncancel = ev => { ev.preventDefault(); done(false); };
    d.showModal(); B().$('askNo').focus();
  });
}
function headers(json) {
  const h = {'X-CSRF-Token': B().S.me.csrf};
  if (json) h['Content-Type'] = 'application/json';
  return h;
}
function sync() {
  const {S, $} = B();
  S.cfg = E.work;
  $('dirtyDot').hidden = !dirty();
  $('saveBtn').disabled = !dirty();
}

async function loadConfig() {
  const r = await B().api('/api/dashboard');
  B().S.me.csrf = r.body.csrf;
  E.work = {version: r.body.config.version, categories: clone(r.body.config.categories), links: clone(r.body.config.links)};
  E.saved = JSON.stringify(E.work); E.etag = r.body.etag;
}

async function enter() {
  const {S, $, flash, render} = B();
  try { await loadConfig(); } catch (e) { flash(t('edit.edit_fail', {msg: e.message}), true); return; }
  if (!E.monitors) B().api('/api/monitors').then(r => { E.monitors = r.body; }).catch(() => { E.monitors = []; });
  S.edit = true; document.body.classList.add('edit'); $('editBtn').setAttribute('aria-pressed', 'true');
  $('q').value = ''; sync(); render();
}
function leave() {
  const {S, $, render} = B();
  S.edit = false; document.body.classList.remove('edit'); $('editBtn').setAttribute('aria-pressed', 'false');
  S.cfg = {categories: E.work.categories, links: E.work.links}; E.work = null; render();
}
async function done() {
  if (dirty()) {
    if (await ask(t('edit.unsaved_title'), t('edit.unsaved_text'), t('edit.save'))) {
      if (await save()) leave();
    }
    return;
  }
  leave();
}
async function save() {
  const {flash} = B();
  try {
    const r = await B().api('/api/dashboard', {method: 'PUT', headers: Object.assign(headers(true), {'If-Match': E.etag}), body: JSON.stringify(E.work)});
    E.work = {version: r.body.config.version, categories: r.body.config.categories, links: r.body.config.links};
    E.saved = JSON.stringify(E.work); E.etag = r.body.etag; sync(); B().render();
    flash(t('edit.saved', {version: r.body.config.version}));
    return true;
  } catch (e) {
    if (e.status === 409) flash(t('edit.conflict'), true);
    else flash(t('edit.save_fail', {msg: e.message}), true);
    return false;
  }
}
async function discard() {
  if (dirty() && !await ask(t('edit.discard_title'), t('edit.discard_text'), t('edit.discard'))) return;
  try { await loadConfig(); sync(); B().render(); } catch (e) { B().flash(e.message, true); }
}

/* ---------- reorder helpers ---------- */
function moveLinkBefore(id, beforeId, cat) {
  const L = E.work.links, i = L.findIndex(l => l.id === id);
  if (i < 0 || id === beforeId) return;
  const [l] = L.splice(i, 1);
  l.category = cat;
  let j = beforeId ? L.findIndex(x => x.id === beforeId) : -1;
  if (j < 0) { // append after the last link of that category
    j = -1; L.forEach((x, k) => { if (x.category === cat) j = k; });
    j = j < 0 ? L.length : j + 1;
  }
  L.splice(j, 0, l); sync(); B().render();
}
function stepLink(id, dir) {
  const L = E.work.links, l = L.find(x => x.id === id);
  const same = L.filter(x => x.category === l.category), k = same.indexOf(l), other = same[k + dir];
  if (!other) return;
  const a = L.indexOf(l), b = L.indexOf(other);
  [L[a], L[b]] = [L[b], L[a]]; sync(); B().render();
  const btn = document.querySelector('.tile[data-id="' + CSS.escape(id) + '"] .mv button:' + (dir < 0 ? 'first-child' : 'last-child'));
  if (btn && !btn.disabled) btn.focus();
}
function stepCat(id, dir) {
  const C = E.work.categories, i = C.findIndex(c => c.id === id), j = i + dir;
  if (j < 0 || j >= C.length) return;
  [C[i], C[j]] = [C[j], C[i]]; sync(); B().render();
}
function moveCatBefore(id, beforeId) {
  const C = E.work.categories, i = C.findIndex(c => c.id === id);
  if (i < 0 || id === beforeId) return;
  const [c] = C.splice(i, 1);
  const j = C.findIndex(x => x.id === beforeId);
  C.splice(j < 0 ? C.length : j, 0, c); sync(); B().render();
}

/* ---------- decorate rendered DOM in edit mode ---------- */
function decorate() {
  const {S, h} = B();
  if (!S.edit) return;
  document.querySelectorAll('.group').forEach(sec => {
    const cid = sec.dataset.cat, cat = E.work.categories.find(c => c.id === cid), ci = E.work.categories.indexOf(cat);
    const h2 = sec.querySelector('h2');
    const inp = h('input', {class: 'gname-in', type: 'text', maxlength: 40, value: cat.name, 'aria-label': t('edit.cat_name')});
    inp.addEventListener('input', () => { cat.name = inp.value; sync(); });
    inp.addEventListener('change', () => { cat.name = inp.value.trim() || cat.name; inp.value = cat.name; sync(); B().render(); });
    const empty = !E.work.links.some(l => l.category === cid);
    const ctl = h('div', {class: 'gctl'},
      h('button', {type: 'button', title: t('edit.cat_up'), 'aria-label': t('edit.cat_up'), disabled: ci === 0, onclick: () => stepCat(cid, -1), text: '↑'}),
      h('button', {type: 'button', title: t('edit.cat_down'), 'aria-label': t('edit.cat_down'), disabled: ci === E.work.categories.length - 1, onclick: () => stepCat(cid, 1), text: '↓'}),
      h('button', {type: 'button', title: t('edit.cat_delete'), 'aria-label': t('edit.cat_delete'), onclick: async () => {
        if (!empty) { B().flash(t('edit.cat_not_empty', {name: cat.name}), true); return; }
        if (E.work.categories.length === 1) { B().flash(t('edit.cat_last'), true); return; }
        if (await ask(t('edit.cat_delete_title'), t('edit.cat_delete_text', {name: cat.name}), t('edit.delete'))) {
          E.work.categories = E.work.categories.filter(c => c.id !== cid); sync(); B().render();
        }
      }, text: '🗑'}));
    h2.append(inp, ctl);
    h2.draggable = true;
    h2.addEventListener('dragstart', e => { if (e.target !== h2) return; E.dragCat = cid; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', 'cat:' + cid); });
    h2.addEventListener('dragover', e => { if (E.dragCat && E.dragCat !== cid) { e.preventDefault(); sec.classList.add('drop-before'); } });
    h2.addEventListener('dragleave', () => sec.classList.remove('drop-before'));
    h2.addEventListener('drop', e => { if (!E.dragCat) return; e.preventDefault(); sec.classList.remove('drop-before'); const id = E.dragCat; E.dragCat = null; moveCatBefore(id, cid); });
    h2.addEventListener('dragend', () => { E.dragCat = null; });

    const tiles = sec.querySelector('.tiles');
    tiles.querySelectorAll('.tile[data-id]').forEach(tile => {
      const id = tile.dataset.id, same = E.work.links.filter(l => l.category === cid), k = same.findIndex(l => l.id === id);
      tile.draggable = true;
      tile.prepend(h('button', {class: 'x', type: 'button', title: t('edit.link_delete'), 'aria-label': t('edit.link_delete'), text: '×', onclick: async ev => {
        ev.preventDefault(); ev.stopPropagation();
        const l = E.work.links.find(x => x.id === id);
        if (await ask(t('edit.link_delete_title'), t('edit.link_delete_text', {name: l.title}), t('edit.delete'))) {
          E.work.links = E.work.links.filter(x => x.id !== id); sync(); B().render();
        }
      }}));
      tile.append(h('span', {class: 'mv'},
        h('button', {type: 'button', title: t('edit.link_left'), 'aria-label': t('edit.link_left'), disabled: k === 0, text: '←', onclick: ev => { ev.preventDefault(); ev.stopPropagation(); stepLink(id, -1); }}),
        h('button', {type: 'button', title: t('edit.link_right'), 'aria-label': t('edit.link_right'), disabled: k === same.length - 1, text: '→', onclick: ev => { ev.preventDefault(); ev.stopPropagation(); stepLink(id, 1); }})));
      tile.addEventListener('click', ev => { ev.preventDefault(); openLink(id); });
      tile.addEventListener('dragstart', e => { E.dragId = id; tile.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', 'link:' + id); });
      tile.addEventListener('dragend', () => { E.dragId = null; tile.classList.remove('dragging'); document.querySelectorAll('.drop-before,.drop-end').forEach(x => x.classList.remove('drop-before', 'drop-end')); });
      tile.addEventListener('dragover', e => { if (!E.dragId || E.dragId === id) return; e.preventDefault(); e.stopPropagation(); tile.classList.add('drop-before'); });
      tile.addEventListener('dragleave', () => tile.classList.remove('drop-before'));
      tile.addEventListener('drop', e => { if (!E.dragId) return; e.preventDefault(); e.stopPropagation(); tile.classList.remove('drop-before'); const d = E.dragId; E.dragId = null; moveLinkBefore(d, id, cid); });
    });
    const add = h('a', {class: 'tile add', href: '#', role: 'button', title: t('edit.link_add'), onclick: ev => { ev.preventDefault(); openLink(null, cid); }},
      h('span', {class: 'ico', text: '+'}), h('span', {class: 'n', text: t('edit.link_add')}));
    tiles.append(add);
    tiles.addEventListener('dragover', e => { if (E.dragId) { e.preventDefault(); tiles.classList.add('drop-end'); } });
    tiles.addEventListener('dragleave', e => { if (!tiles.contains(e.relatedTarget)) tiles.classList.remove('drop-end'); });
    tiles.addEventListener('drop', e => { if (!E.dragId) return; e.preventDefault(); tiles.classList.remove('drop-end'); const d = E.dragId; E.dragId = null; moveLinkBefore(d, null, cid); });
  });
}

/* ---------- link dialog ---------- */
let tmp = null;
function preview() {
  const {$, tileEl} = B();
  const l = Object.assign({}, tmp, {title: $('fTitle').value.trim() || t('edit.default_title'), url: $('fUrl').value.trim() || 'https://', category: $('fCat').value});
  $('fPreview').replaceChildren(tileEl(l));
}
// Monitor picker: only what GET /api/monitors returns for this user (filtered on the server). Option value is
// source id + U+001F + monitor key.
const MON_SEP = '\u001f';
function fillMonitors(sel, current) {
  const {h, $} = B();
  sel.replaceChildren(h('option', {value: '', text: t('edit.mon_none')}));
  const groups = new Map();
  for (const m of E.monitors || []) {
    const g = m.source_name + (m.group ? ' · ' + m.group : '');
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(m);
  }
  for (const [g, ms] of groups) sel.append(h('optgroup', {label: g}, ms.map(m => h('option', {value: m.source + MON_SEP + m.key, text: m.name}))));
  const cur = current ? current.source + MON_SEP + current.monitor : '';
  const known = !current || (E.monitors || []).some(m => m.source === current.source && m.key === current.monitor);
  if (!known) sel.append(h('option', {value: cur, text: t('edit.mon_gone')}));
  sel.value = cur;
  $('fMonHint').hidden = known;
}
function openLink(id, cat) {
  const {$, h} = B();
  const l = id ? E.work.links.find(x => x.id === id) : null;
  E.editing = id;
  tmp = l ? clone(l) : {id: null, title: '', url: 'https://', category: cat, icon: null};
  $('linkDlgTitle').textContent = l ? t('edit.link_edit') : t('edit.link_add');
  $('fTitle').value = tmp.title; $('fUrl').value = tmp.url;
  $('fCat').replaceChildren(...E.work.categories.map(c => h('option', {value: c.id, text: c.name})));
  $('fCat').value = tmp.category;
  fillMonitors($('fMon'), tmp.status || null);
  $('fColor').value = /^#[0-9a-f]{6}$/.test(tmp.color || '') ? tmp.color : '#6d5bd0';
  $('fIconUrl').value = ''; $('fSlug').value = ''; $('fErr').textContent = '';
  libClear();
  $('fLibLine').hidden = !!(B().S.me && B().S.me.icon_library === false); // instance turned the library off
  $('fDelete').hidden = !l;
  preview(); $('linkDlg').showModal(); $('fTitle').focus();
}
function validUrl(u) { try { const x = new URL(u); return (x.protocol === 'http:' || x.protocol === 'https:') && !!x.hostname && !x.username; } catch (e) { return false; } }
function applyLink(ev) {
  ev.preventDefault();
  const {$} = B();
  const title = $('fTitle').value.trim(), url = $('fUrl').value.trim();
  if (!title || title.length > 40) { $('fErr').textContent = t('edit.title_invalid', {max: 40}); return; }
  if (!validUrl(url)) { $('fErr').textContent = t('edit.url_invalid'); return; }
  const mon = $('fMon').value;
  const l = {id: E.editing || uniqueId(slug(title), E.work.links), title, url, category: $('fCat').value, icon: tmp.icon || null};
  if (!l.icon && tmp.color) l.color = tmp.color;
  if (mon !== '') { const i = mon.indexOf(MON_SEP); l.status = {source: mon.slice(0, i), monitor: mon.slice(i + 1)}; }
  if (E.editing) {
    const i = E.work.links.findIndex(x => x.id === E.editing), old = E.work.links[i];
    if (old.category !== l.category) { E.work.links.splice(i, 1); E.work.links.push(l); moveLinkBefore(l.id, null, l.category); }
    else E.work.links[i] = l;
  } else { E.work.links.push(l); moveLinkBefore(l.id, null, l.category); }
  $('linkDlg').close(); sync(); B().render();
}
/* ---------- icon library search (server-side index; previews proxied by the server, CSP img-src 'self') ---------- */
const LIB = {seq: 0, timer: 0};
function libClear() { const {$} = B(); LIB.seq++; clearTimeout(LIB.timer); $('fLib').hidden = true; $('fLib').replaceChildren(); }
function libQueue() {
  clearTimeout(LIB.timer);
  const q = B().$('fSlug').value.trim();
  if (q.length < 2) { libClear(); return; }
  LIB.timer = setTimeout(() => libSearch(q), 250);
}
async function libSearch(q) {
  const {$, h, api} = B(), seq = ++LIB.seq, box = $('fLib');
  let list;
  try { list = (await api('/api/icons/library?q=' + encodeURIComponent(q))).body.results || []; }
  catch (e) { if (seq === LIB.seq) { box.hidden = true; $('fErr').textContent = e.message; } return; }
  if (seq !== LIB.seq) return; // a newer search is running
  box.hidden = false;
  if (!list.length) { box.replaceChildren(h('div', {class: 'k-empty', text: t('link.lib_none')})); return; }
  box.replaceChildren(...list.map(x => {
    const img = h('img', {src: '/api/icons/library/preview/' + encodeURIComponent(x.slug), alt: '', loading: 'lazy', width: 32, height: 32});
    const b = h('button', {type: 'button', class: 'lib-i', role: 'option', 'aria-selected': 'false', title: x.slug, onclick: () => {
      for (const o of box.children) o.setAttribute('aria-selected', String(o === b));
      $('fSlug').value = x.slug;
      iconRequest(JSON.stringify({slug: x.slug}));
    }}, img, h('span', {text: x.name}));
    img.addEventListener('error', () => { b.hidden = true; });
    return b;
  }));
}
async function iconRequest(body, isForm) {
  const {$, api} = B();
  $('fErr').textContent = t('edit.icon_loading');
  try {
    const r = await api('/api/icons', {method: 'POST', headers: headers(!isForm), body});
    tmp.icon = r.body.icon; delete tmp.color; $('fErr').textContent = ''; preview();
  } catch (e) { $('fErr').textContent = e.message; }
}

/* ---------- versions ---------- */
async function versions() {
  const {$, h, api} = B();
  $('vErr').textContent = ''; $('versList').replaceChildren(h('div', {class: 'k-empty', text: t('edit.loading')}));
  $('versDlg').showModal();
  try {
    const list = (await api('/api/backups')).body;
    if (!list.length) { $('versList').replaceChildren(h('div', {class: 'k-empty', text: t('edit.no_versions')})); return; }
    $('versList').replaceChildren(...list.map(v => h('div', {class: 'ver'},
      h('b', {text: t('edit.version', {version: v.version})}),
      h('span', {text: window.BifI18n.fmt(new Date(v.time), {day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit'}) + ' · ' + tn('edit.links', v.links)}),
      h('button', {class: 'btn', type: 'button', text: t('edit.restore'), onclick: () => restore(v)}))));
  } catch (e) { $('vErr').textContent = e.message; }
}
async function restore(v) {
  const {$, api, flash} = B();
  const msg = t('edit.restore_text', {version: v.version}) + (dirty() ? ' ' + t('edit.unsaved_lost') : '');
  $('versDlg').close();
  if (!await ask(t('edit.restore_title'), msg, t('edit.restore'))) return;
  try {
    const r = await api('/api/backups/' + encodeURIComponent(v.name) + '/restore', {method: 'POST', headers: Object.assign(headers(true), {'If-Match': E.etag}), body: '{}'});
    E.work = {version: r.body.config.version, categories: r.body.config.categories, links: r.body.config.links};
    E.saved = JSON.stringify(E.work); E.etag = r.body.etag; sync(); B().render();
    flash(t('edit.restored', {version: v.version, current: r.body.config.version}));
  } catch (e) { flash(t('edit.restore_fail', {msg: e.message}), true); }
}

/* ---------- export / import (own dashboard incl. icons as one JSON file) ---------- */
async function download(path, fallbackName) {
  const r = await fetch(path, {credentials: 'same-origin', cache: 'no-store'});
  if (r.status === 401) { location.href = '/auth/login'; return; }
  if (!r.ok) { let m = t('edit.http_error', {status: r.status}); try { m = (await r.json()).error || m; } catch (e) { /* empty */ } throw new Error(m); }
  const cd = r.headers.get('Content-Disposition') || '', m = /filename="([^"]+)"/.exec(cd);
  const url = URL.createObjectURL(await r.blob());
  const a = B().h('a', {href: url, download: (m && m[1]) || fallbackName});
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
async function exportOwn() {
  try { await download('/api/export', 'bifroest-dashboard.json'); } catch (e) { B().$('vErr').textContent = t('edit.export_fail', {msg: e.message}); }
}
async function importOwn(file) {
  const {$, api, flash} = B();
  if (file.size > 64 * 1024 * 1024) { $('vErr').textContent = t('edit.file_too_big'); return; }
  const text = await file.text();
  $('versDlg').close();
  if (!await ask(t('edit.import_title'), t('edit.import_text') + (dirty() ? ' ' + t('edit.unsaved_lost') : ''), t('edit.import'))) return;
  try {
    const r = await api('/api/import', {method: 'POST', headers: Object.assign(headers(true), {'If-Match': E.etag}), body: text});
    E.work = {version: r.body.config.version, categories: r.body.config.categories, links: r.body.config.links};
    E.saved = JSON.stringify(E.work); E.etag = r.body.etag; sync(); B().render();
    flash(t('edit.imported', {version: r.body.config.version}));
  } catch (e) { flash(t('edit.import_fail', {msg: e.message}), true); }
}

function addCategory() {
  const id = uniqueId('kategorie', E.work.categories);
  E.work.categories.push({id, name: t('edit.new_category')}); sync(); B().render();
  const inp = document.querySelector('.group[data-cat="' + id + '"] .gname-in');
  if (inp) { inp.focus(); inp.select(); }
}

function init() {
  const {$} = B();
  $('editBtn').addEventListener('click', enter);
  $('doneBtn').addEventListener('click', done);
  $('saveBtn').addEventListener('click', save);
  $('discardBtn').addEventListener('click', discard);
  $('versBtn').addEventListener('click', versions);
  $('vClose').addEventListener('click', () => $('versDlg').close());
  $('vExport').addEventListener('click', exportOwn);
  $('vImport').addEventListener('click', () => $('vImportFile').click());
  $('vImportFile').addEventListener('change', () => { const f = $('vImportFile').files[0]; $('vImportFile').value = ''; if (f) importOwn(f); });
  $('addCatBtn').addEventListener('click', addCategory);
  $('linkForm').addEventListener('submit', applyLink);
  $('fCancel').addEventListener('click', () => $('linkDlg').close());
  $('fDelete').addEventListener('click', async () => {
    const id = E.editing; $('linkDlg').close();
    const l = E.work.links.find(x => x.id === id);
    if (l && await ask(t('edit.link_delete_title'), t('edit.link_remove_text', {name: l.title}), t('edit.delete'))) { E.work.links = E.work.links.filter(x => x.id !== id); sync(); B().render(); }
  });
  ['fTitle', 'fUrl', 'fCat'].forEach(i => $(i).addEventListener('input', preview));
  $('fMon').addEventListener('change', () => { $('fMonHint').hidden = true; });
  $('fUploadBtn').addEventListener('click', () => $('fFile').click());
  $('fFile').addEventListener('change', () => {
    const f = $('fFile').files[0]; if (!f) return;
    if (f.size > 512 * 1024) { $('fErr').textContent = t('edit.icon_too_big', {max: window.BifI18n.num(512)}); return; }
    const fd = new FormData(); fd.append('file', f); fd.append('name', $('fTitle').value.trim() || 'icon');
    $('fFile').value = ''; iconRequest(fd, true);
  });
  $('fIconUrlBtn').addEventListener('click', () => { const u = $('fIconUrl').value.trim(); if (u) iconRequest(JSON.stringify({url: u, name: $('fTitle').value.trim()})); });
  const loadSlug = () => { const s = $('fSlug').value.trim().toLowerCase().replace(/\s+/g, '-'); if (s) iconRequest(JSON.stringify({slug: s})); };
  $('fSlugBtn').addEventListener('click', loadSlug);
  $('fSlug').addEventListener('input', libQueue);
  $('fSlug').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); loadSlug(); } });
  $('fLetterBtn').addEventListener('click', () => { tmp.icon = null; tmp.color = $('fColor').value; preview(); });
  $('fColor').addEventListener('input', () => { if (!tmp.icon) { tmp.color = $('fColor').value; preview(); } });
  window.addEventListener('beforeunload', e => { if (dirty()) { e.preventDefault(); e.returnValue = ''; } });
}
window.BifEdit = {decorate, dirty, ask, download};
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
