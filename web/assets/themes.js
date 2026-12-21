/* SPDX-License-Identifier: AGPL-3.0-only */
/* Bifröst – themes in the Darstellung dialog: choose, duplicate, edit (live preview), delete, import/export, and for
   admins publish + instance default. A theme is data only (colours, one opacity, motion); the server validates every
   value and renders /theme.css from it. Live preview = CSS variables set via CSSOM (style.setProperty), which the CSP
   allows; no inline style attributes, no innerHTML. Author: Capri */
'use strict';
(() => {
const B = () => window.Bif;
// UI text: getters/functions call t() at use time (the catalog loads asynchronously)
const t = (k, v) => window.BifI18n.t(k, v);
const hintOf0 = id => id === 'aurora' ? t('theme.hint_aurora') : id === 'polar' ? t('theme.hint_polar') : id === 'glut' ? t('theme.hint_glut') : id === 'daemmerung' ? t('theme.hint_daemmerung') : '';
const fieldName = k => k === 'bg' ? t('theme.f_bg') : k === 'text' ? t('theme.f_text') : k === 'accent' ? t('theme.f_accent') : k === 'muted' ? t('theme.f_muted') : k === 'faint' ? t('theme.f_faint') : t('theme.f_panel');
const T = {
  get own() { return t('theme.own'); }, get instance() { return t('theme.instance'); }, get published() { return t('theme.published'); },
  get isDefault() { return t('theme.is_default'); }, copyOf: name => t('theme.copy_of', {name}).slice(0, 40),
  get newTitle() { return t('theme.new_title'); }, get editTitle() { return t('theme.edit_title'); },
  get alpha() { return t('theme.alpha'); }, aurora: i => t('theme.aurora_n', {n: i}), circuit: i => t('theme.circuit_n', {n: i}),
  contrast: r => t('theme.contrast', {ratio: r}),
  get delAsk() { return t('theme.delete_ask'); }, delText: name => t('theme.delete_text', {name}), get del() { return t('theme.delete'); },
  get saved() { return t('theme.saved'); }, get deleted() { return t('theme.deleted'); }, imported: name => t('theme.imported', {name}),
  publishedMsg: name => t('theme.published_msg', {name}), get unpublished() { return t('theme.unpublished'); },
  get republish() { return t('theme.republish'); }, get publish() { return t('theme.publish'); },
  defaultSet: name => t('theme.default_set', {name}),
  get unpubAsk() { return t('theme.unpublish_ask'); }, unpubText: name => t('theme.unpublish_text', {name}),
  get unpubYes() { return t('theme.unpublish_yes'); }, fail: msg => t('theme.fail', {msg}), get tooBig() { return t('theme.too_big'); },
  get badFile() { return t('theme.bad_file'); }, limit: n => t('theme.limit', {n}),
};
const KEYS = ['name', 'bg', 'text', 'muted', 'faint', 'accent', 'panel', 'aurora', 'circuit', 'circuit_opacity', 'motion'];
const FIELDS = [['bg', false], ['text', false], ['accent', false], ['muted', true], ['faint', true], ['panel', true]];
const TH = {list: [], byId: {}, def: '', limit: 20, edit: null, built: false, setup: false};
const $ = id => document.getElementById(id);

/* ---------- variables (mirror of Theme.Vars in themes.go; saved themes use the server's vars) ---------- */
const trip = c => [1, 3, 5].map(i => parseInt(c.slice(i, i + 2), 16)).join(' ');
const half = c => c.slice(0, 7) + Math.floor((c.length === 9 ? parseInt(c.slice(7, 9), 16) : 255) / 2).toString(16).padStart(2, '0');
function varsOf(t) {
  const v = {'--bg': t.bg, '--bgc': trip(t.bg), '--ink': t.text, '--mute': t.muted, '--faint': t.faint, '--accent': t.accent,
    '--accent-rgb': trip(t.accent), '--panel': t.panel, '--panel-2': half(t.panel)};
  t.aurora.forEach((c, i) => { v['--a' + (i + 1)] = trip(c); });
  v['--circ'] = 'linear-gradient(100deg,' + t.circuit[0] + ' 0%,' + t.circuit[1] + ' 38%,' + t.circuit[2] + ' 64%,' + t.circuit[3] + ' 100%)';
  v['--circ-o'] = Number(t.circuit_opacity).toFixed(2);
  v['--motion'] = t.motion === 'off' ? 'paused' : 'running';
  return v;
}
function setVars(el, v) { for (const [k, x] of Object.entries(v)) if (el.style.getPropertyValue(k) !== x) el.style.setProperty(k, x); }
const applyVars = v => setVars(document.documentElement, v);
function applyId(id) { const t = TH.byId[id]; if (t) applyVars(t.vars); }
const lum = c => { const f = x => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }; const [r, g, b] = trip(c).split(' ').map(Number); return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };

const hdr = () => ({'X-CSRF-Token': B().S.me.csrf, 'Content-Type': 'application/json'});
const curId = () => (B().UI.cur && B().UI.cur.theme) || '';
const cur = () => TH.byId[curId()];
const isAdmin = () => !!(B().S.me && B().S.me.admin);
const body = t => { const o = {format: 'bifroest-theme-v1'}; for (const k of KEYS) o[k] = t[k]; return o; };
const err = m => { $('uiErr').textContent = m; };

/* ---------- list ---------- */
async function load() {
  const r = (await B().api('/api/themes')).body;
  TH.list = r.themes || []; TH.def = r.default; TH.limit = r.limit || 20; TH.byId = {};
  for (const t of TH.list) TH.byId[t.id] = t;
  render();
}
function hintOf(t) {
  const parts = [];
  if (t.kind === 'builtin') parts.push(hintOf0(t.id));
  else if (t.kind === 'instance') parts.push(T.instance);
  else parts.push(T.own + (t.published ? ' · ' + T.published : ''));
  if (t.id === TH.def) parts.push(T.isDefault);
  return parts.filter(Boolean).join(' · ');
}
function render() {
  const {h} = B(), box = $('uiThemes');
  box.replaceChildren(...TH.list.map(t => {
    const sw = h('span', {class: 'sw', 'aria-hidden': 'true'});
    setVars(sw, t.vars);
    const b = h('button', {type: 'button', class: 'theme', role: 'radio', 'aria-checked': 'false', onclick: () => select(t.id)},
      sw, h('span', {}, t.name, h('small', {text: hintOf(t)})));
    b.dataset.id = t.id;
    return b;
  }));
  mark(curId());
}
function mark(id) {
  for (const el of $('uiThemes').children) el.setAttribute('aria-checked', String(el.dataset.id === id));
  acts();
}
function acts() {
  const t = cur(), own = !!t && t.kind === 'own', adm = isAdmin();
  const owned = TH.list.filter(x => x.kind === 'own').length;
  $('thDup').disabled = !t || owned >= TH.limit;
  $('thDup').title = owned >= TH.limit ? T.limit(TH.limit) : '';
  $('thEdit').disabled = !own;
  $('thDel').disabled = !own;
  $('thExport').disabled = !t;
  $('thImport').disabled = owned >= TH.limit;
  $('thPublish').hidden = !(adm && own);
  $('thPublish').textContent = own && t.published ? T.republish : T.publish;
  $('thUnpublish').hidden = !(adm && t && (t.kind === 'instance' || (own && t.published)));
  $('thDefault').hidden = !(adm && t && !own && t.id !== TH.def);
}
function select(id) {
  if (!TH.byId[id]) return;
  applyVars(TH.byId[id].vars);
  B().setUI({theme: id});
}

/* ---------- editor ---------- */
function buildEditor() {
  if (TH.built) return;
  TH.built = true;
  const {h} = B();
  $('thFields').replaceChildren(...FIELDS.map(([k, alpha]) => h('label', {class: 'th-f'},
    h('input', {type: 'color', id: 'thc-' + k, 'aria-label': fieldName(k)}), h('span', {class: 'th-n', text: fieldName(k)}),
    alpha ? h('input', {type: 'number', id: 'tha-' + k, min: 0, max: 100, step: 1, 'aria-label': fieldName(k) + ' – ' + T.alpha, title: T.alpha}) : null,
    alpha ? h('span', {class: 'th-pct', text: '%', 'aria-hidden': 'true'}) : null)));
  $('thAurora').replaceChildren(...[0, 1, 2, 3, 4].map(i => h('input', {type: 'color', id: 'thc-a' + i, 'aria-label': T.aurora(i + 1)})));
  $('thCircuit').replaceChildren(...[0, 1, 2, 3].map(i => h('input', {type: 'color', id: 'thc-c' + i, 'aria-label': T.circuit(i + 1)})));
  $('thForm').addEventListener('input', preview);
  $('thForm').addEventListener('change', preview);
  $('thForm').addEventListener('submit', e => { e.preventDefault(); save(); });
  $('thCancel').addEventListener('click', cancel);
  $('themeDlg').addEventListener('cancel', e => { e.preventDefault(); cancel(); });
}
const pctOf = c => c.length === 9 ? Math.round(parseInt(c.slice(7, 9), 16) / 2.55) : 100;
function withAlpha(c, pct) {
  pct = Math.max(0, Math.min(100, Math.round(Number(pct))));
  if (!isFinite(pct) || pct >= 100) return c;
  return c + Math.round(pct * 2.55).toString(16).padStart(2, '0');
}
function fill(t) {
  $('thName').value = t.name;
  for (const [k, alpha] of FIELDS) { $('thc-' + k).value = t[k].slice(0, 7); if (alpha) $('tha-' + k).value = pctOf(t[k]); }
  t.aurora.forEach((c, i) => { $('thc-a' + i).value = c; });
  t.circuit.forEach((c, i) => { $('thc-c' + i).value = c; });
  $('thCircO').value = Math.round(t.circuit_opacity * 100);
  $('thMotion').checked = t.motion !== 'off';
}
function readForm() {
  const t = {name: $('thName').value.trim()};
  for (const [k, alpha] of FIELDS) t[k] = alpha ? withAlpha($('thc-' + k).value, $('tha-' + k).value) : $('thc-' + k).value;
  t.aurora = [0, 1, 2, 3, 4].map(i => $('thc-a' + i).value);
  t.circuit = [0, 1, 2, 3].map(i => $('thc-c' + i).value);
  t.circuit_opacity = Number($('thCircO').value) / 100;
  t.motion = $('thMotion').checked ? 'on' : 'off';
  return t;
}
function preview() {
  const t = readForm();
  applyVars(varsOf(t));
  $('thCircOv').textContent = window.BifI18n.pct(Math.round(t.circuit_opacity * 100));
  const r = contrast(t.text, t.bg);
  $('thContrast').hidden = r >= 4.5;
  $('thContrast').textContent = r >= 4.5 ? '' : T.contrast(window.BifI18n.num(r, 1));
}
function openEditor(base, id, name) {
  buildEditor();
  TH.edit = {id};
  fill(Object.assign({}, base, {name}));
  $('thTitle').textContent = id ? T.editTitle : T.newTitle;
  $('thErr').textContent = '';
  $('uiDlg').close();
  $('themeDlg').showModal();
  $('thName').focus();
  preview();
}
async function closeEditor() {
  $('themeDlg').close();
  TH.edit = null;
  $('uiDlg').showModal();
  await load();
}
async function cancel() { applyId(curId()); await closeEditor(); }
async function save() {
  const t = readForm(), id = TH.edit && TH.edit.id;
  try {
    const r = await B().api(id ? '/api/themes/' + encodeURIComponent(id) : '/api/themes', {method: id ? 'PUT' : 'POST', headers: hdr(), body: JSON.stringify(body(t))});
    TH.byId[r.body.id] = r.body;
    select(r.body.id);
    B().flash(T.saved);
    await closeEditor();
  } catch (e) { $('thErr').textContent = T.fail(e.message); }
}

/* ---------- actions ---------- */
function dup() { const t = cur(); if (t) openEditor(t, null, T.copyOf(t.name)); }
function edit() { const t = cur(); if (t && t.kind === 'own') openEditor(t, t.id, t.name); }
async function del() {
  const t = cur();
  if (!t || t.kind !== 'own' || !await window.BifEdit.ask(T.delAsk, T.delText(t.name), T.del)) return;
  try {
    await B().api('/api/themes/' + encodeURIComponent(t.id), {method: 'DELETE', headers: hdr(), body: '{}'});
    const r = (await B().api('/api/themes')).body;
    B().UI.cur.theme = B().UI.saved.theme = r.selected;
    await load(); applyId(r.selected); mark(r.selected);
    B().flash(T.deleted);
  } catch (e) { err(T.fail(e.message)); }
}
function exportTheme() {
  const t = cur();
  if (!t) return;
  const blob = new Blob([JSON.stringify(body(t), null, 2) + '\n'], {type: 'application/json'});
  const url = URL.createObjectURL(blob), slug = t.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'theme';
  const a = B().h('a', {href: url, download: 'bifroest-theme-' + slug + '.json'});
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
async function importTheme(file) {
  if (!file) return;
  if (file.size > 4096) { err(T.tooBig); return; }
  try {
    const text = await file.text();
    try { JSON.parse(text); } catch (e) { err(T.badFile); return; }
    const r = await B().api('/api/themes', {method: 'POST', headers: hdr(), body: text});
    await load(); select(r.body.id);
    B().flash(T.imported(r.body.name));
  } catch (e) { err(T.fail(e.message)); }
}
async function publish() {
  const t = cur();
  if (!t || t.kind !== 'own') return;
  try {
    await B().api('/api/admin/themes/' + encodeURIComponent(t.id) + '/publish', {method: 'PUT', headers: hdr(), body: '{}'});
    await load(); B().flash(T.publishedMsg(t.name));
  } catch (e) { err(T.fail(e.message)); }
}
async function unpublish() {
  const t = cur();
  if (!t || !await window.BifEdit.ask(T.unpubAsk, T.unpubText(t.name), T.unpubYes)) return;
  try {
    await B().api('/api/admin/themes/' + encodeURIComponent(t.id) + '/publish', {method: 'DELETE', headers: hdr(), body: '{}'});
    const r = (await B().api('/api/themes')).body;
    if (t.kind === 'instance') { B().UI.cur.theme = B().UI.saved.theme = r.selected; applyId(r.selected); }
    await load(); applyId(curId()); B().flash(T.unpublished);
  } catch (e) { err(T.fail(e.message)); }
}
async function setDefault() {
  const t = cur();
  if (!t || t.kind === 'own') return;
  try {
    await B().api('/api/admin/default-theme', {method: 'PUT', headers: hdr(), body: JSON.stringify({theme: t.id})});
    await load(); B().flash(T.defaultSet(t.name));
  } catch (e) { err(T.fail(e.message)); }
}

function setup() {
  if (TH.setup) return;
  TH.setup = true;
  const box = $('uiThemes');
  box.addEventListener('keydown', e => {
    const k = {ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1}[e.key];
    if (!k || !TH.list.length) return;
    e.preventDefault();
    const ids = TH.list.map(t => t.id), i = (ids.indexOf(curId()) + k + ids.length) % ids.length;
    select(ids[i]); box.children[i].focus();
  });
  $('thDup').addEventListener('click', dup);
  $('thEdit').addEventListener('click', edit);
  $('thDel').addEventListener('click', del);
  $('thExport').addEventListener('click', exportTheme);
  $('thImport').addEventListener('click', () => $('thImportFile').click());
  $('thImportFile').addEventListener('change', e => { importTheme(e.target.files[0]); e.target.value = ''; });
  $('thPublish').addEventListener('click', publish);
  $('thUnpublish').addEventListener('click', unpublish);
  $('thDefault').addEventListener('click', setDefault);
}
async function open() {
  setup();
  try { await load(); } catch (e) { err(T.fail(e.message)); }
  const c = $('uiThemes').querySelector('[aria-checked=true]');
  if (c) c.focus();
}
window.BifThemes = {open, mark: id => { if (TH.setup) mark(id); }, applyId, varsOf};
})();
