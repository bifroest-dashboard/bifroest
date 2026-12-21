/* SPDX-License-Identifier: AGPL-3.0-only */
/* Bifröst – admin: status sources (list with health, add/edit/delete/enable, test now, order, rules).
   Secrets are write-only: the server only ever says secret_set. Every rule is enforced server-side.
   No innerHTML; DOM via Bif.h(). Author: Capri */
'use strict';
(() => {
const B = () => window.Bif;
const t = (k, v) => window.BifI18n.t(k, v), tn = (k, n, v) => window.BifI18n.tn(k, n, v);
// UI text: every entry is a function so t() runs at use time (never while this script is evaluated)
const typeLabel = id => {
  switch (id) {
    case 'kuma-statuspage': return t('src.type.kuma_statuspage');
    case 'kuma-metrics': return t('src.type.kuma_metrics');
    case 'gatus': return t('src.type.gatus');
    case 'http': return t('src.type.http');
    default: return id;
  }
};
const TYPES = ['kuma-statuspage', 'kuma-metrics', 'gatus', 'http'];
const authLabel = id => {
  switch (id) {
    case 'basic': return t('src.auth.basic');
    case 'bearer': return t('src.auth.bearer');
    case 'header': return t('src.auth.header');
    default: return t('src.auth.none');
  }
};
const AUTHS = ['', 'basic', 'bearer', 'header'];
const stateLabel = st => {
  switch (st) {
    case 'ok': return t('src.state.ok');
    case 'error': return t('src.state.error');
    case 'stale': return t('src.state.stale');
    case 'pending': return t('src.state.pending');
    case 'disabled': return t('src.state.disabled');
    default: return '';
  }
};
const kindLabel = k => {
  switch (k) {
    case 'group': return t('src.rule.kind.group');
    case 'monitor': return t('src.rule.kind.monitor');
    default: return t('src.rule.kind.name');
  }
};
const KINDS = ['group', 'monitor', 'name'];
const T = {
  none: () => t('src.none'),
  head: n => t('src.head', {n: window.BifI18n.num(n)}),
  monitors: n => tn('src.monitors', n),
  since: at => t('src.since', {time: window.BifI18n.fmt(new Date(at * 1000), {hour: '2-digit', minute: '2-digit'})}),
  locked: 'bifroest.yaml', secretOk: () => t('src.secret_ok'),
  test: () => t('src.test'), edit: () => t('src.edit'), del: () => t('src.delete'), up: '↑', down: '↓', upT: () => t('src.move_up'), downT: () => t('src.move_down'),
  enable: () => t('src.enable'), disable: () => t('src.disable'),
  testOk: (name, n) => tn('src.test_ok', n, {name}),
  testFail: (name, e) => t('src.test_fail', {name, msg: e}),
  addTitle: () => t('src.add_title'), editTitle: () => t('src.edit_title'),
  delAsk: () => t('src.delete_ask'), delText: n => t('src.delete_text', {name: n}),
  delDone: n => t('src.deleted', {name: n}), saved: n => t('src.saved', {name: n}),
  secretKey: () => t('src.secret.api_key'), secretPw: () => t('src.secret.password'), secretToken: () => t('src.secret.token'), secretHeader: () => t('src.secret.header_value'), secret: () => t('src.secret.generic'),
  secretKeep: () => t('src.secret.keep'), secretNone: () => t('src.secret.none'),
  tName: () => t('src.target.name'), tGroup: () => t('src.target.group'), tUrl: () => t('src.target.url'), tUrlL: () => t('src.target.url_label'), tExpect: '200-399', tExpectL: () => t('src.target.expect'), tTimeout: () => t('src.target.timeout_placeholder'), tTimeoutL: () => t('src.target.timeout'), tMethod: () => t('src.target.method'),
  tInsecure: () => t('src.target.insecure'), remove: () => t('src.remove'),
  rKind: () => t('src.rule.kind'), rValue: () => t('src.rule.value'), rVis: () => t('src.rule.visible'),
  fail: m => t('src.fail', {msg: m}), missingSecret: () => t('src.missing_secret'),
};
const A = {list: [], editing: null, enabled: false};
const hdr = () => ({'X-CSRF-Token': B().S.me.csrf, 'Content-Type': 'application/json'});
const err = m => { B().$('admErr').textContent = m; };
const groupsOf = s => s.split(',').map(x => x.trim()).filter(Boolean);
// only the config fields the API accepts (the list adds locked/secret_set/health)
const FIELDS = ['id', 'type', 'name', 'url', 'slug', 'targets', 'auth', 'auth_user', 'auth_header', 'interval', 'enabled', 'public_url', 'visible_to', 'rules'];
const pick = s => { const o = {}; for (const k of FIELDS) if (s[k] !== undefined && s[k] !== null) o[k] = s[k]; return o; };

function healthText(s) {
  const hl = s.health || {}, parts = [s.id, typeLabel(s.type)];
  if (hl.state !== 'disabled' && hl.monitors) parts.push(T.monitors(hl.monitors));
  if (hl.at) parts.push(T.since(hl.at));
  return parts.join(' · ');
}

function row(s, i, movable) {
  const {h} = B();
  const tags = [h('span', {class: 'tag st-' + ((s.health || {}).state || 'pending'), text: stateLabel((s.health || {}).state)})];
  if (s.locked) tags.push(h('span', {class: 'tag', text: T.locked}));
  if (s.secret_set) tags.push(h('span', {class: 'tag', text: T.secretOk()}));
  const meta = h('div', {class: 'meta'}, h('div', {}, h('b', {text: s.name}), tags), h('small', {text: healthText(s)}));
  if (s.health && s.health.error) meta.append(h('small', {class: 'src-err', text: s.health.error}));
  const btns = h('div', {class: 'btns'},
    h('button', {class: 'btn', type: 'button', text: T.test(), onclick: () => test(s)}),
    h('button', {class: 'btn', type: 'button', text: T.edit(), disabled: !!s.locked, onclick: () => openDlg(s)}),
    h('button', {class: 'btn', type: 'button', text: s.enabled ? T.disable() : T.enable(), disabled: !!s.locked, onclick: () => toggle(s)}),
    h('button', {class: 'btn', type: 'button', text: T.up, title: T.upT(), 'aria-label': T.upT(), disabled: !movable || i === 0, onclick: () => move(s, -1)}),
    h('button', {class: 'btn', type: 'button', text: T.down, title: T.downT(), 'aria-label': T.downT(), disabled: !movable || i === A.list.filter(x => !x.locked).length - 1, onclick: () => move(s, 1)}),
    h('button', {class: 'btn danger', type: 'button', text: T.del(), disabled: !!s.locked, onclick: () => del(s)}));
  return h('div', {class: 'ver usr src' + (s.enabled ? '' : ' off')}, meta, btns);
}

async function load() {
  const {$, h, api} = B();
  try {
    const r = (await api('/api/admin/sources')).body;
    A.list = r.sources || [];
    $('admSrcHead').textContent = T.head(A.list.length);
    let k = 0;
    $('admSrcs').replaceChildren(...(A.list.length ? A.list.map(s => row(s, s.locked ? 0 : k++, !s.locked)) : [h('div', {class: 'k-empty', text: T.none()})]));
  } catch (e) { err(T.fail(e.message)); }
}

async function test(s) {
  try {
    const r = (await B().api('/api/admin/sources/' + encodeURIComponent(s.id) + '/test', {method: 'POST', headers: hdr(), body: '{}'})).body;
    if (r.ok) B().flash(T.testOk(s.name, r.monitors)); else B().flash(T.testFail(s.name, r.error || '?'), true);
    await load();
  } catch (e) { err(T.fail(e.message)); }
}

async function put(s) {
  return B().api('/api/admin/sources/' + encodeURIComponent(s.id), {method: 'PUT', headers: hdr(), body: JSON.stringify(s)});
}
async function toggle(s) {
  try { await put(Object.assign(pick(s), {enabled: !s.enabled})); await load(); } catch (e) { err(T.fail(e.message)); }
}
async function move(s, dir) {
  const ids = A.list.filter(x => !x.locked).map(x => x.id), i = ids.indexOf(s.id), j = i + dir;
  if (i < 0 || j < 0 || j >= ids.length) return;
  [ids[i], ids[j]] = [ids[j], ids[i]];
  try { await B().api('/api/admin/source-order', {method: 'PUT', headers: hdr(), body: JSON.stringify({ids})}); await load(); } catch (e) { err(T.fail(e.message)); }
}
async function del(s) {
  if (!await window.BifEdit.ask(T.delAsk(), T.delText(s.name), T.del())) return;
  try {
    await B().api('/api/admin/sources/' + encodeURIComponent(s.id), {method: 'DELETE', headers: hdr(), body: '{}'});
    B().flash(T.delDone(s.name)); await load();
  } catch (e) { err(T.fail(e.message)); }
}

/* ---------- edit dialog ---------- */
function targetRow(tg) {
  const {h} = B();
  const method = h('select', {'aria-label': T.tMethod(), title: T.tMethod()}, h('option', {value: 'GET', text: 'GET'}), h('option', {value: 'HEAD', text: 'HEAD'}));
  method.value = tg.method || 'GET';
  const ins = h('input', {type: 'checkbox'}); ins.checked = !!tg.insecure_tls;
  const r = h('div', {class: 'src-row tgt'},
    h('input', {type: 'text', class: 'w-name', placeholder: T.tName(), 'aria-label': T.tName(), value: tg.name || '', maxlength: 100}),
    h('input', {type: 'text', class: 'w-grp', placeholder: T.tGroup(), 'aria-label': T.tGroup(), value: tg.group || '', maxlength: 80}),
    h('input', {type: 'url', class: 'w-url', placeholder: T.tUrl(), 'aria-label': T.tUrlL(), title: tg.url || null, value: tg.url || ''}),
    method,
    h('input', {type: 'text', class: 'w-exp', placeholder: T.tExpect, 'aria-label': T.tExpectL(), title: T.tExpectL(), value: tg.expect || ''}),
    h('input', {type: 'number', class: 'w-to', min: 1, max: 15, placeholder: T.tTimeout(), 'aria-label': T.tTimeoutL(), title: T.tTimeoutL(), value: tg.timeout || ''}),
    h('label', {class: 'chk'}, ins, h('span', {text: T.tInsecure()})),
    h('button', {class: 'btn danger', type: 'button', text: '×', title: T.remove(), 'aria-label': T.remove(), onclick: () => r.remove()}));
  r._get = () => {
    const q = sel => r.querySelector(sel).value.trim();
    const o = {name: q('.w-name'), url: q('.w-url'), method: method.value};
    if (q('.w-grp')) o.group = q('.w-grp');
    if (q('.w-exp')) o.expect = q('.w-exp');
    if (q('.w-to')) o.timeout = parseInt(q('.w-to'), 10);
    if (ins.checked) o.insecure_tls = true;
    return o;
  };
  return r;
}
function ruleRow(rl) {
  const {h} = B();
  const kind = h('select', {'aria-label': T.rKind()}, KINDS.map(k => h('option', {value: k, text: kindLabel(k)})));
  const m = (rl && rl.match) || {};
  kind.value = m.monitor ? 'monitor' : m.name ? 'name' : 'group';
  const val = h('input', {type: 'text', placeholder: T.rValue(), 'aria-label': T.rValue(), value: m[kind.value] || ''});
  const vis = h('input', {type: 'text', placeholder: T.rVis(), 'aria-label': T.rVis(), value: ((rl && rl.visible_to) || []).join(', ')});
  const r = h('div', {class: 'src-row rule'}, kind, val, vis,
    h('button', {class: 'btn danger', type: 'button', text: '×', title: T.remove(), 'aria-label': T.remove(), onclick: () => r.remove()}));
  r._get = () => ({match: {[kind.value]: val.value.trim()}, visible_to: groupsOf(vis.value)});
  return r;
}
function syncType() {
  const {$} = B(), type = $('sType').value, auth = $('sAuth').value;
  document.querySelectorAll('#srcDlg [data-for]').forEach(el => { el.hidden = !el.dataset.for.split(' ').includes(type); });
  const authOn = type === 'gatus' || type === 'http';
  $('sAuthUserL').hidden = !(authOn && auth === 'basic');
  $('sAuthHeaderL').hidden = !(authOn && auth === 'header');
  const needs = type === 'kuma-metrics' || (authOn && auth !== '');
  $('sSecretL').hidden = !needs;
  $('sSecretLbl').textContent = type === 'kuma-metrics' ? T.secretKey() : auth === 'basic' ? T.secretPw() : auth === 'bearer' ? T.secretToken() : auth === 'header' ? T.secretHeader() : T.secret();
  $('sClearL').hidden = !(needs && A.editing && A.editing.secret_set);
}
function openDlg(s) {
  const {$, h} = B();
  A.editing = s || null;
  const c = s || {type: 'kuma-statuspage', enabled: true, visible_to: [], rules: []};
  $('srcTitle').textContent = s ? T.editTitle() : T.addTitle();
  $('sType').replaceChildren(...TYPES.map(k => h('option', {value: k, text: typeLabel(k)})));
  $('sAuth').replaceChildren(...AUTHS.map(k => h('option', {value: k, text: authLabel(k)})));
  $('sType').value = c.type; $('sId').value = c.id || ''; $('sId').disabled = !!s;
  $('sName').value = c.name || ''; $('sInterval').value = c.interval || '';
  $('sUrl').value = c.url || ''; $('sSlug').value = c.slug || '';
  $('sAuth').value = c.auth || ''; $('sAuthUser').value = c.auth_user || ''; $('sAuthHeader').value = c.auth_header || '';
  $('sSecret').value = ''; $('sSecret').placeholder = s && s.secret_set ? t('src.secret.set_keep') : T.secretNone();
  $('sClear').checked = false;
  $('sPublic').value = c.public_url || ''; $('sVis').value = (c.visible_to || []).join(', ');
  $('sTargets').replaceChildren(...(c.targets || []).map(targetRow));
  if (!(c.targets || []).length) $('sTargets').append(targetRow({}));
  $('sRules').replaceChildren(...(c.rules || []).map(ruleRow));
  $('sEnabled').checked = c.enabled !== false;
  $('sErr').textContent = '';
  syncType();
  $('srcDlg').showModal(); (s ? $('sName') : $('sId')).focus();
}
async function save(ev) {
  ev.preventDefault();
  const {$, api, flash} = B();
  const type = $('sType').value, v = x => $(x).value.trim();
  const body = {id: v('sId'), type, name: v('sName'), enabled: $('sEnabled').checked, visible_to: groupsOf($('sVis').value),
    rules: [...$('sRules').children].map(r => r._get())};
  if ($('sInterval').value) body.interval = parseInt($('sInterval').value, 10);
  if (v('sPublic')) body.public_url = v('sPublic');
  if (type !== 'http') body.url = v('sUrl');
  if (type === 'kuma-statuspage') body.slug = v('sSlug');
  if (type === 'http') body.targets = [...$('sTargets').children].map(r => r._get());
  if (type === 'gatus' || type === 'http') {
    body.auth = $('sAuth').value;
    if (body.auth === 'basic') body.auth_user = v('sAuthUser');
    if (body.auth === 'header') body.auth_header = v('sAuthHeader');
  }
  if (!$('sSecretL').hidden && $('sSecret').value) body.secret = $('sSecret').value.trim();
  if (!$('sClearL').hidden && $('sClear').checked) body.clear_secret = true;
  if (type === 'kuma-metrics' && !body.secret && !(A.editing && A.editing.secret_set)) { $('sErr').textContent = T.missingSecret(); return; }
  try {
    if (A.editing) await put(body);
    else await api('/api/admin/sources', {method: 'POST', headers: hdr(), body: JSON.stringify(body)});
    $('sSecret').value = '';
    $('srcDlg').close(); flash(T.saved(body.name)); await load();
  } catch (e) { $('sErr').textContent = e.message; }
}

function enable() {
  if (A.enabled || !B() || !B().S.me || !B().S.me.admin) return;
  A.enabled = true;
  const {$} = B();
  $('admSrcAdd').addEventListener('click', () => openDlg(null));
  $('sType').addEventListener('change', syncType);
  $('sAuth').addEventListener('change', syncType);
  $('sAddTarget').addEventListener('click', () => $('sTargets').append(targetRow({})));
  $('sAddRule').addEventListener('click', () => $('sRules').append(ruleRow(null)));
  $('srcForm').addEventListener('submit', save);
  $('sCancel').addEventListener('click', () => { $('sSecret').value = ''; $('srcDlg').close(); });
}
window.BifSources = {load, enable};
})();
