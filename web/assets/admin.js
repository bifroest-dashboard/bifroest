/* SPDX-License-Identifier: AGPL-3.0-only */
/* Bifröst – admin panel (users, sessions, export, delete, template; status sources in sources.js). Only shown when /api/me says admin;
   the server enforces every rule itself (403 for non-admins). No innerHTML; DOM via Bif.h(). Author: Capri */
'use strict';
(() => {
const B = () => window.Bif;
// UI text: getters/functions call t() at use time (the catalog loads asynchronously)
const t = (k, v) => window.BifI18n.t(k, v), tn = (k, n, v) => window.BifI18n.tn(k, n, v);
const T = {
  get loading() { return t('admin.loading'); },
  get none() { return t('admin.none'); },
  get you() { return t('admin.you'); },
  get admin() { return t('admin.admin'); },
  get never() { return t('admin.never'); },
  links: n => tn('admin.links', n),
  usersHead: n => t('admin.users_head', {n}),
  get endSessions() { return t('admin.end_sessions'); },
  get export() { return t('admin.export'); },
  get del() { return t('admin.delete'); },
  get noSelfDelete() { return t('admin.no_self_delete'); },
  get endAsk() { return t('admin.end_ask'); },
  endText: name => t('admin.end_text', {name}),
  endDone: name => t('admin.end_done', {name}),
  get endSelf() { return t('admin.end_self'); },
  get delAsk() { return t('admin.delete_ask'); },
  delText: name => t('admin.delete_text', {name}),
  delDone: name => t('admin.delete_done', {name}),
  get tplNone() { return t('admin.tpl_none'); },
  get tplSetAsk() { return t('admin.tpl_set_ask'); },
  get tplSetText() { return t('admin.tpl_set_text'); },
  get tplSetYes() { return t('admin.tpl_set_yes'); },
  get tplSetDone() { return t('admin.tpl_set_done'); },
  get tplClearAsk() { return t('admin.tpl_clear_ask'); },
  get tplClearText() { return t('admin.tpl_clear_text'); },
  get tplClearYes() { return t('admin.tpl_clear_yes'); },
  get tplClearDone() { return t('admin.tpl_clear_done'); },
  tplSet: (links, date) => date ? t('admin.tpl_set_at', {links, date}) : t('admin.tpl_set', {links}),
  fail: msg => t('admin.fail', {msg}),
};
const A = {enabled: false, users: []};
const fmtDate = s => {
  if (!s || s.startsWith('0001-')) return T.never;
  return window.BifI18n.fmt(new Date(s), {day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit'});
};
const fmtBytes = n => n < 1024 ? n + ' B' : n < 1048576 ? window.BifI18n.num(n / 1024, 0) + ' KB' : window.BifI18n.num(n / 1048576, 1) + ' MB';
const label = u => u.name || u.username || u.uid.slice(0, 8);
const hdr = () => ({'X-CSRF-Token': B().S.me.csrf, 'Content-Type': 'application/json'});
const ask = (t, x, y) => window.BifEdit.ask(t, x, y);

function userRow(u) {
  const {h} = B();
  const name = h('b', {text: label(u)});
  if (u.username && u.username !== u.name) name.append(h('small', {text: ' · ' + u.username}));
  const tags = [];
  if (u.admin) tags.push(h('span', {class: 'tag', text: T.admin}));
  if (u.self) tags.push(h('span', {class: 'tag', text: T.you}));
  const meta = h('div', {class: 'meta'}, h('div', {}, name, tags),
    h('small', {text: t('admin.last_login', {date: fmtDate(u.last_login)}) + ' · ' + T.links(u.links) + ' · ' + fmtBytes(u.icon_bytes)}));
  const btns = h('div', {class: 'btns'},
    h('button', {class: 'btn', type: 'button', text: T.endSessions, onclick: () => endSessions(u)}),
    h('button', {class: 'btn', type: 'button', text: T.export, onclick: () => exportUser(u)}),
    h('button', {class: 'btn danger', type: 'button', text: T.del, disabled: !!u.self, title: u.self ? T.noSelfDelete : null, onclick: () => delUser(u)}));
  return h('div', {class: 'ver usr'}, meta, btns);
}

async function load() {
  const {$, h, api} = B();
  $('admErr').textContent = '';
  try {
    const r = (await api('/api/admin/users')).body;
    A.users = r.users || [];
    $('admUsersHead').textContent = T.usersHead(A.users.length);
    $('admUsers').replaceChildren(...(A.users.length ? A.users.map(userRow) : [h('div', {class: 'k-empty', text: T.none})]));
    const t = r.template || {};
    $('admTplText').textContent = t.set ? T.tplSet(T.links(t.links), t.updated ? fmtDate(t.updated) : '') : T.tplNone;
    $('admTplClear').hidden = !t.set;
  } catch (e) { $('admErr').textContent = T.fail(e.message); }
  if (window.BifSources) await window.BifSources.load();
}

async function open() {
  const {$, h} = B();
  $('admUsers').replaceChildren(h('div', {class: 'k-empty', text: T.loading}));
  $('admDlg').showModal();
  await load();
}

async function endSessions(u) {
  if (!await ask(T.endAsk, T.endText(label(u)) + (u.self ? T.endSelf : ''), T.endSessions)) return;
  try {
    await B().api('/api/admin/users/' + encodeURIComponent(u.uid) + '/logout', {method: 'POST', headers: hdr(), body: '{}'});
    B().flash(T.endDone(label(u)));
    if (u.self) { location.href = '/auth/login'; return; }
    await load();
  } catch (e) { B().$('admErr').textContent = T.fail(e.message); }
}

async function exportUser(u) {
  try { await window.BifEdit.download('/api/admin/users/' + encodeURIComponent(u.uid) + '/export', 'bifroest-' + u.uid.slice(0, 8) + '.json'); }
  catch (e) { B().$('admErr').textContent = T.fail(e.message); }
}

async function delUser(u) {
  if (u.self || !await ask(T.delAsk, T.delText(label(u)), T.del)) return;
  try {
    await B().api('/api/admin/users/' + encodeURIComponent(u.uid), {method: 'DELETE', headers: hdr(), body: '{}'});
    B().flash(T.delDone(label(u)));
    await load();
  } catch (e) { B().$('admErr').textContent = T.fail(e.message); }
}

async function setTemplate() {
  if (!await ask(T.tplSetAsk, T.tplSetText, T.tplSetYes)) return;
  try { await B().api('/api/admin/template', {method: 'PUT', headers: hdr(), body: '{}'}); B().flash(T.tplSetDone); await load(); }
  catch (e) { B().$('admErr').textContent = T.fail(e.message); }
}

async function clearTemplate() {
  if (!await ask(T.tplClearAsk, T.tplClearText, T.tplClearYes)) return;
  try { await B().api('/api/admin/template', {method: 'DELETE', headers: hdr(), body: '{}'}); B().flash(T.tplClearDone); await load(); }
  catch (e) { B().$('admErr').textContent = T.fail(e.message); }
}

function enable() {
  if (A.enabled || !B() || !B().S.me || !B().S.me.admin) return;
  A.enabled = true;
  const {$} = B();
  $('admBtn').hidden = false;
  $('admBtn').addEventListener('click', open);
  $('admClose').addEventListener('click', () => $('admDlg').close());
  $('admTplSet').addEventListener('click', setTemplate);
  $('admTplClear').addEventListener('click', clearTemplate);
  if (window.BifSources) window.BifSources.enable();
}
window.BifAdmin = {enable};
const init = () => enable();
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
