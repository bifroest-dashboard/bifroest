/* SPDX-License-Identifier: AGPL-3.0-only */
/* Bifröst – i18n: message catalog + t() helper. The server renders the initial language into index.html (<html lang>,
   static texts) and serves the catalog as /i18n/<lang>.json. Every other module calls t()/tn() at use time (never
   while its script is evaluated) and puts the result into textContent/attributes only, never into HTML. Author: Capri */
'use strict';
(() => {
const lang = document.documentElement.lang === 'de' ? 'de' : 'en';
let cat = {};
const ready = fetch('/i18n/' + lang + '.json', {credentials: 'same-origin'})
  .then(r => r.ok ? r.json() : {}).then(j => { cat = j || {}; }).catch(() => { cat = {}; });
// t(key, {name: value}) – {name} placeholders are replaced literally (no HTML, no format directives)
function t(key, vars) {
  let s = Object.prototype.hasOwnProperty.call(cat, key) ? cat[key] : key;
  if (vars) s = s.replace(/\{([a-z][a-z0-9_]*)\}/g, (m, k) => Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m);
  return s;
}
// tn(key, n, vars) picks key.one / key.other (Intl plural rules) and passes {n}
const plural = new Intl.PluralRules(lang);
function tn(key, n, vars) {
  const k = key + '.' + plural.select(n);
  return t(Object.prototype.hasOwnProperty.call(cat, k) ? k : key + '.other', Object.assign({n: num(n)}, vars));
}
const num = (n, digits) => new Intl.NumberFormat(lang, digits == null ? {} : {minimumFractionDigits: digits, maximumFractionDigits: digits}).format(n);
const pct = (v, digits) => new Intl.NumberFormat(lang, {style: 'percent', minimumFractionDigits: digits || 0, maximumFractionDigits: digits || 0}).format(v / 100);
const fmt = (d, opts) => new Intl.DateTimeFormat(lang, opts).format(d);
window.BifI18n = {lang, ready, t, tn, num, pct, fmt};
})();
