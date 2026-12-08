// Tailcoat's web page.
//
// Everything the server sends is data. It is put on the page as text nodes
// and attribute values through h(), never as HTML: there is no innerHTML,
// insertAdjacentHTML or document.write anywhere in this file, and the
// Content-Security-Policy runs no script but this one. Log lines, container
// names, login records and the rest were written by someone else.
'use strict';

// ---------- Building the page ----------

const SAFE_PROPS = new Set(['class', 'id', 'type', 'title', 'role', 'tabindex', 'placeholder', 'value',
  'disabled', 'checked', 'for', 'name', 'autocomplete', 'spellcheck', 'inputmode', 'open', 'colspan']);

// h makes an element. Children may be strings (added as text), nodes,
// arrays of either, or null. An href may only be one of the page's own
// #/ addresses, the address a listed log is downloaded from, or the page of
// another server the config names: https, a ts.net name, perhaps a port,
// and nothing more. The server holds the config to the same form.
const LOG_DOWNLOAD = /^\/v1\/logs\/[a-z0-9-]{1,63}\/download$/;
const OTHER_SERVER = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ts\.net(?::[1-9][0-9]{0,4})?\/$/;
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') {
      el.addEventListener(k.slice(2), v);
    } else if (k === 'href') {
      const other = typeof v === 'string' && OTHER_SERVER.test(v);
      if (typeof v !== 'string' || !(v.startsWith('#/') || LOG_DOWNLOAD.test(v) || other)) throw new Error('only #/ links');
      el.setAttribute('href', v);
      // Another server's page is told nothing about this one.
      if (other) el.setAttribute('rel', 'noopener noreferrer');
      // A log's download is the one address of this server's that is not
      // the page's own.
      else if (!v.startsWith('#/')) el.setAttribute('download', '');
    } else if (k === 'text') {
      el.textContent = String(v);
    } else if (k.startsWith('aria-') || k.startsWith('data-') || SAFE_PROPS.has(k)) {
      if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'open') el[k] = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    } else {
      throw new Error('unexpected property ' + k);
    }
  }
  add(el, kids);
  if (tag === 'table') nameCells(el);
  return el;
}

// nameCells notes on each cell which column it is in. On a phone a row is
// shown as a block of named values, and the name comes from here.
function nameCells(t) {
  const names = [...t.querySelectorAll('thead th')].map((x) => x.textContent);
  for (const tr of t.querySelectorAll('tbody tr')) {
    [...tr.children].forEach((td, i) => { if (names[i]) td.setAttribute('data-l', names[i]); });
  }
}

function add(el, ...kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false) continue;
    if (Array.isArray(k)) add(el, ...k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}

const SVG = 'http://www.w3.org/2000/svg';
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  for (const k of kids) if (k) el.appendChild(k);
  return el;
}

function fill(el, ...kids) {
  el.replaceChildren();
  add(el, kids);
  return el;
}

// Icons: paths written here, 24×24, drawn with the current colour.
const ICONS = {
  overview: 'M3 13h8V3H3zm0 8h8v-6H3zm10 0h8V11h-8zm0-18v6h8V3z',
  services: 'M4 5h16v4H4zm0 5h16v4H4zm0 5h16v4H4zM7 7h.01M7 12h.01M7 17h.01',
  containers: 'M3 8l9-5 9 5v8l-9 5-9-5zm9 5l9-5M12 13L3 8m9 5v8',
  logs: 'M5 4h14v16H5zM8 8h8M8 12h8M8 16h5',
  actions: 'M13 2L4 14h7l-1 8 9-12h-7z',
  events: 'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z',
  alerts: 'M6 16V11a6 6 0 1 1 12 0v5l2 2H4zm4 4h4',
  jobs: 'M4 6h16v14H4zM4 10h16M9 3v4m6-4v4',
  checks: 'M4 12l5 5L20 6',
  updates: 'M12 4v11m-5-5l5 5 5-5M5 20h14',
  security: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  hardware: 'M7 7h10v10H7zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
  processes: 'M3 12h4l3-8 4 16 3-8h4',
  history: 'M4 20V4m0 16h16M7 15l4-5 3 3 5-6',
  settings: 'M4 6h9m4 0h3M4 12h3m4 0h9M4 18h11m4 0h1M15 4v4M9 10v4M17 16v4',
  more: 'M5 12h.01M12 12h.01M19 12h.01',
  server: 'M4 5h16v6H4zm0 8h16v6H4zM8 8h.01M8 16h.01',
  chevron: 'M6 9l6 6 6-6',
};

function icon(name) {
  return s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
  s('path', { d: ICONS[name] || ICONS.more }));
}

// ---------- Talking to the agent ----------

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let offline = false;

async function api(path, opts = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), opts.timeout || 15000);
  const init = { method: opts.method || 'GET', headers: { Accept: 'application/json' }, cache: 'no-store',
    credentials: 'same-origin', redirect: 'error', signal: ctl.signal };
  if (init.method !== 'GET') {
    // The agent refuses a change without this header; another site cannot
    // send it.
    init.headers['X-Tailcoat'] = '1';
  }
  if (opts.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    setOffline(true);
    throw new ApiError(0, 'network', ctl.signal.aborted ? 'The server took too long to answer.' : 'The server cannot be reached.');
  } finally {
    clearTimeout(timer);
  }
  setOffline(false);
  let body = null;
  const type = res.headers.get('Content-Type') || '';
  if (type.startsWith('application/json')) {
    try { body = await res.json(); } catch (e) { body = null; }
  }
  if (!res.ok) {
    const err = body && body.error ? body.error : {};
    let msg = err.message;
    if (!msg) msg = res.status === 403 ? 'This device is not allowed to use this page.' : 'The server answered ' + res.status + '.';
    throw new ApiError(res.status, err.code || '', msg);
  }
  return body;
}

function setOffline(v) {
  if (v === offline) return;
  offline = v;
  drawBanners();
  // Back after a gap: the server may have been restarted, perhaps with
  // other code or another config.
  if (!v) setTimeout(checkServer, 0);
}

// ---------- Keeping an open tab current ----------

// A tab can stay open for weeks. checkServer asks the server what it is
// serving now. If the page's code has changed, the tab reloads: at once
// if nobody is looking at it, otherwise when the person chooses, so that
// nothing they are doing is lost. If only the sections the config enables
// have changed, the menu is redrawn and no reload is needed.
let updated = false;
let checking = false;
async function checkServer() {
  if (checking || !state.info) return;
  checking = true;
  try {
    const r = await api('/v1/info');
    if (r.page && state.info.page && r.page !== state.info.page) {
      if (document.hidden) {
        location.reload();
      } else if (!updated) {
        updated = true;
        drawBanners();
      }
      return;
    }
    const sections = (i) => i.capabilities.join(',');
    const changed = sections(r) !== sections(state.info);
    state.info = r;
    showInfo();
    if (changed) {
      // The More page lists sections itself, so it is drawn again, as is a
      // page whose section was turned off: route falls back to the first.
      if (state.page !== 'more' && available().some((p) => p.id === state.page)) drawNav();
      else route();
    }
  } catch (e) {
    // Being offline is shown by its own banner.
  } finally {
    checking = false;
  }
}

// ---------- Words and numbers ----------

function bytes(n) {
  if (n === null || n === undefined || !isFinite(n)) return '–';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  let v = Math.abs(n);
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return (n < 0 ? '-' : '') + (v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
}
const rate = (n) => bytes(n) + '/s';
const pct = (n, d = 0) => (n === null || n === undefined || !isFinite(n)) ? '–' : n.toFixed(d) + '%';
function num(n) { return (n === null || n === undefined) ? '–' : Number(n).toLocaleString(); }

function duration(sec) {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), hr = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), x = sec % 60;
  if (d) return d + 'd ' + hr + 'h';
  if (hr) return hr + 'h ' + m + 'm';
  if (m) return m < 10 && x ? m + 'm ' + x + 's' : m + 'm';
  return x + 's';
}
function ms(n) { return n === undefined || n === null ? '' : n < 1000 ? n + ' ms' : duration(n / 1000); }

function ago(iso) {
  if (!iso) return '';
  const t = new Date(iso).getTime();
  if (!isFinite(t)) return '';
  const d = (Date.now() - t) / 1000;
  if (Math.abs(d) < 45) return d >= 0 ? 'just now' : 'in a moment';
  return d >= 0 ? duration(d) + ' ago' : 'in ' + duration(-d);
}
function when(iso) {
  if (!iso) return '';
  const t = new Date(iso);
  return isFinite(t) ? t.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '';
}
function clock(iso) {
  const t = new Date(iso);
  return isFinite(t) ? t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
}
function timeEl(iso) {
  return h('span', { title: when(iso), class: 'num' }, ago(iso));
}
const plural = (n, one, many) => n + ' ' + (n === 1 ? one : (many || one + 's'));

// ---------- Common pieces ----------

function pill(text, kind) { return h('span', { class: 'pill ' + (kind || '') }, text); }
function note(text, kind) { return h('div', { class: 'note ' + (kind || '') }, text); }
function section(title, extra, ...body) {
  return h('section', { class: 'section' }, h('div', { class: 'head' }, h('h2', {}, title), extra || null), body);
}
// table makes a table from column names and rows of cells. A name may
// carry a class after a colon: 'CPU:r' is a right-aligned column.
function table(cols, rows) {
  const names = cols.map((c) => c.split(':'));
  return h('div', { class: 'card table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, names.map(([n, c]) => h('th', { class: c || null }, n)))),
    h('tbody', {}, rows.map((cells) => h('tr', {}, cells.map((cell, i) => h('td', { class: names[i][1] || null }, cell)))))));
}
function bar(percent) {
  const p = Math.max(0, Math.min(100, percent || 0));
  const span = h('span');
  span.style.width = p + '%';
  return h('div', { class: 'bar' + (p >= 90 ? ' bad' : p >= 75 ? ' warn' : '') }, span);
}
function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter((p) => p && p[1] !== undefined && p[1] !== null && p[1] !== '')
    .map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}
function failure(e) {
  return note(e instanceof ApiError ? e.message : 'Something went wrong drawing this page.', 'bad');
}
function unknown(what) { return note('Cannot tell ' + what + ' right now.', 'warn'); }

function toast(text, kind) {
  const t = h('div', { class: 'toast ' + (kind || ''), role: 'status' }, text);
  document.getElementById('toasts').appendChild(t);
  // An error says where to look next; give it time to be read.
  setTimeout(() => t.remove(), kind === 'bad' ? 15000 : 6000);
}

// auditHint says where the reason for a refused or failed action is
// written: Tailcoat's audit log, on the Logs page when the server lists it.
async function auditHint() {
  let listed = false;
  try { listed = (await api('/v1/logs')).logs.some((l) => l.id === 'tailcoat-audit'); } catch (e) { /* not listed */ }
  return listed ? ' The reason is in the Tailcoat audit log, on the Logs page.'
    : ' The reason is in /var/log/tailcoat/audit.log on the server.';
}

// sentence turns a message from the server into one: capital first, full
// stop last.
function sentence(text) {
  const t = String(text || '').trim();
  if (!t) return '';
  return t[0].toUpperCase() + t.slice(1) + (/[.!?]$/.test(t) ? '' : '.');
}

// confirmDialog asks before something is done. With typed set, the button
// works only once that word has been typed, so it cannot be pressed by
// accident.
function confirmDialog({ title, body, yes, kind, typed }) {
  return new Promise((resolve) => {
    const input = typed ? h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false',
      'aria-label': 'Type ' + typed + ' to confirm' }) : null;
    const ok = h('button', { class: 'btn ' + (kind || 'primary'), type: 'button', disabled: !!typed }, yes);
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');
    const done = (v) => { scrim.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = (e) => { if (e.key === 'Escape') done(false); };
    const scrim = h('div', { class: 'scrim', onclick: (e) => { if (e.target === scrim) done(false); } },
      h('div', { class: 'dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
        h('h2', {}, title), body ? h('p', { class: 'muted' }, body) : null,
        typed ? h('label', { class: 'small' }, 'Type ', h('b', { class: 'mono' }, typed), ' to confirm', input) : null,
        h('div', { class: 'actions' }, cancel, ok)));
    if (input) {
      input.addEventListener('input', () => { ok.disabled = input.value.trim() !== typed; });
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !ok.disabled) done(true); });
    }
    ok.addEventListener('click', () => done(true));
    cancel.addEventListener('click', () => done(false));
    document.addEventListener('keydown', onKey);
    document.body.appendChild(scrim);
    (input || cancel).focus();
  });
}

// formDialog asks for a few values and hands them to submit. Each field is
// { name, label, kind, options, hint, placeholder, numeric, when }: kind is
// 'text' (the default), 'password', 'select' (with options of { value,
// label, disabled }) or 'lines' (a box with one item on each line), and
// when(values) says whether the field applies, given the others.
//
// submit(values) is given only the fields that apply. If it returns words,
// they are shown and the dialog stays open to be put right. The promise
// resolves to true once submit has gone through, false if it was cancelled.
function formDialog({ title, body, fields, yes, kind, submit }) {
  return new Promise((resolve) => {
    const controls = {};
    const rows = fields.map((f) => {
      let el;
      if (f.kind === 'select') {
        el = h('select', { name: f.name }, f.options.map((o) => h('option', { value: o.value, disabled: !!o.disabled }, o.label)));
        const first = f.options.find((o) => !o.disabled);
        if (first) el.value = first.value;
      } else if (f.kind === 'lines') {
        el = h('textarea', { name: f.name, spellcheck: 'false', autocomplete: 'off', placeholder: f.placeholder });
      } else {
        el = h('input', { type: f.kind === 'password' ? 'password' : 'text', name: f.name, spellcheck: 'false',
          autocomplete: f.kind === 'password' ? 'current-password' : 'off', inputmode: f.numeric ? 'decimal' : null, placeholder: f.placeholder });
      }
      controls[f.name] = el;
      return { f, row: h('label', { class: 'field' }, h('span', {}, f.label), el, f.hint ? h('span', { class: 'muted small' }, f.hint) : null) };
    });
    const all = () => Object.fromEntries(fields.map((f) => [f.name, controls[f.name].value]));
    const applies = (f, v) => !f.when || f.when(v);
    const show = () => { const v = all(); for (const { f, row } of rows) row.hidden = !applies(f, v); };
    const problem = h('div', { class: 'note bad' });
    problem.hidden = true;
    const ok = h('button', { class: 'btn ' + (kind || 'primary'), type: 'button' }, yes);
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');
    const done = (v) => { scrim.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = (e) => { if (e.key === 'Escape') done(false); };
    const go = async () => {
      if (ok.disabled) return;
      const v = all();
      const values = Object.fromEntries(fields.filter((f) => applies(f, v)).map((f) => [f.name, v[f.name]]));
      ok.disabled = true;
      let words;
      try { words = await submit(values); } catch (e) { words = e instanceof ApiError ? e.message : 'Something went wrong.'; }
      ok.disabled = false;
      if (!words) { done(true); return; }
      problem.textContent = words;
      problem.hidden = false;
    };
    const scrim = h('div', { class: 'scrim form', onclick: (e) => { if (e.target === scrim) done(false); } },
      h('div', { class: 'dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
        h('h2', {}, title), body ? h('p', { class: 'muted' }, body) : null,
        rows.map((r) => r.row), problem,
        h('div', { class: 'actions' }, cancel, ok)));
    for (const { f } of rows) {
      const el = controls[f.name];
      el.addEventListener(f.kind === 'select' ? 'change' : 'input', show);
      if (f.kind !== 'select' && f.kind !== 'lines') el.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    }
    ok.addEventListener('click', go);
    cancel.addEventListener('click', () => done(false));
    document.addEventListener('keydown', onKey);
    document.body.appendChild(scrim);
    show();
    if (fields.length) controls[fields[0].name].focus();
  });
}

// ---------- Pages ----------

const state = { info: null, actions: null, page: null, cleanup: [] };
// A page with no cap is always there.
const has = (cap) => !cap || (state.info && state.info.capabilities.includes(cap));

// every runs fn now and then every ms while the page is open and visible.
function every(msec, fn) {
  let timer = null;
  let stopped = false;
  const run = async () => {
    timer = null;
    if (stopped) return;
    if (!document.hidden) {
      try { await fn(); } catch (e) { /* the page shows its own errors */ }
    }
    if (!stopped) timer = setTimeout(run, msec);
  };
  const onVisible = () => { if (!document.hidden && timer !== null) { clearTimeout(timer); run(); } };
  document.addEventListener('visibilitychange', onVisible);
  run();
  state.cleanup.push(() => { stopped = true; if (timer) clearTimeout(timer); document.removeEventListener('visibilitychange', onVisible); });
}

// The sections, in the order and groups the sidebar lists them.
const PAGES = [
  { group: 'Server', id: 'overview', title: 'Overview', cap: 'system', draw: drawOverview },
  { group: 'Server', id: 'history', about: 'CPU, memory, network and disk use over time.', title: 'History', cap: 'history', draw: drawHistory },
  { group: 'Server', id: 'hardware', about: 'Disk health, arrays, temperatures and fans.', title: 'Hardware', cap: 'hardware', draw: drawHardware },
  { group: 'Server', id: 'processes', about: 'The processes using the most CPU and memory.', title: 'Processes', cap: 'processes', draw: drawProcesses },
  { group: 'Workloads', id: 'services', about: 'The systemd units listed in the config.', title: 'Services', cap: 'services', draw: drawServices },
  { group: 'Workloads', id: 'containers', about: 'Every Docker container on this server.', title: 'Containers', cap: 'containers', draw: drawContainers },
  { group: 'Workloads', id: 'jobs', about: 'Scheduled work and how it went.', title: 'Jobs', cap: 'jobs', draw: drawJobs },
  { group: 'Workloads', id: 'checks', about: 'Tests the agent runs at an interval.', title: 'Checks', cap: 'checks', draw: drawChecks },
  { group: 'Activity', id: 'logs', about: 'The logs this page may show.', title: 'Logs', cap: 'logs', draw: drawLogs },
  { group: 'Activity', id: 'events', about: 'What has happened on this server, newest first.', title: 'Timeline', cap: 'events', draw: drawEvents },
  { group: 'Activity', id: 'alerts', about: 'Rules the agent checks continuously.', title: 'Alerts', cap: 'alerts', draw: drawAlerts },
  { group: 'Manage', id: 'actions', about: 'What this page may do to the server. Each asks before it runs.', title: 'Actions', cap: 'actions', draw: drawActions },
  { group: 'Manage', id: 'updates', about: 'Packages with updates waiting.', title: 'Updates', cap: 'updates', draw: drawUpdates },
  { group: 'Manage', id: 'security', about: 'Logins, the firewall and listening ports.', title: 'Security', cap: 'security', draw: drawSecurity },
  { group: 'Manage', id: 'settings', about: 'How the page looks, what it shows, and what was added from it.', title: 'Settings', cap: null, draw: drawSettings },
];
const TAB_ORDER = ['overview', 'logs', 'actions', 'events', 'services', 'containers', 'alerts'];

function available() { return PAGES.filter((p) => has(p.cap)); }

// otherServers are the other machines running Tailcoat that the config
// names, without this one: the same list can then go in every server's
// config. Anything not in the one form a link may take is left out.
function otherServers() {
  const list = (state.info && state.info.servers) || [];
  return list.filter((sv) => sv && typeof sv.url === 'string' && typeof sv.label === 'string' &&
    OTHER_SERVER.test(sv.url + '/') && new URL(sv.url).origin !== location.origin);
}

function serverLink(sv, cls) {
  return h('a', { class: cls, href: sv.url + '/', title: 'Open Tailcoat on ' + sv.label }, icon('server'), h('span', {}, sv.label));
}

function drawNav() {
  const here = state.page;
  const link = (p, cls) => {
    const a = h('a', { class: cls, href: '#/' + p.id, 'aria-current': here === p.id ? 'page' : null }, icon(p.id), h('span', {}, p.title));
    if (p.id === 'alerts' && state.firing) a.appendChild(h('span', { class: 'nav-badge' }, String(state.firing)));
    return a;
  };
  const pages = available();
  const side = [];
  let group = null;
  for (const p of pages) {
    if (p.group !== group) { group = p.group; side.push(h('div', { class: 'nav-group' }, group)); }
    side.push(link(p, 'nav-item'));
  }
  const others = otherServers();
  fill(document.getElementById('side-nav'), side);
  // Phones: four sections and More.
  const tabs = TAB_ORDER.map((id) => pages.find((p) => p.id === id)).filter(Boolean).slice(0, 4);
  const rest = pages.filter((p) => !tabs.includes(p));
  const moreActive = here === 'more' || (here && rest.some((p) => p.id === here));
  const more = h('a', { class: 'nav-item', href: '#/more', 'aria-current': moreActive ? 'page' : null }, icon('more'), h('span', {}, 'More'));
  fill(document.getElementById('tabs'), tabs.map((p) => link(p, 'nav-item')), rest.length || others.length ? more : null);
}

function route() {
  const hash = location.hash.replace(/^#\/?/, '');
  const [id, ...rest] = hash.split('/');
  // An address that cannot be decoded names nothing; it must not stop
  // the page from drawing.
  let arg = '';
  try { arg = rest.length ? decodeURIComponent(rest.join('/')) : ''; } catch (e) { arg = ''; }
  for (const fn of state.cleanup.splice(0)) fn();
  const view = document.getElementById('view');
  view.replaceChildren();
  let page = available().find((p) => p.id === id);
  if (id === 'more') {
    state.page = 'more';
    setTitle('More', 'Every section.');
    drawMore(view);
  } else {
    if (!page) {
      page = available()[0];
      if (location.hash !== '#/' + page.id) history.replaceState(null, '', '#/' + page.id);
    }
    state.page = page.id;
    setTitle(page.title, page.about);
    page.draw(view, arg);
  }
  drawNav();
  view.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function setTitle(t, about) {
  document.getElementById('title').textContent = t;
  document.getElementById('about').textContent = about || '';
  document.title = t + ' · ' + (state.info ? state.info.hostname : 'Tailcoat');
}

function drawMore(view) {
  add(view, h('div', { class: 'section' }, h('div', { class: 'tiles' }, available().map((p) => h('a', { class: 'tile', href: '#/' + p.id }, icon(p.id), p.title)))));
  const others = otherServers();
  if (others.length) add(view, section('Other servers', null, h('div', { class: 'tiles' }, others.map((sv) => serverLink(sv, 'tile')))));
}

// ---------- Overview ----------

function drawOverview(view) {
  const top = h('div', { class: 'grid stats' });
  const status = h('div');
  const disks = h('div');
  const lately = h('div');
  const err = h('div');
  add(view, err, top, h('div', { class: 'cols' }, h('div', {}, status, section('Disks', null, disks)), lately));
  // The last hour, drawn under each figure. Asked for once a minute.
  let trend = {};
  if (has('history')) {
    every(60000, async () => {
      const r = await api('/v1/history?range=hour');
      const next = {};
      for (const x of r.series) if (!x.label) next[x.metric] = x.avg;
      trend = next;
    });
  }
  every(5000, async () => {
    const jobs = [api('/v1/system')];
    const extra = ['alerts', 'services', 'checks', 'updates', 'events'].filter(has);
    for (const cap of extra) jobs.push(api(cap === 'events' ? '/v1/events?limit=8' : '/v1/' + cap).catch((e) => e));
    let sys;
    try {
      sys = await jobs[0];
      fill(err);
    } catch (e) {
      fill(err, failure(e));
      return;
    }
    const got = {};
    (await Promise.all(jobs.slice(1))).forEach((v, i) => { got[extra[i]] = v; });

    const mem = sys.memory || {};
    const used = mem.total_bytes - mem.available_bytes;
    const memPct = mem.total_bytes ? used / mem.total_bytes * 100 : 0;
    const cpu = sys.cpu || {};
    const net = sys.network || [];
    const load = sys.load || [];
    const rx = net.reduce((a, n) => a + n.rx_bytes_per_sec, 0), tx = net.reduce((a, n) => a + n.tx_bytes_per_sec, 0);
    const swapUsed = mem.swap_total_bytes - mem.swap_free_bytes;
    if (state.page === 'overview') {
      document.getElementById('about').textContent = [sys.host.os, sys.host.kernel, sys.host.arch].filter(Boolean).join(' · ') +
        ' · up ' + duration(sys.uptime_seconds);
    }
    fill(top,
      stat('CPU', pct(cpu.usage_percent, 1), cpu.cores ? plural(cpu.cores, 'core') : '', trend['cpu.usage_percent'], null, 10),
      stat('Memory', pct(memPct), bytes(used) + ' of ' + bytes(mem.total_bytes) + (mem.swap_total_bytes ? ' · swap ' + bytes(swapUsed) : ''),
        trend['memory.used_bytes'], mem.total_bytes),
      stat('Network in', rate(rx), rate(tx) + ' out · ' + plural(net.length, 'interface'), trend['net.rx_bytes_per_sec']),
      load.length ? stat('Load', load[0].toFixed(2), load.length > 2 ? '5 min ' + load[1].toFixed(2) + ' · 15 min ' + load[2].toFixed(2) : '',
        trend['load.1m'], null, cpu.cores || 1) : null);

    fill(disks, (sys.disks || []).length ? h('div', { class: 'card' }, h('div', { class: 'list' }, sys.disks.map((d) => {
      const p = d.total_bytes ? d.used_bytes / (d.used_bytes + d.available_bytes) * 100 : 0;
      return h('div', { class: 'item meter' }, h('span', { class: 'mono' }, d.mount), bar(p), h('span', { class: 'num' }, pct(p)),
        h('span', { class: 'muted small' }, bytes(d.available_bytes) + ' free of ' + bytes(d.total_bytes) + ' · ' + d.fs));
    }))) : h('div', { class: 'empty' }, 'No disks to show.'));

    // One line for each thing worth a glance, with a dot for how it stands.
    const rows = [];
    const line = (href, name, kind, text) => rows.push(h('a', { class: 'item status', href },
      h('span', { class: 'row' }, h('span', { class: 'pill ' + kind }), h('span', { class: 'title' }, name)),
      h('span', { class: 'muted' }, text), h('span', { class: 'go', 'aria-hidden': 'true' }, '›')));
    const a = got.alerts;
    if (a && !(a instanceof Error)) {
      const firing = a.alerts.filter((x) => x.state === 'firing');
      const blind = a.alerts.filter((x) => x.no_data);
      line('#/alerts', 'Alerts', firing.length ? 'bad' : 'ok',
        (firing.length ? firing.length + ' firing: ' + firing.map((x) => x.label).join(', ') + '.' : 'Nothing firing.') +
        (blind.length ? ' ' + plural(blind.length, 'rule') + ' with no data to check.' : ''));
    }
    const sv = got.services;
    if (sv && !(sv instanceof Error)) {
      const down = sv.services.filter((x) => x.active_state !== 'active');
      line('#/services', 'Services', down.some((x) => x.active_state === 'failed') ? 'bad' : down.length ? 'warn' : 'ok',
        down.length ? down.length + ' not active: ' + down.map((x) => x.unit).join(', ') + '.'
          : 'All ' + plural(sv.services.length, 'watched unit') + ' active.');
    }
    const ck = got.checks;
    if (ck && !(ck instanceof Error)) {
      line('#/checks', 'Health checks', ck.failing_count ? 'bad' : 'ok',
        ck.failing_count ? plural(ck.failing_count, 'check') + ' failing.' : 'All ' + plural(ck.checks.length, 'check') + ' passing.');
    }
    const up = got.updates;
    if (up && !(up instanceof Error)) {
      line('#/updates', 'Updates', up.reboot_required || up.security ? 'warn' : up.pending ? '' : 'ok',
        (up.pending ? plural(up.pending, 'update') + ' waiting' + (up.security ? ', ' + up.security + ' for security' : '') + '.' : 'Up to date.') +
        (up.reboot_required ? ' A reboot is needed.' : ''));
    }
    fill(status, rows.length ? section('Status', null, h('div', { class: 'card' }, h('div', { class: 'list' }, rows))) : null);
    const ev = got.events;
    fill(lately, ev && !(ev instanceof Error) ? section('Recent activity', h('a', { class: 'btn small', href: '#/events' }, 'View all'),
      ev.events.length ? h('div', { class: 'card events' }, ev.events.slice().reverse().map(eventRow))
        : h('div', { class: 'empty' }, 'Nothing yet.')) : null);
  });
}

// stat is one statistic: its name, the figure, a line of detail and, when
// the history is kept, the last hour drawn along the bottom.
function stat(label, value, sub, values, max, floor) {
  return h('div', { class: 'card stat' }, h('div', { class: 'label' }, label), h('div', { class: 'big' }, value),
    h('div', { class: 'muted small' }, sub), area(values, max, floor));
}

// area draws values as a filled line, with gaps where there is no data.
// The top of the scale is max when given, and never below floor.
function area(values, max, floor) {
  const vals = (values || []).filter((v) => v !== null);
  if (vals.length < 2) return null;
  const W = 240, H = 44, n = values.length;
  const top = max || Math.max(floor || 1e-9, Math.max(...vals) * 1.15);
  const X = (i) => (i / (n - 1) * W).toFixed(1);
  const Y = (v) => (H - 1 - Math.min(1, v / top) * (H - 4)).toFixed(1);
  let line = '', shape = '', from = null, last = null;
  const close = () => { shape += 'L' + X(last) + ' ' + H + 'L' + X(from) + ' ' + H + 'Z'; from = null; };
  values.forEach((v, i) => {
    if (v === null) { if (from !== null) close(); return; }
    const pt = X(i) + ' ' + Y(v);
    if (from === null) { from = i; line += 'M' + pt; shape += 'M' + pt; } else { line += 'L' + pt; shape += 'L' + pt; }
    last = i;
  });
  if (from !== null) close();
  return s('svg', { class: 'area', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' },
    s('path', { class: 'fill', d: shape }), s('path', { class: 'line', d: line }));
}

function statePill(st) {
  const kind = { active: 'ok', failed: 'bad', activating: 'warn', deactivating: 'warn', reloading: 'warn', inactive: '' }[st];
  return pill(st || 'unknown', kind === undefined ? 'warn' : kind);
}

// ---------- Services ----------

function drawServices(view) {
  const body = h('div');
  add(view, body);
  every(5000, async () => {
    let r;
    try { r = await api('/v1/services'); } catch (e) { fill(body, failure(e)); return; }
    fill(body, r.services.length ? table(['Unit', 'State', 'Since'], r.services.map((x) => [
      [h('div', { class: 'title mono' }, x.unit),
        h('div', { class: 'muted' }, x.load_state === 'not-found' ? 'No such unit on this server' : (x.description || ''))],
      h('span', { class: 'row' }, statePill(x.active_state), h('span', { class: 'muted mono' }, x.sub_state)),
      x.since ? timeEl(x.since) : '–',
    ])) : h('div', { class: 'empty' }, 'No units are listed under [services] in the config.'));
  });
}

// ---------- Containers ----------

function drawContainers(view) {
  const body = h('div');
  add(view, body);
  every(5000, async () => {
    let r;
    try { r = await api('/v1/containers'); } catch (e) {
      fill(body, e.status === 503 ? note('Docker or the helper cannot be reached right now.', 'warn') : failure(e));
      return;
    }
    const groups = new Map();
    for (const c of r.containers) {
      const k = c.project || '';
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(c);
    }
    fill(body, r.truncated ? note('Only the first 100 containers are shown.', 'warn') : null,
      r.containers.length ? null : h('div', { class: 'empty' }, 'No containers.'),
      [...groups].map(([project, list]) => section(project || 'Not in a Compose project', null,
        table(['Container', 'State', 'CPU:r', 'Memory:r', 'Since', 'Restarts:r'], list.map(containerRow)))));
  });
}

function containerRow(c) {
  const kind = { running: 'ok', exited: c.exit_code ? 'bad' : '', dead: 'bad', restarting: 'warn', paused: 'warn' }[c.state];
  const mem = c.memory_bytes !== undefined ? bytes(c.memory_bytes) + (c.memory_limit_bytes ? ' of ' + bytes(c.memory_limit_bytes) : '') : '–';
  const exit = c.exit_code !== undefined && c.state !== 'running' ? ' (' + c.exit_code + ')' : '';
  return [
    [h('div', { class: 'title' }, c.service || c.name, c.service && c.service !== c.name ? h('span', { class: 'muted mono' }, ' ' + c.name) : null),
      h('div', { class: 'muted mono' }, c.image)],
    h('span', { class: 'row' }, pill(c.state + exit, kind === undefined ? 'warn' : kind),
      c.health ? pill(c.health, c.health === 'healthy' ? 'ok' : c.health === 'unhealthy' ? 'bad' : 'warn') : null),
    c.cpu_percent !== undefined ? pct(c.cpu_percent, 1) : '–',
    mem,
    c.state === 'running' ? timeEl(c.started_at) : c.finished_at ? timeEl(c.finished_at) : '–',
    c.restart_count ? String(c.restart_count) : '–',
  ];
}

// ---------- Logs ----------

function drawLogs(view, id) {
  if (id) { drawLog(view, id); return; }
  const body = h('div');
  add(view, body);
  api('/v1/logs').then((r) => {
    fill(body, h('div', { class: 'card' }, h('div', { class: 'list' }, r.logs.map((l) => h('a', { class: 'item row between', href: '#/logs/' + encodeURIComponent(l.id) },
      h('span', { class: 'row' }, icon('logs'), h('span', { class: 'title' }, l.label)),
      h('span', { class: 'muted small' }, { file: 'File', journal: 'Journal', container: 'Container' }[l.kind] || l.kind))))));
  }).catch((e) => fill(body, failure(e)));
}

// The most lines kept on the page; older ones are dropped as new arrive.
const MAX_LINES = 5000;

// shown makes a log line fit to display. Control characters are data, not
// instructions: each becomes the symbol that names it (␛ for escape), so an
// escape sequence is seen for what it is and does nothing.
function shown(text) {
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, (c) => c === '\u007f' ? '␡' : String.fromCharCode(0x2400 + c.charCodeAt(0)))
    // Characters that are not seen but change what is: the ones that
    // reverse the direction of text, or hide. They are shown by number.
    .replace(/[\u0080-\u009f\u00ad\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
      (c) => '<U+' + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0') + '>');
}

function drawLog(view, id) {
  const enc = encodeURIComponent(id);
  const status = h('span', { class: 'live' }, 'Connecting');
  const filter = h('input', { type: 'search', placeholder: 'Filter shown lines', 'aria-label': 'Filter shown lines' });
  const older = h('button', { class: 'btn small', type: 'button' }, 'Older');
  const live = h('button', { class: 'btn small', type: 'button', 'aria-pressed': 'true' }, 'Pause');
  const wrap = h('button', { class: 'btn small', type: 'button' }, 'Wrap');
  const save = LOG_DOWNLOAD.test('/v1/logs/' + id + '/download')
    ? h('a', { class: 'btn small', href: '/v1/logs/' + id + '/download', title: 'Save the end of this log as a text file: the last 10,000 lines at most' }, 'Download') : null;
  const box = h('div', { class: 'log', role: 'log', 'aria-live': 'off' });
  const err = h('div');
  let before = null;
  let streamFrom = null;
  let source = null;
  let paused = false;
  let follow = true;
  let closed = false;

  add(view, h('div', { class: 'log-tools' }, h('a', { class: 'btn small ghost', href: '#/logs' }, '← Logs'), status, filter, older, live, wrap, save), err, box);

  api('/v1/logs').then((r) => {
    const l = r.logs.find((x) => x.id === id);
    if (l && !closed) setTitle(l.label);
  }).catch(() => {});

  const matches = (el) => !filter.value || el.textContent.toLowerCase().includes(filter.value.toLowerCase());
  const lineEl = (l) => {
    const el = h('div', { class: 'ln' + (l.priority !== undefined ? ' p' + Math.max(3, Math.min(7, l.priority === 5 || l.priority === 6 ? 6 : l.priority)) : '') + (l.truncated ? ' cut' : '') },
      l.time ? h('span', { class: 't' }, clock(l.time)) : null, shown(l.text || ''));
    if (!matches(el)) el.classList.add('hidden');
    return el;
  };
  const mark = (text, bad) => h('div', { class: 'mark' + (bad ? ' bad' : '') }, '— ' + text + ' —');
  const atBottom = () => box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  const trim = () => {
    while (box.childElementCount > MAX_LINES) {
      box.firstElementChild.remove();
      before = null;
      older.disabled = true;
    }
  };
  box.addEventListener('scroll', () => { follow = atBottom(); });

  const setStatus = (text, on) => { status.textContent = text; status.classList.toggle('on', !!on); };

  function open() {
    close();
    if (paused || !streamFrom) return;
    setStatus('Connecting', false);
    // EventSource reconnects by itself, sending the last cursor it had.
    source = new EventSource('/v1/logs/' + enc + '/stream?after=' + encodeURIComponent(streamFrom));
    source.addEventListener('open', () => setStatus('Live', true));
    source.addEventListener('line', (e) => {
      let l;
      try { l = JSON.parse(e.data); } catch (x) { return; }
      streamFrom = e.lastEventId || streamFrom;
      const stick = follow;
      box.appendChild(lineEl(l));
      trim();
      if (stick) box.scrollTop = box.scrollHeight;
    });
    source.addEventListener('reset', (e) => { streamFrom = e.lastEventId || streamFrom; box.appendChild(mark('the log was rotated or truncated')); });
    source.addEventListener('gap', (e) => { streamFrom = e.lastEventId || streamFrom; box.appendChild(mark('lines were skipped: the log grew too fast to follow', true)); });
    source.addEventListener('error', (e) => {
      if (e.data) {
        let d = {};
        try { d = JSON.parse(e.data); } catch (x) { /* shown below */ }
        close();
        setStatus('Stopped', false);
        fill(err, note('The live view stopped: ' + (d.message || 'the log cannot be read.'), 'bad'));
        return;
      }
      setStatus(source && source.readyState === EventSource.CLOSED ? 'Disconnected' : 'Reconnecting', false);
      if (source && source.readyState === EventSource.CLOSED) {
        close();
        setTimeout(() => { if (!paused && !source && !closed) open(); }, 5000);
      }
    });
  }
  function close() { if (source) { source.close(); source = null; } }
  state.cleanup.push(() => { closed = true; close(); });

  async function load() {
    fill(err);
    try {
      const r = await api('/v1/logs/' + enc + '?limit=300');
      box.replaceChildren();
      if (!r.lines.length) box.appendChild(mark('nothing in this log yet'));
      for (const l of r.lines) box.appendChild(lineEl(l));
      before = r.next_before || null;
      older.disabled = !before;
      streamFrom = r.tail;
      box.scrollTop = box.scrollHeight;
      follow = true;
      open();
    } catch (e) {
      setStatus('Stopped', false);
      fill(err, e.status === 404 ? note('There is no such log.', 'bad') : e.status === 503 ? note('This log cannot be read right now: the file is missing or the journal cannot be read.', 'warn') : failure(e));
    }
  }

  older.addEventListener('click', async () => {
    if (!before) return;
    older.disabled = true;
    try {
      const r = await api('/v1/logs/' + enc + '?limit=300&before=' + encodeURIComponent(before));
      const height = box.scrollHeight;
      const frag = document.createDocumentFragment();
      for (const l of r.lines) frag.appendChild(lineEl(l));
      if (!r.next_before) frag.prepend(mark('start of the log'));
      box.prepend(frag);
      box.scrollTop += box.scrollHeight - height;
      before = r.next_before || null;
    } catch (e) {
      if (e.status === 409) { toast('The log was rotated. Reading it from the end again.'); load(); return; }
      toast(e.message, 'bad');
    }
    older.disabled = !before;
  });
  live.addEventListener('click', () => {
    paused = !paused;
    live.textContent = paused ? 'Resume' : 'Pause';
    live.setAttribute('aria-pressed', String(!paused));
    if (paused) { close(); setStatus('Paused', false); } else { open(); }
  });
  wrap.addEventListener('click', () => box.classList.toggle('wrap'));
  filter.addEventListener('input', () => { for (const el of box.children) if (el.classList.contains('ln')) el.classList.toggle('hidden', !matches(el)); });
  load();
}

// ---------- Actions ----------

function kindText(a) {
  const k = a.kind;
  if (k.startsWith('systemd.')) return k.slice(8).replace(/^./, (c) => c.toUpperCase()) + 's ' + a.unit;
  if (k.startsWith('container.')) return k.slice(10).replace(/^./, (c) => c.toUpperCase()) + 's the container ' + a.container;
  if (k === 'command') return 'Runs a command set on the server';
  if (k === 'power.reboot') return 'Reboots the server, ' + duration(a.delay_seconds) + ' after it is asked';
  if (k === 'power.shutdown') return 'Turns the server off, ' + duration(a.delay_seconds) + ' after it is asked';
  return k;
}
const isPower = (a) => a.kind.startsWith('power.');

async function loadActions() {
  try {
    state.actions = await api('/v1/actions');
  } catch (e) {
    state.actions = null;
  }
  drawBanners();
  return state.actions;
}

function drawActions(view) {
  const body = h('div');
  add(view, body);
  const draw = () => {
    const r = state.actions;
    if (!r) { fill(body, note('The list of actions cannot be read right now.', 'bad')); return; }
    fill(body, r.state_known ? null : note('The helper cannot be reached, so it is not known whether an action is running or how its last run went.', 'warn'),
      r.may_run === false ? note('This account can see the actions but not run them. The config file on the server names who can.') : null,
      h('div', { class: 'card' }, h('div', { class: 'list' }, r.actions.map((a) => actionCard(a, r.may_run !== false)))));
  };
  every(4000, async () => { await loadActions(); draw(); });
}

function actionCard(a, mayRun) {
  const last = a.last_run;
  const lastKind = last ? { succeeded: 'ok', failed: 'bad', timeout: 'bad', cancelled: 'warn' }[last.status] || '' : '';
  const pending = a.pending_until && new Date(a.pending_until) > Date.now();
  const run = h('button', { class: 'btn' + (isPower(a) ? ' danger' : ''), type: 'button', disabled: a.running || pending || !mayRun,
    title: mayRun ? null : 'This account may not run actions' },
    a.running ? 'Running…' : isPower(a) ? (a.kind === 'power.reboot' ? 'Reboot' : 'Shut down') : 'Run');
  run.addEventListener('click', () => runAction(a, run));
  return h('div', { class: 'item row between' },
    h('div', {},
      h('div', { class: 'title' }, a.label, a.running ? pill('running', 'info') : last ? pill(last.status, lastKind) : null),
      h('p', { class: 'muted small' }, kindText(a), a.needs_password ? ' · password required' : '',
        last ? [' · last ran ', timeEl(last.time), last.duration_ms ? ', took ' + ms(last.duration_ms) : ''] : null),
      pending ? h('p', { class: 'small' }, 'Going down ', timeEl(a.pending_until), '.') : null),
    h('div', { class: 'row' }, pending ? cancelButton(a) : null, run));
}

async function runAction(a, button) {
  const power = isPower(a);
  const host = state.info.hostname;
  const path = '/v1/actions/' + encodeURIComponent(a.id) + '/run';
  const idle = button.textContent;
  const busy = (on) => { button.disabled = on; button.textContent = on ? 'Running…' : idle; };
  const report = async (r) => {
    const hint = r.status === 'failed' ? await auditHint() : '';
    const words = {
      succeeded: [a.label + ': done' + (r.duration_ms ? ' in ' + ms(r.duration_ms) : '') + (r.unit_state ? ' (now ' + r.unit_state + ')' : ''), 'ok'],
      failed: [a.label + ': it failed.' + (a.kind === 'command' ? ' Its output is in journalctl -u tailcoat-cmd-' + a.id + ' on the server.' : '') + hint, 'bad'],
      timeout: [a.label + ': it ran out of time and was stopped.', 'bad'],
      running: [a.label + ' is still running. Its result will show here.', ''],
      scheduled: [host + ' goes down ' + (r.runs_at ? ago(r.runs_at) : 'soon') + '. You can cancel until then.', 'bad'],
    }[r.status] || [a.label + ': ' + r.status, ''];
    toast(words[0], words[1]);
  };
  const explain = async (e) => {
    // A refusal from the helper (500) carries its own short reason; the
    // full one, with any path, is in the audit log.
    const why = e.status === 500 ? sentence(e.message || 'The server refused to run this action as it is configured') + await auditHint() : {
      429: 'That was requested too recently. Wait a few seconds and try again.',
      409: power ? 'A reboot or shutdown is already scheduled.' : e.message,
      503: 'The helper is not running, so nothing can be done.',
    }[e.status] || e.message;
    toast(why, 'bad');
  };
  // Once a password is set on the server, the helper runs a command only
  // with it. The page keeps it no longer than the request.
  const withPassword = () => formDialog({
    title: a.label + '?', yes: 'Run',
    body: kindText(a) + '. Enter the server\'s password to run it.',
    fields: [{ name: 'password', label: 'Password', kind: 'password' }],
    submit: async (v) => {
      if (!v.password) return 'Enter the password.';
      busy(true);
      try {
        await report(await api(path, { method: 'POST', timeout: 45000, body: { password: v.password } }));
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        if (e.code === 'password_wrong' || (e.status === 429 && /password/.test(e.message))) {
          busy(false);
          return sentence(e.message);
        }
        await explain(e);
      }
      return '';
    },
  });

  if (a.needs_password) {
    await withPassword();
  } else {
    const ok = await confirmDialog(power ? {
      title: (a.kind === 'power.reboot' ? 'Reboot ' : 'Shut down ') + host + '?',
      body: (a.kind === 'power.reboot' ? 'The server will restart ' : 'The server will turn off ') + duration(a.delay_seconds) +
        ' from now. Everything running on it stops. It can be cancelled until then, from any device on your tailnet.' +
        (a.kind === 'power.shutdown' ? ' Turning it back on needs someone at the machine or its provider\'s console.' : ''),
      yes: a.kind === 'power.reboot' ? 'Reboot' : 'Shut down', kind: 'danger', typed: host,
    } : { title: a.label + '?', body: kindText(a) + '.', yes: 'Run' });
    if (!ok) return;
    busy(true);
    try {
      await report(await api(path, { method: 'POST', timeout: 45000 }));
    } catch (e) {
      // A password was set on the server since this list was drawn.
      if (e.code === 'password_required') { busy(false); await withPassword(); } else await explain(e);
    }
  }
  await loadActions();
  if (state.page === 'actions') route();
}

function cancelButton(a) {
  const b = h('button', { class: 'btn warn', type: 'button' }, 'Cancel ' + (a.kind === 'power.reboot' ? 'reboot' : 'shutdown'));
  b.addEventListener('click', async () => {
    b.disabled = true;
    try {
      await api('/v1/actions/' + encodeURIComponent(a.id) + '/cancel', { method: 'POST' });
      toast('Cancelled. The server stays up.', 'ok');
    } catch (e) {
      toast(e.status === 409 ? 'Nothing was scheduled, so there was nothing to cancel.' : e.message, 'bad');
    }
    await loadActions();
    if (state.page === 'actions') route();
  });
  return b;
}

// ---------- Banners: a waiting reboot, and a lost connection ----------

let bannerTick = null;
function drawBanners() {
  const el = document.getElementById('banners');
  const items = [];
  if (updated) {
    const reload = h('button', { class: 'btn small', type: 'button' }, 'Reload');
    reload.addEventListener('click', () => location.reload());
    items.push(h('div', { class: 'banner', role: 'status' }, h('div', {}, 'Tailcoat has been updated on the server. Reload to use the new version.'), reload));
  }
  if (offline) items.push(h('div', { class: 'banner offline', role: 'status' }, 'The server cannot be reached. Trying again…'));
  const pending = state.actions ? state.actions.actions.filter((a) => a.pending_until && new Date(a.pending_until) > Date.now()) : [];
  for (const a of pending) {
    const count = h('span', { class: 'countdown' });
    const tick = () => {
      const left = (new Date(a.pending_until) - Date.now()) / 1000;
      count.textContent = left > 0 ? duration(left) : 'now';
    };
    tick();
    items.push(h('div', { class: 'banner', role: 'alert' },
      h('div', {}, h('div', {}, (a.kind === 'power.reboot' ? 'Rebooting ' : 'Shutting down ') + state.info.hostname + ' in'), count),
      cancelButton(a)));
    count.dataset.tick = '1';
    count._tick = tick;
  }
  fill(el, items);
  if (bannerTick) clearInterval(bannerTick);
  if (pending.length) bannerTick = setInterval(() => el.querySelectorAll('[data-tick]').forEach((c) => c._tick()), 1000);
}

// ---------- Timeline ----------

function eventText(e) {
  const who = e.login || e.node ? ' by ' + (e.login ? e.login + (e.node ? ' (' + e.node + ')' : '') : e.node) : '';
  switch (e.kind) {
    case 'agent.started': return 'Tailcoat started' + (e.agent_version ? ' (' + e.agent_version + ')' : '');
    case 'system.booted': return 'The server booted';
    case 'service.changed': return [h('span', { class: 'mono' }, e.unit), ' went from ' + e.from + ' to ' + e.to];
    case 'container.changed': return ['Container ', h('b', {}, e.container), ' went from ' + e.from + ' to ' + e.to];
    case 'alert.fired': return ['Alert ', h('b', {}, e.alert_id), ' started firing', e.unit ? [' for ', h('span', { class: 'mono' }, e.unit)] : null];
    case 'alert.resolved': return ['Alert ', h('b', {}, e.alert_id), ' resolved', e.unit ? [' for ', h('span', { class: 'mono' }, e.unit)] : null];
    case 'action.run': {
      const verb = { succeeded: 'ran', failed: 'failed', timeout: 'ran out of time', refused: 'was refused', scheduled: 'was scheduled', cancelled: 'was cancelled' }[e.outcome] || e.outcome;
      return ['Action ', h('b', {}, e.action_id), ' ' + verb + who, e.duration_ms ? ' · ' + ms(e.duration_ms) : ''];
    }
    default: return e.kind;
  }
}

function eventRow(e) {
  return h('div', { class: 'event ' + e.severity }, h('span', { class: 'dot' }),
    h('div', { class: 'body' }, eventText(e)), h('span', { class: 'when', title: when(e.time) }, ago(e.time)));
}

function drawEvents(view) {
  const body = h('div');
  add(view, body);
  let logID = null;
  let latest = null;
  let events = [];
  let gap = false;
  const draw = () => {
    const sorted = events.slice().sort((a, b) => new Date(b.time) - new Date(a.time));
    const days = [];
    let day = null;
    let rows = null;
    for (const e of sorted) {
      const d = new Date(e.time).toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric' });
      if (d !== day) {
        day = d;
        rows = h('div', { class: 'card events' });
        days.push(h('div', { class: 'day' }, d), rows);
      }
      rows.appendChild(eventRow(e));
    }
    fill(body, gap ? note('Some events were dropped before this page saw them.', 'warn') : null,
      events.length ? days : h('div', { class: 'empty' }, 'Nothing has happened yet.'));
  };
  every(10000, async () => {
    let r;
    try {
      r = await api(latest === null ? '/v1/events?limit=200' : '/v1/events?limit=200&after=' + latest);
    } catch (e) { fill(body, failure(e)); return; }
    if (logID !== null && r.log_id !== logID) { logID = null; latest = null; events = []; return; }
    if (latest !== null && r.oldest_seq > latest + 1) gap = true;
    logID = r.log_id;
    events = events.concat(r.events).slice(-500);
    if (r.events.length) latest = r.events[r.events.length - 1].seq;
    else if (latest === null) latest = r.latest_seq;
    draw();
  });
}

// ---------- Alerts ----------

function drawAlerts(view) {
  const body = h('div');
  add(view, body);
  every(10000, async () => {
    let r;
    try { r = await api('/v1/alerts'); } catch (e) { fill(body, failure(e)); return; }
    state.firing = r.firing_count;
    drawNav();
    fill(body, r.alerts.length ? table(['Rule', 'State', 'Now:r', 'Since'], r.alerts.map((a) => [
      [h('div', { class: 'title' }, a.label),
        h('div', { class: 'muted' }, a.kind, a.above !== undefined ? ' above ' + a.above : '',
          a.for_seconds ? ' for ' + duration(a.for_seconds) : '',
          a.subject ? ' · ' : '', a.subject ? h('span', { class: 'mono' }, a.subject) : null),
        a.no_data ? h('div', {}, pill('no data: this rule is not watching anything', 'warn')) : null],
      pill(a.state, { firing: 'bad', pending: 'warn', ok: 'ok' }[a.state]),
      a.value !== undefined ? String(Math.round(a.value * 10) / 10) : '–',
      a.since ? timeEl(a.since) : '–',
    ])) : h('div', { class: 'empty' }, 'No alert rules. Add one in the config, or from Settings if the page may change settings.'));
  });
}

// ---------- History ----------

const METRIC_NAMES = {
  'cpu.usage_percent': ['CPU', (v) => pct(v, 1)],
  'load.1m': ['Load (1 minute)', (v) => v.toFixed(2)],
  'memory.used_bytes': ['Memory used', bytes],
  'swap.used_bytes': ['Swap used', bytes],
  'net.rx_bytes_per_sec': ['Network', rate],
  'disk.used_bytes': ['Disk used', bytes],
};

function drawHistory(view) {
  let range = sessionStorageGet('range') || 'day';
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Range' });
  const body = h('div', { class: 'grid wide' });
  add(view, h('div', { class: 'row' }, seg), h('div', { class: 'section' }), body);
  const drawSeg = () => fill(seg, ['hour', 'day', 'week', 'month'].map((r) => {
    const b = h('button', { type: 'button', 'aria-pressed': String(r === range) }, r[0].toUpperCase() + r.slice(1));
    b.addEventListener('click', () => { range = r; sessionStorageSet('range', r); drawSeg(); load(); });
    return b;
  }));
  drawSeg();
  async function load() {
    let r;
    try { r = await api('/v1/history?range=' + range); } catch (e) { fill(body, failure(e)); return; }
    const series = r.series.filter((x) => METRIC_NAMES[x.metric]);
    // A disk's chart runs from empty to full, so the line shows how full
    // the disk is and not only how its use has changed.
    const sizes = {};
    // Which disks are mounted now. Unknown if the question fails, and
    // then no disk is offered for removal.
    let mounted = null;
    try {
      const disks = (await api('/v1/system')).disks || [];
      mounted = new Set(disks.map((d) => d.mount));
      for (const d of disks) if (d.total_bytes) sizes[d.mount] = d.total_bytes;
    } catch (e) { /* the charts fall back to their own scale */ }
    // A disk that is no longer mounted can be cleared out of the history.
    const forget = (x) => {
      if (!r.may_forget || !mounted || x.metric !== 'disk.used_bytes' || !x.id || mounted.has(x.label)) return null;
      const b = h('button', { class: 'btn small', type: 'button', title: 'Remove this disk from the history' }, 'Remove');
      b.addEventListener('click', async () => {
        const yes = await confirmDialog({ title: 'Remove ' + x.label + ' from the history?',
          body: 'This disk is no longer mounted. Its recorded use is removed from every range and cannot be brought back.',
          yes: 'Remove', kind: 'danger' });
        if (!yes) return;
        b.disabled = true;
        try {
          await api('/v1/history/disks/' + x.id + '/forget', { method: 'POST' });
          toast('Removed ' + x.label + ' from the history.', 'ok');
        } catch (e) { toast(e instanceof ApiError ? e.message : 'Could not remove it.', 'bad'); }
        load();
      });
      return b;
    };
    const tx = r.series.find((x) => x.metric === 'net.tx_bytes_per_sec');
    fill(body, series.map((x) => {
      const [name, fmt] = METRIC_NAMES[x.metric];
      const second = x.metric === 'net.rx_bytes_per_sec' ? tx : null;
      return h('div', { class: 'card' }, h('div', { class: 'row between' },
        h('h3', {}, name, x.label ? [' ', h('span', { class: 'mono muted' }, x.label)] : null),
        second ? h('div', { class: 'legend' }, h('span', { class: 'a' }, 'in'), h('span', { class: 'b' }, 'out')) : null,
        forget(x)),
      x.metric === 'disk.used_bytes' && sizes[x.label] ? chart(r, x, null, fmt, sizes[x.label], 'of ' + bytes(sizes[x.label]))
        : chart(r, x, second, fmt, x.metric === 'cpu.usage_percent' ? 100 : null));
    }));
  }
  every(60000, load);
}

function sessionStorageGet(k) { try { return sessionStorage.getItem('tc.' + k); } catch (e) { return null; } }
function sessionStorageSet(k, v) { try { sessionStorage.setItem('tc.' + k, v); } catch (e) { /* not kept */ } }

// chart draws a series' averages as a line and its maxima as a faint one,
// leaving gaps where there is no data.
function chart(r, a, b, fmt, fixedMax, resting) {
  const W = 600, H = 160, n = r.points;
  const vals = [a.avg, a.max, b ? b.avg : [], b ? b.max : []].flat().filter((v) => v !== null);
  const top = fixedMax || Math.max(1e-9, ...vals) * 1.1;
  const x = (i) => i / Math.max(1, n - 1) * W;
  const y = (v) => H - v / top * (H - 6) - 3;
  const path = (arr) => {
    let d = '';
    let pen = false;
    arr.forEach((v, i) => {
      if (v === null) { pen = false; return; }
      d += (pen ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(v).toFixed(1);
      pen = true;
    });
    return d || 'M0 0';
  };
  // The same line closed down to the baseline, to shade under it.
  const under = (arr) => {
    let d = '';
    let from = null, last = null;
    const close = () => { d += 'L' + x(last).toFixed(1) + ' ' + H + 'L' + x(from).toFixed(1) + ' ' + H + 'Z'; from = null; };
    arr.forEach((v, i) => {
      if (v === null) { if (from !== null) close(); return; }
      d += (from === null ? 'M' : 'L') + x(i).toFixed(1) + ' ' + y(v).toFixed(1);
      if (from === null) from = i;
      last = i;
    });
    if (from !== null) close();
    return d || 'M0 0';
  };
  const cursor = s('line', { class: 'cursor', x1: 0, x2: 0, y1: 0, y2: H, visibility: 'hidden' });
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Chart' },
    s('line', { class: 'grid-line', x1: 0, x2: W, y1: y(top / 2), y2: y(top / 2) }),
    b ? null : s('path', { class: 'fill', d: under(a.avg) }),
    s('path', { class: 'max', d: path(a.max) }), b ? s('path', { class: 'max b', d: path(b.max) }) : null,
    s('path', { class: 'avg', d: path(a.avg) }), b ? s('path', { class: 'avg b', d: path(b.avg) }) : null, cursor);
  const start = new Date(r.start).getTime();
  const label = (t) => new Date(t).toLocaleString([], r.range === 'hour' || r.range === 'day' ? { hour: '2-digit', minute: '2-digit' } : { month: 'short', day: 'numeric' });
  // What the foot says while nothing is pointed at.
  const rest = fixedMax ? (resting || '') : 'peak ' + fmt(top / 1.1);
  const readout = h('span', {}, rest);
  const foot = h('div', { class: 'chart-foot' }, h('span', {}, label(start)), readout, h('span', {}, 'now'));
  const show = (ev) => {
    const box = svg.getBoundingClientRect();
    const i = Math.round((ev.clientX - box.left) / box.width * (n - 1));
    if (i < 0 || i >= n) return;
    cursor.setAttribute('x1', x(i)); cursor.setAttribute('x2', x(i)); cursor.setAttribute('visibility', 'visible');
    const v = a.avg[i], m = a.max[i];
    const t = label(start + i * r.step_seconds * 1000);
    readout.textContent = t + ' · ' + (v === null ? 'no data' : (b ? 'in ' : 'avg ') + fmt(v) + (b ? ' · out ' + (b.avg[i] === null ? '–' : fmt(b.avg[i])) : ' · max ' + fmt(m)));
  };
  svg.addEventListener('pointermove', show);
  svg.addEventListener('pointerdown', show);
  svg.addEventListener('pointerleave', () => { cursor.setAttribute('visibility', 'hidden'); readout.textContent = rest; });
  return h('div', {}, svg, foot);
}

// ---------- Jobs ----------

function drawJobs(view) {
  const body = h('div');
  add(view, body);
  every(15000, async () => {
    let r;
    try { r = await api('/v1/jobs'); } catch (e) { fill(body, failure(e)); return; }
    const parts = [];
    if (r.jobs) {
      parts.push(section('Reported jobs', null, r.jobs.length ? table(['Job', 'State', 'Last run', 'Took:r', 'Expected every'], r.jobs.map((j) => {
        const lr = j.last_run;
        const bad = lr && lr.exit_code !== 0;
        return [
          [h('div', { class: 'title' }, j.label || j.id),
            j.consecutive_failures ? h('div', { class: 'muted' }, plural(j.consecutive_failures, 'failure') + ' in a row',
              j.last_success_at ? [', last success ', timeEl(j.last_success_at)] : null) : null,
            lr && lr.output ? h('details', {}, h('summary', {}, 'Output'), h('pre', { class: 'out' }, shown(lr.output))) : null],
          j.overdue ? pill('overdue', 'bad') : lr ? pill(bad ? 'exit ' + lr.exit_code : 'ok', bad ? 'bad' : 'ok') : pill('not run yet'),
          lr ? timeEl(lr.finished_at) : '–',
          lr ? ms(lr.duration_ms) : '–',
          j.expect_every_seconds ? duration(j.expect_every_seconds) : '–',
        ];
      })) : h('div', { class: 'empty' }, 'None configured.')));
    }
    if (r.timers) {
      parts.push(section('Timers', null, r.timers_known === false ? unknown('the timers') : null,
        h('div', { class: 'card table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Timer', 'Last', 'Next', 'Result'].map((t) => h('th', {}, t)))),
          h('tbody', {}, r.timers.map((t) => h('tr', {},
            h('td', {}, h('div', { class: 'mono' }, t.unit), h('div', { class: 'muted small' }, t.description || ''), t.active ? null : pill('inactive')),
            h('td', {}, t.running ? pill('running', 'info') : t.last_run ? timeEl(t.last_run) : '–'),
            h('td', {}, t.next_run ? timeEl(t.next_run) : '–'),
            h('td', {}, t.last_result ? pill(t.last_result === 'success' ? 'success' : t.last_result + (t.last_exit_code ? ' ' + t.last_exit_code : ''), t.last_result === 'success' ? 'ok' : 'bad') : '–'))))))));
    }
    if (r.cron) {
      parts.push(section('Cron', null, r.cron_known === false ? unknown('the cron entries') : null,
        r.cron_truncated ? note('This list is incomplete: there are more entries, or a crontab could not be read.', 'warn') : null,
        h('div', { class: 'card table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['When', 'User', 'Program', 'From'].map((t) => h('th', {}, t)))),
          h('tbody', {}, r.cron.map((c) => h('tr', {},
            h('td', { class: 'mono' }, c.schedule || c.source),
            h('td', {}, c.user || ''),
            h('td', { class: 'mono' }, c.program || '–', c.job_id ? [' ', pill('job ' + c.job_id, 'info')] : null),
            h('td', { class: 'muted' }, c.source + (c.file ? ': ' + c.file : '')))))))));
    }
    fill(body, parts);
  });
}

// ---------- Checks ----------

function drawChecks(view) {
  const body = h('div');
  add(view, body);
  every(10000, async () => {
    let r;
    try { r = await api('/v1/checks'); } catch (e) { fill(body, failure(e)); return; }
    fill(body, table(['Check', 'State', 'Kind', 'Checked', 'Took:r', 'Since'], r.checks.map((c) => [
      [h('div', { class: 'title' }, c.label || c.id),
        c.detail ? h('div', { class: 'muted' }, c.detail) : null,
        c.days_left !== undefined ? h('div', { class: 'muted' }, 'Certificate: ' + plural(c.days_left, 'day') + ' left') : null],
      c.ok === undefined ? pill('not run yet') : pill(c.ok ? 'passing' : 'failing', c.ok ? 'ok' : 'bad'),
      c.kind,
      c.checked_at ? timeEl(c.checked_at) : '–',
      c.duration_ms !== undefined ? ms(c.duration_ms) : '–',
      c.since ? timeEl(c.since) : '–',
    ])));
  });
}

// ---------- Updates ----------

function drawUpdates(view) {
  const body = h('div');
  add(view, body);
  every(60000, async () => {
    let r;
    try { r = await api('/v1/updates'); } catch (e) {
      fill(body, e.status === 503 ? note('The first check for updates has not finished yet.', 'warn') : failure(e));
      return;
    }
    const stale = r.lists_updated_at && Date.now() - new Date(r.lists_updated_at) > 2 * 86400 * 1000;
    fill(body,
      r.reboot_required ? note(['A reboot is needed to finish installing updates', r.reboot_packages && r.reboot_packages.length ? ' (' + r.reboot_packages.join(', ') + ')' : '', '.'], 'warn') : null,
      stale ? note(['The package lists were last refreshed ', ago(r.lists_updated_at), '. Updates released since are not counted.'], 'warn') : null,
      h('div', { class: 'grid stats' },
        h('div', { class: 'card' }, h('div', { class: 'label' }, 'Waiting'), h('div', { class: 'big' }, num(r.pending))),
        h('div', { class: 'card' + (r.security ? ' alert' : '') }, h('div', { class: 'label' }, 'For security'), h('div', { class: 'big' }, num(r.security)))),
      h('div', { class: 'section' }),
      r.packages.length ? section('Packages', h('span', { class: 'muted small' }, 'checked ', timeEl(r.checked_at)),
        r.truncated ? note('Only the first 100 are listed.', 'warn') : null,
        h('div', { class: 'card' }, h('div', { class: 'list' }, r.packages.map((p) =>
          h('div', { class: 'item row between' }, h('span', { class: 'mono' }, p.name), p.security ? pill('security', 'warn') : null))))) : null,
      h('p', { class: 'muted small' }, 'Tailcoat does not install updates. An action in the config can.'));
  });
}

// ---------- Security ----------

function drawSecurity(view) {
  const body = h('div');
  add(view, body);
  every(15000, async () => {
    let r;
    try { r = await api('/v1/security'); } catch (e) { fill(body, failure(e)); return; }
    const sessions = (list) => h('div', { class: 'card table-wrap' }, list.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['User', 'Where', 'From', 'When'].map((t) => h('th', {}, t)))),
      h('tbody', {}, list.map((x) => h('tr', {}, h('td', {}, x.user), h('td', { class: 'mono' }, x.line || ''), h('td', { class: 'mono' }, x.host || 'local'), h('td', {}, timeEl(x.time))))))
      : h('div', { class: 'empty' }, 'None.'));
    const fw = r.firewall || { kind: 'unknown' };
    const fl = r.failed_logins;
    const ports = r.listening || [];
    // The address each port listens on, in plain words. It says where a
    // connection has to arrive, not who can get that far: a firewall here
    // or a router in front may stop it. Only loopback settles the matter.
    // So it is marked as a warning only while nothing better is known; once
    // ufw's rules are read, what they let in carries the warning instead.
    const listens = (p) => {
      const on = p.interface ? ' (' + p.interface + ')' : '';
      const [text, tone] = {
        all: ['every address', 'warn'],
        network: ['a network address' + on, 'warn'],
        link: ['a link-local address' + on, ''],
        tailnet: ['the tailnet address', ''],
        containers: ['an address for containers', ''],
        local: ['this machine only', 'ok'],
      }[p.reach] || (p.exposed ? ['an address other machines can use', 'warn'] : ['this machine only', 'ok']);
      return [text, tone === 'warn' && rulesKnown ? '' : tone];
    };
    const services = ports.filter((p) => !p.outgoing);
    const outgoing = ports.filter((p) => p.outgoing);
    const rulesKnown = !!r.firewall_rules_known;
    // Whom ufw's rules let reach a port, read by the helper.
    const iface = (i) => /^tailscale/.test(i) ? 'tailnet' : 'via ' + i;
    const anyone = (f) => !!f && (f.docker || f.from.some((s) => !s.source && !s.interface));
    const lets = (p) => {
      const f = p.firewall;
      if (!f) return p.reach === 'local' ? ['not needed', ''] : ['no say', ''];
      if (f.docker) return ['anyone: Docker publishes it, ufw does not apply', 'warn'];
      const parts = f.from.map((s) => s.by_default ? 'anyone, by default' :
        [s.source || (s.interface ? '' : 'anyone'), s.interface ? iface(s.interface) : ''].filter(Boolean).join(' ') + (s.limited ? ' (rate-limited)' : ''));
      const builtIn = { dhcp: 'DHCP replies', mdns: 'mDNS', ssdp: 'SSDP discovery', replies: 'replies only' }[f.built_in];
      if (builtIn) parts.push(builtIn);
      if (!parts.length) return ['nobody', 'ok'];
      return [parts.join(', '), anyone(f) ? 'warn' : ''];
    };
    const open = rulesKnown ? services.filter((p) => anyone(p.firewall)) : services.filter((p) => p.reach === 'all' || p.reach === 'network');
    const limited = rulesKnown ? services.filter((p) => !anyone(p.firewall) && p.firewall && p.firewall.from.some((s) => s.source)).length : 0;
    const portTable = (list) => h('div', { class: 'card table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Port', 'Address', 'Owner', 'Listens on', rulesKnown ? 'Firewall lets in' : null].filter(Boolean).map((t) => h('th', {}, t)))),
      h('tbody', {}, list.map((p) => h('tr', {}, h('td', { class: 'mono' }, p.port + '/' + p.proto), h('td', { class: 'mono brk' }, p.address),
        h('td', { class: 'brk' }, p.user || ''), h('td', {}, pill(...listens(p))), rulesKnown ? h('td', {}, pill(...lets(p))) : null)))));
    const everywhere = (range) => range === '0.0.0.0/0' || range === '::/0';
    const ruleFrom = (x) => [everywhere(x.src) ? (x.interface ? '' : 'anywhere') : x.src, x.interface ? iface(x.interface) : ''].filter(Boolean).join(' ');
    const rules = r.firewall_rules || [];
    const ruleList = rulesKnown ? h('details', { class: 'outgoing' },
      h('summary', {}, plural(rules.length, 'ufw rule') + '; anything else is ' + ({ deny: 'dropped', reject: 'refused', allow: 'let in' }[r.firewall_default] || 'handled by a default Tailcoat cannot read')),
      rules.length ? h('div', { class: 'card table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['', 'Port', 'From', 'IP', 'Comment'].map((t) => h('th', {}, t)))),
        h('tbody', {}, rules.map((x) => h('tr', {},
          h('td', {}, pill(x.action, x.action === 'allow' || x.action === 'limit' ? '' : 'ok')),
          h('td', { class: 'mono' }, (x.ports === 'any' ? 'any port' : x.ports) + (x.proto === 'any' ? '' : '/' + x.proto)),
          h('td', { class: 'mono' }, ruleFrom(x)), h('td', {}, x.v6 ? 'v6' : 'v4'), h('td', { class: 'muted' }, x.comment || '')))))) : null) : null;
    fill(body,
      h('div', { class: 'grid stats' },
        h('div', { class: 'card' + (fw.kind !== 'unknown' && !fw.enabled ? ' alert' : '') }, h('div', { class: 'label' }, 'Firewall'),
          h('div', { class: 'big' }, fw.kind === 'unknown' ? 'Unknown' : fw.enabled ? 'On' : 'Off'),
          h('div', { class: 'muted small' }, fw.kind === 'unknown' ? 'Neither ufw nor firewalld. Rules may still be set another way.' : fw.kind)),
        h('div', { class: 'card' }, h('div', { class: 'label' }, 'Failed logins, last day'),
          h('div', { class: 'big' }, r.failed_logins_known && fl ? num(fl.last_24h) + (fl.more ? '+' : '') : '?'),
          h('div', { class: 'muted small' }, r.failed_logins_known ? 'from ' + plural(fl.top_hosts.length, 'top address', 'top addresses') : 'Cannot tell')),
        h('div', { class: 'card' }, h('div', { class: 'label' }, rulesKnown ? 'Open to anyone' : 'Listening on the network'),
          h('div', { class: 'big' }, r.listening_known ? String(open.length) : '?'),
          h('div', { class: 'muted small' }, rulesKnown ? 'ports the firewall lets anyone reach' + (limited ? ', and ' + limited + ' only from some addresses' : '')
            : 'ports on an address other machines can use; a firewall may still block them'))),
      h('div', { class: 'section' }),
      section('Logged in now', null, r.logged_in_known ? sessions(r.logged_in || []) : unknown('who is logged in')),
      section('Recent logins', null, r.recent_logins_known ? sessions(r.recent_logins || []) : unknown('the recent logins')),
      section('Listening ports', null, r.listening_known ? [
        r.listening_truncated ? note('This list is cut short. Ports that listen on the network are listed first.', 'warn') : null,
        portTable(services),
        rulesKnown ? h('p', { class: 'muted small' }, '"Listens on" is the address a program accepts connections on. Who gets through to it is under "Firewall lets in", from ufw\'s rules. ' +
          'Rules set another way, with nftables or iptables directly, are not seen, and neither is a router in front of this machine, which decides what the internet can reach. ' +
          (r.published_known ? '' : 'Docker was not asked which ports it publishes: ufw does not apply to those.'))
          : h('p', { class: 'muted small' }, 'This is the address each program accepts connections on, not who can get through: a firewall here, or a router in front of this machine, may still block it.'),
        ruleList,
        outgoing.length ? h('details', { class: 'outgoing' },
          h('summary', {}, plural(outgoing.length, 'outgoing UDP socket') + ', not listed above'),
          h('p', { class: 'muted small' }, 'Each is bound to one address, on a port the kernel hands out for outgoing traffic. ' +
            'That is almost always a program talking to something else, not a service waiting for connections.'),
          portTable(outgoing)) : null,
      ] : unknown('which ports are open')),
      section('Failed logins', null, r.failed_logins_known && fl ? h('div', { class: 'grid wide' },
        h('div', { class: 'card' }, h('h3', {}, 'Most attempts from'), fl.top_hosts.length ? null : h('div', { class: 'empty' }, 'None in the last day.'), h('div', { class: 'list' }, fl.top_hosts.map((t) =>
          h('div', { class: 'item row between' }, h('span', { class: 'mono' }, t.host), h('span', { class: 'num' }, num(t.count)))))),
        h('div', { class: 'card' }, h('h3', {}, 'Latest'), fl.recent.length ? null : h('div', { class: 'empty' }, 'None.'), h('div', { class: 'list' }, fl.recent.map((x) =>
          h('div', { class: 'item row between' }, h('span', {}, x.known_user ? h('b', {}, x.user) : h('span', { class: 'muted' }, 'no such user'),
            ' from ', h('span', { class: 'mono' }, x.host || '?')), h('span', { class: 'muted small' }, timeEl(x.time)))))))
        : unknown('the failed logins: the helper is not running, or this system keeps no record of them')));
  });
}

// ---------- Hardware ----------

function drawHardware(view) {
  const body = h('div');
  add(view, body);
  every(15000, async () => {
    let r;
    try { r = await api('/v1/hardware'); } catch (e) { fill(body, failure(e)); return; }
    const temps = r.temperatures || [], fans = r.fans || [], arrays = r.arrays || [];
    fill(body,
      section('Disks', r.health_checked_at ? h('span', { class: 'muted small' }, 'asked ', timeEl(r.health_checked_at)) : null,
        r.disks_known ? null : unknown('which disks there are'),
        r.disks_known && !r.health_known ? note('Disk health is not known: the helper is not running, smartctl is not installed, or the first reading is not in yet.', 'warn') : null,
        h('div', { class: 'grid wide' }, (r.disks || []).map((d) => {
          // Unreadable data is a reason to replace the disk. Reallocated
          // sectors alone are a drive doing its job: a few are common,
          // and only a count that keeps growing is a warning sign.
          const worn = (d.pending_sectors || d.uncorrectable_sectors || d.media_errors);
          const remapped = !worn && d.reallocated_sectors;
          return h('div', { class: 'card' + (d.health === 'failing' || worn ? ' bad' : remapped ? ' alert' : '') },
            h('div', { class: 'row between' }, h('span', { class: 'title mono' }, d.name),
              h('span', { class: 'row' }, d.asleep ? pill('asleep') : null,
                pill(d.health, { passed: 'ok', failing: 'bad' }[d.health] || ''))),
            h('div', { class: 'muted small' }, [d.model, d.kind, bytes(d.size_bytes)].filter(Boolean).join(' · ')),
            worn ? h('p', { class: 'small' }, 'The disk reports data it could not read. Plan to replace this disk.') : null,
            remapped ? h('p', { class: 'small' }, plural(d.reallocated_sectors, 'sector') + ' moved to spares. A few are common; watch whether the number grows.') : null,
            kv([
              d.temperature_celsius !== undefined ? ['Temperature', d.temperature_celsius + ' °C'] : null,
              d.power_on_hours !== undefined ? ['Powered on', num(d.power_on_hours) + ' h'] : null,
              d.percent_used !== undefined ? ['Life used', d.percent_used + '%'] : null,
              d.available_spare_percent !== undefined ? ['Spare left', d.available_spare_percent + '%'] : null,
              d.reallocated_sectors !== undefined ? ['Reallocated', num(d.reallocated_sectors)] : null,
              d.pending_sectors !== undefined ? ['Pending', num(d.pending_sectors)] : null,
              d.uncorrectable_sectors !== undefined ? ['Uncorrectable', num(d.uncorrectable_sectors)] : null,
              d.media_errors !== undefined ? ['Media errors', num(d.media_errors)] : null,
            ]));
        })),
        h('p', { class: 'muted small' }, '“Passed” means the disk has not said it is failing. Disks can fail without warning.')),
      arrays.length ? section('Arrays and pools', null,
        arrays.some((a) => a.state === 'failed') ? note('An array or pool has failed and is not serving its data.', 'bad')
          : arrays.some((a) => a.state === 'degraded') ? note('An array or pool is degraded: it still works, but another failure may lose data. Replace the missing device.', 'warn') : null,
        table(['Name', 'Type', 'State', 'Devices', 'Detail'], arrays.map((a) => {
          const detail = [];
          if (a.activity) detail.push(a.activity + (a.progress_percent !== undefined ? ' ' + pct(a.progress_percent, 1) : ''));
          if (a.errors) detail.push(plural(a.errors, 'error') + ' counted');
          const odd = (a.members || []).filter((m) => m.state !== 'in_sync');
          if (odd.length) detail.push(odd.map((m) => m.name + ' ' + m.state.replace(/_/g, ' ')).join(', '));
          return [
            [h('div', { class: 'mono' }, a.name), a.detail ? h('div', { class: 'muted small' }, a.detail) : null],
            h('span', {}, { md: 'RAID', zfs: 'ZFS', btrfs: 'Btrfs' }[a.kind] || a.kind, a.level ? h('span', { class: 'muted small' }, ' ' + a.level) : null),
            pill(a.state, { healthy: 'ok', degraded: 'warn', failed: 'bad' }[a.state] || ''),
            a.devices ? (a.missing ? (a.devices - a.missing) + ' of ' + a.devices : String(a.devices)) : (a.missing ? a.missing + ' missing' : ''),
            h('span', { class: 'muted' }, detail.join(' · ')),
          ];
        }))) : null,
      section('Temperatures', null, r.sensors_known ? (temps.length ? h('div', { class: 'card' }, h('div', { class: 'list' }, temps.map((t) => {
        const limit = t.max_celsius || t.critical_celsius || 100;
        return h('div', { class: 'item meter three' }, h('span', {}, t.label || t.chip, ' ', h('span', { class: 'muted small' }, t.label ? t.chip : '')),
          bar(t.celsius / limit * 100), h('span', { class: 'num' }, t.celsius.toFixed(1) + ' °C'));
      }))) : h('div', { class: 'empty' }, 'This machine reports no temperature sensors.')) : unknown('the temperatures')),
      fans.length ? section('Fans', null, h('div', { class: 'card' }, h('div', { class: 'list' }, fans.map((f) =>
        h('div', { class: 'item row between' }, h('span', {}, f.label || f.chip), h('span', { class: 'num' }, num(f.rpm) + ' rpm')))))) : null);
  });
}

// ---------- Processes ----------

function drawProcesses(view) {
  let by = 'cpu';
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Sort by' });
  const body = h('div');
  add(view, h('div', { class: 'row between' }, seg, h('span', { class: 'muted small' }, 'View only: nothing here can stop a process.')), h('div', { class: 'section' }), body);
  let last = null;
  const drawSeg = () => fill(seg, [['cpu', 'CPU'], ['memory', 'Memory']].map(([k, t]) => {
    const b = h('button', { type: 'button', 'aria-pressed': String(k === by) }, t);
    b.addEventListener('click', () => { by = k; drawSeg(); draw(); });
    return b;
  }));
  const draw = () => {
    const r = last;
    if (!r) return;
    if (!r.processes_known) { fill(body, unknown('which processes are running: this system hides other users\' processes')); return; }
    const list = by === 'cpu' ? r.by_cpu : r.by_memory;
    fill(body, h('div', { class: 'card table-wrap' }, list.length ? h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Process'), h('th', {}, 'User'), h('th', { class: 'r' }, 'CPU'), h('th', { class: 'r' }, 'Memory'), h('th', {}, 'Started'))),
      h('tbody', {}, list.map((p) => h('tr', {},
        h('td', {}, h('div', { class: 'mono' }, p.name), h('div', { class: 'muted small' }, p.unit || (p.kernel ? 'kernel' : ''), ' · pid ' + p.pid)),
        h('td', {}, p.user || ''), h('td', { class: 'r num' }, pct(p.cpu_percent, 1)), h('td', { class: 'r num' }, bytes(p.memory_bytes)),
        h('td', { class: 'muted' }, timeEl(p.started_at))))))
      : h('div', { class: 'empty' }, 'Nothing is using the CPU.')),
    h('p', { class: 'muted small' }, plural(r.total, 'process', 'processes') + ' in all. 100% is one core kept busy.'));
  };
  drawSeg();
  every(5000, async () => {
    try { last = await api('/v1/processes'); draw(); } catch (e) { fill(body, failure(e)); }
  });
}

// ---------- Settings ----------

// The settings the config lets the page change. A change makes the agent
// start over, so the page loses it for a moment and then draws itself
// again with whatever is now enabled.
// ---------- Notifications ----------

// A browser hands over its keys, and takes the server's, as URL-safe
// base64.
function fromBase64(text) {
  const raw = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

// pushId is the server's name for a subscription: the start of a hash of
// its address. The address itself is never shown or sent back by the server.
async function pushId(endpoint) {
  const sum = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(endpoint));
  return Array.from(new Uint8Array(sum).slice(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
}

function sameBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((v, i) => v === b[i]);
}

// thisBrowser is this browser's subscription, if it has one.
async function thisBrowser() {
  try {
    const reg = await navigator.serviceWorker.getRegistration('/');
    return reg ? await reg.pushManager.getSubscription() : null;
  } catch (e) {
    return null;
  }
}

function drawNotifications(view) {
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  add(view, section('Notifications', null, body));
  let stopped = false;
  state.cleanup.push(() => { stopped = true; });
  const busy = (v) => { for (const b of body.querySelectorAll('button')) b.disabled = v; };

  const turnOn = async (key) => {
    // The browser asks the person here, and only because they tapped.
    const answer = await Notification.requestPermission();
    if (answer !== 'granted') throw new Error('The browser did not allow notifications for this page.');
    const reg = await navigator.serviceWorker.register('/sw.js', { scope: '/' });
    await navigator.serviceWorker.ready;
    const serverKey = fromBase64(key);
    let sub = await reg.pushManager.getSubscription();
    // A subscription made for another key, as after the server's state was
    // reset, would never be delivered to: start again.
    if (sub && !(sub.options && sub.options.applicationServerKey &&
      sameBytes(new Uint8Array(sub.options.applicationServerKey), serverKey))) {
      await sub.unsubscribe();
      sub = null;
    }
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: serverKey });
    const made = sub.toJSON();
    const keys = made.keys || {};
    await api('/v1/push/subscribe', { method: 'POST', body: { endpoint: made.endpoint, p256dh: keys.p256dh, auth: keys.auth } });
  };

  const turnOff = async (sub, id) => {
    try {
      await api('/v1/push/devices/' + id + '/remove', { method: 'POST' });
    } catch (e) {
      // Already off the server's list is as good as taken off it.
      if (e.status !== 404) throw e;
    }
    try { await sub.unsubscribe(); } catch (e) { /* the server no longer sends to it either way */ }
  };

  const load = async () => {
    let r;
    try { r = await api('/v1/push'); } catch (e) { if (!stopped) fill(body, failure(e)); return; }
    if (stopped) return;
    if (!r.may_use) {
      fill(body, h('div', { class: 'empty' }, 'This account may not turn notifications on. The config file on the server lists who may.'));
      return;
    }
    const able = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window && window.isSecureContext;
    const blocked = able && Notification.permission === 'denied';
    const sub = able && !blocked ? await thisBrowser() : null;
    const mine = sub ? await pushId(sub.endpoint) : '';
    if (stopped) return;
    const on = !!mine && r.devices.some((d) => d.id === mine);

    const toggle = h('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(on),
      'aria-label': 'Notifications on this device', title: on ? 'Turn off' : 'Turn on', disabled: !able || blocked });
    toggle.addEventListener('click', async () => {
      busy(true);
      try {
        if (on) await turnOff(sub, mine);
        else await turnOn(r.public_key);
        toast(on ? 'This device no longer receives notifications.' : 'This device will be notified when an alert fires or resolves.', 'ok');
      } catch (e) {
        toast(e instanceof ApiError ? e.message : (e && e.message) || 'Notifications could not be turned on in this browser.', 'bad');
      }
      load();
    });
    let why = 'Get notified when an alert fires or resolves. Sent encrypted through your browser\'s push service.';
    if (!able) why = 'This browser cannot receive notifications. On an iPhone or iPad, add this page to the Home Screen (Share, then Add to Home Screen) and open it from there.';
    else if (blocked) why = 'Notifications are blocked for this page in the browser\'s settings. Allow them there, then come back.';

    const device = (d) => {
      const test = h('button', { class: 'btn small', type: 'button' }, 'Send a test');
      test.addEventListener('click', async () => {
        busy(true);
        try {
          await api('/v1/push/devices/' + d.id + '/test', { method: 'POST', timeout: 20000 });
          toast('Test sent. It should arrive within a few seconds.', 'ok');
        } catch (e) {
          toast(e.message, 'bad');
        }
        load();
      });
      const remove = h('button', { class: 'btn small', type: 'button' }, 'Remove');
      remove.addEventListener('click', async () => {
        const name = d.node || 'this device';
        const ok = await confirmDialog({ title: 'Stop notifying ' + name + '?', body: 'It can be turned on again from that device.', yes: 'Remove', kind: 'danger' });
        if (!ok) return;
        busy(true);
        try {
          if (d.id === mine) await turnOff(sub, mine);
          else await api('/v1/push/devices/' + d.id + '/remove', { method: 'POST' });
        } catch (e) {
          toast(e.message, 'bad');
        }
        load();
      });
      return h('div', { class: 'item' },
        h('div', { class: 'row between' },
          h('span', { class: 'title' }, d.node || 'A device', d.id === mine ? [' ', pill('this device')] : null),
          h('div', { class: 'row' }, test, remove)),
        h('div', { class: 'muted small' }, d.login || 'A tagged device', ' · turned on ', timeEl(d.added)));
    };

    fill(body,
      h('div', { class: 'card' }, h('div', { class: 'list' },
        h('div', { class: 'item' }, h('div', { class: 'row between' },
          h('div', {}, h('div', { class: 'title' }, 'Notify this device'), h('div', { class: 'muted small' }, why)),
          toggle)),
        r.devices.map(device))),
      has('alerts') ? null : h('p', { class: 'muted small' }, 'There are no alert rules yet, so there is nothing to be notified of.'));
  };
  load();
}

function drawSettings(view) {
  // How the page looks is this browser's own choice, and is always here.
  // The rest is the server's, and is here if the config allows it.
  const looks = h('div', { class: 'seg', role: 'group', 'aria-label': 'Appearance' });
  const drawLooks = () => fill(looks, [['device', 'Device'], ['light', 'Light'], ['dark', 'Dark']].map(([k, t]) => {
    const b = h('button', { type: 'button', 'aria-pressed': String(k === themeChoice()) }, t);
    b.addEventListener('click', () => { chooseTheme(k); drawLooks(); });
    return b;
  }));
  drawLooks();
  add(view, section('Appearance', null,
    h('div', { class: 'card' }, h('div', { class: 'list' }, h('div', { class: 'item' }, h('div', { class: 'row between' },
      h('div', {}, h('div', { class: 'title' }, 'Light or dark'),
        h('div', { class: 'muted small' }, 'Kept in this browser only.')),
      looks))))));
  if (has('push')) drawNotifications(view);
  if (!has('settings')) {
    add(view, section('Server settings', null, h('div', { class: 'empty' },
      'Nothing else can be changed from the page. To allow it, turn on [page_edits] in the config file on the server.')));
    return;
  }
  const body = h('div', {}, h('p', { class: 'muted' }, 'Loading…'));
  add(view, body);
  let stopped = false;
  state.cleanup.push(() => { stopped = true; });
  const wait = (msec) => new Promise((resolve) => setTimeout(resolve, msec));

  // comeBack waits for the agent to answer again after a change.
  const comeBack = async () => {
    for (let i = 0; i < 20 && !stopped; i++) {
      await wait(1000);
      try { await api('/v1/info'); break; } catch (e) { /* still starting */ }
    }
    if (stopped) return;
    await checkServer();
    if (state.page === 'settings') load();
  };

  const row = (sec, mayEdit) => {
    const button = h('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(!!sec.enabled),
      'aria-label': sec.label, title: sec.enabled ? 'Turn off' : 'Turn on', disabled: !mayEdit });
    button.addEventListener('click', async () => {
      if (!sec.enabled) {
        const ok = await confirmDialog({ title: 'Turn on ' + sec.label + '?',
          body: 'Every device on your tailnet will be able to see this. ' + sec.shows, yes: 'Turn on' });
        if (!ok) return;
      }
      for (const b of body.querySelectorAll('button')) b.disabled = true;
      try {
        await api('/v1/settings/sections/' + encodeURIComponent(sec.id) + '/' + (sec.enabled ? 'off' : 'on'), { method: 'POST' });
      } catch (e) {
        toast(e.message, 'bad');
        load();
        return;
      }
      toast(sec.label + ' is now ' + (sec.enabled ? 'off' : 'on') + '. The page reconnects in a moment.', 'ok');
      comeBack();
    });
    return h('div', { class: 'item' },
      h('div', { class: 'row between' },
        h('span', { class: 'title' }, sec.label),
        button),
      h('div', { class: 'muted small' }, sec.shows, sec.from_page ? ' Set from this page.' : ' Set in the config file.'));
  };

  // Something added from this page: its line in a list, with a way to
  // take it away again.
  const added = (what, path, entry, detail, mayEdit) => {
    const button = h('button', { class: 'btn small', type: 'button', disabled: !mayEdit }, 'Remove');
    button.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: 'Remove ' + entry.label + '?', body: 'This ' + what + ' was added from this page. Removing it cannot be undone, but you can add it again.', yes: 'Remove', kind: 'danger' });
      if (!ok) return;
      for (const b of body.querySelectorAll('button')) b.disabled = true;
      try {
        await api(path + '/' + encodeURIComponent(entry.id) + '/remove', { method: 'POST' });
      } catch (e) {
        toast(e.message, 'bad');
        load();
        return;
      }
      toast(entry.label + ' removed. The page reconnects in a moment.', 'ok');
      comeBack();
    });
    return h('div', { class: 'item' },
      h('div', { class: 'row between' }, h('span', { class: 'title' }, entry.label), button),
      h('div', { class: 'muted small mono' }, detail));
  };
  const addButton = (text, mayEdit, ask) => {
    const b = h('button', { class: 'btn small', type: 'button', disabled: !mayEdit }, text);
    b.addEventListener('click', async () => { if (await ask()) comeBack(); });
    return b;
  };
  const number = (text) => (text.trim() === '' ? null : Number(text));

  const addAlert = (options) => {
    const kinds = Object.fromEntries(options.alert_kinds.map((k) => [k.kind, k]));
    const needs = (what) => (v) => (kinds[v.kind] || {}).needs === what;
    const pick = (list) => list.map((id) => ({ value: id, label: id }));
    return formDialog({
      title: 'Add an alert rule', yes: 'Add',
      body: 'The rule is checked continuously. When it fires, it appears on the Alerts page and the timeline.',
      fields: [
        { name: 'label', label: 'Name', placeholder: 'e.g. Data disk nearly full' },
        { name: 'kind', label: 'Alert when', kind: 'select',
          options: options.alert_kinds.map((k) => ({ value: k.kind, disabled: !!k.unavailable,
            label: k.label + (k.unavailable ? ' (' + k.unavailable + ')' : '') })) },
        { name: 'above', label: 'Above', numeric: true, when: needs('above'),
          hint: 'A percentage, a load per core, or degrees C, depending on the rule.' },
        { name: 'mount', label: 'Disk', placeholder: 'e.g. /data', when: (v) => v.kind === 'disk.used_percent',
          hint: 'Where the disk is mounted. Leave empty to cover every disk.' },
        { name: 'unit', label: 'Service', kind: 'select', options: pick(options.units), when: needs('unit') },
        { name: 'container', label: 'Container', placeholder: 'The container\'s exact name', when: needs('container') },
        { name: 'job', label: 'Job', kind: 'select', options: pick(options.jobs), when: (v) => v.kind === 'job.failed' },
        { name: 'missed', label: 'Job', kind: 'select', options: pick(options.missable_jobs), when: (v) => v.kind === 'job.missed' },
        { name: 'check', label: 'Health check', kind: 'select', options: pick(options.checks), when: needs('check') },
        { name: 'for_seconds', label: 'For at least (seconds)', numeric: true, placeholder: '0',
          hint: 'How long the condition must hold before the alert fires. For CPU, load and service rules, use a minute or more so that brief spikes do not fire them.' },
      ],
      submit: async (v) => {
        const rule = { label: v.label, kind: v.kind };
        if (v.above !== undefined) rule.above = number(v.above);
        if (v.above !== undefined && rule.above !== null && !Number.isFinite(rule.above)) return 'Above must be a number.';
        const wait = number(v.for_seconds);
        if (wait !== null && !Number.isInteger(wait)) return 'The number of seconds must be a whole number.';
        if (wait) rule.for_seconds = wait;
        for (const k of ['mount', 'unit', 'container', 'check']) if (v[k]) rule[k] = v[k].trim();
        if (v.job || v.missed) rule.job = v.job || v.missed;
        await api('/v1/settings/alerts', { method: 'POST', body: rule });
        toast(v.label + ' added. The page reconnects in a moment.', 'ok');
        return '';
      },
    });
  };

  const addLog = (options) => formDialog({
    title: 'Add a log', yes: 'Add',
    body: 'Every device on your tailnet will be able to read it. Logs often hold secrets.',
    fields: [
      { name: 'label', label: 'Name', placeholder: 'e.g. My app' },
      { name: 'from', label: 'From', kind: 'select', options: [
        { value: 'journal_unit', label: 'A systemd unit\'s journal' },
        { value: 'container', disabled: !options.containers,
          label: 'A container\'s log' + (options.containers ? '' : ' (turn on [containers] in the config file first)') }] },
      { name: 'journal_unit', label: 'Unit', placeholder: 'e.g. myapp.service', when: (v) => v.from === 'journal_unit' },
      { name: 'container', label: 'Container', placeholder: 'The container\'s exact name', when: (v) => v.from === 'container' },
    ],
    submit: async (v) => {
      const log = { label: v.label };
      log[v.from] = (v[v.from] || '').trim();
      await api('/v1/settings/logs', { method: 'POST', body: log });
      toast(v.label + ' added. The page reconnects in a moment.', 'ok');
      return '';
    },
  });

  // What the helper says about a password is shown in the form, which
  // stays open for another try.
  const passwordProblem = (e) => (e instanceof ApiError && (e.code === 'password_wrong' || e.code === 'password_required' ||
    (e.status === 429 && /password/.test(e.message))) ? sentence(e.message) : null);
  const passwordField = { name: 'password', label: 'Password', kind: 'password',
    hint: 'Set on the server with: sudo tailcoat password set' };

  const ACTION_KINDS = [
    ['systemd.restart', 'Restart a service'], ['systemd.start', 'Start a service'], ['systemd.stop', 'Stop a service'],
    ['systemd.reload', 'Reload a service'], ['container.restart', 'Restart a container'], ['container.start', 'Start a container'],
    ['container.stop', 'Stop a container'], ['command', 'Run a command'], ['power.reboot', 'Reboot the server'],
    ['power.shutdown', 'Shut the server down'],
  ];
  const addAction = () => formDialog({
    title: 'Add an action', yes: 'Add',
    body: 'Every device on your tailnet will be able to run it from the Actions page.',
    fields: [
      { name: 'label', label: 'Name', placeholder: 'e.g. Restart the web server' },
      { name: 'kind', label: 'What it does', kind: 'select', options: ACTION_KINDS.map(([value, label]) => ({ value, label })) },
      { name: 'unit', label: 'Unit', placeholder: 'e.g. nginx.service', when: (v) => v.kind.startsWith('systemd.') },
      { name: 'container', label: 'Container', placeholder: 'The container\'s exact name', when: (v) => v.kind.startsWith('container.') },
      { name: 'run', label: 'Command', kind: 'lines', placeholder: 'e.g.\n/usr/local/bin/backup.sh\n--full', when: (v) => v.kind === 'command',
        hint: 'One per line: the program\'s full path, then each argument. No shell is used, so do not quote anything.' },
      { name: 'user', label: 'Run as', placeholder: 'A user on the server, or root', when: (v) => v.kind === 'command',
        hint: 'To run as root, the program and every directory above it must be owned by root and writable by no one else.' },
      { name: 'timeout_seconds', label: 'Timeout (seconds)', numeric: true, placeholder: '60', when: (v) => v.kind === 'command' },
      { name: 'delay_seconds', label: 'Delay before going down (seconds)', numeric: true, placeholder: '60', when: (v) => v.kind.startsWith('power.'),
        hint: 'It can be cancelled from the page until then.' },
      passwordField,
    ],
    submit: async (v) => {
      if (!v.password) return 'Enter the password.';
      const action = { password: v.password, label: v.label, kind: v.kind };
      for (const k of ['unit', 'container', 'user']) if (v[k]) action[k] = v[k].trim();
      if (v.run !== undefined) action.run = v.run.split('\n').map((line) => line.trim()).filter((line) => line !== '');
      for (const k of ['timeout_seconds', 'delay_seconds']) {
        if (v[k] === undefined) continue;
        const n = number(v[k]);
        if (n !== null && !Number.isInteger(n)) return 'The number of seconds must be a whole number.';
        if (n) action[k] = n;
      }
      try {
        await api('/v1/settings/actions', { method: 'POST', body: action });
      } catch (e) {
        const words = passwordProblem(e);
        if (words === null) throw e;
        return words;
      }
      toast(v.label + ' added. The page reconnects in a moment.', 'ok');
      return '';
    },
  });

  // An action added from this page. Taking it away needs the password,
  // as adding it did.
  const addedAction = (a, mayEdit) => {
    const button = h('button', { class: 'btn small', type: 'button', disabled: !mayEdit }, 'Remove');
    button.addEventListener('click', async () => {
      const gone = await formDialog({
        title: 'Remove ' + a.label + '?', yes: 'Remove', kind: 'danger',
        body: 'This action was added from this page. Removing it cannot be undone, but you can add it again.',
        fields: [passwordField],
        submit: async (v) => {
          if (!v.password) return 'Enter the password.';
          try {
            await api('/v1/settings/actions/' + encodeURIComponent(a.id) + '/remove', { method: 'POST', body: { password: v.password } });
          } catch (e) {
            const words = passwordProblem(e);
            if (words === null) throw e;
            return words;
          }
          toast(a.label + ' removed. The page reconnects in a moment.', 'ok');
          return '';
        },
      });
      if (gone) comeBack();
    });
    const kind = (ACTION_KINDS.find(([value]) => value === a.kind) || [a.kind, a.kind])[1];
    return h('div', { class: 'item' },
      h('div', { class: 'row between' }, h('span', { class: 'title' }, a.label), button),
      h('div', { class: 'muted small' }, kind, a.what ? ': ' : '', a.what ? h('span', { class: 'mono' }, a.what) : null));
  };

  const load = async () => {
    let r;
    try { r = await api('/v1/settings'); } catch (e) { fill(body, failure(e)); return; }
    const none = (what) => h('p', { class: 'muted small' }, 'No ' + what + ' added from this page. Those in the config file are not listed here.');
    fill(body,
      r.problem ? note('The settings changed from this page could not be read, so the server is ignoring them. Its log says why. The next change made here replaces them.', 'warn') : null,
      r.may_edit ? null : note('Your account can view these settings but not change them.', 'warn'),
      section('What the page shows', null,
        h('div', { class: 'card' }, h('div', { class: 'list' }, r.sections.map((sec) => row(sec, r.may_edit)))),
        h('p', { class: 'muted small' }, 'Whatever is on can be seen by every device on your tailnet. Each change is recorded in the audit log with who made it.')),
      section('Alert rules', addButton('Add a rule', r.may_edit, () => addAlert(r.options)),
        r.alerts.length ? h('div', { class: 'card' }, h('div', { class: 'list' },
          r.alerts.map((a) => added('rule', '/v1/settings/alerts', a, a.rule, r.may_edit)))) : none('alert rules')),
      section('Logs', addButton('Add a log', r.may_edit, () => addLog(r.options)),
        r.logs.length ? h('div', { class: 'card' }, h('div', { class: 'list' },
          r.logs.map((l) => added('log', '/v1/settings/logs', l, l.journal_unit || ('container ' + l.container), r.may_edit)))) : none('logs')),
      section('Actions', addButton('Add an action', r.may_edit && r.options.actions && r.options.password_set, addAction),
        !r.options.actions ? h('p', { class: 'muted small' }, 'To add actions here, set actions = true under [page_edits] in the config file. Adding one requires the server\'s password.')
          : !r.options.password_set ? note('Set a password on the server before adding actions here: sudo tailcoat password set', 'warn') : null,
        r.actions.length ? h('div', { class: 'card' }, h('div', { class: 'list' }, r.actions.map((a) => addedAction(a, r.may_edit))))
          : r.options.actions ? none('actions') : null));
  };
  load();
}

// ---------- Start ----------

async function start() {
  try {
    state.info = await api('/v1/info');
  } catch (e) {
    fill(document.getElementById('view'), failure(e));
    setTimeout(start, 5000);
    return;
  }
  showInfo();
  window.addEventListener('hashchange', route);
  route();
  // A waiting reboot is shown on every page, and alerts firing on the nav.
  // Each poll asks whether its section is enabled every time, since the
  // config can change while the tab is open.
  const pollActions = async () => {
    // The actions page polls for itself.
    if (has('actions') && !document.hidden && state.page !== 'actions') await loadActions();
    setTimeout(pollActions, 10000);
  };
  pollActions();
  const pollAlerts = async () => {
    if (has('alerts') && !document.hidden) {
      try { const r = await api('/v1/alerts'); if (r.firing_count !== state.firing) { state.firing = r.firing_count; drawNav(); } } catch (e) { /* shown elsewhere */ }
    }
    setTimeout(pollAlerts, 30000);
  };
  pollAlerts();
  setInterval(checkServer, 60000);
  document.addEventListener('visibilitychange', () => {
    // A tab put in the background with an update waiting reloads then,
    // unseen. One brought back checks at once.
    if (document.hidden) { if (updated) location.reload(); } else checkServer();
  });
}

// showInfo puts what /v1/info says on the page.
function showInfo() {
  const info = state.info;
  for (const el of document.querySelectorAll('.hostname')) el.textContent = info.hostname;
  const you = info.you;
  if (you) fill(document.getElementById('you'), (you.login || you.name || 'A tagged device') + ' · ' + you.node);
  document.getElementById('version').textContent = 'Tailcoat ' + info.agent_version;
  // Under the server's name, a line that opens into the other servers.
  const others = otherServers();
  fill(document.getElementById('servers'), others.length ? h('details', { class: 'others' },
    h('summary', {}, h('span', {}, 'Other servers'), icon('chevron')),
    h('div', { class: 'links' }, others.map((sv) => serverLink(sv, 'nav-item')))) : null);
}

document.addEventListener('DOMContentLoaded', start);
