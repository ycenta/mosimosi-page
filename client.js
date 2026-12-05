'use strict';

// mosimosi client: talks to the agent through Ably only, so it works from
// anywhere. Opened with #r=<room>&t=<token> (or &k=<restricted key>), it keeps
// those in this browser and asks for the password once. Every message is
// sealed with AES-GCM (key derived from the password); see src/agent.rs.

const ABLY = window.MOSIMOSI_ABLY || 'https://main.realtime.ably.net';
const STORE = 'mosimosi.client';
const PBKDF2_ITERATIONS = 210000;
const CHUNK = 60000;
const STALE_MS = 10 * 60 * 1000;
const RENEW_AFTER_MS = 4 * 3600 * 1000;
const MAX_IMAGE_SIDE = 1600;

const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder();
const randomId = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => (b % 36).toString(36)).join('');
function toBase64(bytes) {
  let text = '';
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(text);
}
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value == null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key in el && typeof value !== 'string') el[key] = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function tokenTimes(token) {
  try {
    const claims = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    return { iat: claims.iat * 1000, exp: claims.exp * 1000 };
  } catch {
    return { iat: 0, exp: 0 };
  }
}

// ------------------------------------------------------------------ storage

function loadSaved() {
  let saved = null;
  try {
    saved = JSON.parse(localStorage.getItem(STORE) || 'null');
  } catch {
    // starts over
  }
  const hash = new URLSearchParams(location.hash.slice(1));
  const room = hash.get('r');
  if (room && /^[a-z0-9]{12,40}$/.test(room) && (hash.get('t') || hash.get('k'))) {
    const same = saved && saved.room === room;
    const token = hash.get('t') || '';
    const keepToken = same && saved.token && tokenTimes(saved.token).exp > tokenTimes(token).exp;
    saved = {
      ...(same ? saved : {}),
      room,
      name: hash.get('n') || (same && saved.name) || '',
      token: keepToken ? saved.token : token,
      key: hash.get('k') || '',
      client: (same && saved.client) || randomId(20),
    };
    localStorage.setItem(STORE, JSON.stringify(saved));
    // The link holds credentials: keep them out of the address bar and history.
    history.replaceState(null, '', location.pathname + location.search);
  }
  return saved && saved.room ? saved : null;
}

const save = () => localStorage.setItem(STORE, JSON.stringify(app.saved));

// ------------------------------------------------------------------ crypto

// WebCrypto exists only on https:// pages and localhost; elsewhere (the page the
// agent serves on the local network) fallback-crypto.js does the same in JavaScript.
const subtle = (globalThis.crypto && crypto.subtle) || null;
const fallback = () => {
  if (!globalThis.MosiFallbackCrypto) throw new Error('Chiffrement indisponible sur cette page (fallback-crypto.js manquant)');
  return globalThis.MosiFallbackCrypto;
};

/** A key: the raw bytes, plus the WebCrypto key when there is one. */
async function makeKey(raw) {
  return { raw, web: subtle ? await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']) : null };
}

async function deriveKey(password, room) {
  const salt = encoder.encode(`mosimosi:${room}`);
  if (!subtle) {
    // Lets the "Vérification…" message paint before the (short) blocking work.
    await new Promise((resolve) => setTimeout(resolve, 30));
    return makeKey(fallback().pbkdf2(encoder.encode(password), salt, PBKDF2_ITERATIONS, 32));
  }
  const base = await subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' }, base, 256);
  return makeKey(new Uint8Array(bits));
}

async function seal(key, value, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = encoder.encode(JSON.stringify(value));
  const ad = encoder.encode(aad);
  const body = key.web
    ? new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, key.web, plain))
    : fallback().gcmEncrypt(key.raw, iv, plain, ad);
  const out = new Uint8Array(12 + body.byteLength);
  out.set(iv);
  out.set(body, 12);
  return toBase64(out);
}

async function unseal(key, text, aad) {
  try {
    const raw = fromBase64(text);
    const iv = raw.slice(0, 12);
    const ad = encoder.encode(aad);
    const body = key.web
      ? new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: ad }, key.web, raw.subarray(12)))
      : fallback().gcmDecrypt(key.raw, iv, raw.subarray(12), ad);
    return body ? JSON.parse(new TextDecoder().decode(body)) : null;
  } catch {
    return null;
  }
}

// ------------------------------------------------------------------ Ably

const app = {
  saved: null,
  key: null,
  source: null,
  pending: new Map(),
  chunks: new Map(),
  manifest: null,
  lastState: 0,
};

const channel = (suffix) => `mosi:${app.saved.room}:${suffix}`;
const authHeader = () => (app.saved.key ? `Basic ${btoa(app.saved.key)}` : `Bearer ${app.saved.token}`);

function expired() {
  return !app.saved.key && Date.now() > tokenTimes(app.saved.token).exp;
}

function connect() {
  if (app.source) app.source.close();
  if (expired()) return notice('Le lien a expiré (plus de 24 h sans ouvrir cette page). Ouvre un nouveau lien depuis l’interface de la Pi.', 'error');
  const params = new URLSearchParams({ v: '1.2', channels: [channel('s'), channel(`r:${app.saved.client}`)].join(',') });
  if (app.saved.key) params.set('key', app.saved.key);
  else params.set('accessToken', app.saved.token);
  const source = new EventSource(`${ABLY}/sse?${params}`);
  app.source = source;
  app.opened = new Promise((resolve) => source.addEventListener('open', resolve, { once: true }));
  source.addEventListener('message', (event) => {
    let message;
    try {
      message = JSON.parse(event.data);
    } catch {
      return;
    }
    onMessage(message).catch(() => {});
  });
  source.addEventListener('error', (event) => {
    let error = null;
    try {
      error = event.data ? JSON.parse(event.data) : null;
    } catch {
      // network error: EventSource retries on its own
    }
    if (error && (error.code === 40142 || error.statusCode === 401)) {
      source.close();
      notice('Accès Ably refusé ou expiré. Ouvre un nouveau lien depuis l’interface de la Pi.', 'error');
    }
  });
}

/** Chunked texts: #<id>:<i>/<n>:<part>. */
function assemble(sender, data) {
  if (!data.startsWith('#')) return data;
  const match = /^#([a-z0-9]+):(\d+)\/(\d+):([\s\S]*)$/.exec(data);
  if (!match) return null;
  const [, id, i, n, part] = match;
  const key = `${sender}:${id}`;
  const entry = app.chunks.get(key) || { parts: new Array(Number(n)), got: 0, at: Date.now() };
  if (entry.parts[i] === undefined) entry.got += 1;
  entry.parts[i] = part;
  app.chunks.set(key, entry);
  if (entry.got < entry.parts.length) return null;
  app.chunks.delete(key);
  return entry.parts.join('');
}

async function onMessage(message) {
  if (message.name === 'denied') {
    for (const [, waiter] of app.pending) waiter.reject(new Error('denied'));
    app.pending.clear();
    return;
  }
  if (!app.key || typeof message.data !== 'string') return;
  const text = assemble(message.name, message.data);
  if (!text) return;
  if (message.name === 'state') {
    const state = await unseal(app.key, text, 'state');
    if (state) {
      app.lastState = Date.now();
      setManifest(state.manifest);
    }
  } else if (message.name === 'reply') {
    const reply = await unseal(app.key, text, `reply:${app.saved.client}`);
    const waiter = reply && app.pending.get(reply.id);
    if (waiter) {
      app.pending.delete(reply.id);
      app.lastState = Date.now();
      waiter.resolve(reply);
    }
  }
  showOnline();
}

async function publish(data) {
  const parts = [];
  if (data.length <= CHUNK) parts.push(data);
  else {
    const id = randomId(10);
    const n = Math.ceil(data.length / CHUNK);
    for (let i = 0; i < n; i++) parts.push(`#${id}:${i}/${n}:${data.slice(i * CHUNK, (i + 1) * CHUNK)}`);
  }
  for (const part of parts) {
    const response = await fetch(`${ABLY}/channels/${encodeURIComponent(channel('c'))}/messages`, {
      method: 'POST',
      headers: { Authorization: authHeader(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: app.saved.client, data: part }),
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error((body.error && body.error.message) || `Ably HTTP ${response.status}`);
    }
  }
}

/** One request to the agent; resolves with {status, data}. */
async function call(op, extra = {}, key = app.key, timeoutMs = 30000) {
  if (expired()) throw new Error('Le lien a expiré : ouvre-en un nouveau depuis la Pi.');
  await Promise.race([app.opened, new Promise((r) => setTimeout(r, 8000))]);
  const id = randomId(16);
  const sealed = await seal(key, { id, t: Date.now(), op, ...extra }, `cmd:${app.saved.client}`);
  const reply = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      app.pending.delete(id);
      reject(new Error('Pas de réponse. La Pi est-elle allumée et connectée ?'));
    }, timeoutMs);
    app.pending.set(id, {
      resolve: (value) => (clearTimeout(timer), resolve(value)),
      reject: (error) => (clearTimeout(timer), reject(error)),
    });
  });
  await publish(sealed);
  return reply;
}

async function renewToken() {
  if (app.saved.key || !app.key) return;
  if (Date.now() - tokenTimes(app.saved.token).iat < RENEW_AFTER_MS) return;
  try {
    const reply = await call('token');
    if (reply.data && reply.data.token) {
      app.saved.token = reply.data.token;
      save();
      connect();
    }
  } catch {
    // next time
  }
}

// ------------------------------------------------------------------ screens

function show(name) {
  for (const screen of document.querySelectorAll('.screen')) screen.hidden = screen.id !== `screen-${name}`;
  $('menu').hidden = name !== 'main';
}

function notice(text, kind = '') {
  const el = $('notice');
  el.hidden = !text;
  el.textContent = text || '';
  el.className = `notice ${kind}`;
  if (text) show('main');
}

function showOnline() {
  const el = $('online');
  el.hidden = false;
  const fresh = app.lastState && Date.now() - app.lastState < STALE_MS;
  el.className = `online ${fresh ? 'on' : 'off'}`;
  el.querySelector('.label').textContent = fresh ? 'en ligne' : 'hors ligne ?';
}
setInterval(showOnline, 30000);

async function unlock(event) {
  event.preventDefault();
  const button = event.target.querySelector('button');
  const msg = $('unlock-msg');
  button.disabled = true;
  msg.textContent = 'Vérification…';
  try {
    const key = await deriveKey($('password').value.trim(), app.saved.room);
    app.key = key;
    const reply = await call('manifest', {}, key);
    app.saved.aes = toBase64(key.raw);
    save();
    setManifest(reply.data);
    $('password').value = '';
    msg.textContent = '';
    show('main');
    renewToken();
  } catch (error) {
    app.key = null;
    msg.textContent = error.message === 'denied' ? 'Mot de passe incorrect.' : error.message;
  } finally {
    button.disabled = false;
  }
}

// ------------------------------------------------------------------ flows

function setManifest(manifest) {
  if (!manifest) return;
  const before = JSON.stringify(app.manifest);
  app.manifest = manifest;
  app.saved.manifest = manifest;
  save();
  $('title').textContent = manifest.name || app.saved.name || 'mosimosi';
  if (before !== JSON.stringify(manifest)) renderFlows();
}

function renderFlows() {
  const list = $('flows');
  const flows = (app.manifest && app.manifest.flows) || [];
  list.replaceChildren(...flows.map(flowCard));
  if (!flows.length) list.append(h('div', { class: 'card center muted' }, 'Aucun flow actif sur la Pi.'));
}

/** Old agents sent a single input {type, label…}; newer ones send {fields, submit}. */
function fieldsOf(input) {
  if (!input) return [];
  if (Array.isArray(input.fields)) return input.fields;
  if (!input.type || input.type === 'none') return [];
  return [{ name: 'input', type: input.type, label: input.label, placeholder: input.placeholder, required: input.required }];
}

function choicesOf(field) {
  return String(field.options || '')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [value, label] = line.split('|');
      return { value: value.trim(), label: (label || value).trim() };
    });
}

/** One form control; returns { el, read(), reset() }. */
function widget(field, card) {
  const label = field.label || field.name;
  if (field.type === 'textarea') {
    const el = h('textarea', { placeholder: field.placeholder || '', rows: 3 });
    return { el: h('label', { class: 'field' }, h('span', { class: 'label' }, label), el), read: () => el.value, reset: () => (el.value = ''), input: el };
  }
  if (field.type === 'number') {
    const el = h('input', { type: 'number', inputmode: 'decimal', step: 'any', placeholder: field.placeholder || '' });
    return { el: h('label', { class: 'field' }, h('span', { class: 'label' }, label), el), read: () => (el.value === '' ? null : Number(el.value)), reset: () => (el.value = ''), input: el };
  }
  if (field.type === 'toggle') {
    const box = h('input', { type: 'checkbox' });
    return { el: h('label', { class: 'toggle' }, h('span', {}, label), h('span', { class: 'switch' }, box, h('span', { class: 'knob' }))), read: () => box.checked, reset: () => {}, input: box };
  }
  if (field.type === 'select') {
    const el = h('select', {}, choicesOf(field).map((c) => h('option', { value: c.value }, c.label)));
    return { el: h('label', { class: 'field' }, h('span', { class: 'label' }, label), el), read: () => el.value, reset: () => {}, input: el };
  }
  if (field.type === 'image') {
    const file = h('input', { type: 'file', accept: 'image/*', hidden: true });
    const preview = h('img', { class: 'preview', hidden: true });
    const pick = h('button', { type: 'button', class: 'btn' }, 'Choisir une photo');
    let image = null;
    pick.addEventListener('click', () => file.click());
    file.addEventListener('change', async () => {
      if (!file.files[0]) return;
      pick.textContent = 'Préparation…';
      try {
        image = await shrink(file.files[0]);
        preview.src = `data:${image.mime};base64,${image.data}`;
        preview.hidden = false;
        pick.textContent = 'Changer de photo';
      } catch (error) {
        pick.textContent = 'Choisir une photo';
        alert(error.message);
      }
    });
    return {
      el: h('div', { class: 'field image-in' }, h('span', { class: 'label' }, label), preview, pick, file),
      read: () => image,
      reset: () => ((image = null), (preview.hidden = true), (file.value = ''), (pick.textContent = 'Choisir une photo')),
      input: pick,
    };
  }
  const el = h('input', { placeholder: field.placeholder || '', enterkeyhint: 'send' });
  return { el: h('label', { class: 'field' }, h('span', { class: 'label' }, label), el), read: () => el.value, reset: () => (el.value = ''), input: el };
}

function flowCard(flow) {
  const result = h('div', { class: 'result' });
  const input = flow.input || {};
  const fields = fieldsOf(input);
  let control;

  const run = async (value, button) => {
    if (button) button.disabled = true;
    card.classList.add('busy');
    result.replaceChildren(h('div', { class: 'spinner' }));
    const slow = fields.some((f) => f.type === 'image');
    try {
      const reply = await call('run', { route: flow.route, value }, app.key, slow ? 120000 : 60000);
      renderResult(result, reply.data || {});
      return reply.data && reply.data.ok;
    } catch (error) {
      if (error.message === 'denied') {
        lockNow('Le mot de passe a changé sur la Pi.');
        return false;
      }
      result.replaceChildren(h('p', { class: 'error' }, error.message));
      return false;
    } finally {
      if (button) button.disabled = false;
      card.classList.remove('busy');
      renewToken();
    }
  };

  if (!fields.length) {
    const button = h('button', { class: 'btn primary wide', onclick: () => run(null, button) }, input.submit || input.label || 'Lancer');
    control = button;
  } else if (fields.length === 1 && fields[0].type === 'toggle') {
    // A lone switch sends itself.
    const field = fields[0];
    const stateKey = `toggle:${flow.route}`;
    const w = widget(field);
    w.input.checked = (app.saved.toggles || {})[stateKey] === true;
    w.input.addEventListener('change', async () => {
      w.input.disabled = true;
      const ok = await run({ [field.name]: w.input.checked });
      if (ok) {
        app.saved.toggles = { ...(app.saved.toggles || {}), [stateKey]: w.input.checked };
        save();
      } else w.input.checked = !w.input.checked;
      w.input.disabled = false;
    });
    control = w.el;
  } else {
    const widgets = fields.map((field) => [field, widget(field)]);
    const button = h('button', { class: 'btn primary wide' }, input.submit || 'Envoyer');
    const submit = async (event) => {
      event.preventDefault();
      const value = {};
      for (const [field, w] of widgets) {
        const v = w.read();
        if (field.required && (v === null || v === undefined || (typeof v === 'string' && !v.trim()))) {
          result.replaceChildren(h('p', { class: 'error' }, `« ${field.label || field.name} » est requis`));
          w.input.focus();
          return;
        }
        value[field.name] = v;
      }
      if (await run(value, button)) {
        for (const [field, w] of widgets) if (field.type !== 'toggle' && field.type !== 'select') w.reset();
      }
    };
    const single = fields.length === 1 && fields[0].type === 'text';
    control = h(
      'form',
      { class: `send ${single ? 'single' : ''}`, onsubmit: submit },
      single ? h('div', { class: 'send-row' }, widgets[0][1].el, h('button', { class: 'btn primary' }, input.submit || 'Envoyer')) : [widgets.map(([, w]) => w.el), button],
    );
  }

  const card = h(
    'article',
    { class: 'card flow' },
    h('header', {}, h('h2', {}, flow.name), flow.description ? h('p', { class: 'muted' }, flow.description) : null),
    control,
    result,
  );
  return card;
}

function renderResult(container, data) {
  if (!data.ok) return container.replaceChildren(h('p', { class: 'error' }, data.error || 'Échec'));
  const output = data.output || { type: 'none' };
  const meta = h('span', { class: 'meta' }, `${data.ms} ms`);
  let body;
  if (output.type === 'text') body = output.value ? h('pre', {}, output.value) : h('p', { class: 'ok' }, '✓ Fait');
  else if (output.type === 'json') body = h('pre', {}, JSON.stringify(output.value, null, 2));
  else if (output.type === 'image') body = h('img', { class: 'out', src: `data:${output.mime};base64,${output.data}` });
  else body = h('p', { class: 'ok' }, '✓ Fait');
  const logs = (data.logs || []).map((log, i) =>
    h('details', { class: 'log' }, h('summary', {}, `${i + 1}. ${log.kind} ${log.name || ''} · ${log.status} · ${log.ms} ms`), h('pre', {}, log.output || log.error || ''), log.console ? h('pre', {}, log.console) : null),
  );
  container.replaceChildren(body, ...logs, meta);
}

/** Downscales a photo to fit Ably comfortably (JPEG, 1600 px max). */
async function shrink(file) {
  const bitmap = await createImageBitmap(file).catch(() => null);
  if (!bitmap) throw new Error('Image illisible');
  const scale = Math.min(1, MAX_IMAGE_SIDE / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  canvas.getContext('2d').drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.85));
  const data = toBase64(new Uint8Array(await blob.arrayBuffer()));
  return { mime: 'image/jpeg', data };
}

// ------------------------------------------------------------------ menu & boot

function lockNow(message) {
  app.key = null;
  delete app.saved.aes;
  save();
  show('lock');
  $('unlock-msg').textContent = message || '';
}

$('unlock').addEventListener('submit', unlock);
$('menu').addEventListener('click', () => ($('sheet').hidden = false));
$('close-sheet').addEventListener('click', () => ($('sheet').hidden = true));
$('sheet').addEventListener('click', (e) => e.target.id === 'sheet' && ($('sheet').hidden = true));
$('refresh').addEventListener('click', async () => {
  $('sheet').hidden = true;
  try {
    setManifest((await call('manifest')).data);
    notice('');
  } catch (error) {
    notice(error.message, 'error');
  }
});
$('lock').addEventListener('click', () => {
  $('sheet').hidden = true;
  lockNow();
});
$('forget').addEventListener('click', () => {
  if (!confirm('Oublier cette machine sur cet appareil ?')) return;
  localStorage.removeItem(STORE);
  location.reload();
});
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && app.key) {
    call('manifest').then((r) => setManifest(r.data)).catch(() => {});
    renewToken();
  }
});

async function boot() {
  app.saved = loadSaved();
  if (!app.saved) return show('nolink');
  $('title').textContent = app.saved.name || 'mosimosi';
  connect();
  if (!app.saved.aes) return show('lock');
  app.key = await makeKey(fromBase64(app.saved.aes));
  if (app.saved.manifest) setManifest(app.saved.manifest);
  show('main');
  showOnline();
  try {
    setManifest((await call('manifest')).data);
    renewToken();
  } catch (error) {
    if (error.message === 'denied') lockNow('Le mot de passe a changé sur la Pi.');
    else notice(error.message, 'error');
  }
}

// A new link opened in an already open page.
window.addEventListener('hashchange', () => location.reload());

boot();
