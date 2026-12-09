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
    // x = the encryption key itself (base64url): the page is unlocked straight away.
    const x = hash.get('x');
    // e = when that temporary access ends (unix seconds).
    if (x && /^[A-Za-z0-9_-]{43}$/.test(x)) {
      saved.aes = btoa(atob(x.replace(/-/g, '+').replace(/_/g, '/') + '='));
      saved.exp = Number(hash.get('e')) || 0;
    }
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
  const channels = [channel('s'), channel(`r:${app.saved.client}`)];
  const notes = notesRoom();
  if (notes) channels.push(`${notes}::$chat`);
  app.connectedNotes = notes;
  const params = new URLSearchParams({ v: '1.2', channels: channels.join(',') });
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
  if (message.name === 'chat.message') return onNote(message);
  if (message.name === 'denied' || message.name === 'expired') {
    for (const [, waiter] of app.pending) waiter.reject(new Error(message.name));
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
  // A temporary link's key: the agent needs its end to find it ("~<end>~<sealed>").
  const temporary = key === app.key && app.saved.exp;
  if (temporary && Date.now() / 1000 >= app.saved.exp) throw new Error('expired');
  let sealed = await seal(key, { id, t: Date.now(), op, ...extra }, `cmd:${app.saved.client}`);
  if (temporary) sealed = `~${app.saved.exp}~${sealed}`;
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

function notice(text) {
  const el = $('notice');
  el.hidden = !text;
  el.textContent = text || '';
  if (text) show('main');
}

function showOnline() {
  const el = $('online');
  el.hidden = false;
  const fresh = app.lastState && Date.now() - app.lastState < STALE_MS;
  el.className = `status-chip ${fresh ? 'on' : 'off'}`;
  el.querySelector('.label').textContent = fresh ? 'En ligne' : 'Hors ligne ?';
  el.title = fresh ? 'La machine a répondu récemment' : 'Pas de nouvelles de la machine depuis plus de 10 minutes';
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
    delete app.saved.exp;
    save();
    setManifest(reply.data);
    $('password').value = '';
    msg.textContent = '';
    show('main');
    renewToken();
  } catch (error) {
    app.key = null;
    msg.textContent =
      error.message === 'denied' ? 'Mot de passe incorrect.'
      : error.message === 'expired' ? 'Cette machine n’accepte que les QR codes temporaires : scanne-en un (mosimosi status).'
      : error.message;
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
  // A notes room appeared or changed: listen to it too.
  if (app.source && (notesRoom() || '') !== (app.connectedNotes || '')) connect();
}

function renderFlows() {
  const list = $('flows');
  const flows = (app.manifest && app.manifest.flows) || [];
  list.replaceChildren(...(notesRoom() ? [notesCard()] : []), ...flows.map(flowCard));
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

// Material icons (Apache 2.0), inline so the page loads nothing from elsewhere.
const ICONS = {
  send: 'M2.01 21L23 12 2.01 3 2 10l15 2-15 2z',
  photo: 'M12 15.2a3.2 3.2 0 100-6.4 3.2 3.2 0 000 6.4zM9 2L7.17 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2h-3.17L15 2H9zm3 15c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5z',
  check: 'M9 16.17L4.83 12l-1.42 1.42L9 19 21 7l-1.41-1.41z',
  done: 'M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z',
  error: 'M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z',
  play: 'M8 5v14l11-7z',
};
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}

/** An outlined text field with a floating label; the flow's example goes below as supporting text. */
function textField(control, label, support) {
  return h('label', { class: 'text-field' }, control, h('span', { class: 'text-field-label' }, label), support ? h('span', { class: 'text-field-support' }, support) : null);
}

/** One form control; returns { el, read(), reset(), input }. */
function widget(field) {
  const label = field.label || field.name;
  const support = field.placeholder ? `Ex. ${field.placeholder}` : null;
  if (field.type === 'textarea') {
    const el = h('textarea', { placeholder: ' ', rows: 3 });
    return { el: textField(el, label, support), read: () => el.value, reset: () => (el.value = ''), input: el };
  }
  if (field.type === 'number') {
    const el = h('input', { type: 'number', inputmode: 'decimal', step: 'any', placeholder: ' ' });
    return { el: textField(el, label, support), read: () => (el.value === '' ? null : Number(el.value)), reset: () => (el.value = ''), input: el };
  }
  if (field.type === 'toggle') {
    const box = h('input', { type: 'checkbox', role: 'switch' });
    const handle = h('span', { class: 'handle' }, icon('check'));
    return {
      el: h('label', { class: 'switch-row' }, h('span', { class: 'switch-label' }, label), h('span', { class: 'switch' }, box, h('span', { class: 'track' }), handle)),
      read: () => box.checked,
      reset: () => {},
      input: box,
    };
  }
  if (field.type === 'select') {
    const el = h('select', {}, choicesOf(field).map((c) => h('option', { value: c.value }, c.label)));
    return { el: textField(el, label, null), read: () => el.value, reset: () => {}, input: el };
  }
  if (field.type === 'image') {
    const file = h('input', { type: 'file', accept: 'image/*', hidden: true });
    const preview = h('img', { class: 'preview', alt: '', hidden: true });
    const text = h('span', {}, 'Choisir une photo');
    const pick = h('button', { type: 'button', class: 'outlined-button' }, icon('photo'), text);
    let image = null;
    pick.addEventListener('click', () => file.click());
    file.addEventListener('change', async () => {
      if (!file.files[0]) return;
      text.textContent = 'Préparation…';
      try {
        image = await shrink(file.files[0]);
        preview.src = `data:${image.mime};base64,${image.data}`;
        preview.hidden = false;
        text.textContent = 'Changer de photo';
      } catch (error) {
        text.textContent = 'Choisir une photo';
        alert(error.message);
      }
    });
    return {
      el: h('div', { class: 'image-field' }, h('span', { class: 'field-title' }, label), preview, pick, file),
      read: () => image,
      reset: () => ((image = null), (preview.hidden = true), (file.value = ''), (text.textContent = 'Choisir une photo')),
      input: pick,
    };
  }
  const el = h('input', { placeholder: ' ', enterkeyhint: 'send', autocomplete: 'off' });
  return { el: textField(el, label, support), read: () => el.value, reset: () => (el.value = ''), input: el };
}

function showError(container, message) {
  container.replaceChildren(h('div', { class: 'result-error', role: 'alert' }, icon('error'), h('div', { class: 'result-body' }, message)));
}

function flowCard(flow) {
  const result = h('div', { class: 'result', 'aria-live': 'polite' });
  const input = flow.input || {};
  const fields = fieldsOf(input);
  let control;

  const run = async (value, button) => {
    if (button) button.disabled = true;
    card.classList.add('busy');
    const slow = fields.some((f) => f.type === 'image');
    try {
      const reply = await call('run', { route: flow.route, value }, app.key, slow ? 120000 : 60000);
      renderResult(result, reply.data || {});
      return reply.data && reply.data.ok;
    } catch (error) {
      if (accessLost(error)) return false;
      showError(result, error.message);
      return false;
    } finally {
      if (button) button.disabled = false;
      card.classList.remove('busy');
      renewToken();
    }
  };

  if (!fields.length) {
    const button = h('button', { class: 'filled-button wide', onclick: () => run(null, button) }, icon('play'), input.submit || input.label || 'Lancer');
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
    const single = fields.length === 1 && fields[0].type === 'text';
    const button = single
      ? h('button', { class: 'send-fab', 'aria-label': input.submit || 'Envoyer', title: input.submit || 'Envoyer' }, icon('send'))
      : h('button', { class: 'filled-button wide' }, icon('send'), input.submit || 'Envoyer');
    const submit = async (event) => {
      event.preventDefault();
      const value = {};
      for (const [field, w] of widgets) {
        w.el.classList.remove('invalid');
        const v = w.read();
        if (field.required && (v === null || v === undefined || (typeof v === 'string' && !v.trim()))) {
          w.el.classList.add('invalid');
          showError(result, `Remplis « ${field.label || field.name} » avant d’envoyer.`);
          w.input.focus();
          return;
        }
        value[field.name] = v;
      }
      if (await run(value, button)) {
        for (const [field, w] of widgets) if (field.type !== 'toggle' && field.type !== 'select') w.reset();
      }
    };
    control = h(
      'form',
      { onsubmit: submit },
      single ? h('div', { class: 'inline-send' }, widgets[0][1].el, button) : [widgets.map(([, w]) => w.el), button],
    );
  }

  const card = h(
    'article',
    { class: 'card' },
    h('div', { class: 'progress', role: 'progressbar', 'aria-label': 'Envoi en cours' }),
    h('header', { class: 'card-head' }, h('h2', { class: 'card-title' }, flow.name), flow.description ? h('p', { class: 'card-subtitle' }, flow.description) : null),
    control,
    result,
  );
  return card;
}

function renderResult(container, data) {
  if (!data.ok) return showError(container, data.error || 'La machine n’a pas pu exécuter ce flow.');
  const output = data.output || { type: 'none' };
  let body;
  if (output.type === 'text' && output.value) body = h('p', { class: 'result-text' }, output.value);
  else if (output.type === 'json') body = h('pre', {}, JSON.stringify(output.value, null, 2));
  else if (output.type === 'image') body = h('img', { class: 'out', alt: 'Image renvoyée par la machine', src: `data:${output.mime};base64,${output.data}` });
  else body = h('span', {}, 'Fait');
  const logs = (data.logs || []).map((log, i) =>
    h('details', {}, h('summary', {}, `Étape ${i + 1} : ${log.name || log.kind}, statut ${log.status}, ${log.ms} ms`), h('pre', {}, log.output || log.error || ''), log.console ? h('pre', {}, log.console) : null),
  );
  container.replaceChildren(
    h('div', { class: 'result-ok' }, icon('done'), h('div', { class: 'result-body' }, body, ...logs, h('span', { class: 'result-time' }, `Exécuté en ${data.ms} ms`))),
  );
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

// ------------------------------------------------------------------ notes (Ably Chat)
// Notes are plain Ably Chat messages (not encrypted), so a phone shortcut can send
// them with one HTTP request. Images are never in the message: only their URL, in
// metadata.images = [{url}] (they are uploaded to a storage first).

const notes = { items: new Map(), list: null, loaded: false };

function notesRoom() {
  const manifest = app.manifest || (app.saved && app.saved.manifest);
  return (manifest && manifest.notes && manifest.notes.room) || null;
}

function chatHeaders(json) {
  const headers = { Authorization: authHeader() };
  if (json) headers['Content-Type'] = 'application/json';
  // With an API key (no token), Ably Chat needs a client id, base64-encoded.
  if (app.saved.key) headers['X-Ably-ClientId'] = btoa('mosimosi-web');
  return headers;
}

const chatUrl = () => `${ABLY}/chat/v4/rooms/${encodeURIComponent(notesRoom())}/messages`;

function noteImage(metadata) {
  const m = metadata || {};
  const first = Array.isArray(m.images) ? m.images[0] : null;
  const url = (first && (first.url || first)) || m.imageUrl || m.image_url || '';
  return typeof url === 'string' && /^https?:\/\//.test(url) ? url : '';
}

function addNote(note) {
  if (!note || !note.serial || note.action === 'message.delete') {
    if (note && note.serial) notes.items.delete(note.serial);
  } else {
    notes.items.set(note.serial, note);
  }
  renderNotes();
}

/** A note arriving live on the `<room>::$chat` channel. */
function onNote(message) {
  const data = message.data && typeof message.data === 'object' ? message.data : {};
  const extras = message.extras || {};
  addNote({
    serial: message.serial || message.id,
    text: data.text || '',
    metadata: data.metadata || {},
    clientId: message.clientId || '',
    timestamp: message.timestamp || Date.now(),
    action: message.action || (extras.headers && extras.headers.action) || 'message.create',
  });
}

async function loadNotes() {
  try {
    const response = await fetch(`${chatUrl()}?direction=backwards&limit=30`, { headers: chatHeaders(false) });
    if (!response.ok) throw new Error(`Ably ${response.status}`);
    const items = await response.json();
    for (const note of Array.isArray(items) ? items : items.items || []) notes.items.set(note.serial, note);
    notes.loaded = true;
    notes.error = null;
  } catch (error) {
    notes.error = `Notes indisponibles (${error.message})`;
  }
  renderNotes();
}

async function sendNote(text) {
  const response = await fetch(chatUrl(), { method: 'POST', headers: chatHeaders(true), body: JSON.stringify({ text }) });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error((body.error && body.error.message) || `Ably ${response.status}`);
  // The live event usually arrives first, with every field; keep it if so.
  if (body.serial && !notes.items.has(body.serial)) {
    addNote({ clientId: 'moi', ...body, text, metadata: body.metadata || {}, timestamp: body.timestamp || Date.now() });
  }
}

function renderNotes() {
  if (!notes.list) return;
  const items = [...notes.items.values()].sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, 30);
  notes.list.replaceChildren(
    ...(notes.error ? [h('li', { class: 'empty' }, notes.error)] : []),
    ...items.map((note) => {
      const image = noteImage(note.metadata);
      return h(
        'li',
        { class: 'note' },
        h('div', { class: 'note-meta' }, `${note.clientId || 'inconnu'}, ${new Date(note.timestamp).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })}`),
        note.text ? h('div', { class: 'note-text' }, note.text) : null,
        image ? h('a', { href: image, target: '_blank', rel: 'noopener noreferrer' }, h('img', { class: 'note-img', src: image, loading: 'lazy', referrerpolicy: 'no-referrer' })) : null,
      );
    }),
  );
  if (!items.length && !notes.error) notes.list.append(h('li', { class: 'empty' }, notes.loaded ? 'Aucune note. Écris la première ci-dessus.' : 'Chargement des notes…'));
}

function notesCard() {
  const field = h('textarea', { rows: 2, placeholder: ' ' });
  const button = h('button', { class: 'send-fab', 'aria-label': 'Envoyer la note', title: 'Envoyer la note' }, icon('send'));
  const error = h('div', { class: 'result' });
  notes.list = h('ul', { class: 'notes' });
  const submit = async (event) => {
    event.preventDefault();
    const text = field.value.trim();
    if (!text) return field.focus();
    button.disabled = true;
    error.replaceChildren();
    try {
      await sendNote(text);
      field.value = '';
    } catch (e) {
      showError(error, e.message);
    } finally {
      button.disabled = false;
    }
  };
  if (!notes.loaded) loadNotes();
  else renderNotes();
  return h(
    'article',
    { class: 'card' },
    h('header', { class: 'card-head' }, h('h2', { class: 'card-title' }, 'Notes'), h('p', { class: 'card-subtitle' }, `Partagées dans la room « ${notesRoom()} », sans chiffrement.`)),
    h('form', { onsubmit: submit }, h('div', { class: 'inline-send' }, textField(field, 'Nouvelle note', null), button)),
    error,
    notes.list,
  );
}

// ------------------------------------------------------------------ menu & boot

const EXPIRED_MESSAGE = 'Cet accès a expiré. Scanne un nouveau QR code : mosimosi status, sur la machine.';

/** Handles a refused key: the page locks and says why. Returns true when it did. */
function accessLost(error) {
  if (error.message === 'expired') lockNow(EXPIRED_MESSAGE);
  else if (error.message === 'denied') lockNow('La clé a changé sur la machine. Scanne un nouveau QR code.');
  else return false;
  return true;
}

function showAccessUntil() {
  const el = $('access-until');
  if (!el) return;
  el.hidden = !app.saved.exp;
  if (app.saved.exp) el.textContent = `Accès valable jusqu’au ${new Date(app.saved.exp * 1000).toLocaleString('fr-FR', { dateStyle: 'medium', timeStyle: 'short' })}.`;
}

function lockNow(message) {
  app.key = null;
  delete app.saved.aes;
  delete app.saved.exp;
  save();
  show('lock');
  $('unlock-msg').textContent = message || '';
}

// The top app bar takes a tint once the page scrolls under it (M3).
window.addEventListener('scroll', () => document.querySelector('.app-bar').classList.toggle('scrolled', window.scrollY > 4), { passive: true });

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
    notice(error.message);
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
  if (app.saved.aes && app.saved.exp && Date.now() / 1000 >= app.saved.exp) {
    connect();
    lockNow(EXPIRED_MESSAGE);
    return;
  }
  showAccessUntil();
  if (!app.saved.aes) return show('lock');
  app.key = await makeKey(fromBase64(app.saved.aes));
  if (app.saved.manifest) setManifest(app.saved.manifest);
  show('main');
  showOnline();
  try {
    setManifest((await call('manifest')).data);
    renewToken();
  } catch (error) {
    if (accessLost(error)) return;
    else notice(error.message);
  }
}

// A new link opened in an already open page.
window.addEventListener('hashchange', () => location.reload());

boot();
