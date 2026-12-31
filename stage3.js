// Stage 3: private messages, notifications, blocking, reporting, settings
(() => {
if (!db) return;
let me = null, priv, peer = null, chan, poll, page = 0, refresh;
const seen = new Set(), unread = new Set();
const links = /(https?:\/\/|www\.|[a-z0-9-]+\.(com|net|org|io|me|co|ly|gg)\b)/i;

const css = document.createElement('style');
css.textContent = `#panel{position:fixed;inset:0;z-index:2;background:#000;overflow-y:auto;padding:.75rem;max-width:34rem;margin:auto}
#note{z-index:3}#panel button{margin:.25rem .25rem .25rem 0}#panel ul{list-style:none;padding:0}
#panel .row{display:flex;gap:.7rem;align-items:center;width:100%}.row svg{width:32px;height:32px}
.dm{display:flex;gap:.5rem}#panel .dm input{margin:0}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:.5rem}
#panel .grid button{border:0;padding:0;margin:0}.grid svg{width:100%}#log li{cursor:pointer}header{flex-wrap:wrap}`;
document.head.append(css);

const el = (tag, text = '', fn) => {
  const e = document.createElement(tag); e.textContent = text;
  if (fn) { e.type = 'button'; e.onclick = fn; }
  return e;
};
const name = m => m.role === 'admin' ? 'NULL:Σ (Admin)' : m.username;
const panel = el('div'), view = el('div'), box = el('div');
panel.id = 'panel'; panel.hidden = true;
function close() { panel.hidden = true; peer = null; page++; }
function open(title) { page++; peer = null; view.replaceChildren(el('h2', title)); box.hidden = true; panel.hidden = false; say(''); }
panel.append(el('button', '← Back', close), view, box);
document.body.append(panel);

const mBtn = el('button', 'Members', members);
document.querySelector('#chat header').append(mBtn, el('button', 'Menu', menu));
function mark() { mBtn.textContent = unread.size ? 'Members •' : 'Members'; document.title = unread.size ? '(•) NULL:Σ' : 'NULL:Σ'; }

// ---- keys and encryption ----
const ec = {name: 'ECDH', namedCurve: 'P-256'};
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const bin = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const aad = (from, to) => new TextEncoder().encode(from + to);
const store = (mode, fn) => new Promise((ok, no) => {
  const o = indexedDB.open('nullsigma', 1);
  o.onupgradeneeded = () => o.result.createObjectStore('keys');
  o.onerror = no;
  o.onsuccess = () => { const r = fn(o.result.transaction('keys', mode).objectStore('keys')); r.onsuccess = () => ok(r.result); r.onerror = no; };
});
async function keys(uid) {
  let k = await store('readonly', s => s.get(uid));
  if (!k) { k = await crypto.subtle.generateKey(ec, false, ['deriveKey']); await store('readwrite', s => s.put(k, uid)); }
  await db.rpc('set_key', {k: JSON.stringify(await crypto.subtle.exportKey('jwk', k.publicKey))});
  return k.privateKey;
}
async function shared(id) {
  const { data } = await db.from('members').select('public_key').eq('id', id).single();
  if (!data?.public_key) return null;
  const pub = await crypto.subtle.importKey('jwk', JSON.parse(data.public_key), ec, false, []);
  return crypto.subtle.deriveKey({name: 'ECDH', public: pub}, priv, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}

// ---- report and block ----
async function report(fn, args) {
  if (!confirm('Send this report? The reported content is kept for the admin, even after it expires.')) return;
  const { error } = await db.rpc(fn, args);
  say(error ? 'Report failed.' : 'Report sent.');
}
async function block(id) {
  if (!confirm('Block this member? You will not see each other’s messages.')) return;
  const { error } = await db.from('blocks').insert({blocked: id});
  if (error) return say('Could not block. Already blocked?');
  close(); load(); say('Blocked. You can unblock in Menu.');
}

// ---- members and private chat ----
async function members() {
  open('Members'); const t = page;
  const { data, error } = await db.from('members').select('id,username,avatar,role').eq('status', 'active').neq('id', me).order('username');
  if (t !== page) return;
  if (error) return say('Could not load members.');
  data.forEach(m => {
    const b = el('button', '', () => chat(m.id)); b.className = 'row';
    b.innerHTML = avatar(m.avatar); b.append(name(m) + (unread.has(m.id) ? ' • new' : ''));
    view.append(b);
  });
}
async function chat(id) {
  const { data: m } = await db.from('members').select('username,role').eq('id', id).single();
  if (!m) return say('Member not available.');
  open(name(m)); const t = page; peer = id; unread.delete(id); mark();
  const list = el('ul'), form = el('form'), input = el('input');
  form.className = 'dm'; input.maxLength = 500; input.placeholder = 'Private message';
  input.setAttribute('aria-label', 'Private message');
  form.append(input, el('button', 'Send'));
  view.append(el('p', 'Encrypted in your browser. Gone after five minutes.'),
    el('button', 'Report member', () => { const why = prompt('What happened?'); if (why) report('report_member', {who: id, proof: why.slice(0, 2000)}); }),
    el('button', 'Block', () => block(id)), list, form);

  refresh = async () => {
    const key = await shared(id);
    const { data } = await db.from('dms').select('id,sender,recipient,ciphertext,iv,expires_at').or(`sender.eq.${id},recipient.eq.${id}`).order('id');
    const items = await Promise.all((data || []).map(async d => {
      let text;
      try {
        text = new TextDecoder().decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: bin(d.iv), additionalData: aad(d.sender, d.recipient)}, key, bin(d.ciphertext)));
      } catch { text = '(Cannot be read on this device)'; }
      const li = el('li'), div = el('div');
      li.dataset.end = Date.parse(d.expires_at);
      div.append(el('b', d.sender === me ? 'You' : name(m)), el('p', text));
      if (d.sender === id) div.append(el('button', 'Report', () => report('report_member', {who: id, proof: text})));
      li.append(div);
      return li;
    }));
    if (t === page) list.replaceChildren(...items);
  };
  form.onsubmit = async e => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text) return;
    if (links.test(text)) return say('Links are not allowed.');
    const key = await shared(id);
    if (!key) return say('This member must log in once before receiving private messages.');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const c = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: aad(me, id)}, key, new TextEncoder().encode(text));
    const { error } = await db.from('dms').insert({recipient: id, ciphertext: b64(c), iv: b64(iv)});
    if (error) return say('Message not sent.');
    input.value = ''; say(''); refresh();
  };
  refresh();
}

// tap a public message for actions
$('log').addEventListener('click', e => {
  const li = e.target.closest('li');
  if (!li || li.dataset.from === me) return;
  const { id, from, end } = li.dataset;
  const text = el('p', li.querySelector('p').textContent); text.dataset.end = end;
  open(li.querySelector('b').textContent);
  view.append(text, el('button', 'Private message', () => chat(from)),
    el('button', 'Report message', () => report('report_message', {msg: +id})),
    el('button', 'Block member', () => block(from)));
});

// ---- menu and settings (existing Invite and Log out move here) ----
const grid = el('div'), pw = el('input'), blocked = el('div');
grid.className = 'grid';
hair.forEach((_, i) => {
  const b = el('button', '', async () => { const { error } = await db.rpc('set_avatar', {a: i + 1}); say(error ? 'Not changed.' : 'Avatar changed.'); load(); });
  b.innerHTML = avatar(i + 1); b.setAttribute('aria-label', 'Avatar ' + (i + 1)); grid.append(b);
});
pw.type = 'password'; pw.placeholder = 'New password (10+ characters)'; pw.autocomplete = 'new-password';
pw.setAttribute('aria-label', 'New password');
box.append($('inv'), $('link'), el('p', 'Change avatar'), grid, el('p', 'Change password (a forgotten one cannot be recovered)'), pw,
  el('button', 'Change password', async () => {
    if (pw.value.length < 10) return say('Use at least 10 characters.');
    const { error } = await db.auth.updateUser({password: pw.value});
    say(error ? error.message : 'Password changed.'); pw.value = '';
  }), blocked,
  el('button', 'Request account removal', async () => {
    if (!confirm('Ask the admin to remove your account?')) return;
    const { error } = await db.from('removal_requests').insert({member: me});
    say(error ? 'Already requested, or it failed.' : 'Request sent.');
  }), $('out'));
async function menu() {
  open('Menu'); box.hidden = false; const t = page;
  blocked.replaceChildren(el('p', 'Blocked members'));
  const { data } = await db.from('blocks').select('blocked');
  const { data: who } = await db.from('members').select('id,username').in('id', (data || []).map(d => d.blocked));
  if (t !== page) return;
  (who || []).forEach(m => blocked.append(el('button', 'Unblock ' + m.username, async () => {
    await db.from('blocks').delete().eq('blocked', m.id); load(); menu();
  })));
}

// ---- notifications (never include message text) ----
function arrived(d) {
  if (seen.has(d.id)) return;
  seen.add(d.id);
  if (d.sender === peer) return refresh();
  unread.add(d.sender); mark(); say('You have a new private message.');
}
async function inbox() {
  const { data } = await db.from('dms').select('id,sender').eq('recipient', me);
  data?.forEach(arrived);
}
async function start(uid) {
  me = uid;
  try { priv = await keys(uid); } catch { say('Private messages cannot run in this browser.'); }
  if (me !== uid) return;
  chan = db.channel('inbox').on('postgres_changes', {event: 'INSERT', schema: 'public', table: 'dms', filter: 'recipient=eq.' + uid}, p => arrived(p.new)).subscribe();
  poll = setInterval(inbox, 10000); inbox();
}
function end() {
  me = priv = null; close(); clearInterval(poll);
  if (chan) db.removeChannel(chan);
  seen.clear(); unread.clear(); mark(); view.replaceChildren(); pw.value = '';
}
db.auth.onAuthStateChange((_, s) => setTimeout(() => {
  const uid = s?.user.id || null;
  if (uid === me) return;
  if (me) end();
  if (uid) start(uid);
}));
setInterval(() => panel.querySelectorAll('[data-end]').forEach(x => { if (+x.dataset.end <= Date.now() + skew) x.remove(); }), 1000);
})();
