// A stand-in for Microsoft's Office.js, for the pane in outlook-addin/. It is
// strict: only what the pane may use exists here, everything it touches is
// written down in `calls`, and anything else stops the run.
//
// The email: { from, subject, file, headers, text, html }, where a part that is
// missing is one Outlook fails to give, and `knows` is the last version of
// Microsoft's list (Mailbox 1.x) this Outlook knows: 5 on a phone.
//
// In a browser it takes the place of office.js: window.openEmail is the email,
// and window.calls the list. In Node it also stands in for the page:
//   input (JSON on stdin): { email, taps, whileWaiting, replies, offline, hurry }
//   output (JSON on stdout): { calls, before, sent, stored, screens }
'use strict';

function standInForOffice(email, calls) {
  const watch = (path, thing) => new Proxy(thing, {
    get(target, name) {
      if (typeof name === 'symbol' || name === 'then') return undefined;
      calls.push(path + name);
      if (!(name in target)) throw new Error('stand-in: the pane has no business with ' + path + name);
      const value = target[name];
      return value && typeof value === 'object' && !value.plain ? watch(path + name + '.', value) : value;
    },
    set(target, name) { calls.push('set ' + path + name); throw new Error('stand-in: ' + path + name + ' was changed'); },
  });
  const answer = (done, value) => {
    if (email.silent) return;
    setTimeout(() => done(typeof value === 'string' ? { status: 'succeeded', value } : { status: 'failed', error: {} }), 0);
  };
  const item = {
    itemType: email.itemType || 'message',
    from: email.from && { ...email.from, plain: true },
    subject: email.subject === null ? { getAsync() {} } : email.subject || '',
    body: { getAsync(kind, done) { calls.push('read as ' + kind); answer(done, email[kind]); } },
    getAllInternetHeadersAsync(done) { answer(done, email.headers); },
    getAsFileAsync(done) { answer(done, email.file); },
  };
  return watch('', {
    onReady: () => (email.never ? new Promise(() => {}) : Promise.resolve({ host: 'Outlook', platform: 'OfficeOnline' })),
    AsyncResultStatus: { Succeeded: 'succeeded', Failed: 'failed', plain: true },
    CoercionType: { Html: 'html', Text: 'text', plain: true },
    MailboxEnums: { ItemType: { Message: 'message', Appointment: 'appointment', plain: true }, plain: true },
    context: {
      mailbox: email.elsewhere ? undefined : { item: email.none ? null : item },
      requirements: { isSetSupported: (name, version) => name === 'Mailbox' && Number(version.split('.')[1]) <= (email.knows || 16) },
    },
  });
}

if (typeof window !== 'undefined') {
  window.calls = [];
  window.Office = standInForOffice(window.openEmail || {}, window.calls);
} else {
  runInNode();
}

function runInNode() {
  const fs = require('fs');
  const path = require('path');
  const vm = require('vm');
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const calls = [], sent = [], stored = [], screens = [];

  class Element {
    constructor(tag) { this.tag = tag; this.inside = []; this.listeners = []; }
    set textContent(value) { this.inside = [String(value)]; }
    get textContent() { return this.inside.map((one) => (typeof one === 'string' ? one : one.textContent)).join(''); }
    append(...nodes) { this.inside.push(...nodes); }
    replaceChildren(...nodes) { this.inside = nodes; }
    addEventListener(kind, listener) { this.listeners.push(listener); }
    focus() {}
    lines() { return this.inside.flatMap((one) => (typeof one === 'string' ? [`${this.tag}: ${one}`] : one.lines())); }
  }
  const button = new Element('button'), out = new Element('out');
  button.textContent = 'Check this email';
  const screen = () => screens.push({ lines: out.lines(), button: button.textContent, off: Boolean(button.disabled) });
  // Whatever the page would keep on the device is written down too.
  const keeps = (name) => ({ get() { stored.push(name); return undefined; }, set() { stored.push(name); } });
  const tap = () => button.listeners.forEach((listener) => listener({ isTrusted: true }));

  const page = {
    document: Object.defineProperty({
      getElementById: (id) => ({ check: button, out })[id],
      createElement: (tag) => new Element(tag),
    }, 'cookie', keeps('cookie')),
    navigator: { onLine: !input.offline },
    AbortController, TextEncoder, TextDecoder, atob, console,
    setTimeout: (does, wait, ...rest) => setTimeout(does, input.hurry ? wait / 500 : wait, ...rest),
    clearTimeout,
    fetch: async (url, options) => {
      sent.push({ url, ...options, signal: undefined, body: Buffer.from(options.body).toString('base64') });
      for (let i = 0; i < (input.whileWaiting || 0); i++) tap();
      await new Promise((resolve) => setTimeout(resolve, 5));
      screen();
      const reply = (input.replies || []).shift();
      if (!reply) throw new Error('stand-in: more requests than expected');
      if (reply.hangs) await new Promise((resolve, reject) => options.signal.addEventListener('abort', () => reject(new Error('aborted'))));
      if (reply.unreachable) throw new TypeError('Failed to fetch');
      return { ok: reply.status < 400, status: reply.status,
        json: async () => { if (typeof reply.body === 'string') throw new SyntaxError('not JSON'); return reply.body; } };
    },
  };
  ['localStorage', 'sessionStorage', 'indexedDB', 'caches'].forEach((name) => Object.defineProperty(page, name, keeps(name)));
  page.window = page;
  if (!input.blocked) page.Office = standInForOffice(input.email || {}, calls);
  vm.createContext(page);
  const file = path.join(__dirname, '..', '..', 'outlook-addin', 'pane.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), page, { filename: file });

  const settled = async () => { do { await new Promise((resolve) => setTimeout(resolve, 5)); } while (button.disabled); };
  (async () => {
    await settled();
    const before = [...calls];
    screen();
    for (let i = 0; i < (input.taps || 0); i++) { tap(); await settled(); screen(); }
    fs.writeSync(1, JSON.stringify({ calls, before, sent, stored, screens }));
    process.exit(0);
  })();
}
