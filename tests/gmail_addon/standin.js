// A stand-in for the parts of Google that the Gmail button uses. It runs the
// real files from gmail-addon/ and gives back each card as plain data.
//
// It is strict on purpose: only methods Google documents exist here, and a
// wrong value stops the run, the way it would in Gmail.
//
// Input (JSON on stdin): { email, taps, replies | server, token, ... }
// Output (JSON on stdout): { steps: [{ tap, card, how }], calls, sent }
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const folder = path.join(__dirname, '..', '..', 'gmail-addon');
const manifest = JSON.parse(fs.readFileSync(path.join(folder, 'appsscript.json'), 'utf8'));
const calls = [];
const sent = [];
const printed = [];

function need(ok, what) {
  if (!ok) throw new Error('stand-in: ' + what);
}
function allowed(scope) {
  need(manifest.oauthScopes.includes(scope), 'the manifest does not ask for ' + scope);
}
function text(value, what) {
  need(typeof value === 'string' && value !== '', what + ' needs some text, got ' + JSON.stringify(value));
  return value;
}

// ---- CardService ---------------------------------------------------------

const TextButtonStyle = { TEXT: 'TEXT', OUTLINED: 'OUTLINED', FILLED: 'FILLED' };
const LoadIndicator = { SPINNER: 'SPINNER', NONE: 'NONE' };
const widgets = new Set();

function made(object, data) {
  Object.defineProperty(object, 'data', { value: data });
  return object;
}

const CardService = {
  TextButtonStyle, LoadIndicator,
  newCardBuilder() {
    const data = { sections: [] };
    return made({
      addSection(section) { need(section.data.widgets.length, 'a section has nothing in it'); data.sections.push(section.data); return this; },
      build() { need(data.sections.length, 'a card has no section'); return made({}, data); },
    }, data);
  },
  newCardSection() {
    const data = { header: '', widgets: [] };
    return made({
      setHeader(header) { data.header = text(header, 'a heading'); return this; },
      addWidget(widget) {
        need(widgets.has(widget.data), 'not a widget');
        need(data.widgets.length < 100, 'too many widgets in a section');
        data.widgets.push(widget.data);
        return this;
      },
    }, data);
  },
  newTextParagraph() {
    const data = { kind: 'text', text: '' };
    widgets.add(data);
    return made({ setText(value) { data.text = text(value, 'a paragraph'); return this; } }, data);
  },
  newTextButton() {
    const data = { kind: 'button', text: '', style: 'TEXT', action: null };
    widgets.add(data);
    return made({
      setText(value) { data.text = text(value, 'a button'); return this; },
      setOnClickAction(action) { data.action = action.data; return this; },
      setTextButtonStyle(style) { need(style in TextButtonStyle, 'unknown button style'); data.style = style; return this; },
    }, data);
  },
  newAction() {
    const data = { function: '', parameters: {}, loading: '' };
    return made({
      setFunctionName(name) { data.function = text(name, 'an action'); return this; },
      setLoadIndicator(kind) { need(kind in LoadIndicator, 'unknown load indicator'); data.loading = kind; return this; },
      setParameters(parameters) {
        Object.values(parameters).forEach((value) => need(typeof value === 'string', 'parameters must be text'));
        data.parameters = { ...parameters };
        return this;
      },
    }, data);
  },
  newNavigation() {
    const data = { how: '', card: null };
    const go = (how) => function (card) { data.how = how; data.card = card.data; return this; };
    return made({ updateCard: go('update'), pushCard: go('push') }, data);
  },
  newActionResponseBuilder() {
    const data = { navigation: null };
    return made({
      setNavigation(navigation) { data.navigation = navigation.data; return this; },
      build() { need(data.navigation, 'an answer without a card'); return made({}, data); },
    }, data);
  },
};

// ---- Gmail, the token, the network ---------------------------------------

let unlocked = false;
const email = input.email || {};
const message = {
  getRawContent() {
    calls.push('getRawContent');
    if (email.no_raw) throw new Error('Specified permissions are not sufficient');
    return email.raw_path ? fs.readFileSync(email.raw_path, 'latin1') : email.raw;
  },
  getHeader(name) { calls.push('getHeader'); return (email.headers || {})[name] || ''; },
  getPlainBody() { calls.push('getPlainBody'); return email.plain || ''; },
  getBody() { calls.push('getBody'); return email.html || ''; },
  getAttachments(options) {
    calls.push('getAttachments');
    need(Object.keys(options || {}).every((name) => ['includeInlineImages', 'includeAttachments'].includes(name)), 'unknown option');
    if (email.no_files) throw new Error('Specified permissions are not sufficient');
    return (email.files || []).map((name) => ({ getName: () => name }));
  },
};
const GmailApp = {
  setCurrentMessageAccessToken(token) {
    calls.push('setCurrentMessageAccessToken');
    need(token === 'open-email-token', 'wrong token for the open email');
    unlocked = true;
  },
  getMessageById(id) {
    calls.push('getMessageById');
    allowed('https://www.googleapis.com/auth/gmail.addons.current.message.action');
    need(unlocked, 'the email is still locked');
    if (email.gone) throw new Error('Gmail is not available');
    need(id === 'open-email', 'not the open email');
    return message;
  },
};
const ScriptApp = {
  getIdentityToken() {
    calls.push('getIdentityToken');
    allowed('openid');
    return input.token === undefined ? 'a.b.c' : input.token;
  },
};
const OPTIONS = ['method', 'contentType', 'payload', 'headers', 'followRedirects', 'muteHttpExceptions', 'timeoutSeconds'];
const UrlFetchApp = {
  fetch(url, options) {
    calls.push('fetch');
    allowed('https://www.googleapis.com/auth/script.external_request');
    need(manifest.urlFetchWhitelist.some((start) => url.startsWith(start)), 'address not in the manifest: ' + url);
    Object.keys(options).forEach((name) => need(OPTIONS.includes(name), 'unknown fetch option ' + name));
    need(typeof options.payload === 'string', 'the payload must be text');
    sent.push({ url, options });
    const reply = input.server ? real(url, options) : input.replies.shift();
    need(reply, 'more requests than expected');
    if (reply.offline) throw new Error('Address unavailable');
    need(options.muteHttpExceptions || reply.status < 400, 'Request failed with ' + reply.status);
    return {
      getResponseCode: () => reply.status,
      getContentText: () => (typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body)),
    };
  },
};

/** The same request, sent to a CatPhish running on this computer. */
function real(url, options) {
  need(/^http:\/\/127\.0\.0\.1:\d+$/.test(input.server), 'only a server on this computer');
  const headers = Object.entries({ 'Content-Type': options.contentType, ...options.headers })
    .flatMap(([name, value]) => ['-H', name + ': ' + value]);
  const out = execFileSync('curl', ['-sS', '-X', 'POST', '-m', String(options.timeoutSeconds), '-w', '\n%{http_code}',
    ...headers, '--data-binary', '@-', input.server + new URL(url).pathname], { input: options.payload, encoding: 'utf8' });
  const cut = out.lastIndexOf('\n');
  return { status: Number(out.slice(cut + 1)), body: out.slice(0, cut) };
}

const Utilities = {
  Charset: { UTF_8: 'UTF_8' },
  base64Encode(value, charset) { need(charset === 'UTF_8', 'say which letters'); return Buffer.from(value, 'utf8').toString('base64'); },
  base64DecodeWebSafe: (value) => [...Buffer.from(value, 'base64url')],
  newBlob: (bytes) => ({ getDataAsString: () => Buffer.from(bytes).toString('utf8') }),
};

// ---- opening the email and tapping ---------------------------------------

const google = { CardService, GmailApp, ScriptApp, UrlFetchApp, Utilities, console: { log: (line) => printed.push(line) } };
const button = vm.createContext(google);
['Check.gs', 'Cards.gs'].forEach((name) => {
  vm.runInContext(fs.readFileSync(path.join(folder, name), 'utf8'), button, { filename: name });
});

function run(name, event) {
  need(typeof button[name] === 'function', 'no function called ' + name);
  return button[name](event).data;
}
function find(card, label) {
  const all = card.sections.flatMap((section) => section.widgets).filter((widget) => widget.kind === 'button');
  const one = all.filter((widget) => widget.text === label);
  need(one.length === 1, `one button "${label}" expected, there are ${all.map((widget) => widget.text).join(', ') || 'none'}`);
  return one[0].action;
}

const steps = [];
let card = run(input.home ? manifest.addOns.common.homepageTrigger.runFunction
  : manifest.addOns.gmail.contextualTriggers[0].onTriggerFunction, event({}));
steps.push({ tap: '', how: 'open', card, calls: calls.length });
(input.taps || []).forEach((label) => {
  const action = find(card, label);
  const answer = run(action.function, event(action.parameters));
  card = answer.navigation.card;
  steps.push({ tap: label, how: answer.navigation.how, card, calls: calls.length });
});
if (input.run) run2(input.run);

function run2(name) { button[name](); }
function event(parameters) {
  return { parameters, gmail: { messageId: 'open-email', accessToken: 'open-email-token' } };
}

fs.writeSync(1, JSON.stringify({ steps, calls, sent, printed }));
