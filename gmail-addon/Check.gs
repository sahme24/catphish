// "Check this email" inside Gmail: what happens on each tap.
//
// Opening an email only draws a card with a button. Nothing is read and nothing
// is sent until the person taps it. Then the one open email goes to CatPhish
// over https, together with a note signed by Google that says which Google
// account is asking. This script keeps nothing and logs nothing.
//
// Cards.gs draws the cards. README.md explains every permission.

const CATPHISH = 'https://catphishai.com/api/gmail/';
// Gmail gives a tap 30 seconds. Reading a big email takes a few of them.
const WAIT_SECONDS = 22;
// CatPhish takes emails up to 1.5 MB.
const MOST = 1400000;

// ---- taps ----------------------------------------------------------------

/** An email was opened. Reads nothing. */
function onGmailMessageOpen() {
  return startCard();
}

/** CatPhish was opened with no email open (computers only). */
function onHomepage() {
  return homeCard();
}

/** "Check this email" */
function checkEmail(e) {
  let email;
  try {
    email = openEmail(e);
  } catch (_) {
    return show(problemCard('unread'));
  }
  if (email.raw.length > MOST) return show(problemCard('too_big'));
  return show(ask('check', email.raw, { note: email.note }));
}

/** "Show the answer", for a check that took longer. */
function showAnswer(e) {
  const from = e.parameters || {};
  return show(ask('answer', from.ticket, from));
}

/** "See the whole result". The back arrow returns to the short one. */
function showWhole(e) {
  const from = e.parameters || {};
  return push(ask('answer', from.ticket, from, true));
}

function show(card) {
  return navigate(CardService.newNavigation().updateCard(card));
}

function push(card) {
  return navigate(CardService.newNavigation().pushCard(card));
}

function navigate(navigation) {
  return CardService.newActionResponseBuilder().setNavigation(navigation).build();
}

// ---- asking CatPhish -----------------------------------------------------

/** Sends one request and gives back the card that fits the reply. */
function ask(what, payload, from, whole) {
  const again = what === 'answer' ? from : {};
  let status, reply;
  try {
    const signed = ScriptApp.getIdentityToken();
    if (!signed) return problemCard('who', again);
    const response = UrlFetchApp.fetch(CATPHISH + what, {
      method: 'post',
      contentType: what === 'check' ? 'message/rfc822' : 'text/plain',
      payload: payload,
      headers: { Authorization: 'Bearer ' + signed, 'X-CatPhish-Guest-AI': 'gmail-v1' },
      followRedirects: false,
      muteHttpExceptions: true,
      timeoutSeconds: WAIT_SECONDS,
    });
    status = response.getResponseCode();
    reply = JSON.parse(response.getContentText());
    if (status === 200 && reply.status === 'working') return waitingCard(reply.ticket, from.note);
    if (status === 200 && reply.status === 'done') {
      return whole ? wholeCard(reply.answer) : resultCard(reply.answer, reply.ticket, from.note);
    }
  } catch (_) {
    // No connection, no reply in time, or a reply that isn't ours.
    return problemCard('unfinished', again);
  }
  return problemCard(problemIn(status, reply), again);
}

function problemIn(status, reply) {
  if (status === 429) return reply.detail && reply.detail.needs_auth ? 'no_more_today' : 'busy';
  return { 400: 'empty', 401: 'who', 404: 'off', 410: 'gone', 413: 'too_big' }[status] || 'unfinished';
}

// ---- reading the open email ----------------------------------------------

/** The email that is open, as it arrived, headers and all. `note` says what
 *  the person should know about what was sent. */
function openEmail(e) {
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  const message = GmailApp.getMessageById(e.gmail.messageId);
  let raw = '';
  try {
    raw = message.getRawContent() || '';
  } catch (_) {
    // Then the parts Gmail does give are put together below.
  }
  if (!raw) return { raw: fromParts(message), note: 'part' };
  if (raw.length > MOST) return { raw: withoutFiles(raw, 0), note: 'no_files' };
  const head = raw.slice(0, endOfHeaders(raw).at);
  // Every email that arrived carries one of these lines, whoever wrote it.
  return { raw: raw, note: /^(?:x-)?received[ \t]*:|^delivered-to[ \t]*:/im.test(head) ? '' : 'own' };
}

/** Where the headers of an email, or of one part of it, end. */
function endOfHeaders(text) {
  const start = /^\r?\n/.exec(text);
  if (start) return { at: 0, gap: start[0].length };
  const found = /\r?\n\r?\n/.exec(text);
  return found ? { at: found.index, gap: found[0].length } : { at: text.length, gap: 0 };
}

/** The same email with every attached file and picture emptied. Their names stay. */
function withoutFiles(text, depth) {
  const end = endOfHeaders(text);
  const top = text.slice(0, end.at + end.gap);
  const body = text.slice(end.at + end.gap);
  const lines = text.slice(0, end.at).replace(/\r?\n[ \t]+/g, ' ');
  const kind = (/^content-type[ \t]*:[ \t]*([^\s;]+)/im.exec(lines) || ['', 'text/plain'])[1].toLowerCase();
  const mark = /^content-type[ \t]*:.*?\bboundary[ \t]*=[ \t]*(?:"([^"]+)"|([^\s;]+))/im.exec(lines);
  if (kind.indexOf('multipart/') === 0 && mark && depth < 10) {
    const line = (mark[1] || mark[2]).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pieces = body.split(new RegExp('((?:^|\\r?\\n)--' + line + '(?:--)?[ \\t]*(?=\\r?\\n|$))'));
    // Text before the first mark, then mark, part, mark, part.
    return top + pieces.slice(1).map(function (piece, i) {
      if (i % 2 === 0) return piece;
      const first = (/^\r?\n/.exec(piece) || [''])[0];
      return first + withoutFiles(piece.slice(first.length), depth + 1);
    }).join('');
  }
  const file = /^content-disposition[ \t]*:[ \t]*attachment\b/im.test(lines);
  return !file && (kind === 'text/plain' || kind === 'text/html') ? text : top;
}

/** An email built from the parts Gmail gives, when it won't give the whole. */
function fromParts(message) {
  const lines = [];
  ['Return-Path', 'Received-SPF', 'Authentication-Results', 'From', 'Reply-To', 'To', 'Subject',
    'Date', 'Message-ID', 'List-Unsubscribe'].forEach(function (name) {
    const value = String(message.getHeader(name) || '').replace(/\s+/g, ' ').trim();
    if (value) lines.push(name + ': ' + value);
  });
  const mark = 'catphish-' + Utilities.getUuid();
  lines.push('MIME-Version: 1.0', 'Content-Type: multipart/alternative; boundary="' + mark + '"', '');
  [['text/plain', message.getPlainBody()], ['text/html', message.getBody()]].forEach(function (part) {
    lines.push('--' + mark, 'Content-Type: ' + part[0] + '; charset=UTF-8',
      'Content-Transfer-Encoding: base64', '',
      Utilities.base64Encode(part[1] || '', Utilities.Charset.UTF_8).replace(/.{76}/g, '$&\r\n'));
  });
  return lines.concat('--' + mark + '--', '').join('\r\n');
}

// ---- setting up ----------------------------------------------------------

/** Run this once in the editor. It prints the name Google gave this copy of
 *  the button, for CATPHISH_GMAIL_CLIENT_ID on the server. It is not a secret. */
function showClientId() {
  const claims = ScriptApp.getIdentityToken().split('.')[1];
  console.log(JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(claims)).getDataAsString()).aud);
}
