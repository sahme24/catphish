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
// The most bytes CatPhish takes for one email.
const MOST = 1500000;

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
  if (!email.raw) return show(problemCard('empty'));
  if (bytesIn(email.raw) > MOST) return show(problemCard('too_big'));
  return show(ask('check', email.raw, email.note));
}

/** "Show the answer", for a check that took longer. */
function showAnswer(e) {
  const from = e.parameters || {};
  return show(ask('answer', from.ticket, from.note));
}

/** "See the whole result". The back arrow returns to the short one. */
function showWhole(e) {
  const from = e.parameters || {};
  return push(ask('answer', from.ticket, from.note, true));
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

/** Sends one request and gives back the card that fits the reply. `note` says
 *  what the person should know about what was sent (openEmail). */
function ask(what, payload, note, whole) {
  let status, reply;
  try {
    const signed = ScriptApp.getIdentityToken();
    if (!signed) return problemCard('who');
    const headers = { Authorization: 'Bearer ' + signed, 'X-CatPhish-Guest-AI': 'gmail-v1' };
    if (what === 'check' && (note === 'part' || note === 'no_files')) headers['X-CatPhish-Part'] = 'words';
    const response = UrlFetchApp.fetch(CATPHISH + what, {
      method: 'post',
      contentType: what === 'check' ? 'message/rfc822' : 'text/plain',
      payload: payload,
      headers: headers,
      followRedirects: false,
      muteHttpExceptions: true,
      timeoutSeconds: WAIT_SECONDS,
    });
    status = response.getResponseCode();
    reply = JSON.parse(response.getContentText());
    if (status === 200 && reply.status === 'working') return waitingCard(reply.ticket, note);
    if (status === 200 && reply.status === 'done') {
      return whole ? wholeCard(reply.answer, note) : resultCard(reply.answer, reply.ticket, note);
    }
  } catch (_) {
    // No connection, no reply in time, or a reply that isn't ours.
    return problemCard('unfinished');
  }
  return problemCard(problemIn(status, reply));
}

function problemIn(status, reply) {
  if (status === 429) return reply && reply.detail && reply.detail.needs_auth ? 'no_more_today' : 'busy';
  return { 400: 'empty', 401: 'who', 404: 'off', 410: 'gone', 413: 'too_big' }[status] || 'unfinished';
}

// ---- reading the open email ----------------------------------------------

/** The email that is open, as it arrived, headers and all. `note` says what
 *  the person should know about what was sent. No `raw`: Gmail shows no words. */
function openEmail(e) {
  GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  const message = GmailApp.getMessageById(e.gmail.messageId);
  let raw = '';
  try {
    raw = message.getRawContent() || '';
  } catch (_) {
    // Then the parts Gmail does give are put together below.
  }
  // The same email makes the same request, so a second tap finds the first check.
  const mark = 'catphish-' + String(e.gmail.messageId).replace(/[^\w-]/g, '');
  if (!raw) return { raw: fromParts(message, someHeaders(message), mark), note: 'part' };
  const head = raw.slice(0, endOfHeaders(raw));
  if (bytesIn(raw) > MOST) return { raw: fromParts(message, allHeaders(head), mark), note: 'no_files' };
  // Every email that arrived carries one of these lines, whoever wrote it.
  return { raw: raw, note: /^(?:x-)?received[ \t]*:|^delivered-to[ \t]*:/im.test(head) ? '' : 'own' };
}

/** How many bytes a text is on its way to CatPhish. A letter that isn't plain
 *  English takes two or three. */
function bytesIn(text) {
  let bytes = text.length;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code > 127) bytes += code > 2047 ? 2 : 1;
  }
  return bytes;
}

/** Where the headers of an email end. */
function endOfHeaders(raw) {
  if (/^\r?\n/.test(raw)) return 0;
  const found = /\r?\n\r?\n/.exec(raw);
  return found ? found.index : raw.length;
}

/** The headers of an email that is put together again, line by line. What said
 *  how its own parts were packed is left out, and so is a line that is no
 *  header: a program that reads the email could take it for the first words. */
function allHeaders(head) {
  let keep = false;
  return head.split(/\r\n|\r|\n/).filter(function (line) {
    if (!/^[ \t]/.test(line)) keep = /^[!-9;-~]+:/.test(line) && !/^(?:content-|mime-version:)/i.test(line);
    return keep;
  });
}

/** The headers Gmail gives one by one, when it won't give the whole email. */
function someHeaders(message) {
  return ['Return-Path', 'Received-SPF', 'Authentication-Results', 'From', 'Reply-To', 'To', 'Subject',
    'Date', 'Message-ID', 'List-Unsubscribe'].map(function (name) {
    const value = String(message.getHeader(name) || '').replace(/\s+/g, ' ').trim();
    return value && name + ': ' + value;
  }).filter(Boolean);
}

/** An email put together from its headers and the words Gmail itself shows, so
 *  none of them is missed. Attached files go along by name only. "" without words. */
function fromParts(message, headers, mark) {
  const words = [['text/plain', message.getPlainBody() || ''], ['text/html', message.getBody() || '']];
  if (!words.some(function (part) { return part[1].trim(); })) return '';
  const lines = ['MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="' + mark + '"'].concat(headers,
    '', '--' + mark, 'Content-Type: multipart/alternative; boundary="words-' + mark + '"', '');
  words.forEach(function (part) {
    lines.push('--words-' + mark, 'Content-Type: ' + part[0] + '; charset=UTF-8',
      'Content-Transfer-Encoding: base64', '',
      Utilities.base64Encode(part[1], Utilities.Charset.UTF_8).replace(/.{76}/g, '$&\r\n'));
  });
  lines.push('--words-' + mark + '--');
  fileNames(message).forEach(function (name) {
    lines.push('--' + mark, 'Content-Type: application/octet-stream',
      "Content-Disposition: attachment; filename*=UTF-8''" + name, '', '');
  });
  return lines.concat('--' + mark + '--', '').join('\r\n');
}

/** The names of the attached files, ready for a header. */
function fileNames(message) {
  try {
    return message.getAttachments({ includeInlineImages: false }).slice(0, 50).map(function (file) {
      return encodeURIComponent(file.getName() || 'file').replace(/['()*]/g, function (sign) {
        return '%' + sign.charCodeAt(0).toString(16);
      });
    });
  } catch (_) {
    return [];      // the card says that nobody looked at the files
  }
}

// ---- setting up ----------------------------------------------------------

/** Run this once in the editor. It prints the name Google gave this copy of
 *  the button, for CATPHISH_GMAIL_CLIENT_ID on the server. It is not a secret. */
function showClientId() {
  const claims = ScriptApp.getIdentityToken().split('.')[1];
  console.log(JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(claims)).getDataAsString()).aud);
}
