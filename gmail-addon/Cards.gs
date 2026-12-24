// The cards CatPhish shows inside Gmail. No card has a link in it, and every
// word that comes from outside is shown as plain text.

const COLORS = { bad: '#C9271B', warn: '#8A5A00', ok: '#13773A' };
const DONT = "Until you know more, don't click its links, don't reply and don't pay.";
const NOT_CHECKED = "We haven't checked this email. " + DONT;
const NOTES = {
  no_files: "This email is very large, so we only read its words. We didn't look at its attached files or pictures.",
  part: "Gmail only gave us a part of this email, so some checks couldn't run.",
  own: "This looks like an email you wrote yourself, so there is no other sender to check.",
};

const PROBLEMS = {
  no_more_today: ["You've used today's checks", 'You can check more emails tomorrow. ' + NOT_CHECKED],
  busy: ['CatPhish is busy', 'If you just tapped, we may still be checking this email. Wait a minute, then tap again. '
    + DONT, 'Try again'],
  who: ["Google didn't tell us who is asking", 'Close this email, open it again and tap the button once more. '
    + NOT_CHECKED, 'Try again'],
  unread: ["We couldn't read this email", 'Close it, open it again and tap the button once more. '
    + NOT_CHECKED, 'Try again'],
  too_big: ['This email is too long for us', NOT_CHECKED],
  empty: ['There is nothing to check here', "This email has no text we can read. " + DONT],
  off: ['Checking from Gmail is switched off', 'You can still check a message on our website, catphishai.com. '
    + NOT_CHECKED],
  gone: ["We don't keep answers for long", 'This one is gone. Check the email again to see it.', 'Check this email'],
  unfinished: ["We couldn't finish the check", 'Your internet or our server had a problem. ' + NOT_CHECKED,
    'Try again'],
};

// ---- before the tap ------------------------------------------------------

function startCard() {
  return card([
    section().addWidget(button('Check this email', 'checkEmail')).addWidget(words(
      'When you tap, this one email goes to CatPhish. We check it and don\'t save it. '
      + 'An AI company and link-checking services may see parts of it. '
      + 'We may open its links, which can alert the sender.')),
  ]);
}

function homeCard() {
  return card([section().addWidget(words('Open an email you are not sure about. Then tap "Check this email" here.'))]);
}

// ---- after the tap -------------------------------------------------------

function resultCard(answer, ticket, note) {
  const parts = [top(answer, note)];
  if (answer.reasons.length) {
    const why = section().setHeader(answer.warned ? 'Why' : 'What we noticed');
    answer.reasons.forEach(function (reason) {
      why.addWidget(words(bold(reason.title) + '<br>' + plain(reason.detail), true));
    });
    parts.push(why);
  }
  const next = section().setHeader('What to do now');
  answer.next.forEach(function (step, i) {
    next.addWidget(words(answer.next.length > 1 ? (i + 1) + '. ' + step : step));
  });
  parts.push(next.addWidget(button('See the whole result', 'showWhole', { ticket: ticket, note: note || '' }, true))
    .addWidget(words('A second opinion, not a guarantee.')));
  return card(parts);
}

function wholeCard(answer) {
  const marks = { done: 'Done', hit: 'Warning sign', skipped: 'Skipped', failed: "Didn't work" };
  const parts = [top(answer)];
  const checks = section().setHeader('What we checked');
  answer.checks.forEach(function (check) {
    checks.addWidget(words(bold(check.name + ': ' + (marks[check.status] || marks.skipped))
      + '<br>' + plain(check.detail), true));
  });
  parts.push(checks);
  if (answer.ai) parts.push(section().setHeader('What the AI review said').addWidget(words(answer.ai)));
  answer.plan.forEach(function (part) {
    const more = section().setHeader(part.heading);
    part.lines.forEach(function (line) { more.addWidget(words(line)); });
    parts.push(more);
  });
  return card(parts);
}

/** The result in its colour, what it means, and anything left out. */
function top(answer, note) {
  const label = bold(answer.label);
  const color = COLORS[answer.tone];
  const first = section()
    .addWidget(words(color ? '<font color="' + color + '">' + label + '</font>' : label, true))
    .addWidget(words(answer.advice));
  return NOTES[note] ? first.addWidget(words(NOTES[note])) : first;
}

function waitingCard(ticket, note) {
  return card([
    section().addWidget(words(bold('Still looking'), true))
      .addWidget(words('This email takes a little longer to check. Wait a few seconds, then tap the button. '
        + "Until then, don't click its links and don't reply."))
      .addWidget(button('Show the answer', 'showAnswer', { ticket: ticket, note: note || '' })),
  ]);
}

/** Something went wrong. `again` holds the ticket of a check that did start. */
function problemCard(what, again) {
  const problem = PROBLEMS[what];
  const parts = section().addWidget(words(bold(problem[0]), true)).addWidget(words(problem[1]));
  const ticket = what !== 'gone' && again && again.ticket;
  if (problem[2]) {
    parts.addWidget(ticket
      ? button(problem[2], 'showAnswer', { ticket: ticket, note: again.note || '' })
      : button(problem[2], 'checkEmail'));
  }
  return card([parts]);
}

// ---- pieces --------------------------------------------------------------

function card(sections) {
  const builder = CardService.newCardBuilder();
  sections.forEach(function (one) { builder.addSection(one); });
  return builder.build();
}

function section() {
  return CardService.newCardSection();
}

/** A paragraph. Plain text, unless the caller has made it ready with bold() and plain(). */
function words(text, ready) {
  return CardService.newTextParagraph().setText(ready ? text : plain(text));
}

function bold(text) {
  return '<b>' + plain(text) + '</b>';
}

function plain(text) {
  return String(text == null ? '' : text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function button(text, does, parameters, quiet) {
  const action = CardService.newAction().setFunctionName(does)
    .setLoadIndicator(CardService.LoadIndicator.SPINNER);
  if (parameters) action.setParameters(parameters);
  return CardService.newTextButton().setText(text).setOnClickAction(action)
    .setTextButtonStyle(quiet ? CardService.TextButtonStyle.OUTLINED : CardService.TextButtonStyle.FILLED);
}
