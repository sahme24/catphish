# Release check: a brand-new user, start to finish

Run this before every website or extension release. It walks through what a
first-time user does, in a clean browser profile, against the live site. It
takes about 15 minutes. Write down each step as pass or fail, and say "not
done" for any step you skipped. A skipped step is a gap, not a pass.

First run the page check. It opens the live site read-only and checks the
pages at phone, tablet and desktop widths:

```sh
.venv/bin/python tools/release_check.py [screenshot_dir]
```

It prints PASS or FAIL per check and saves a screenshot per width. Then do
the steps below by hand.

## Before you start

- A new, empty browser profile. In Firefox: `about:profiles`, **Create a New
  Profile**, then **Launch profile in new browser**. No extensions, no
  cookies, not signed in to CatPhish.
- The build you are about to release. Run `extension/package.sh`. It writes
  `extension/dist/catphish-<version>.zip` (Chrome, Edge and Brave) and
  `extension/dist/catphish-firefox-<version>.zip`.
- A test mailbox in Gmail or Outlook on the web with at least two emails: one
  ordinary email and one that looks like a scam (a fake delivery or bank
  email you saved for testing).
- A CatPhish test account you can sign in with.

## 1. Install

1. Firefox: open `about:debugging#/runtime/this-firefox`, **Load Temporary
   Add-on**, choose the Firefox zip. Chrome,
   Edge or Brave: `chrome://extensions`, turn on **Developer mode**, **Load
   unpacked**, choose the unzipped folder.
2. Pass if: the welcome page opens, the version in the extension list is the
   one you are releasing, and the toolbar icon appears.
3. Open the toolbar popup. Pass if it says you are not signed in and shows a
   sign-in button, and no page shows a note from the maker or names Claude or
   Anthropic.

## 2. Open an email and scan as a guest

1. Sign in to the test mailbox (the mail account, not CatPhish) and open the
   ordinary email.
2. Pass if: the CatPhish card appears on the email by itself, and the scan
   finishes without "Connection lost".
3. Pass if: the number and the label on the card agree. A high number never
   sits next to "Nothing found", and a low number never sits next to "Likely
   scam". Check the same on the scam email.
4. Pass if: the card never names Claude or Anthropic. It may say "our AI".

## 3. Use up the guest scans

1. Keep opening emails until the card says you've used today's guest scans.
   If the very first scan already says so, note it and go on.
2. Pass if: the card says it plainly, with one **Sign in free** button, and
   no error text, code or blank card.

## 4. Sign in from the extension

1. Press **Sign in free** on the card.
2. Pass if: sign-in opens in a new tab, and the mail tab stays where it was.
3. Sign in with the test account (Google, Microsoft or email code, whichever
   you are testing; rotate between releases).
4. If you were already signed in on the website, the **Connect CatPhish to
   this browser** page shows instead. Pass if it says "Signed in as" with the
   test account, and one button connects it.
5. Pass if: the page says "You're signed in" and the tab closes by itself, or
   says to close it.

## 5. Get sent back and scan again

1. Pass if: you are back on the same email, and CatPhish checks it again by
   itself without you pressing anything.
2. Pass if: the scan finishes and the card no longer asks you to sign in.
3. Open the toolbar popup. Pass if it says "Signed in" with a **Sign out**
   button.
4. Open a second email. Pass if it scans with no sign-in prompt.

## 6. Check the times

1. Open `https://catphishai.com/history` and `https://catphishai.com/dashboard`.
2. Pass if: the scans you just made show today's date and the time on your
   own clock (Toronto time if that is where the machine is), not a time
   several hours off.
3. Pass if: no time reads oddly, such as "p.m.." with two dots, or a date
   with no time.

## 7. Check the landing page at 3 widths

The page check above already measures this. Look at it by eye as well.

1. Open `https://catphishai.com/` and use the responsive view (Firefox:
   Ctrl+Shift+M) at 360, 768 and 1440 wide.
2. Pass if, at each width: no sideways scrolling, no words cut off or on top
   of each other, labels on the picture readable, and the main buttons fit
   and can be pressed.

## 8. Sign out

1. In the toolbar popup press **Sign out**.
2. Pass if: the popup shows you are signed out, and the next scan treats you
   as a guest again.

## Report

Send one line per step: pass, fail with a screenshot, or not done and why.
Release only when every step passes. Do not submit to the Chrome, Edge or
Firefox stores without the owner's OK.
