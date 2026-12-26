"""The first text of a stranger who wants to chat, when it follows the script.

"I found your number in my contacts, who are you?" The number was never in anybody's contacts: it is an
excuse to start talking, and the talk turns to money weeks later. A plain "hi, how are you" is what friends
write too, so that stays a quiet tip (friendly.py). A warning needs two things together: an excuse for having
your number, and a wish to go on chatting without a word about where you know each other from. Someone who
lost their phone, found you through a person with a name, or has an errand is left alone. Read last, so
there is one warning at most."""

from __future__ import annotations

from .friendly import _PHONE as _PHONE_LINES
from .models import WARN, Finding
from .stories import _any
from .text_classics import _PASSED_ON, _RETOLD

_LONGEST = 600

# --- The excuse ---
_BOOK = r"(?:contacts?(?: list)?|address ?book|phone ?book|list of contacts)"
_IN_MY_BOOK = _any(
    rf"\b(?:number|contact|name|you|this|yours)\b[^!?]{{0,60}}\b(?:in|on|from|through|among) (?:my|the) (?:\w+ )?{_BOOK}\b",
    rf"\b(?:clean\w*|clear\w*|sort\w*|(?:re-?)?organi[sz]\w*|tidy\w*|go(?:ing|ne)?|went|look\w*|check\w*|brows\w*|scroll\w*)\b[^.!?]{{0,25}}\b(?:my|the) (?:\w+ )?{_BOOK}\b",
    r"\bcheck\w* my phone\b[^.!?]{0,30}\byour (?:contact|number)\b")
_HAVE_IT = _any(r"\b(?:have|had|saved|found|find|saw|see|got|noticed) (?:your|this) (?:number|contact)\b(?=(?: (?:here|saved))?(?: in my (?:phone|cell|mobile)\b|\W*$| ?[,.;!?|]| (?:and|but|while|with no|without)\b))",
                r"\b(?:your|this) (?:number|contact) (?:is|was) (?:saved )?in my (?:phone|cell|mobile)\b")
_HOW_WE_MET = _any(r"\bhow (?:we|do we|did we) (?:met|meet|know)\b", r"\b(?:do|did) we (?:know each other|do business|meet)\b", r"\bhave we (?:met|talked|spoken|chatted)\b", r"\bknow each other\b")
_WHO_ARE_YOU = _any(
    r"\b(?:who (?:is|are|was) (?:this|you|it|using)|who(?:'s| is) (?:this|using)|who you are|whose (?:number|contact)|may i (?:know|ask)|what(?:'s| is) your name)\b",
    r"\b(?:don'?t|do not|can'?t|cannot|didn'?t|did not|not) (?:really |quite )?(?:remember|recall|recogni[sz]e|make a note|sure who)\b", r"\bforg[eo]t\w*\b[^.!?]{0,20}\bwho (?:you|this|it)\b", r"\bno (?:name|note)\b")
_REMEMBER_ME = _any(r"\b(?:do|don'?t|did) you (?:still |not |even )?(?:remember|recogni[sz]e|recall) me\b", r"\bdon'?t you remember\W*(?:$|\?)")
_SAYS_WHERE = _any(r"\bwe (?:\w+ )?(?:met|meet|talked|spoke|chatted|exchanged|swapped)\b(?! (?:before|me)\b)")
_MY_MISTAKE = _any(r"\bwrong (?:number|person|contact|message|one)\b", r"\b(?:number|message|text)\b[^.!?]{0,30}\bby mistake\b", r"\bthe (?:number|contact) (?:is|was) wrong\b", r"\bmistook you\b|\bmistaken you for\b")
_SOMEONE_GAVE = _any(r"\b(?:my |a |an? )(?:\w+ )?(?:friend|assistant|agent|secretary|colleague|client)\b[^.!?]{0,30}\b(?:gave|sent|introduced|recommended|shared|wrote)\b")
_NEW_HERE = _any(r"\b(?:just|recently) (?:moved|came|arrived)\b", r"\bnew (?:here|in (?:town|the city|this city|the area))\b")

# --- The wish to go on ---
_MY_NAME = _any(r"\b(?:i'?m|i am|my name is|my name's|this is|it'?s|call me) (?-i:[A-Z][a-z]{1,14})\b")
_BE_FRIENDS = _any(
    r"\b(?:can|could|shall|let'?s|maybe|want|like|love|hope|happy|may)\b[^.!?]{0,30}\b(?:be|become|make|making) (?:\w+ )?friends?\b", r"\bget to know (?:you|each other)\b", r"\bknow (?:you|each other) (?:better|more)\b",
    r"\b(?:fate|destiny|meant to (?:be|meet))\b", r"\blike to chat\b",
    r"\b(?:met|meet|meeting|know) (?:you )?(?:each other )?by (?:chance|accident|coincidence)\b", r"\b(?:start|our|a) (?:\w+ )?friendship\b", r"\bmake your acquaintance\b")
_ABOUT_YOU = _any(r"\bwhere are you from\b", r"\bwhat(?:'s| is| should i| do you) (?:your name(?! for)|call you|do for)\b", r"\band you\b\W*$", r"\bhow old are you\b",
                  r"\byou (?:seem|sound|look|are|were)(?: like)?(?: an?)?(?: (?:very|so|really))? (?:kind|friendly|nice|polite|warm)\b")

# --- Where they know you from, how they got your number, or what they need. Any of these makes it an ordinary text. ---
_KNOWS_YOU = _any(
    r"\b(?:lost|broke|new|got a new|changed|switched|replaced|reset|wiped|dropped) (?:my |a )?(?:\w+ )?(?:phone|sim|contacts|cell|mobile)\b", r"\blost (?:all )?(?:my|the) (?:contacts|numbers)\b",
    r"\b(?:phone|contacts|numbers|names) (?:\w+ )?(?:deleted|died|disappeared|vanished|gone|got (?:wiped|deleted))\b", r"\b(?:late|my) (?:husband|wife|mother|father|mom|mum|dad|son|daughter|sister|brother)\b",
    r"\b(?:called|texted|messaged|phoned|rang) me\b", r"\b(?:missed (?:a )?call|call history|call log|voice ?mail|got a (?:call|text|message))\b", r"\b(?:don'?t have|isn'?t|not|do not have|never|without)\b[^.!?]{0,25}\b(?:saved|in my (?:contacts|phone))\b",
    r"\b(?:sticky note|written|flyer|poster|website|business card|receipt|sign|noticeboard)\b", r"\b(?:saved|down|listed|contacts|phone|book) as\b", r"\bknow (?:him|her|them)\b", r"[\"\u201c]\w",
    r"\b(?-i:[A-Z][a-z]+)'s\b(?<!It's)(?<!That's)(?<!What's)(?<!Let's)(?<!Who's)(?<!Here's)(?<!There's)",
    r"\b(?:from|with|at|in|of|to) (?:the |your |our |my |his |her |an? )?(?:\w+ ){0,2}(?:school|elementary|college|university|uni|class|grade \d|church|work|office|bakery|daycare|gym|lab|clinic|hospital|team|bank|band|choir|building|unit|apartment|"
    r"conference|wedding|party|open house|camp|marketplace|kijiji|craigslist|facebook|linked ?in|tinder|hinge|bumble|airport|restaurant|shop|store|library|group|kindergarten)\b",
    r"\b(?:we|i|you) (?:both )?(?:shared|sat|had|worked|play(?:ed)?|studied|went|used to|lived|sold|bought|helped|taught|coached|hired|babysat|danced|flew|travell?ed|drove|fixed|matched|joined)\b", r"\bwork(?:ed|ing)? (?:together|with (?:you|me)|at|for)\b",
    r"\b(?:neighbou?rs?|roommates?|landlord|tenant|driver|teacher|coach|cousins?|uncle|aunt|grandma|grandpa|nephew|niece|reunion|plumb\w*|contractor|\w*sitter|walker|exchange partner|pen ?pal|buyer|seller|lessons?|dr|miss|mrs)\b",
    r"\b(?:number|contact) (?:from|through|off) (?!my\b|the internet|an? \w+ friend)(?-i:[A-Z])[a-z]+", r"\b(?-i:[A-Z][a-z]+) (?:gave|sent|passed) me\b", r"\bfriend (?-i:[A-Z])[a-z]+",
    r"\babout (?:the|your|a|my) (?!wine|weather)\w+", r"\b(?:the|your|a|you) (?:ad|listing|couch|car|bike|apartment|room|job|order|key|keys|form|bill|invoice|quote|appointment|package|homework|assignment|sink|house|dog|cat)\b",
    r"\b(?:last (?:night|time i|summer|winter|year)|yesterday|today|tonight|tomorrow|20[012]\d|(?:on |last |this )(?:mon|tues|wednes|thurs|fri|satur|sun)day)\b", r"\bhere(?:'s| are| is) (?:the|my|your|our)\b",
    r"\b(?:mom|mum|dad|babe|honey|bro|dude|lol|haha|kidding|joking|embarrass\w+|(?:terrible|bad|awful|hopeless) with names|(?:just |only )?got this phone)\b")
# The reader wrote or rang first, or the text says goodbye.
_NOT_THEIR_MISTAKE = _any(r"\byou(?:'ve| have|'ve got| have got| got| texted| called| dialed| dialled| reached| sent)?(?: this to)? (?:the |a )?wrong\b", r"^\W*wrong (?:number|person)\b(?!\W+sorry)", r"\bi don'?t know any\b",
                          r"\b(?:have a (?:good|great|nice|lovely)|take care|good ?bye|anyway)\b")


def _wants_to_chat(text: str) -> bool:
    if _KNOWS_YOU.search(text) or _PASSED_ON.search(text):
        return False
    if (_IN_MY_BOOK.search(text) or _HAVE_IT.search(text)) and (_WHO_ARE_YOU.search(text) or _HOW_WE_MET.search(text) or _BE_FRIENDS.search(text)):
        return True
    if _REMEMBER_ME.search(text) and _MY_NAME.search(text) and not _SAYS_WHERE.search(text):
        return True
    friends, about_you = _BE_FRIENDS.search(text), _ABOUT_YOU.search(text)
    if _SOMEONE_GAVE.search(text) or _MY_MISTAKE.search(text) and not _NOT_THEIR_MISTAKE.search(text):
        return bool(friends or about_you and _MY_NAME.search(text))
    # New neighbours want to make friends too. They don't ask a stranger's age.
    return bool(_NEW_HERE.search(text) and friends and about_you)


def stranger_findings(text: str, hosts: list[str]) -> list[Finding]:
    """At most one warning. With a link in it, it is not this story."""
    if hosts or len(text) > _LONGEST:
        return []
    # A screenshot holds the phone's own clock, date and number too: "Today 9:41 AM" is no plan for today.
    if not _wants_to_chat(" ".join(_PHONE_LINES.sub(" ", _RETOLD.sub(" ", text)).split())):
        return []
    return [Finding(
        WARN, "Stranger who wants to chat",
        "It has an excuse for having your number and wants you to answer, but never says where you know each other from. Scammers send this "
        "to thousands of people and talk about money weeks later. You don't have to answer. If you may know this person, ask something "
        "only they can answer.", weight=20, category="content")]
