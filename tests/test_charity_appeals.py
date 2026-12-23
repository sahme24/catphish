"""A charity that asks you to give, next to a stranger who says you will receive.
Every message, name and address is invented."""

import pytest
from test_email_scams import mail

from threadline import auth, imposters, mail_offers
from threadline.scanner import SUSPICIOUS_AT, scan

FORTUNE = "A stranger offering a fortune"
BUTTON = {"List-Unsubscribe": "<https://mailer.example/u/1>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}


@pytest.fixture(autouse=True)
def free_mailbox(monkeypatch):
    """freemail.example stands in for a free mail service."""
    for module in (auth, imposters, mail_offers):
        monkeypatch.setattr(module, "FREEMAIL", auth.FREEMAIL | {"freemail.example"})


APPEALS = {
    "hospital matched giving": (
        "Alder Valley Hospital Foundation <giving@aldervalleyhospital.example>", "Your gift goes twice as far until Friday",
        "Dear friend,\n\nWhen Priya was diagnosed with cancer at 34, she was treated by the team at Alder Valley Hospital, five minutes from home.\n\n"
        "Until Friday, a generous family will match every donation, dollar for dollar, up to $250,000. Donations to our cancer unit have already "
        "bought two new scanners, thanks to you.\n\nPlease make your gift today: https://aldervalleyhospital.example/give\n\n"
        "For more information contact us at giving@aldervalleyhospital.example.\n\nThank you,\nAlder Valley Hospital Foundation", BUTTON),
    "disaster relief": (
        "Harbour Relief <appeal@harbourrelief.example>", "Flood emergency: families need help tonight",
        "Dear friend,\n\nThe floods have forced 1.2 million people from their homes. Harbour Relief teams are giving clean water and blankets to people in "
        "the worst hit towns, and many of them are orphans or refugees.\n\nWe need to raise $3,000,000 this week. Will you donate $40 now? "
        "Your donation will be sent where it is needed most, and a tax receipt will be emailed to you.\n\n"
        "Donate: https://harbourrelief.example/floods\n\nFor further information reply to this email.", BUTTON),
    "food bank year end": (
        "Millbrook Food Bank <hello@millbrookfoodbank.example>", "Before the year ends",
        "Good day,\n\nThis year Millbrook Food Bank gave out 1,250,000 meals. Donations from people like you kept the shelves full, and none of it would have "
        "happened without the trust of our neighbours. We still have $85,000 to raise by December 31.\n\n"
        "Every $1 you give provides three meals. Please give what you can: https://millbrookfoodbank.example/yearend\n\n"
        "Giving by cheque? Include your full name and address so we can send a tax receipt to you.\n\nMillbrook Food Bank"),
    "university fundraising": (
        "Northmoor University Alumni <alumni@northmoor.example>", "The Northmoor scholarship campaign",
        "Dear friend,\n\nThe Northmoor scholarship campaign has reached $12,500,000, and we are asking every graduate to help with the last stretch. "
        "Donations to people who are the first in their family to study here change whole lives. One is Tomas, whose late father drove a bus in town.\n\n"
        "You can support a student from $10 a month, or name your fund after a teacher you remember. Make a gift: https://northmoor.example/give\n\n"
        "For more information contact us at alumni@northmoor.example.", BUTTON),
    "museum legacy gift": (
        "Castle Hill Museum <legacy@castlehillmuseum.example>", "A gift that lasts",
        "Dear friend,\n\nA bequest to Castle Hill Museum is a gift that costs you nothing today. Last year legacies paid for $2,400,000 of repairs and free "
        "school visits. After you have looked after your family, would you consider leaving a gift in your will?\n\n"
        "You can make the museum a beneficiary of your pension, your life insurance or your funds. We suggest you talk to a solicitor you trust.\n\n"
        "For more information about leaving a legacy, reply to this email or ask for our free booklet.\n\nCastle Hill Museum"),
    "small charity on free mail": (
        "Pine Street Shelter <pinestreetshelter@freemail.example>", "Can you help us fix the roof?",
        "Dear friend,\n\nPine Street Shelter is run by nine volunteers. The storm took part of our roof and the repair costs $18,500. We have raised $6,200 so "
        "far. Your donations go to people who have nowhere else to sleep, and to nothing else.\n\n"
        "If you can donate, even $10, please reply to this email and Marta will tell you how to drop it off or send a cheque. "
        "God bless you for your help.\n\nMarta and everyone at Pine Street Shelter"),
    "a button above a personal letter": (
        "Harbour Relief <appeal@harbourrelief.example>", "From our director",
        "Donate Now\n\nDear friend, I am writing to you from a camp where 1,200,000 people sleep in tents tonight. Many are orphans or refugees. "
        "Donations to people here paid for clean water this year.\n\nPlease make a donation today: https://harbourrelief.example/water\n\n"
        "For more information reply to this email.\n\nHarbour Relief", BUTTON),
    "children's hospice on free mail": (
        "Friends of Larkfield Hospice <larkfieldfriends@freemail.example>", "Sponsored walk on Sunday",
        "Good day all,\n\nOur sponsored walk is on Sunday. Larkfield Hospice looks after children with cancer and has to raise $140,000 a year on its own. "
        "All donations go to the charity.\n\nPlease sponsor us or make a donation at the desk by the park gate. "
        "To walk with us, email me your name: larkfieldfriends@freemail.example.\n\nJo"),
}

SCAMS = {
    "widow donating millions": (
        "Mrs Edith Marlow <edith.marlow@freemail.example>", "Dear beloved",
        "Dearest beloved,\n\nMy name is Mrs Edith Marlow, a widow. I have been diagnosed with cancer and the doctors give me two months. My late husband left "
        "$8,500,000 in a bank and we have no child. I have decided to donate this money to you, so that you can use it for charity and orphans.\n\n"
        "Reply to me for more details. God bless you."),
    "widow who speaks only of charity": (
        "Mrs Edith Marlow <edith.marlow@freemail.example>", "Please help me do the work of God",
        "Dear friend,\n\nI am Mrs Edith Marlow, a widow with cancer. I inherited $8,500,000 from my late husband. I want an honest person to receive this "
        "money and donate it to charity and orphanages. Your donation work will be blessed. You will keep 30% for your effort.\n\n"
        "Contact me for more details."),
    "banker with a dormant account": (
        "Mr Colin Ashdown <c.ashdown@oakbakery.example>", "Confidential",
        "Good day,\n\nI am Mr Colin Ashdown, audit manager of a bank in the city. A client died with no next of kin and left a dormant account of "
        "$14,300,000. I want to transfer the funds with your help and we will share it 60/40.\n\nReply to me for more details with your full name."),
    "lottery": (
        "Lottery Board <claims@tractorparts.example>", "Your email address won",
        "Attention: beneficiary\n\nYour email address was picked and you have won the sum of $2,500,000. This is a surprise to many winners. "
        "To release your funds, contact our claims agent and send your full name, phone number and bank details.\n\nReply to claims@tractorparts.example."),
    "charity giving you a donation": (
        "Harbour Relief <grants@harbourrelief.example>", "Donation for you",
        "Dear friend,\n\nHarbour Relief is giving a donation of $1,500,000 to you and four other lucky people this year, thanks to a gift from a generous "
        "family. Please make sure you donate some of it to a charity in your town.\n\n"
        "For more information reply to this email with your full name and bank details.\n\nHarbour Relief", BUTTON),
    "charity giving you a donation, without the button": (
        "Pine Street Charity <pinestreetcharity@freemail.example>", "Your donation",
        "Dear friend,\n\nPine Street Charity has a donation of $950,000 for you. It is a gift from a family who won the lottery and donate to people picked by "
        "email. Please donate 10% of it to charity.\n\nReply to this email if you are interested."),
    "hacked real site": (
        "Castle Hill Museum <office@castlehillmuseum.example>", "Funds from an estate",
        "Good day,\n\nI write from Castle Hill Museum. A donor who died last year left $6,700,000 and named you as the beneficiary. The museum will release "
        "the money into your account once the papers are signed.\n\nPlease donate a part of it in the donor's memory. "
        "For more information reply to this email."),
    "hacked real site with a real appeal above": (
        "Castle Hill Museum <office@castlehillmuseum.example>", "A gift that lasts",
        "Dear friend,\n\nPlease make a donation to Castle Hill Museum today. Your gift pays for free school visits.\n\n"
        "A donor also left an unclaimed fund of $6,700,000 and we have chosen you to receive it. Reply to this email for more details."),
    "replies go somewhere else": (
        "Alder Valley Hospital Foundation <giving@aldervalleyhospital.example>", "Donation programme",
        "Dear friend,\n\nMy late husband and I are giving our fortune of $5,000,000 to people like you through Alder Valley Hospital Foundation. "
        "Please make a donation to your local church when you get it.\n\nFor more details reply to me.",
        {"Reply-To": "Mrs Edith Marlow <edith.marlow77@replies.test>"}),
    "money to hand out for a dying stranger": (
        "Ann Vale <ann.vale@freemail.example>", "Hello",
        "Dear friend, I was diagnosed with cancer. I have $4,200,000 set aside for charity. I need a trusted person to give out the money to people. "
        "Please make a donation to your church too. Your support is needed. Contact me for more details."),
    "foundation that hands out money": (
        "Ann Vale <ann.vale@freemail.example>", "Grant",
        "Dear friend, our foundation is giving out $900,000 to people this year. Your gift is ready. Reply to this email if you are interested."),
    "hacked real site with an approved donation": (
        "Castle Hill Museum <office@castlehillmuseum.example>", "Notice",
        "Dear friend, Castle Hill Museum is giving $900,000 to people like you. Your donation is approved. Reply with your full name for more details."),
    "hacked real site that writes to you": (
        "Castle Hill Museum <office@castlehillmuseum.example>", "Notice",
        "Dear friend, I am writing to you from Castle Hill Museum. We will transfer the fund of $900,000 to you. Please make a donation. Reply for more information."),
    "hacked real site that thanks you": (
        "Castle Hill Museum <office@castlehillmuseum.example>", "Notice",
        "Dear friend, thanks to you Castle Hill Museum will transfer the fund of $900,000 to you. Please make a donation. Reply for more information."),
    "hacked real site with a receipt": (
        "Castle Hill Museum <office@castlehillmuseum.example>", "Notice",
        "Dear friend, Castle Hill Museum will send $900,000 with a receipt to you. We are donating to people. Please make a donation. Reply for more information."),
}


def read(message, html):
    case = scan(mail(*message, html=html), offline=True)
    return case.score, {f.title: f.weight for f in case.findings if f.weight}


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", APPEALS)
def test_charity_appeal_stays_quiet(name, html):
    score, reasons = read(APPEALS[name], html)
    assert score < SUSPICIOUS_AT and FORTUNE not in reasons, reasons


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", SCAMS)
def test_fortune_scam_keeps_its_warning(name, html):
    score, reasons = read(SCAMS[name], html)
    assert score >= SUSPICIOUS_AT and FORTUNE in reasons, reasons
