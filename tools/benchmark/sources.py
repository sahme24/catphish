"""The public collections the real-world benchmark uses, pinned by SHA-256.

Each file is downloaded once into the data folder (.benchmark-data/ by default,
which git and Docker ignore) and checked against its hash before anything reads
it. Nothing here is ever committed. See docs/benchmark.md for what each one is
and what its licence allows.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Download:
    name: str           # file name in the data folder
    url: str
    sha256: str
    collection: str     # which collection it belongs to (see COLLECTIONS)


NAZARIO = "https://monkey.org/~jose/phishing/"
SPAMASSASSIN = "https://spamassassin.apache.org/old/publiccorpus/"

DOWNLOADS = (
    Download("nazario-phishing-2022", NAZARIO + "phishing-2022",
             "a6291e2cb990204766fce425423949b403cce4ae6a660fc8d08812e40a063fa7", "nazario"),
    Download("nazario-phishing-2023", NAZARIO + "phishing-2023",
             "5007f1c1dc91b15e93e988afa3a1cf402e15c88f765d3057be8bfec50dae1fe8", "nazario"),
    Download("nazario-phishing-2024", NAZARIO + "phishing-2024",
             "60afa40a2757170093a2bde31ec9cda4e54d33992203ce04bfbbc86d2e5e5b99", "nazario"),
    Download("nazario-phishing-2025", NAZARIO + "phishing-2025",
             "f1fa7e0fe35c9a16f36d9aa20ade7e1d3908d1d0c1d917b8c53c8aa799ec1c8f", "nazario"),
    Download("nazario-LICENSE.txt", NAZARIO + "LICENSE.txt",
             "9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411", "nazario"),
    Download("20030228_easy_ham.tar.bz2", SPAMASSASSIN + "20030228_easy_ham.tar.bz2",
             "2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438", "spamassassin"),
    Download("20030228_easy_ham_2.tar.bz2", SPAMASSASSIN + "20030228_easy_ham_2.tar.bz2",
             "b4bd3dc5ae5b40f38e99a0e41ad7d16b428b56e818e3a6ffa07330d62004dd38", "spamassassin"),
    Download("20030228_hard_ham.tar.bz2", SPAMASSASSIN + "20030228_hard_ham.tar.bz2",
             "ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9", "spamassassin"),
    Download("sms_spam_collection.zip",
             "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
             "1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3", "uci_sms"),
)

COLLECTIONS = {
    "nazario": {
        "title": "Nazario phishing corpus, 2022 to 2025 mailboxes",
        "home": NAZARIO,
        "licence": "CC BY 4.0 (LICENSE.txt and README.txt next to the files)",
        "credit": "Jose Nazario, phishing corpus, https://monkey.org/~jose/phishing/",
        "label": "scam", "channel": "email",
    },
    "spamassassin": {
        "title": "SpamAssassin public corpus, 20030228 easy_ham, easy_ham_2 and hard_ham",
        "home": SPAMASSASSIN,
        "licence": "No formal licence. Its readme offers it for testing spam filters; "
                   "copyright stays with the senders",
        "credit": "The Apache SpamAssassin project, public corpus",
        "label": "ordinary", "channel": "email",
    },
    "uci_sms": {
        "title": "UCI SMS Spam Collection",
        "home": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        "licence": "CC BY 4.0",
        "credit": "Almeida and Gomez Hidalgo, SMS Spam Collection, UCI Machine Learning "
                  "Repository, https://doi.org/10.24432/C5CC84",
        # Its "spam" class mixes scams with ordinary marketing spam, so it is
        # reported as spam, never as scam.
        "label": "spam/ordinary", "channel": "sms",
    },
}
