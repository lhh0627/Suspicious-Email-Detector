"""Turns technical findings into everyday language."""
PLAIN = [
    (("SPF", "DKIM", "DMARC", "authenticat"), "The sender could not prove who they are, like a letter with a fake return address."),
    (("Replies go",), "If you reply, your message goes to someone other than the sender shown."),
    (("Sender name",), "The name claims to be a known company, but the email address does not belong to it."),
    (("unnamed server",), "It came from a computer that is not set up like a normal company mail system."),
    (("Link shows",), "The link says one website but actually takes you to another."),
    (("outside the sender",), "The link leads to a different website from the sender's. Newsletters can do this too."),
    (("IP address",), "The link uses a string of numbers instead of a website name."),
    (("Imitates", "lookalike"), "The website name is made to look like a real one."),
    (("Shortened",), "The link is shortened, so you cannot see where it goes."),
    (("not HTTPS",), "The link does not use a protected connection."),
    (("'@' trick",), "The link is written to hide the real website."),
    (("act fast",), "It rushes you, so you act before thinking."),
    (("sensitive",), "It talks about passwords, PINs or card details, which scammers want."),
    (("click or verify",), "It pushes you to click a link or confirm something."),
    (("money or a prize",), "It tempts you with money, points or a prize."),
    (("attachment", "extension"), "The attached file could harm your device. Do not open it."),
    (("QR",), "A QR code is a hidden link. Do not scan it unless you trust the sender."),
]


def explain(findings):
    lines = [text for points, reason in findings for keys, text in PLAIN
             if any(k.lower() in reason.lower() for k in keys)]
    return list(dict.fromkeys(lines))
