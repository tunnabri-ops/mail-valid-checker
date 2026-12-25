#!/usr/bin/env python3
"""MailValid Checker CLI.

Checks email addresses in layers:
  1. Syntax
  2. Disposable domain / role account / common typo
  3. Live DNS MX records (DNS-over-HTTPS, no extra packages needed)
  4. Optional SMTP mailbox probe (--smtp): asks the receiving server
     whether it accepts the address. No email is sent. Many servers
     refuse probes or accept every address (catch-all), so the result
     is reported as accepted / rejected / catch-all / unknown rather
     than a false guarantee.

Examples:
    python3 check_mail.py name@gmail.com info@company.com
    python3 check_mail.py --file emails.txt --smtp
    python3 check_mail.py --file emails.csv --json
    python3 check_mail.py --file emails.txt --csv results.csv
"""

import argparse
import csv
import json
import re
import secrets
import smtplib
import socket
import sys
import urllib.parse
import urllib.request

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "10minutemail.net", "20minutemail.com",
    "33mail.com", "anonaddy.com", "burnermail.io", "byom.de",
    "cuvox.de", "dayrep.com", "deadaddress.com", "despam.it",
    "dispostable.com", "dropmail.me", "einrot.com", "emailondeck.com",
    "emkei.cz", "fakeinbox.com", "fakemailgenerator.com", "filzmail.com",
    "getairmail.com", "getnada.com", "guerillamail.com",
    "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
    "guerrillamailblock.com", "harakirimail.com", "inboxbear.com",
    "incognitomail.org", "instant-mail.de", "jetable.org", "kasmail.com",
    "klzlk.com", "kurzepost.de", "mail-temporaire.fr", "mail4spam.com",
    "mailcatch.com", "maildrop.cc", "maileater.com", "mailforspam.com",
    "mailguard.me", "mailin8r.com", "mailinator.com", "mailinator.net",
    "mailinator.org", "mailismagic.com", "mailmate.com", "mailmetrash.com",
    "mailmoat.com", "mailna.me", "mailnator.com", "mailnesia.com",
    "mailnull.com", "mailpoof.com", "mailsac.com", "mailshell.com",
    "mailtemp.info", "mailtemporaire.com", "mailtothis.com",
    "mailtrash.net", "mailzilla.com", "mintemail.com", "mohmal.com",
    "mytemp.email", "mytrashmail.com", "nada.email", "netmails.com",
    "neverbox.com", "nomail2me.com", "nowmymail.com", "nurfuerspam.de",
    "objectmail.com", "oneoffemail.com", "opayq.com", "otherinbox.com",
    "pookmail.com", "privacy.net", "privatdemail.net", "proxymail.eu",
    "quickinbox.com", "rcpt.at", "recode.me", "rejectmail.com",
    "rhyta.com", "s0ny.net", "safe-mail.net", "safetymail.info",
    "schafmail.de", "secretemail.de", "sendspamhere.com",
    "sharklasers.com", "shieldemail.com", "shiftmail.com",
    "shortmail.net", "slaskpost.se", "smashmail.de", "snakemail.com",
    "sneakemail.com", "sofort-mail.de", "sofortmail.de", "spam4.me",
    "spamail.de", "spambob.com", "spambog.com", "spambox.us",
    "spamcannon.com", "spamcon.org", "spamcowboy.com", "spamday.com",
    "spamex.com", "spamfree24.com", "spamfree24.de", "spamfree24.eu",
    "spamfree24.info", "spamfree24.net", "spamfree24.org",
    "spamgourmet.com", "spamgourmet.net", "spamgourmet.org",
    "spamhole.com", "spamify.com", "spaml.com", "spaml.de",
    "spammotel.com", "spamobox.com", "spamoff.de", "spamspot.com",
    "spamthis.co.uk", "spamtrail.com", "spamtroll.net", "spoofmail.de",
    "squizzy.de", "stop-my-spam.pp.ua", "stuffmail.de",
    "supergreatmail.com", "superrito.com", "suremail.info",
    "talkinator.com", "teleworm.com", "teleworm.us", "temp-mail.io",
    "temp-mail.org", "temp-mail.ru", "tempail.com", "tempalias.com",
    "tempemail.biz", "tempemail.com", "tempemail.net", "tempinbox.co.uk",
    "tempinbox.com", "tempmail.com", "tempmail.de", "tempmail.eu",
    "tempmail.it", "tempmail2.com", "tempmailer.com", "tempmailer.de",
    "tempmailaddress.com", "temporarily.de", "temporaryemail.net",
    "temporaryforwarding.com", "temporaryinbox.com",
    "temporarymailaddress.com", "tempsky.com", "tempthe.net",
    "tempymail.com", "thisisnotmyrealemail.com", "throwam.com",
    "throwawayemail.com", "throwawayemailaddress.com",
    "throwawaymail.com", "throwemail.com", "thrott.com", "tilien.com",
    "tizi.com", "tmail.ws", "tmailinator.com", "toomail.biz",
    "tradermail.info", "trash-mail.at", "trash-mail.com",
    "trash-mail.de", "trashdevil.com", "trashdevil.de", "trashemail.de",
    "trashinbox.com", "trashmail.at", "trashmail.com", "trashmail.de",
    "trashmail.me", "trashmail.net", "trashmail.org", "trashmail.ws",
    "trashmailer.com", "trashymail.com", "trashymail.net", "trbvm.com",
    "trialmail.de", "trickmail.net", "trollproject.com", "trsh.me",
    "turual.com", "twinmail.de", "uroid.com", "valemail.net",
    "veryrealemail.com", "viditag.com", "vomoto.com", "vsimcard.com",
    "walala.org", "walkmail.net", "webemail.me", "wegwerf-email.de",
    "wegwerf-email.net", "wegwerf-email.org", "wegwerfadresse.de",
    "wegwerfemail.com", "wegwerfemail.de", "wegwerfmail.de",
    "wegwerfmail.info", "wegwerfmail.net", "wegwerfmail.org",
    "whyspam.me", "willselfdestruct.com", "wolfsmail.tk", "wollan.info",
    "wowmail.com", "wronghead.com", "wuzup.net", "wuzupmail.net",
    "xagloo.com", "xemaps.com", "xents.com", "xmaily.com", "xoxy.net",
    "xyzfree.net", "yapped.net", "yep.it", "yogamaven.com",
    "yopmail.com", "yopmail.fr", "yopmail.net", "yourinbox.com",
    "yuurok.com", "z1p.biz", "zehnminuten.de", "zehnminutenmail.de",
    "zep-hyr.com", "zetmail.com", "zippymail.info", "zoaxe.com",
    "zoemail.com", "zoemail.net", "zoemail.org", "zomg.info", "zxcv.com",
    "zxcvbnm.com",
}

ROLE_LOCALS = {
    "abuse", "admin", "administrator", "billing", "careers", "ceo",
    "contact", "customerservice", "donotreply", "enquiries", "enquiry",
    "finance", "hello", "help", "helpdesk", "hostmaster", "hr", "info",
    "inquiries", "inquiry", "jobs", "legal", "mail", "marketing",
    "newsletter", "noc", "noreply", "no-reply", "office", "orders",
    "postmaster", "press", "privacy", "recruitment", "root", "sales",
    "security", "service", "spam", "support", "sysadmin", "team",
    "tech", "technical", "webmaster", "welcome",
}

TYPO_FIXES = {
    "gmial.com": "gmail.com", "gamil.com": "gmail.com",
    "gmal.com": "gmail.com", "gmaill.com": "gmail.com",
    "gmai.com": "gmail.com", "gmail.co": "gmail.com",
    "gmail.con": "gmail.com", "gmail.cm": "gmail.com",
    "gmail.om": "gmail.com", "gmail.comm": "gmail.com",
    "gnail.com": "gmail.com", "gmsil.com": "gmail.com",
    "yaho.com": "yahoo.com", "yahooo.com": "yahoo.com",
    "yahoo.con": "yahoo.com", "yhaoo.com": "yahoo.com",
    "outlok.com": "outlook.com", "outloook.com": "outlook.com",
    "outlook.con": "outlook.com", "hotmial.com": "hotmail.com",
    "hotmai.com": "hotmail.com", "hotmail.con": "hotmail.com",
    "iclod.com": "icloud.com", "icloud.con": "icloud.com",
    "protonmial.com": "protonmail.com",
}

LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
LABEL_RE = re.compile(r"^[a-z0-9-]+$")
TLD_RE = re.compile(r"^[a-z]{2,}$")

DOH_ENDPOINTS = [
    "https://cloudflare-dns.com/dns-query?name={name}&type={type}",
    "https://dns.google/resolve?name={name}&type={type}",
]


def check_syntax(raw):
    """Return (email, local, domain, [reason codes])."""
    email = (raw or "").strip()
    reasons = []
    if not email:
        return email, "", "", ["empty"]
    if re.search(r"\s", email):
        reasons.append("spaces")
    if len(email) > 254:
        reasons.append("too_long")

    parts = email.split("@")
    if len(parts) < 2:
        reasons.append("missing_at")
        return email, email, "", reasons
    if len(parts) > 2:
        reasons.append("multiple_at")

    local = parts[0]
    domain = "@".join(parts[1:]).lower()

    if not local:
        reasons.append("local_empty")
    if len(local) > 64:
        reasons.append("local_too_long")
    if local.startswith(".") or local.endswith("."):
        reasons.append("local_dot_edge")
    if ".." in local:
        reasons.append("local_double_dot")
    if local and not LOCAL_RE.match(local):
        reasons.append("local_bad_chars")

    if not domain:
        reasons.append("domain_empty")
    else:
        if "." not in domain:
            reasons.append("domain_no_dot")
        if len(domain) > 253:
            reasons.append("domain_too_long")
        if domain.startswith(".") or domain.endswith(".") or ".." in domain:
            reasons.append("domain_dot_edge")
        labels = domain.split(".")
        for label in labels:
            if (not label or len(label) > 63 or not LABEL_RE.match(label)
                    or label.startswith("-") or label.endswith("-")):
                reasons.append("domain_bad_label")
                break
        if labels and labels[-1] and not TLD_RE.match(labels[-1]):
            reasons.append("tld_invalid")

    return email, local, domain, reasons


def doh_query(name, record_type, timeout=10):
    last_error = None
    for template in DOH_ENDPOINTS:
        url = template.format(
            name=urllib.parse.quote(name), type=record_type)
        request = urllib.request.Request(
            url, headers={"accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # try the next resolver
            last_error = exc
    raise last_error


def lookup_domain(domain):
    """Live DNS facts for one domain."""
    info = {
        "domain": domain,
        "exists": None,
        "mx": [],
        "null_mx": False,
        "has_a": False,
        "spf": False,
        "dmarc": False,
        "dns_error": False,
    }
    try:
        data = doh_query(domain, "MX")
    except Exception:
        info["dns_error"] = True
        return info

    if data.get("Status") == 3:  # NXDOMAIN
        info["exists"] = False
        return info
    info["exists"] = True

    records = []
    for item in data.get("Answer") or []:
        if item.get("type") != 15:
            continue
        match = re.match(r"^(\d+)\s+(\S+)$", str(item.get("data", "")).strip())
        if match:
            records.append({
                "priority": int(match.group(1)),
                "host": match.group(2).rstrip(".").lower(),
            })
    records.sort(key=lambda r: r["priority"])

    if any(r["host"] in ("", ".") for r in records):
        info["null_mx"] = True
        records = [r for r in records if r["host"] not in ("", ".")]
    info["mx"] = records

    if not records and not info["null_mx"]:
        try:
            a_data = doh_query(domain, "A")
            info["has_a"] = any(
                r.get("type") == 1 for r in a_data.get("Answer") or [])
        except Exception:
            pass

    try:
        txt = doh_query(domain, "TXT")
        info["spf"] = any(
            r.get("type") == 16 and "v=spf1" in str(r.get("data", "")).lower()
            for r in txt.get("Answer") or [])
    except Exception:
        pass

    try:
        dmarc = doh_query("_dmarc." + domain, "TXT")
        info["dmarc"] = any(
            r.get("type") == 16 and "v=dmarc1" in str(r.get("data", "")).lower()
            for r in dmarc.get("Answer") or [])
    except Exception:
        pass

    return info


def smtp_probe(email, mx_host, mail_from="verify@example.com",
               timeout=10, port=25):
    """Ask the mail server if it accepts this address. Sends no mail.

    Returns one of: accepted, rejected, catch_all, unknown.
    If the address is accepted, a random address on the same domain is
    probed too: if that is also accepted, the domain is catch-all and
    acceptance proves nothing about this mailbox.
    """
    domain = email.rsplit("@", 1)[-1]
    try:
        with smtplib.SMTP(mx_host, port, timeout=timeout) as server:
            server.ehlo("checker.local")
            code, _ = server.mail(mail_from)
            if code >= 400:
                return "unknown"
            code, _ = server.rcpt(email)
            if code in (550, 551, 553, 554):
                return "rejected"
            if code not in (250, 251):
                return "unknown"

            # Accepted. Is this domain catch-all?
            server.rset()
            code, _ = server.mail(mail_from)
            if code >= 400:
                return "accepted"
            random_local = "no-such-user-" + secrets.token_hex(8)
            code, _ = server.rcpt("%s@%s" % (random_local, domain))
            if code in (250, 251):
                return "catch_all"
            return "accepted"
    except (OSError, smtplib.SMTPException, socket.timeout):
        return "unknown"


def validate_email(raw, domain_cache=None, use_smtp=False,
                   mail_from="verify@example.com"):
    email, local, domain, reasons = check_syntax(raw)
    result = {
        "email": email,
        "syntax_ok": not reasons,
        "reasons": list(reasons),
        "disposable": False,
        "role": False,
        "suggestion": None,
        "mx": [],
        "spf": False,
        "dmarc": False,
        "smtp": "skipped",
        "score": 0,
        "verdict": "invalid",
    }
    if reasons:
        return result

    score = 100
    local_base = local.lower().split("+")[0]

    result["disposable"] = domain in DISPOSABLE_DOMAINS
    if result["disposable"]:
        score -= 45
        result["reasons"].append("disposable")

    result["role"] = local_base in ROLE_LOCALS
    if result["role"]:
        score -= 15
        result["reasons"].append("role")

    suggestion = TYPO_FIXES.get(domain)
    if suggestion:
        result["suggestion"] = "%s@%s" % (local, suggestion)
        score -= 35
        result["reasons"].append("possible_typo")

    if domain_cache is not None and domain in domain_cache:
        info = domain_cache[domain]
    else:
        info = lookup_domain(domain)
        if domain_cache is not None:
            domain_cache[domain] = info

    result["mx"] = [r["host"] for r in info["mx"]]
    result["spf"] = info["spf"]
    result["dmarc"] = info["dmarc"]

    if info["exists"] is False:
        score = min(score, 5)
        result["reasons"].append("domain_not_found")
    elif info["dns_error"]:
        score -= 10
        result["reasons"].append("dns_unreachable")
    elif info["null_mx"]:
        score = min(score, 5)
        result["reasons"].append("domain_accepts_no_mail")
    elif not info["mx"] and info["has_a"]:
        score -= 25
        result["reasons"].append("no_mx_but_has_a")
    elif not info["mx"]:
        score = min(score, 10)
        result["reasons"].append("no_mx")
    else:
        result["reasons"].append("mx_ok")

    if use_smtp and info["mx"]:
        outcome = smtp_probe(email, info["mx"][0]["host"],
                             mail_from=mail_from)
        result["smtp"] = outcome
        if outcome == "accepted":
            result["reasons"].append("smtp_accepted")
            score = max(score, 90) if not result["disposable"] else score
        elif outcome == "rejected":
            result["reasons"].append("smtp_rejected")
            score = min(score, 5)
        elif outcome == "catch_all":
            result["reasons"].append("smtp_catch_all")
            score -= 10
        else:
            result["reasons"].append("smtp_unknown")

    result["score"] = max(0, min(100, score))
    result["verdict"] = (
        "valid" if result["score"] >= 80
        else "risky" if result["score"] >= 45
        else "invalid"
    )
    return result


def parse_bulk(text):
    tokens = [t.strip("\"'<([>])}.")
              for t in re.split(r"[\s,;|]+", text or "")]
    seen = {}
    duplicates = 0
    for token in tokens:
        if not token:
            continue
        key = token.lower()
        if key in seen:
            duplicates += 1
        else:
            seen[key] = token
    return list(seen.values()), duplicates


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check whether email addresses look valid.")
    parser.add_argument("emails", nargs="*", help="addresses to check")
    parser.add_argument("--file", help="text/CSV file with addresses")
    parser.add_argument("--smtp", action="store_true",
                        help="also probe the mail server (sends no mail)")
    parser.add_argument("--mail-from", default="verify@example.com",
                        help="sender used for the SMTP probe")
    parser.add_argument("--json", action="store_true",
                        help="print results as JSON")
    parser.add_argument("--csv", metavar="PATH",
                        help="also write results to this CSV file")
    args = parser.parse_args(argv)

    addresses = list(args.emails)
    if args.file:
        with open(args.file, "r", encoding="utf-8-sig") as handle:
            found, _ = parse_bulk(handle.read())
        addresses.extend(found)
    if not addresses:
        parser.error("give at least one address, or --file")

    seen = {}
    for address in addresses:
        seen.setdefault(address.lower(), address)
    addresses = list(seen.values())

    cache = {}
    results = [
        validate_email(a, domain_cache=cache, use_smtp=args.smtp,
                       mail_from=args.mail_from)
        for a in addresses
    ]

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["email", "verdict", "score", "mx",
                             "smtp", "suggestion", "notes"])
            for r in results:
                writer.writerow([
                    r["email"], r["verdict"], r["score"],
                    r["mx"][0] if r["mx"] else "", r["smtp"],
                    r["suggestion"] or "", "; ".join(r["reasons"]),
                ])

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            line = "%-8s %3d  %s" % (r["verdict"].upper(), r["score"],
                                     r["email"])
            notes = ", ".join(r["reasons"])
            if r["suggestion"]:
                notes += " (did you mean %s?)" % r["suggestion"]
            print("%s  [%s]" % (line, notes))

    counts = {"valid": 0, "risky": 0, "invalid": 0}
    for r in results:
        counts[r["verdict"]] += 1
    print("\n%d checked: %d valid, %d risky, %d invalid" % (
        len(results), counts["valid"], counts["risky"], counts["invalid"]),
        file=sys.stderr)
    return 0 if counts["invalid"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
