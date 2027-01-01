# MailValid Checker

Check whether email addresses are valid — one at a time or a whole list.
Runs entirely in the browser (no server, no sign-up), with an optional
Python CLI for deeper SMTP checks.

**বাংলা:** ইমেইল ঠিকানা valid কিনা যাচাই করার টুল। একটি বা অনেকগুলো ঠিকানা
একসাথে চেক করা যায় — syntax, MX record, disposable domain, বানান ভুলসহ।
তালিকা কোনো সার্ভারে যায় না, সব চেক আপনার ব্রাউজারেই হয়।

## What it checks

| Check | How |
|---|---|
| Syntax | `@`, dots, length limits, illegal characters, TLD shape |
| MX records | Live DNS-over-HTTPS lookup (Cloudflare, Google fallback) |
| Disposable domains | Built-in list of ~250 temporary-mail domains (subdomains included) |
| Role accounts | `admin@`, `info@`, `support@`, … |
| Typos | `gmial.com` → suggests `gmail.com` |
| SPF / DMARC | Whether the domain publishes mail-security records |
| Null MX | Domains that explicitly accept no mail (RFC 7505) |
| Mailbox (optional) | SMTP-level check via a free public API (Heffl) |

Bulk lists are de-duplicated canonically: Gmail dots, `+tags` and
`googlemail.com` variants of one mailbox count once.

Each address gets a **score (0–100)** and a verdict: **Valid**, **Risky**,
or **Invalid**, with the reasons spelled out — plus a plain answer to
"can mail be sent to this address?": yes, maybe (bounce risk), or no.

## Use it

Open `index.html` in any browser. Paste addresses (one per line, or
comma-separated), or load a `.txt` / `.csv` file, then press **চেক করুন**.
Filter the results, copy only the valid ones, or download everything as CSV.

Duplicates are removed automatically, and repeated domains share a single
DNS lookup, so long lists stay fast. A 10,000-address list can be checked
this way in the browser; the table shows the first 300 rows and the CSV
export always contains everything.

### Checking a big list (e.g. 10,000 addresses)

1. Load the file and run the check with **mailbox check off**. Syntax,
   disposable and MX checks run locally with a per-domain cache and no
   quota.
2. Download the CSV and drop the Invalid addresses.
3. Run the optional **mailbox check** only on the survivors. It uses a
   free public API (Heffl, no key), which is slow (seconds per address)
   and rate limited, so it cannot clean 10,000 addresses on its own —
   no free API can. Verifying every mailbox in a list that size needs a
   paid bulk verifier.

Mailbox check is opt-in because it sends the full address to the API
provider; with it off, only the domain leaves the browser.

## Privacy

Your list never leaves the browser. The only thing sent out is the domain
part (for example `gmail.com`) for the DNS lookup — the part before `@`
is never transmitted anywhere.

## The honest limit

A browser cannot prove that a specific mailbox exists. That requires an
SMTP conversation with the receiving server, and many servers refuse such
probes or accept every address (catch-all). The optional mailbox check
asks a free API to run that SMTP probe, and reports `accepted`,
`rejected`, `catch_all`, or `unknown` — unknown is common, especially
for Gmail/Outlook. So this tool gives a well-founded score, not a
guarantee.

## CLI (deeper check, optional)

`check_mail.py` needs only Python 3 — no packages to install.

```bash
python3 check_mail.py name@gmail.com info@company.com
python3 check_mail.py --file emails.txt
python3 check_mail.py --file emails.txt --smtp        # SMTP mailbox probe
python3 check_mail.py --file emails.csv --json
python3 check_mail.py --file emails.txt --csv results.csv
```

With `--smtp` it asks the receiving mail server whether it accepts the
address — **no email is sent**. Results are reported as `accepted`,
`rejected`, `catch_all`, or `unknown`. If an address is accepted, a random
address on the same domain is probed too; if that is also accepted, the
domain is catch-all and acceptance proves nothing about the mailbox.

Exit code is `0` when nothing is invalid, `1` otherwise, so it can gate a
script or CI step.

## Tests

```bash
node --test validator.test.js
python3 -m unittest test_check_mail
```

## Files

- `index.html` / `style.css` / `app.js` — the web page
- `validator.js` — validation logic (browser + Node)
- `check_mail.py` — command-line checker with optional SMTP probe
- `validator.test.js` / `test_check_mail.py` — unit tests for both

## License

MIT
