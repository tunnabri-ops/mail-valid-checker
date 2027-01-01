'use strict';

/*
 * MailValid Checker - core validation logic.
 * Works in the browser and in Node (for tests).
 *
 * What it checks:
 *   1. Syntax of the address itself
 *   2. Disposable / temporary mail domains
 *   3. Role accounts (admin@, info@, ...)
 *   4. Common domain typos (gmial.com -> gmail.com)
 *   5. Live DNS: MX records, SPF and DMARC (via DNS-over-HTTPS)
 *
 * What it cannot prove from a browser: that the exact mailbox exists.
 * That needs an SMTP conversation, which the bundled check_mail.py CLI
 * can do. Even then, catch-all servers accept every address.
 */

const DISPOSABLE_DOMAINS = new Set([
  '10minutemail.com', '10minutemail.net', '20minutemail.com', '33mail.com',
  'anonaddy.com', 'burnermail.io', 'byom.de', 'cuvox.de',
  'dayrep.com', 'deadaddress.com', 'despam.it', 'dispostable.com',
  'dropmail.me', 'einrot.com', 'emailondeck.com', 'emkei.cz',
  'fakeinbox.com', 'fakemailgenerator.com', 'filzmail.com', 'getairmail.com',
  'getnada.com', 'guerillamail.com', 'guerrillamail.com', 'guerrillamail.net',
  'guerrillamail.org', 'guerrillamailblock.com', 'harakirimail.com', 'inboxbear.com',
  'incognitomail.org', 'instant-mail.de', 'jetable.org', 'kasmail.com',
  'klzlk.com', 'kurzepost.de', 'mail-temporaire.fr', 'mail4spam.com',
  'mailcatch.com', 'maildrop.cc', 'maileater.com', 'mailforspam.com',
  'mailguard.me', 'mailin8r.com', 'mailinator.com', 'mailinator.net',
  'mailinator.org', 'mailismagic.com', 'mailmate.com', 'mailmetrash.com',
  'mailmoat.com', 'mailna.me', 'mailnator.com', 'mailnesia.com',
  'mailnull.com', 'mailpoof.com', 'mailsac.com', 'mailshell.com',
  'mailtemp.info', 'mailtemporaire.com', 'mailtothis.com', 'mailtrash.net',
  'mailzilla.com', 'mintemail.com', 'mohmal.com', 'mytemp.email',
  'mytrashmail.com', 'nada.email', 'netmails.com', 'neverbox.com',
  'nomail2me.com', 'nowmymail.com', 'nurfuerspam.de', 'objectmail.com',
  'oneoffemail.com', 'opayq.com', 'otherinbox.com', 'pookmail.com',
  'privacy.net', 'privatdemail.net', 'proxymail.eu', 'quickinbox.com',
  'rcpt.at', 'recode.me', 'rejectmail.com', 'rhyta.com',
  's0ny.net', 'safe-mail.net', 'safetymail.info', 'schafmail.de',
  'secretemail.de', 'sendspamhere.com', 'sharklasers.com', 'shieldemail.com',
  'shiftmail.com', 'shortmail.net', 'slaskpost.se', 'smashmail.de',
  'snakemail.com', 'sneakemail.com', 'sofort-mail.de', 'sofortmail.de',
  'spam4.me', 'spamail.de', 'spambob.com', 'spambog.com',
  'spambox.us', 'spamcannon.com', 'spamcon.org', 'spamcowboy.com',
  'spamday.com', 'spamex.com', 'spamfree24.com', 'spamfree24.de',
  'spamfree24.eu', 'spamfree24.info', 'spamfree24.net', 'spamfree24.org',
  'spamgourmet.com', 'spamgourmet.net', 'spamgourmet.org', 'spamhole.com',
  'spamify.com', 'spaml.com', 'spaml.de', 'spammotel.com',
  'spamobox.com', 'spamoff.de', 'spamspot.com', 'spamthis.co.uk',
  'spamtrail.com', 'spamtroll.net', 'spoofmail.de', 'squizzy.de',
  'stop-my-spam.pp.ua', 'stuffmail.de', 'supergreatmail.com', 'superrito.com',
  'suremail.info', 'talkinator.com', 'teleworm.com', 'teleworm.us',
  'temp-mail.io', 'temp-mail.org', 'temp-mail.ru', 'tempail.com',
  'tempalias.com', 'tempemail.biz', 'tempemail.com', 'tempemail.net',
  'tempinbox.co.uk', 'tempinbox.com', 'tempmail.com', 'tempmail.de',
  'tempmail.eu', 'tempmail.it', 'tempmail2.com', 'tempmailer.com',
  'tempmailer.de', 'tempmailaddress.com', 'temporarily.de', 'temporaryemail.net',
  'temporaryforwarding.com', 'temporaryinbox.com', 'temporarymailaddress.com', 'tempsky.com',
  'tempthe.net', 'tempymail.com', 'thisisnotmyrealemail.com', 'throwam.com',
  'throwawayemail.com', 'throwawayemailaddress.com', 'throwawaymail.com', 'throwemail.com',
  'thrott.com', 'tilien.com', 'tizi.com', 'tmail.ws',
  'tmailinator.com', 'toomail.biz', 'tradermail.info', 'trash-mail.at',
  'trash-mail.com', 'trash-mail.de', 'trashdevil.com', 'trashdevil.de',
  'trashemail.de', 'trashinbox.com', 'trashmail.at', 'trashmail.com',
  'trashmail.de', 'trashmail.me', 'trashmail.net', 'trashmail.org',
  'trashmail.ws', 'trashmailer.com', 'trashymail.com', 'trashymail.net',
  'trbvm.com', 'trialmail.de', 'trickmail.net', 'trollproject.com',
  'trsh.me', 'turual.com', 'twinmail.de', 'uroid.com',
  'valemail.net', 'veryrealemail.com', 'viditag.com', 'vomoto.com',
  'vsimcard.com', 'walala.org', 'walkmail.net', 'webemail.me',
  'wegwerf-email.de', 'wegwerf-email.net', 'wegwerf-email.org', 'wegwerfadresse.de',
  'wegwerfemail.com', 'wegwerfemail.de', 'wegwerfmail.de', 'wegwerfmail.info',
  'wegwerfmail.net', 'wegwerfmail.org', 'whyspam.me', 'willselfdestruct.com',
  'wolfsmail.tk', 'wollan.info', 'wowmail.com', 'wronghead.com',
  'wuzup.net', 'wuzupmail.net', 'xagloo.com', 'xemaps.com',
  'xents.com', 'xmaily.com', 'xoxy.net', 'xyzfree.net',
  'yapped.net', 'yep.it', 'yogamaven.com', 'yopmail.com',
  'yopmail.fr', 'yopmail.net', 'yourinbox.com', 'yuurok.com',
  'z1p.biz', 'zehnminuten.de', 'zehnminutenmail.de', 'zep-hyr.com',
  'zetmail.com', 'zippymail.info', 'zoaxe.com', 'zoemail.com',
  'zoemail.net', 'zoemail.org', 'zomg.info', 'zxcv.com',
  'zxcvbnm.com'
]);

const FREE_PROVIDERS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'yahoo.co.in',
  'ymail.com', 'rocketmail.com', 'outlook.com', 'hotmail.com',
  'hotmail.co.uk', 'live.com', 'msn.com', 'icloud.com', 'me.com',
  'mac.com', 'aol.com', 'proton.me', 'protonmail.com', 'pm.me',
  'tutanota.com', 'tuta.io', 'zoho.com', 'zohomail.com', 'gmx.com',
  'gmx.net', 'mail.com', 'yandex.com', 'yandex.ru', 'mail.ru',
  'inbox.ru', 'bk.ru', 'list.ru', 'qq.com', '163.com', '126.com',
  'sina.com', 'sohu.com', 'naver.com', 'daum.net', 'rediffmail.com',
  'fastmail.com', 'hushmail.com', 'startmail.com', 'runbox.com'
]);

const ROLE_LOCALS = new Set([
  'abuse', 'admin', 'administrator', 'billing', 'careers', 'ceo',
  'contact', 'customerservice', 'donotreply', 'enquiries', 'enquiry',
  'finance', 'hello', 'help', 'helpdesk', 'hostmaster', 'hr', 'info',
  'inquiries', 'inquiry', 'jobs', 'legal', 'mail', 'marketing',
  'newsletter', 'noc', 'noreply', 'no-reply', 'office', 'orders',
  'postmaster', 'press', 'privacy', 'recruitment', 'root', 'sales',
  'security', 'service', 'spam', 'support', 'sysadmin', 'team',
  'tech', 'technical', 'webmaster', 'welcome'
]);

// Well-known domains, used for typo suggestions.
const KNOWN_DOMAINS = [
  'gmail.com', 'googlemail.com', 'yahoo.com', 'outlook.com',
  'hotmail.com', 'live.com', 'icloud.com', 'proton.me',
  'protonmail.com', 'zoho.com', 'gmx.com', 'mail.com',
  'yandex.com', 'aol.com', 'qq.com', '163.com'
];

const TYPO_FIXES = {
  'gmial.com': 'gmail.com', 'gamil.com': 'gmail.com',
  'gmal.com': 'gmail.com', 'gmaill.com': 'gmail.com',
  'gmai.com': 'gmail.com', 'gmail.co': 'gmail.com',
  'gmail.con': 'gmail.com', 'gmail.cm': 'gmail.com',
  'gmail.om': 'gmail.com', 'gmail.comm': 'gmail.com',
  'gnail.com': 'gmail.com', 'gmsil.com': 'gmail.com',
  'yaho.com': 'yahoo.com', 'yahooo.com': 'yahoo.com',
  'yahoo.con': 'yahoo.com', 'yhaoo.com': 'yahoo.com',
  'outlok.com': 'outlook.com', 'outloook.com': 'outlook.com',
  'outlook.con': 'outlook.com', 'hotmial.com': 'hotmail.com',
  'hotmai.com': 'hotmail.com', 'hotmail.con': 'hotmail.com',
  'iclod.com': 'icloud.com', 'icloud.con': 'icloud.com',
  'protonmial.com': 'protonmail.com'
};

/**
 * Disposable check that also matches subdomains: mail.temp-mail.org is
 * just as temporary as temp-mail.org itself.
 */
function isDisposable(domain) {
  if (!domain) return false;
  const parts = String(domain).toLowerCase().split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    if (DISPOSABLE_DOMAINS.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

function levenshtein(a, b) {
  const rows = a.length + 1;
  const cols = b.length + 1;
  const dist = Array.from({ length: rows }, (_, i) => {
    const row = new Array(cols).fill(0);
    row[0] = i;
    return row;
  });
  for (let j = 0; j < cols; j++) dist[0][j] = j;
  for (let i = 1; i < rows; i++) {
    for (let j = 1; j < cols; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dist[i][j] = Math.min(
        dist[i - 1][j] + 1,
        dist[i][j - 1] + 1,
        dist[i - 1][j - 1] + cost
      );
    }
  }
  return dist[a.length][b.length];
}

function suggestDomain(domain) {
  if (!domain || KNOWN_DOMAINS.includes(domain)) return null;
  if (TYPO_FIXES[domain]) return TYPO_FIXES[domain];
  let best = null;
  let bestScore = Infinity;
  for (const known of KNOWN_DOMAINS) {
    const d = levenshtein(domain, known);
    if (d < bestScore) {
      bestScore = d;
      best = known;
    }
  }
  // Only suggest when it is clearly a near miss, not a real other domain.
  return bestScore <= 2 ? best : null;
}

/**
 * Syntax check. Returns reason codes so the UI can explain in any language.
 */
function checkSyntax(raw) {
  const email = String(raw == null ? '' : raw).trim();
  const reasons = [];

  if (!email) {
    return { email, local: '', domain: '', ok: false, reasons: ['empty'] };
  }
  if (/\s/.test(email)) reasons.push('spaces');
  if (email.length > 254) reasons.push('too_long');

  const parts = email.split('@');
  if (parts.length < 2) {
    reasons.push('missing_at');
    return { email, local: email, domain: '', ok: false, reasons };
  }
  if (parts.length > 2) reasons.push('multiple_at');

  const local = parts[0];
  const domain = parts.slice(1).join('@').toLowerCase();

  if (!local) reasons.push('local_empty');
  if (local.length > 64) reasons.push('local_too_long');
  if (local.startsWith('.') || local.endsWith('.')) reasons.push('local_dot_edge');
  if (local.includes('..')) reasons.push('local_double_dot');
  if (local && !/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)) {
    reasons.push('local_bad_chars');
  }

  if (!domain) {
    reasons.push('domain_empty');
  } else {
    if (!domain.includes('.')) reasons.push('domain_no_dot');
    if (domain.length > 253) reasons.push('domain_too_long');
    if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) {
      reasons.push('domain_dot_edge');
    }
    const labels = domain.split('.');
    for (const label of labels) {
      if (!label || label.length > 63) {
        reasons.push('domain_bad_label');
        break;
      }
      if (!/^[a-z0-9-]+$/.test(label) || label.startsWith('-') || label.endsWith('-')) {
        reasons.push('domain_bad_label');
        break;
      }
    }
    const tld = labels[labels.length - 1];
    if (tld && !/^[a-z]{2,}$/.test(tld)) reasons.push('tld_invalid');
  }

  return { email, local, domain, ok: reasons.length === 0, reasons };
}

const DOH_ENDPOINTS = [
  (name, type) =>
    'https://cloudflare-dns.com/dns-query?name=' +
    encodeURIComponent(name) + '&type=' + type,
  (name, type) =>
    'https://dns.google/resolve?name=' +
    encodeURIComponent(name) + '&type=' + type
];

async function dohQuery(name, type, fetchFn) {
  let lastError = null;
  for (const build of DOH_ENDPOINTS) {
    try {
      const res = await fetchFn(build(name, type), {
        headers: { accept: 'application/dns-json' }
      });
      if (!res.ok) throw new Error('DNS HTTP ' + res.status);
      return await res.json();
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError || new Error('DNS lookup failed');
}

function parseMx(answer) {
  const records = [];
  for (const item of answer || []) {
    if (item.type !== 15) continue;
    const match = /^(\d+)\s+(\S+)$/.exec(String(item.data).trim());
    if (!match) continue;
    records.push({
      priority: Number(match[1]),
      host: match[2].replace(/\.$/, '').toLowerCase()
    });
  }
  records.sort((a, b) => a.priority - b.priority);
  return records;
}

/**
 * Live DNS facts for one domain. Cached by the caller for bulk lists,
 * so 500 addresses on gmail.com cost one lookup, not 500.
 */
async function lookupDomain(domain, fetchFn) {
  const result = {
    domain,
    exists: null,      // true / false (NXDOMAIN) / null (unknown)
    mx: [],
    nullMx: false,     // domain explicitly accepts no mail (RFC 7505)
    hasA: false,
    spf: false,
    dmarc: false,
    dnsError: false
  };

  try {
    const mxData = await dohQuery(domain, 'MX', fetchFn);
    if (mxData.Status === 3) {
      result.exists = false;
      return result;
    }
    result.exists = true;
    result.mx = parseMx(mxData.Answer);
    if (result.mx.length === 1 && result.mx[0].host === '') {
      result.nullMx = true;
      result.mx = [];
    }
    if (result.mx.some((r) => r.host === '' || r.host === '.')) {
      result.nullMx = true;
      result.mx = result.mx.filter((r) => r.host && r.host !== '.');
    }
  } catch (err) {
    result.dnsError = true;
    result.exists = null;
    return result;
  }

  // No MX: mail may still be delivered to the A record (implicit MX).
  if (result.mx.length === 0 && !result.nullMx) {
    try {
      const aData = await dohQuery(domain, 'A', fetchFn);
      result.hasA = (aData.Answer || []).some((r) => r.type === 1);
    } catch (err) {
      /* keep hasA false */
    }
  }

  try {
    const txt = await dohQuery(domain, 'TXT', fetchFn);
    result.spf = (txt.Answer || []).some(
      (r) => r.type === 16 && /v=spf1/i.test(r.data)
    );
  } catch (err) {
    /* optional signal */
  }

  try {
    const dmarc = await dohQuery('_dmarc.' + domain, 'TXT', fetchFn);
    result.dmarc = (dmarc.Answer || []).some(
      (r) => r.type === 16 && /v=DMARC1/i.test(r.data)
    );
  } catch (err) {
    /* optional signal */
  }

  return result;
}


/**
 * Optional mailbox check through a free public API (Heffl).
 *
 * This is the one check a browser cannot do itself: asking the
 * receiving mail server whether the exact mailbox accepts mail.
 * The address is sent to the API provider, so the UI must make this
 * opt-in. Anonymous access is rate limited and each call can take
 * several seconds, so this suits small lists, not bulk cleaning:
 * run the local checks first and only send the survivors here.
 *
 * Returns status: accepted | rejected | catch_all | unknown |
 * rate_limited. "unknown" is an honest answer, not a failure to hide.
 */
async function checkMailbox(email, options) {
  const opts = options || {};
  const fetchFn = opts.fetchFn ||
    (typeof fetch !== 'undefined' ? fetch.bind(globalThis) : null);
  const timeoutMs = opts.timeoutMs || 20000;
  if (!fetchFn) return { status: 'unknown', provider: 'Heffl', reason: 'no_fetch' };

  let timer = null;
  let signal;
  if (typeof AbortController !== 'undefined') {
    const controller = new AbortController();
    signal = controller.signal;
    timer = setTimeout(() => controller.abort(), timeoutMs);
  }

  try {
    const res = await fetchFn('https://api.heffl.com/api/public-tools/email/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email }),
      signal
    });
    if (res.status === 429) {
      return { status: 'rate_limited', provider: 'Heffl', reason: 'http_429' };
    }
    if (!res.ok) {
      return { status: 'unknown', provider: 'Heffl', reason: 'http_' + res.status };
    }
    const data = await res.json();
    const checks = data.checks || {};
    const status = String(data.status || '').toLowerCase();

    if (checks.catchAll === true || status.includes('catch')) {
      return { status: 'catch_all', provider: 'Heffl', reason: data.reason || 'catch_all' };
    }
    if (checks.smtp === 'pass' || status === 'deliverable' ||
        status === 'likely_deliverable' || status === 'valid') {
      return { status: 'accepted', provider: 'Heffl', reason: data.reason || 'smtp_pass' };
    }
    if (checks.smtp === 'fail' || status === 'undeliverable' ||
        status === 'invalid' || status === 'likely_undeliverable') {
      return { status: 'rejected', provider: 'Heffl', reason: data.reason || 'smtp_fail' };
    }
    return { status: 'unknown', provider: 'Heffl', reason: data.reason || status || 'unknown' };
  } catch (err) {
    return {
      status: 'unknown',
      provider: 'Heffl',
      reason: err && err.name === 'AbortError' ? 'timeout' : 'network_error'
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Full check for one address.
 * options: { fetchFn, dns = true, domainCache = Map }
 */
async function validateEmail(raw, options) {
  const opts = options || {};
  const fetchFn = opts.fetchFn ||
    (typeof fetch !== 'undefined' ? fetch.bind(globalThis) : null);
  const syntax = checkSyntax(raw);

  const result = {
    email: syntax.email,
    local: syntax.local,
    domain: syntax.domain,
    syntaxOk: syntax.ok,
    reasons: syntax.reasons.slice(),
    disposable: false,
    role: false,
    freeProvider: false,
    suggestion: null,
    mailbox: null,
    mx: [],
    spf: false,
    dmarc: false,
    score: 0,
    verdict: 'invalid' // valid | risky | invalid
  };

  if (!syntax.ok) {
    result.score = 0;
    return result;
  }

  let score = 100;
  const localBase = syntax.local.toLowerCase().split('+')[0];

  result.disposable = isDisposable(syntax.domain);
  if (result.disposable) {
    score -= 45;
    result.reasons.push('disposable');
  }

  result.role = ROLE_LOCALS.has(localBase);
  if (result.role) {
    score -= 15;
    result.reasons.push('role');
  }

  result.freeProvider = FREE_PROVIDERS.has(syntax.domain);
  if (result.freeProvider) result.reasons.push('free_provider');

  result.suggestion = suggestDomain(syntax.domain);
  if (result.suggestion) {
    score -= 35;
    result.reasons.push('possible_typo');
  }

  if (opts.dns !== false && fetchFn) {
    const cache = opts.domainCache;
    let info;
    if (cache && cache.has(syntax.domain)) {
      info = await cache.get(syntax.domain);
    } else {
      const pending = lookupDomain(syntax.domain, fetchFn);
      if (cache) cache.set(syntax.domain, pending);
      info = await pending;
    }

    result.mx = info.mx;
    result.spf = info.spf;
    result.dmarc = info.dmarc;

    if (info.exists === false) {
      score = Math.min(score, 5);
      result.reasons.push('domain_not_found');
    } else if (info.dnsError) {
      score -= 10;
      result.reasons.push('dns_unreachable');
    } else if (info.nullMx) {
      score = Math.min(score, 5);
      result.reasons.push('domain_accepts_no_mail');
    } else if (info.mx.length === 0 && info.hasA) {
      score -= 25;
      result.reasons.push('no_mx_but_has_a');
    } else if (info.mx.length === 0) {
      score = Math.min(score, 10);
      result.reasons.push('no_mx');
    } else {
      result.reasons.push('mx_ok');
    }
  } else {
    result.reasons.push('dns_skipped');
  }

  // Mailbox probe is opt-in and only worth spending API quota on
  // addresses that already passed syntax + MX and are not disposable.
  if (opts.mailbox && result.mx.length > 0 && !result.disposable &&
      !result.reasons.includes('domain_not_found')) {
    const mailbox = await checkMailbox(syntax.email, { fetchFn });
    result.mailbox = mailbox;
    if (mailbox.status === 'accepted') {
      result.reasons.push('mailbox_accepted');
      if (!result.role) score = Math.max(score, 90);
    } else if (mailbox.status === 'rejected') {
      result.reasons.push('mailbox_rejected');
      score = Math.min(score, 5);
    } else if (mailbox.status === 'catch_all') {
      result.reasons.push('mailbox_catch_all');
      score -= 10;
    } else if (mailbox.status === 'rate_limited') {
      result.reasons.push('mailbox_rate_limited');
    } else {
      result.reasons.push('mailbox_unknown');
    }
  }

  result.score = Math.max(0, Math.min(100, score));
  result.verdict =
    result.score >= 80 ? 'valid' : result.score >= 45 ? 'risky' : 'invalid';
  return result;
}

/**
 * Canonical form used only for duplicate detection. Gmail ignores dots
 * and +tags in the local part and treats googlemail.com as gmail.com,
 * so a.b+news@gmail.com and ab@googlemail.com are one mailbox. Other
 * providers keep their local part as-is (dots can be significant).
 */
function canonicalEmail(email) {
  const text = String(email || '').trim().toLowerCase();
  const at = text.lastIndexOf('@');
  if (at < 0) return text;
  let local = text.slice(0, at);
  let domain = text.slice(at + 1);
  if (domain === 'gmail.com' || domain === 'googlemail.com') {
    domain = 'gmail.com';
    local = local.split('+')[0].replace(/\./g, '');
  }
  return local + '@' + domain;
}

/**
 * Pull addresses out of pasted text / CSV / TXT content.
 * De-duplicates case-insensitively and reports how many repeats were dropped.
 */
function parseBulk(text) {
  const tokens = String(text || '')
    .split(/[\s,;|]+/)
    .map((t) => t.trim().replace(/^["'<(\[]+|[>"')\].]+$/g, ''))
    .filter(Boolean);

  const seen = new Map();
  let duplicates = 0;
  for (const token of tokens) {
    const key = canonicalEmail(token);
    if (seen.has(key)) {
      duplicates++;
    } else {
      seen.set(key, token);
    }
  }
  return { emails: Array.from(seen.values()), duplicates };
}

const api = {
  DISPOSABLE_DOMAINS,
  FREE_PROVIDERS,
  ROLE_LOCALS,
  checkSyntax,
  isDisposable,
  suggestDomain,
  levenshtein,
  parseMx,
  lookupDomain,
  checkMailbox,
  validateEmail,
  parseBulk,
  canonicalEmail
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = api;
}
if (typeof window !== 'undefined') {
  window.MailValidator = api;
}
