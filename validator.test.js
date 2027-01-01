'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('./validator.js');

test('syntax: good addresses pass', () => {
  for (const email of [
    'name@gmail.com',
    'first.last+tag@sub.company.co.uk',
    'a_b-c@x.io',
    "o'neil@example.com"
  ]) {
    const result = V.checkSyntax(email);
    assert.equal(result.ok, true, email + ' -> ' + result.reasons.join(','));
  }
});

test('syntax: bad addresses fail with a reason', () => {
  const cases = {
    '': 'empty',
    'not-an-email': 'missing_at',
    'a@b@c.com': 'multiple_at',
    '@gmail.com': 'local_empty',
    '.name@gmail.com': 'local_dot_edge',
    'na..me@gmail.com': 'local_double_dot',
    'name@gmail': 'domain_no_dot',
    'name@-gmail.com': 'domain_bad_label',
    'name@gmail.c': 'tld_invalid',
    'na me@gmail.com': 'spaces'
  };
  for (const [email, reason] of Object.entries(cases)) {
    const result = V.checkSyntax(email);
    assert.equal(result.ok, false, email);
    assert.ok(result.reasons.includes(reason),
      email + ' should include ' + reason + ', got ' + result.reasons);
  }
});

test('typo suggestion', () => {
  assert.equal(V.suggestDomain('gmial.com'), 'gmail.com');
  assert.equal(V.suggestDomain('gmail.con'), 'gmail.com');
  assert.equal(V.suggestDomain('outlok.com'), 'outlook.com');
  assert.equal(V.suggestDomain('gmail.com'), null);
  assert.equal(V.suggestDomain('prothomalo.com'), null);
});

function fakeFetch(routes) {
  return async (url) => {
    for (const [needle, body] of routes) {
      if (url.includes(needle)) {
        return { ok: true, status: 200, json: async () => body };
      }
    }
    return {
      ok: true, status: 200,
      json: async () => ({ Status: 0, Answer: [] })
    };
  };
}

const gmailFetch = fakeFetch([
  ['name=gmail.com&type=MX', {
    Status: 0,
    Answer: [
      { type: 15, data: '20 alt2.gmail-smtp-in.l.google.com.' },
      { type: 15, data: '5 gmail-smtp-in.l.google.com.' }
    ]
  }],
  ['name=gmail.com&type=TXT', {
    Status: 0,
    Answer: [{ type: 16, data: '"v=spf1 include:_spf.google.com ~all"' }]
  }],
  ['name=_dmarc.gmail.com&type=TXT', {
    Status: 0,
    Answer: [{ type: 16, data: '"v=DMARC1; p=none"' }]
  }]
]);

test('validate: real domain with MX is valid, MX sorted by priority', async () => {
  const result = await V.validateEmail('someone@gmail.com',
    { fetchFn: gmailFetch });
  assert.equal(result.verdict, 'valid');
  assert.equal(result.score, 100);
  assert.equal(result.mx[0].host, 'gmail-smtp-in.l.google.com');
  assert.equal(result.spf, true);
  assert.equal(result.dmarc, true);
  assert.equal(result.freeProvider, true);
});

test('validate: disposable domain is risky even with MX', async () => {
  const fetchFn = fakeFetch([
    ['type=MX', { Status: 0, Answer: [{ type: 15, data: '10 mail.mailinator.com.' }] }]
  ]);
  const result = await V.validateEmail('test@mailinator.com', { fetchFn });
  assert.equal(result.disposable, true);
  assert.equal(result.verdict, 'risky');
  assert.equal(result.score, 55);
});

test('validate: role account loses points', async () => {
  const result = await V.validateEmail('info@gmail.com',
    { fetchFn: gmailFetch });
  assert.equal(result.role, true);
  assert.equal(result.score, 85);
});

test('validate: NXDOMAIN domain is invalid', async () => {
  const fetchFn = fakeFetch([
    ['type=MX', { Status: 3, Answer: [] }]
  ]);
  const result = await V.validateEmail('a@no-such-domain-xyz.com', { fetchFn });
  assert.equal(result.verdict, 'invalid');
  assert.ok(result.reasons.includes('domain_not_found'));
});

test('validate: null MX means the domain accepts no mail', async () => {
  const fetchFn = fakeFetch([
    ['type=MX', { Status: 0, Answer: [{ type: 15, data: '0 .' }] }]
  ]);
  const result = await V.validateEmail('a@example.com', { fetchFn });
  assert.equal(result.verdict, 'invalid');
  assert.ok(result.reasons.includes('domain_accepts_no_mail'));
});

test('validate: typo domain suggests the fix', async () => {
  const fetchFn = fakeFetch([
    ['type=MX', { Status: 3, Answer: [] }]
  ]);
  const result = await V.validateEmail('karim@gmial.com', { fetchFn });
  assert.equal(result.suggestion, 'gmail.com');
  assert.equal(result.verdict, 'invalid');
});

test('validate: syntax failure short-circuits DNS', async () => {
  let called = false;
  const fetchFn = async () => { called = true; throw new Error('no'); };
  const result = await V.validateEmail('not-an-email', { fetchFn });
  assert.equal(result.verdict, 'invalid');
  assert.equal(result.score, 0);
  assert.equal(called, false);
});

test('validate: domain cache shares one lookup', async () => {
  let mxCalls = 0;
  const fetchFn = async (url) => {
    if (url.includes('type=MX')) mxCalls++;
    return gmailFetch(url);
  };
  const cache = new Map();
  await V.validateEmail('a@gmail.com', { fetchFn, domainCache: cache });
  await V.validateEmail('b@gmail.com', { fetchFn, domainCache: cache });
  assert.equal(mxCalls, 1);
});

test('parseBulk: splits, strips punctuation, de-duplicates', () => {
  const { emails, duplicates } = V.parseBulk(
    'a@gmail.com, b@yahoo.com\na@gmail.com; "c@x.io" <d@x.io>.'
  );
  assert.deepEqual(emails,
    ['a@gmail.com', 'b@yahoo.com', 'c@x.io', 'd@x.io']);
  assert.equal(duplicates, 1);
});

test('mailbox: accepted mailbox boosts the score', async () => {
  const fetchFn = async (url) => {
    if (url.includes('heffl')) {
      return {
        ok: true, status: 200,
        json: async () => ({
          status: 'likely_deliverable', reason: 'smtp_pass',
          checks: { smtp: 'pass', catchAll: false }
        })
      };
    }
    return gmailFetch(url);
  };
  const result = await V.validateEmail('someone@gmail.com',
    { fetchFn, mailbox: true });
  assert.equal(result.mailbox.status, 'accepted');
  assert.equal(result.verdict, 'valid');
  assert.ok(result.reasons.includes('mailbox_accepted'));
});

test('mailbox: rejected mailbox makes the address invalid', async () => {
  const fetchFn = async (url) => {
    if (url.includes('heffl')) {
      return {
        ok: true, status: 200,
        json: async () => ({
          status: 'undeliverable', reason: 'no_mailbox',
          checks: { smtp: 'fail', catchAll: false }
        })
      };
    }
    return gmailFetch(url);
  };
  const result = await V.validateEmail('ghost@gmail.com',
    { fetchFn, mailbox: true });
  assert.equal(result.mailbox.status, 'rejected');
  assert.equal(result.verdict, 'invalid');
  assert.ok(result.score <= 5);
});

test('mailbox: catch-all and unknown are reported honestly', async () => {
  const catchAll = await V.checkMailbox('a@company.com', {
    fetchFn: async () => ({
      ok: true, status: 200,
      json: async () => ({
        status: 'unknown', reason: 'catch_all',
        checks: { smtp: 'unknown', catchAll: true }
      })
    })
  });
  assert.equal(catchAll.status, 'catch_all');

  const unknown = await V.checkMailbox('a@company.com', {
    fetchFn: async () => ({
      ok: true, status: 200,
      json: async () => ({
        status: 'unknown', reason: 'smtp_unavailable',
        checks: { smtp: 'unknown', catchAll: null }
      })
    })
  });
  assert.equal(unknown.status, 'unknown');
});

test('mailbox: HTTP 429 is rate_limited, not a verdict', async () => {
  const result = await V.checkMailbox('a@company.com', {
    fetchFn: async () => ({ ok: false, status: 429, json: async () => ({}) })
  });
  assert.equal(result.status, 'rate_limited');
});

test('mailbox: API quota is not spent on disposable addresses', async () => {
  let apiCalls = 0;
  const fetchFn = async (url) => {
    if (url.includes('heffl')) apiCalls++;
    return fakeFetch([
      ['type=MX', { Status: 0, Answer: [{ type: 15, data: '10 mail.mailinator.com.' }] }]
    ])(url);
  };
  const result = await V.validateEmail('test@mailinator.com',
    { fetchFn, mailbox: true });
  assert.equal(apiCalls, 0);
  assert.equal(result.mailbox, null);
});


test('isDisposable: matches subdomains of disposable domains', () => {
  assert.equal(V.isDisposable('temp-mail.org'), true);
  assert.equal(V.isDisposable('mail.temp-mail.org'), true);
  assert.equal(V.isDisposable('deep.mail.yopmail.com'), true);
  assert.equal(V.isDisposable('gmail.com'), false);
  assert.equal(V.isDisposable('nottemp-mail.org'), false);
  assert.equal(V.isDisposable(''), false);
});


test('canonicalEmail: gmail dots, tags and googlemail collapse', () => {
  assert.equal(V.canonicalEmail('A.B+news@googlemail.com'), 'ab@gmail.com');
  assert.equal(V.canonicalEmail('a.b@outlook.com'), 'a.b@outlook.com');
  const { emails, duplicates } = V.parseBulk(
    'a.b@gmail.com ab+promo@gmail.com ab@googlemail.com other@gmail.com'
  );
  assert.deepEqual(emails, ['a.b@gmail.com', 'other@gmail.com']);
  assert.equal(duplicates, 2);
});
