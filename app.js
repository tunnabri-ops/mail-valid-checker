'use strict';

/* MailValid Checker - page logic. Validation itself lives in validator.js. */

(function () {
  var V = window.MailValidator;

  var input = document.getElementById('input');
  var checkBtn = document.getElementById('checkBtn');
  var fileInput = document.getElementById('fileInput');
  var sampleBtn = document.getElementById('sampleBtn');
  var clearBtn = document.getElementById('clearBtn');
  var statusEl = document.getElementById('status');
  var progressWrap = document.getElementById('progressWrap');
  var progressBar = document.getElementById('progressBar');
  var resultsSection = document.getElementById('resultsSection');
  var resultsBody = document.getElementById('resultsBody');

  var REASON_TEXT = {
    empty: 'খালি',
    spaces: 'মাঝখানে space আছে',
    too_long: 'ঠিকানা অনেক লম্বা (254 অক্ষরের বেশি)',
    missing_at: '@ নেই',
    multiple_at: 'একাধিক @ আছে',
    local_empty: '@-এর আগে কিছু নেই',
    local_too_long: '@-এর আগের অংশ অনেক লম্বা',
    local_dot_edge: '@-এর আগের অংশ dot দিয়ে শুরু/শেষ',
    local_double_dot: 'পরপর দুইটা dot (..) আছে',
    local_bad_chars: '@-এর আগের অংশে অবৈধ অক্ষর',
    domain_empty: '@-এর পরে domain নেই',
    domain_no_dot: 'domain-এ dot নেই (যেমন .com)',
    domain_too_long: 'domain অনেক লম্বা',
    domain_dot_edge: 'domain dot দিয়ে শুরু/শেষ বা পরপর dot',
    domain_bad_label: 'domain-এর গঠন ঠিক নয়',
    tld_invalid: 'শেষের অংশ (.com ধরনের) ঠিক নয়',
    disposable: 'অস্থায়ী (disposable) domain',
    role: 'role account (ব্যক্তিগত ঠিকানা নয়)',
    free_provider: 'free provider',
    possible_typo: 'বানান ভুল হতে পারে',
    mx_ok: 'MX record ঠিক আছে',
    domain_not_found: 'domain-টাই নেই (NXDOMAIN)',
    domain_accepts_no_mail: 'domain ইমেইল গ্রহণ করে না (null MX)',
    no_mx: 'MX record নেই — মেইল যাবে না',
    no_mx_but_has_a: 'MX নেই, তবে domain-এর A record আছে',
    dns_unreachable: 'DNS lookup করা যায়নি',
    dns_skipped: 'DNS চেক হয়নি'
  };

  var VERDICT_TEXT = { valid: 'Valid', risky: 'Risky', invalid: 'Invalid' };

  // Plain answer to "can mail be sent to this address?".
  // "Valid" means the address is well-formed and the domain accepts
  // mail; only an SMTP probe (check_mail.py --smtp) can ask the server
  // about the exact mailbox, and even that is not a guarantee.
  var DELIVERY_TEXT = {
    valid: 'মেইল পাঠানো যাবে',
    risky: 'পাঠানো যেতে পারে, bounce-এর ঝুঁকি আছে',
    invalid: 'মেইল পাঠালে যাবে না'
  };

  var results = [];
  var activeFilter = 'all';
  var checking = false;

  function esc(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function reasonText(result) {
    var parts = result.reasons.map(function (code) {
      return REASON_TEXT[code] || code;
    });
    if (result.suggestion) {
      parts.push('হতে পারে: ' + result.local + '@' + result.suggestion);
    }
    if (result.spf) parts.push('SPF আছে');
    if (result.dmarc) parts.push('DMARC আছে');
    return parts.join(' · ');
  }

  function render() {
    var counts = { valid: 0, risky: 0, invalid: 0 };
    results.forEach(function (r) { counts[r.verdict]++; });
    document.getElementById('statTotal').textContent = results.length;
    document.getElementById('statValid').textContent = counts.valid;
    document.getElementById('statRisky').textContent = counts.risky;
    document.getElementById('statInvalid').textContent = counts.invalid;

    var rows = results
      .filter(function (r) {
        return activeFilter === 'all' || r.verdict === activeFilter;
      })
      .map(function (r) {
        var mx = r.mx.length ? esc(r.mx[0].host) : '—';
        return '<tr>' +
          '<td class="email">' + esc(r.email) + '</td>' +
          '<td><span class="badge badge-' + r.verdict + '">' +
            VERDICT_TEXT[r.verdict] + '</span>' +
            '<div class="delivery">' + DELIVERY_TEXT[r.verdict] +
            '</div></td>' +
          '<td><span class="score">' + r.score + '</span>' +
            '<div class="score-bar"><div class="score-fill fill-' + r.verdict +
            '" style="width:' + r.score + '%"></div></div></td>' +
          '<td class="mx">' + mx + '</td>' +
          '<td class="notes">' + esc(reasonText(r)) + '</td>' +
          '</tr>';
      })
      .join('');

    resultsBody.innerHTML = rows ||
      '<tr><td colspan="5" class="notes">এই ফিল্টারে কিছু নেই।</td></tr>';
    resultsSection.hidden = results.length === 0;
  }

  async function runCheck() {
    if (checking) return;
    var parsed = V.parseBulk(input.value);
    if (parsed.emails.length === 0) {
      statusEl.textContent = 'আগে অন্তত একটা ইমেইল বসান।';
      input.focus();
      return;
    }

    checking = true;
    checkBtn.disabled = true;
    results = [];
    render();

    var total = parsed.emails.length;
    var done = 0;
    var domainCache = new Map();
    progressWrap.hidden = false;
    progressBar.style.width = '0%';
    statusEl.textContent = 'চেক হচ্ছে… 0 / ' + total;

    // Small pool so a long list does not fire hundreds of DNS calls at once.
    var queue = parsed.emails.slice();
    var collected = new Map();

    async function worker() {
      while (queue.length > 0) {
        var email = queue.shift();
        var result = await V.validateEmail(email, { domainCache: domainCache });
        collected.set(email, result);
        done++;
        progressBar.style.width = Math.round((done / total) * 100) + '%';
        statusEl.textContent = 'চেক হচ্ছে… ' + done + ' / ' + total;
      }
    }

    var workers = [];
    for (var i = 0; i < Math.min(6, total); i++) workers.push(worker());
    await Promise.all(workers);

    // Keep the order the user pasted them in.
    results = parsed.emails.map(function (email) { return collected.get(email); });
    render();

    var note = 'শেষ: ' + total + 'টা চেক হয়েছে।';
    if (parsed.duplicates > 0) {
      note += ' ' + parsed.duplicates + 'টা duplicate বাদ গেছে।';
    }
    statusEl.textContent = note;
    progressWrap.hidden = true;
    checkBtn.disabled = false;
    checking = false;
  }

  function toCsv() {
    var lines = ['email,verdict,score,mx,suggestion,notes'];
    results.forEach(function (r) {
      var cells = [
        r.email,
        r.verdict,
        r.score,
        r.mx.length ? r.mx[0].host : '',
        r.suggestion ? r.local + '@' + r.suggestion : '',
        reasonText(r)
      ].map(function (cell) {
        return '"' + String(cell).replace(/"/g, '""') + '"';
      });
      lines.push(cells.join(','));
    });
    return lines.join('\n');
  }

  checkBtn.addEventListener('click', runCheck);

  input.addEventListener('keydown', function (event) {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') runCheck();
  });

  sampleBtn.addEventListener('click', function () {
    input.value = [
      'rahim.uddin@gmail.com',
      'info@prothomalo.com',
      'test@mailinator.com',
      'karim@gmial.com',
      'not-an-email',
      'sales@nonexistent-domain-xyz123.com',
      'admin@yahoo.com'
    ].join('\n');
    statusEl.textContent = 'নমুনা বসানো হয়েছে — এখন "চেক করুন" চাপুন।';
  });

  clearBtn.addEventListener('click', function () {
    input.value = '';
    results = [];
    render();
    statusEl.textContent = '';
    input.focus();
  });

  fileInput.addEventListener('change', function () {
    var file = fileInput.files && fileInput.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      input.value = String(reader.result || '');
      var parsed = V.parseBulk(input.value);
      statusEl.textContent =
        file.name + ' থেকে ' + parsed.emails.length + 'টা ঠিকানা পাওয়া গেছে।';
    };
    reader.onerror = function () {
      statusEl.textContent = 'ফাইলটা পড়া যায়নি।';
    };
    reader.readAsText(file);
    fileInput.value = '';
  });

  document.querySelectorAll('.chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      document.querySelectorAll('.chip').forEach(function (c) {
        c.classList.remove('chip-active');
      });
      chip.classList.add('chip-active');
      activeFilter = chip.getAttribute('data-filter');
      render();
    });
  });

  document.getElementById('copyValidBtn').addEventListener('click', function () {
    var valid = results
      .filter(function (r) { return r.verdict === 'valid'; })
      .map(function (r) { return r.email; })
      .join('\n');
    if (!valid) {
      statusEl.textContent = 'কপি করার মতো valid ঠিকানা নেই।';
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(valid).then(function () {
        statusEl.textContent = 'Valid ঠিকানাগুলো কপি হয়েছে।';
      }, function () {
        statusEl.textContent = 'কপি করা যায়নি — ব্রাউজার অনুমতি দেয়নি।';
      });
    } else {
      statusEl.textContent = 'এই ব্রাউজারে clipboard কপি সাপোর্ট করে না।';
    }
  });

  document.getElementById('exportBtn').addEventListener('click', function () {
    if (results.length === 0) return;
    var blob = new Blob(['\ufeff' + toCsv()], { type: 'text/csv;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = 'mail-check-results.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
})();
