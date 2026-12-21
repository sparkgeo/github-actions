'use strict';
// Unit tests for .github/actions/egress-filter/lib.js. Run: node --test tests/egress-filter/
const test = require('node:test');
const assert = require('node:assert/strict');
const lib = require('../../.github/actions/egress-filter/lib.js');

test('parseEndpoints takes harden-runner lists and drops ports', () => {
  assert.deepEqual(
    lib.parseEndpoints(' github.com:443\n  API.github.com:443 *.pythonhosted.org:443\n1.2.3.4:53 10.0.0.0/8 2001:db8::/32 2001:db8::1 github.com:80 '),
    ['github.com', 'api.github.com', '*.pythonhosted.org', '1.2.3.4', '10.0.0.0/8', '2001:db8::/32', '2001:db8::1'],
  );
  assert.deepEqual(lib.parseEndpoints(''), []);
  assert.deepEqual(lib.parseEndpoints(undefined), []);
});

test('parseEndpoints rejects what field-cage would not read as intended', () => {
  for (const bad of ['github.com:0', 'github.com:65536', 'github.com:https', "a'b.com", 'exa_mple.com', '*.com', '*', 'api.*.com', '256.1.1.1', '1.2.3.4/33', '0.0.0.0/0', '128.0.0.0/1', '01.2.3.4', '::/0', '2001:db8::/15', '2001:db8::/129', '-a.com', 'http://github.com']) {
    assert.throws(() => lib.parseEndpoints(`pypi.org:443 ${bad}`), new RegExp(bad.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')), bad);
  }
});

test('ownAddresses keeps external IPv4 only', () => {
  const nics = {
    lo: [{ family: 'IPv4', internal: true, address: '127.0.0.1' }],
    eth0: [
      { family: 'IPv4', internal: false, address: '172.31.73.130' },
      { family: 'IPv6', internal: false, address: 'fe80::1' },
    ],
    docker0: [{ family: 'IPv4', internal: false, address: '172.17.0.1' }],
  };
  assert.deepEqual(lib.ownAddresses(nics), ['172.31.73.130', '172.17.0.1']);
});

test('dockerRanges lists the Docker pools except ones holding a host address', () => {
  const nics = {
    eth0: [{ family: 'IPv4', internal: false, address: '172.31.73.130' }],
    docker0: [{ family: 'IPv4', internal: false, address: '172.17.0.1' }],
    'br-1a2b': [{ family: 'IPv4', internal: false, address: '172.18.0.1' }],
  };
  const r = lib.dockerRanges(nics);
  assert.equal(r.length, 14);
  assert.equal(r[0], '172.17.0.0/16');
  assert.ok(r.includes('172.30.0.0/16') && !r.includes('172.31.0.0/16'));
  assert.deepEqual(lib.parseEndpoints(r.join(' ')), r);
});

test('buildPolicy writes a quoted allowlist', () => {
  assert.equal(lib.buildPolicy(['github.com', '10.0.0.0/8']), "allowlist:\n  - 'github.com'\n  - '10.0.0.0/8'\n");
});

test('IMPLICIT lists only the results hosts GitHub publishes', () => {
  // sa30 refused a Scorecard artifact upload when the list was sa0-sa19; sa20 is not in api.github.com/meta.
  const range = (a, b) => Array.from({ length: b - a }, (_, i) => a + i);
  const want = [...range(0, 20), ...range(30, 50), ...range(100, 200)];
  assert.deepEqual(
    lib.IMPLICIT.filter((h) => h.startsWith('productionresultssa')),
    want.map((n) => `productionresultssa${n}.blob.core.windows.net`),
  );
});

test('IMPLICIT entries are themselves valid endpoints', () => {
  assert.deepEqual(lib.parseEndpoints(lib.IMPLICIT.join(' ')), lib.IMPLICIT);
});

test('FIELD_CAGE pins a version and a sha256 per architecture', () => {
  assert.match(lib.FIELD_CAGE.version, /^v\d+\.\d+\.\d+$/);
  for (const arch of ['x64', 'arm64']) assert.match(lib.FIELD_CAGE.assets[arch].sha256, /^[0-9a-f]{64}$/);
});

const LOG = [
  'time=2026-12-19T00:57:15.787Z level=INFO msg="watching outbound connections (Ctrl+C to stop)" version=0.1.7 mode=audit',
  'verdict=ALLOW                pid=1234   tgid=1234   comm=curl             dst=api.github.com (140.82.121.5):443',
  'verdict=DENY(not-in-policy)  pid=1235   tgid=1235   comm=python3          dst=suspicious.example.com (93.184.216.34):443',
  'verdict=DENY(not-in-policy)  pid=1240   tgid=1240   comm=curl             dst=suspicious.example.com (93.184.216.34):443',
  'verdict=DENY(no-domain)      pid=1236   tgid=1236   comm=curl             dst=93.184.216.34:80',
  'verdict=DENY(no-domain)      pid=1237   tgid=1237   comm=sudo             dst=ip-172-31-73-130:0',
  'verdict=SKIP(dns)            pid=1238   tgid=1238   comm=curl             dst=127.0.0.53:53',
  'verdict=DENY(not-in-policy)  pid=1239   tgid=1239   comm=Docker Daemon    dst=a|b.example.com (1.2.3.4):443',
  'verdict=DENY(no-domain)      pid=700    tgid=700    comm=chronyd          dst=185.125.190.56:123',
  'not a verdict line',
].join('\n');

test('parseLog reads verdict lines', () => {
  const r = lib.parseLog(LOG);
  assert.equal(r.length, 8);
  assert.deepEqual(r[1], { verdict: 'DENY(not-in-policy)', comm: 'python3', host: 'suspicious.example.com', ip: '93.184.216.34', port: '443' });
  assert.deepEqual(r[3], { verdict: 'DENY(no-domain)', comm: 'curl', host: '93.184.216.34', ip: '', port: '80' });
  assert.equal(r[6].comm, 'Docker Daemon');
});

test('summarize groups denials, skips port 0 and escapes table cells', () => {
  const { text, destinations } = lib.summarize(lib.parseLog(LOG), 'audit');
  assert.equal(destinations, 4);
  assert.equal(lib.summarize(lib.parseLog(LOG), 'audit').nonNtp, 3);
  assert.match(text, /would refuse/);
  assert.match(text, /\| `suspicious\.example\.com` \| 443 \| 2 \| `curl` `python3` \|/);
  assert.match(text, /\| `93\.184\.216\.34` \| 80 \| 1 \|/);
  assert.match(text, /\| `ab\.example\.com` \| 443 \| 1 \| `Docker Daemon` \|/);
  assert.doesNotMatch(text, /ip-172-31-73-130|api\.github\.com|127\.0\.0\.53/);
  assert.match(text, /\| `185\.125\.190\.56` \| 123 \| 1 \| `chronyd` \|/);
});

test('summarize reports a clean run and caps long tables', () => {
  assert.equal(lib.summarize([], 'block').destinations, 0);
  assert.match(lib.summarize([], 'block').text, /No connections outside the allowlist/);
  const many = Array.from({ length: 5 }, (_, i) => ({ verdict: 'DENY(no-domain)', comm: 'x', host: `10.0.0.${i}`, ip: '', port: '443' }));
  const { text } = lib.summarize(many, 'block', 2);
  assert.match(text, /Connections refused/);
  assert.match(text, /3 more destinations/);
});
