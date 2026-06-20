'use strict';
const assert = require('assert');
const {
  baseZone, nsDiversity, soaSanity, ttlSanity, gradeFromScore, buildChecks, audit, parseArgs,
} = require('../bin/dnsward.js');

let passed = 0;
function test(name, fn) {
  const ok = () => { passed++; console.log('  \x1b[32m✓\x1b[0m ' + name); };
  const bad = (e) => { console.error('  \x1b[31m✗\x1b[0m ' + name + '\n    ' + e.message); process.exitCode = 1; };
  try { const r = fn(); if (r && r.then) return r.then(ok, bad); ok(); } catch (e) { bad(e); }
}

test('baseZone returns the last two labels', () => {
  assert.strictEqual(baseZone('ns1.example.com'), 'example.com');
  assert.strictEqual(baseZone('a.b.c.net.'), 'c.net');
});

test('nsDiversity counts distinct zones', () => {
  assert.deepStrictEqual(nsDiversity(['ns1.a.com', 'ns2.a.com']), { count: 2, distinctZones: 1 });
  assert.deepStrictEqual(nsDiversity(['ns1.a.com', 'ns1.b.net']), { count: 2, distinctZones: 2 });
});

test('soaSanity accepts good timers and flags bad ones', () => {
  assert.deepStrictEqual(soaSanity({ refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 }), []);
  const issues = soaSanity({ refresh: 60, retry: 7200, expire: 100, minttl: 999999 });
  assert.ok(issues.length >= 3);
  assert.deepStrictEqual(soaSanity(null), ['no SOA record']);
});

test('soaSanity flags retry >= refresh', () => {
  const issues = soaSanity({ refresh: 3600, retry: 3600, expire: 1209600, minttl: 3600 });
  assert.ok(issues.some((i) => /retry should be less/.test(i)));
});

test('ttlSanity flags extremes only', () => {
  assert.strictEqual(ttlSanity(3600), null);
  assert.ok(/very low/.test(ttlSanity(5)));
  assert.ok(/very high/.test(ttlSanity(1000000)));
  assert.strictEqual(ttlSanity(null), null);
});

test('gradeFromScore maps bands', () => {
  assert.strictEqual(gradeFromScore(92), 'A');
  assert.strictEqual(gradeFromScore(75), 'C');
  assert.strictEqual(gradeFromScore(30), 'F');
});

const strong = {
  domain: 'good.com',
  apexA: ['1.2.3.4'], apexAAAA: ['::1'], apexTtl: 3600,
  ns: ['ns1.a.com', 'ns2.b.net'],
  soa: { serial: 2026010101, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 },
  caa: [{ issue: 'letsencrypt.org' }],
  apexCname: null, wwwA: ['1.2.3.4'], wwwCname: null, dnssec: true,
};

test('buildChecks scores a healthy zone an A', () => {
  const r = buildChecks(strong);
  assert.ok(r.score >= 90, 'score was ' + r.score);
  assert.strictEqual(r.grade, 'A');
});

test('buildChecks fails a broken zone', () => {
  const broken = {
    domain: 'bad.com', apexA: [], apexAAAA: [], apexTtl: null,
    ns: ['ns1.a.com'], soa: null, caa: [], apexCname: 'somewhere.cdn.com',
    wwwA: [], wwwCname: null, dnssec: false,
  };
  const r = buildChecks(broken);
  assert.ok(r.score < 40, 'score was ' + r.score);
  assert.strictEqual(r.grade, 'F');
  assert.strictEqual(r.checks.find((c) => c.id === 'apex-cname').status, 'fail');
  assert.strictEqual(r.checks.find((c) => c.id === 'ns').status, 'fail');
});

test('buildChecks warns on missing CAA', () => {
  const r = buildChecks({ ...strong, caa: [] });
  assert.strictEqual(r.checks.find((c) => c.id === 'caa').status, 'warn');
});

test('parseArgs strips scheme/path and reads flags', () => {
  assert.strictEqual(parseArgs(['http://example.com/x']).domain, 'example.com');
  assert.ok(parseArgs(['x.com', '--json']).json);
  assert.strictEqual(parseArgs(['x.com', '--timeout', '2000']).timeout, 2000);
});

test('audit works against an injected resolver (no network)', () => {
  const fake = {
    a4ttl: async (n) => (n === 'good.com' ? [{ address: '1.2.3.4', ttl: 3600 }] : [{ address: '1.2.3.4', ttl: 3600 }]),
    a6: async () => [],
    ns: async () => ['ns1.a.com', 'ns2.b.net'],
    soa: async () => ({ serial: 1, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 }),
    caa: async () => [{ issue: 'letsencrypt.org' }],
    cname: async () => null,
  };
  return audit('good.com', { resolver: fake, dnssec: true }).then((r) => {
    assert.strictEqual(r.grade, 'A');
    assert.strictEqual(r.facts.apexTtl, 3600);
    assert.strictEqual(r.facts.ns.length, 2);
  });
});

process.on('exit', () => console.log(`\n  ${passed} passed\n`));
