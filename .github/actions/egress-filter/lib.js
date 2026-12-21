'use strict';
// Pure helpers for the egress-filter action (#306). main.js and post.js do the I/O;
// everything here is covered by tests/egress-filter/lib.test.js.

// The field-cage release the action installs (https://github.com/takihito/field-cage).
// shortcut: Dependabot and Renovate do not bump this; to upgrade, change the version
// and both sha256 values from the release's checksums.txt. The "Egress Filter pin"
// CI job checks them against the cosign-signed checksums.txt of that release.
const FIELD_CAGE = {
  version: 'v0.1.7',
  assets: {
    x64: { name: 'field-cage_linux_amd64', sha256: 'bbd3bb38d183d08f339695dfcbb55c3379d5f9cfd8d67503f07233e237b7c794' },
    arm64: { name: 'field-cage_linux_arm64', sha256: 'e61e02c4e266e5a736f3c3c44693000ce4b792e0377d665dd4ec11e939f6fac0' },
  },
};

// Always allowed, like harden-runner's implicit endpoints: the Actions service the
// runner itself uses (job logs, results, artifacts, caches) and the Blacksmith host
// (dockerRanges adds Docker's networks). Exact results hosts, not *.blob.core.windows.net: anyone can
// create an Azure storage account under that wildcard. field-cage allows by the IPs
// these names resolve to, so other accounts on the same storage IP are reachable too.
const IMPLICIT = [
  '*.actions.githubusercontent.com',
  'codeload.github.com',
  'actions-results-receiver-production.githubapp.com',
  ...Array.from({ length: 20 }, (_, i) => `productionresultssa${i}.blob.core.windows.net`),
  '192.168.127.0/24', // Blacksmith host services: git mirror, Docker registry mirror, cache, logs
  '10.123.45.67', // Blacksmith: the runner calls it on port 80
];

// Root-owned directory outside the workspace (see main.js); one fixed path, so
// post.js never reads a path that came from state or input.
const LOG = '/var/log/egress-filter/field-cage.log';

const HOST = /^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/;
const IPV6 = /^[0-9a-f:]*:[0-9a-f:]*(\/(\d{1,3}))?$/;

// Octets without leading zeros; no CIDR wider than /8 (0.0.0.0/0 would allow everything).
function validIPv4(m) {
  return m.slice(1, 5).every((o) => String(Number(o)) === o && Number(o) <= 255) && (m[6] === undefined || (Number(m[6]) >= 8 && Number(m[6]) <= 32));
}

// No CIDR wider than /16 (::/0 would allow everything).
function validIPv6(entry) {
  const m = entry.match(IPV6);
  return Boolean(m) && (m[2] === undefined || (Number(m[2]) >= 16 && Number(m[2]) <= 128));
}

// Parses harden-runner's allowed-endpoints format: whitespace-separated host:port,
// *.host:port, IP, IP:port or CIDR. Ports are accepted so existing lists carry over,
// but field-cage allows a host on every port. Returns a de-duplicated list or throws.
function parseEndpoints(text) {
  const out = [];
  const bad = [];
  for (const raw of (text || '').split(/\s+/).filter(Boolean)) {
    let entry = raw.toLowerCase();
    const colons = (entry.match(/:/g) || []).length;
    if (colons === 1) {
      const [host, port] = entry.split(':');
      if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
        bad.push(raw);
        continue;
      }
      entry = host;
    }
    const v4 = entry.match(IPV4);
    const ok = v4 ? validIPv4(v4) : colons > 1 ? validIPv6(entry) : HOST.test(entry);
    if (!ok) bad.push(raw);
    else if (!out.includes(entry)) out.push(entry);
  }
  if (bad.length) throw new Error(`allowed-endpoints has entries that are not host[:port], *.host[:port], an IP or a CIDR: ${bad.join(' ')}`);
  return out;
}

// The runner's own non-loopback IPv4 addresses (steps resolve the hostname and call it).
function ownAddresses(interfaces) {
  return Object.values(interfaces)
    .flat()
    .filter((a) => a && a.family === 'IPv4' && !a.internal)
    .map((a) => a.address);
}

// Docker's default network pools, 172.17.0.0/16 to 172.31.0.0/16, for container-to-
// container traffic and docker-proxy (published ports). Networks made later in the
// job (compose) take the next free /16, so list the pools, not today's networks.
// Docker skips a pool that holds a host address, and so does this: on Blacksmith
// the VM sits in 172.31.0.0/16 (AWS VPC), which stays filtered.
function dockerRanges(interfaces) {
  const host = Object.entries(interfaces)
    .filter(([name]) => !/^(docker|br-|veth)/.test(name))
    .flatMap(([, addrs]) => addrs)
    .filter((a) => a && a.family === 'IPv4')
    .map((a) => a.address.split('.').slice(0, 2).join('.'));
  return Array.from({ length: 15 }, (_, i) => `172.${17 + i}`)
    .filter((p) => !host.includes(p))
    .map((p) => `${p}.0.0/16`);
}

// field-cage policy YAML. Entries are validated, so single quotes need no escaping.
function buildPolicy(entries) {
  return `allowlist:\n${entries.map((e) => `  - '${e}'`).join('\n')}\n`;
}

// One field-cage log line, for example
// verdict=DENY(not-in-policy)  pid=1235   tgid=1235   comm=python3   dst=bad.example.com (93.184.216.34):443
const LINE = /^verdict=(\S+)\s+pid=\d+\s+tgid=\d+\s+comm=(.*?)\s+dst=(\S+?)(?: \(([^)]*)\))?:(\d+)\s*$/;

function parseLog(text) {
  const out = [];
  for (const line of (text || '').split('\n')) {
    const m = line.match(LINE);
    if (m) out.push({ verdict: m[1], comm: m[2], host: m[3], ip: m[4] || '', port: m[5] });
  }
  return out;
}

// Markdown-safe code span: drop characters that end the span or the table cell.
function cell(s) {
  return '`' + String(s).replace(/[`|\r\n<>]/g, '') + '`';
}

// Job summary for the connections outside the allowlist. Port 0 is skipped: it is a
// UDP connect() that getaddrinfo makes to probe a route, not traffic. Every other
// destination is listed: process names are set by the process, so none is hidden.
function summarize(records, mode, limit = 100) {
  const groups = new Map();
  for (const r of records) {
    if (!r.verdict.startsWith('DENY') || r.port === '0') continue;
    const key = `${r.host}:${r.port}`;
    const g = groups.get(key) || { host: r.host, port: r.port, count: 0, comms: new Set() };
    g.count += 1;
    g.comms.add(r.comm);
    groups.set(key, g);
  }
  const rows = [...groups.values()].sort((a, b) => b.count - a.count || a.host.localeCompare(b.host));
  const lines = [`### Egress filter (${mode})`, ''];
  if (!rows.length) {
    lines.push('No connections outside the allowlist.');
    return { text: lines.join('\n') + '\n', destinations: 0, nonNtp: 0 };
  }
  lines.push(mode === 'block' ? 'Connections refused:' : 'Connections that block mode would refuse:', '');
  lines.push('| Destination | Port | Count | Processes |', '|---|---|---|---|');
  for (const g of rows.slice(0, limit)) {
    lines.push(`| ${cell(g.host)} | ${g.port} | ${g.count} | ${[...g.comms].sort().map(cell).join(' ')} |`);
  }
  if (rows.length > limit) lines.push('', `${rows.length - limit} more destinations are in the field-cage log.`);
  lines.push('', 'Names come from the DNS answers field-cage saw; an IP shared by several names shows one of them.');
  // NTP (port 123) is refused on every runner, so it is listed but not counted for the warning.
  return { text: lines.join('\n') + '\n', destinations: rows.length, nonNtp: rows.filter((g) => g.port !== '123').length };
}

module.exports = { FIELD_CAGE, IMPLICIT, LOG, parseEndpoints, ownAddresses, dockerRanges, buildPolicy, parseLog, summarize };
