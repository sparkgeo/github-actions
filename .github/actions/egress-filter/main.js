'use strict';
// Starts the field-cage agent for the rest of the job (#306). post.js stops it.
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const lib = require('./lib.js');

const input = (name) => (process.env[`INPUT_${name.toUpperCase()}`] || '').trim();
const fail = (msg) => {
  console.log(`::error title=egress-filter::${msg}`);
  process.exit(1);
};
const append = (file, line) => fs.appendFileSync(process.env[file], `${line}\n`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const running = () => spawnSync('pgrep', ['-x', 'field-cage']).status === 0;

// Runner networks drop TLS handshakes now and then, so retry the download.
async function download(url) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(60_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return Buffer.from(await res.arrayBuffer());
    } catch (e) {
      if (attempt === 4) throw e;
      console.log(`download attempt ${attempt} failed (${e.message}); retrying`);
      await sleep(attempt * 5000);
    }
  }
}

async function main() {
  const mode = input('egress-policy') || 'audit';
  if (!['audit', 'block'].includes(mode)) fail(`egress-policy must be audit or block, not ${mode}`);
  const asset = lib.FIELD_CAGE.assets[process.arch];
  if (process.platform !== 'linux' || !asset) fail(`needs a Linux x64 or arm64 runner, not ${process.platform}/${process.arch}`);
  if (running()) fail('a field-cage agent is already running in this job; use this action once per job, as its first step after checkout');

  let entries;
  try {
    const nics = os.networkInterfaces();
    entries = [...lib.IMPLICIT, ...lib.dockerRanges(nics), ...lib.ownAddresses(nics), ...lib.parseEndpoints(input('allowed-endpoints'))];
  } catch (e) {
    fail(e.message);
  }
  entries = [...new Set(entries)];

  const dir = path.join(process.env.RUNNER_TEMP, 'egress-filter');
  fs.mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, 'field-cage');
  const url = `https://github.com/takihito/field-cage/releases/download/${lib.FIELD_CAGE.version}/${asset.name}`;
  let body;
  try {
    body = await download(url);
  } catch (e) {
    fail(`could not download ${url}: ${e.message}`);
  }
  const sha = crypto.createHash('sha256').update(body).digest('hex');
  if (sha !== asset.sha256) fail(`${asset.name} has sha256 ${sha}, expected ${asset.sha256}`);
  fs.writeFileSync(bin, body, { mode: 0o755 });

  const policy = path.join(dir, 'policy.yml');
  fs.writeFileSync(policy, lib.buildPolicy(entries));
  // A root-owned directory outside the workspace: later steps without sudo can read
  // the log but cannot rewrite, replace or remove it. ">" starts it empty, so an old
  // readiness line cannot stand in for this agent's.
  const log = lib.LOG;
  const child = spawn('sudo', ['-n', 'sh', '-c', 'umask 022; install -d -m 755 -o root -g root "${3%/*}" && exec "$0" --config "$1" --mode "$2" > "$3" 2>&1', bin, policy, mode, log], {
    detached: true,
    stdio: 'ignore',
  });
  child.unref();

  // field-cage resolves every listed domain, then logs this line once its hooks are on.
  const read = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '');
  // 120 s: block mode resolves every exact domain (about 142) before it is ready.
  for (let i = 0; i < 480 && !read().includes('watching outbound connections'); i++) await sleep(250);
  if (!running() || !read().includes('watching outbound connections')) {
    // Do not leave a half-started root agent behind: post.js only stops a started one.
    spawnSync('sudo', ['-n', 'pkill', '-x', 'field-cage']);
    console.log(read().split('\n').slice(-30).join('\n'));
    fail('field-cage did not start within 120 seconds (its log is above)');
  }

  append('GITHUB_STATE', 'started=true');
  append('GITHUB_STATE', `mode=${mode}`);
  append('GITHUB_OUTPUT', `log-file=${log}`);
  console.log(`field-cage ${lib.FIELD_CAGE.version} is filtering egress in ${mode} mode; the job summary lists what falls outside the allowlist.`);
  console.log('::group::Allowlist (implicit entries, this runner\'s addresses, allowed-endpoints)');
  console.log(entries.join('\n'));
  console.log('::endgroup::');
}

main().catch((e) => fail(e.stack || e.message));
