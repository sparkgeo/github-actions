'use strict';
// Stops the field-cage agent and writes the job summary (#306). Runs after every
// other step, also when the job failed. In block mode the agent must stop here:
// its hooks also cover the runner's own end-of-job connections.
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const lib = require('./lib.js');

const state = (name) => process.env[`STATE_${name}`] || '';
const running = () => spawnSync('pgrep', ['-x', 'field-cage']).status === 0;

function main() {
  if (state('started') !== 'true') return;
  const mode = state('mode');
  if (!running()) {
    // In block mode a stopped agent means egress was open: fail the job, do not just warn.
    const level = mode === 'block' ? 'error' : 'warning';
    console.log(`::${level} title=egress-filter::the field-cage agent was not running at the end of the job: a step stopped it, and the filter was off from then on`);
    if (mode === 'block') process.exitCode = 1;
  }
  spawnSync('sudo', ['-n', 'pkill', '-x', 'field-cage']);
  const until = Date.now() + 5000;
  while (running() && Date.now() < until) spawnSync('sleep', ['0.2']);
  if (running()) {
    spawnSync('sudo', ['-n', 'pkill', '-9', '-x', 'field-cage']);
    spawnSync('sleep', ['1']);
    console.log(`::warning title=egress-filter::field-cage did not stop on SIGTERM; SIGKILL ${running() ? 'did not stop it either' : 'stopped it'}`);
  }

  let text = '';
  try {
    text = fs.readFileSync(state('log'), 'utf8');
  } catch (e) {
    console.log(`::warning title=egress-filter::could not read the field-cage log: ${e.message}`);
    return;
  }
  const { text: summary, nonNtp } = lib.summarize(lib.parseLog(text), mode);
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
  console.log(summary);
  if (mode === 'block' && nonNtp) {
    console.log(`::warning title=egress-filter::block mode refused connections to ${nonNtp} destination(s) other than NTP; see the job summary`);
  }
}

try {
  main();
} catch (e) {
  // A bug in this script reports, it does not fail the job.
  console.log(`::warning title=egress-filter::${e.stack || e.message}`);
}
