// Runs the end-to-end scripts in tests/e2e (local ACME CA, fresh-install HTTPS, real WebSocket servers).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

let hasOpenssl = true;
try {
  execFileSync('openssl', ['version'], { stdio: 'ignore' });
} catch {
  hasOpenssl = false;
}

for (const [name, file] of [
  ['ACME client against a local CA (slow validation, badNonce, persistent account key, valid CSR)', 'acme.e2e.mjs'],
  ['fresh install with ACME starts with no certificate and serves HTTPS after first issuance', 'boot.e2e.mjs'],
  ['WebSocket proxy against real ws:// and wss:// backends, origin check and caps', 'ws.e2e.mjs'],
]) {
  test(name, { skip: !hasOpenssl && 'openssl CLI not available', timeout: 120_000 }, () => {
    const run = spawnSync(process.execPath, [fileURLToPath(new URL(`./e2e/${file}`, import.meta.url))], { encoding: 'utf8', timeout: 100_000 });
    const out = `${run.stdout}${run.stderr}`;
    assert.ok(/PASS \|/.test(out), `no checks ran:\n${out}`);
    assert.ok(!/FAIL \|/.test(out), out);
    assert.equal(run.status, 0, out);
  });
}
