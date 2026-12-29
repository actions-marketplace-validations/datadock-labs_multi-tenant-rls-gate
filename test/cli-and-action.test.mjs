import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'rls-gate-test-'));
}

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 2,
      stdout: String(err.stdout || ''),
      stderr: String(err.stderr || ''),
    };
  }
}

describe('M66 CLI & GitHub Action Entry', () => {
  it('CLI rules --json prints all 14 rules and exits 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.status, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'RLS-001');
  });

  it('CLI --help and --version exit 0', () => {
    assert.equal(runCli(['--help']).status, 0);
    const ver = runCli(['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');
  });

  it('CLI scan detects cross-file SQL + ORM + cache violations and writes sarif, csv, json', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '001.sql'), 'CREATE TABLE bills (id uuid, tenant_id uuid);\n');
      fs.writeFileSync(path.join(dir, 'app.ts'), 'await redis.set(`bill:${id}`, val);\n');
      const sarif = path.join(dir, 'out', 'res.sarif');
      const csv = path.join(dir, 'out', 'res.csv');
      const jsonFile = path.join(dir, 'out', 'res.json');

      const res = runCli(['scan', dir, '--sarif', sarif, '--csv', csv, '--json-file', jsonFile]);
      assert.equal(res.status, 1);
      assert.ok(fs.existsSync(sarif));
      assert.ok(fs.existsSync(csv));
      assert.ok(fs.existsSync(jsonFile));
      const report = JSON.parse(fs.readFileSync(jsonFile, 'utf8'));
      assert.equal(report.counts.rlsRisks, 1);
      assert.equal(report.counts.appIsolationRisks, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CLI supports --tenant-columns, --fail-on none, and --markdown', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '001.sql'), 'CREATE TABLE items (id uuid, company_id uuid);\n');
      const res = runCli(['scan', dir, '--tenant-columns', 'company_id', '--fail-on', 'none', '--markdown']);
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes('Multi-Tenant Isolation & Postgres/Supabase RLS PR Gate'));
      assert.ok(res.stdout.includes('RLS-001'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CLI returns exit 2 on unknown flag or missing path', () => {
    assert.equal(runCli(['--unknown']).status, 2);
    assert.equal(runCli(['scan', path.join(os.tmpdir(), 'does-not-exist-rls-999')]).status, 2);
  });

  it('action-entry writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and sarif', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '001.sql'), 'CREATE TABLE bills (id uuid, tenant_id uuid);\n');
      fs.writeFileSync(path.join(dir, 'app.ts'), 'await pool.query("DELETE FROM bills WHERE id = $1", [id]);\n');
      const outputFile = path.join(dir, 'gh_output.txt');
      const summaryFile = path.join(dir, 'gh_summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: dir,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_SARIF-FILE': 'reports/rls.sarif',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'fail');
      const ghOut = fs.readFileSync(outputFile, 'utf8');
      assert.ok(ghOut.includes('status=fail'));
      assert.ok(ghOut.includes('rls-risks=1'));
      assert.ok(ghOut.includes('app-isolation-risks=1'));
      assert.ok(ghOut.includes('sarif-file=reports/rls.sarif'));
      assert.ok(fs.readFileSync(summaryFile, 'utf8').includes('Multi-Tenant Isolation'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
