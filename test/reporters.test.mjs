import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

function makeSampleReport() {
  return scanContent(
    'migrations/001.sql',
    [
      'CREATE TABLE invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);',
      'ALTER TABLE other_tbl DISABLE ROW LEVEL SECURITY;',
    ].join('\n'),
  );
}

describe('M66 Deterministic Reporters', () => {
  it('formatSarif produces valid SARIF 2.1.0 with 14 rules and valid ruleIndex', () => {
    const report = makeSampleReport();
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    const run = sarif.runs[0];
    assert.equal(run.properties.externalEgress, false);
    assert.equal(run.properties.piiCollected, false);
    assert.equal(run.tool.driver.rules.length, 14);
    assert.equal(run.results.length, 2);
    for (const r of run.results) {
      assert.equal(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
    }
  });

  it('formatJson emits verifiable SHA-256 integrity envelope', () => {
    const report = makeSampleReport();
    const envelope = JSON.parse(formatJson(report));
    assert.equal(envelope.integrity.algorithm, 'SHA-256');
    const copy = { ...envelope };
    delete copy.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(copy)).digest('hex');
    assert.equal(envelope.integrity.sha256, expected);
  });

  it('formatCsv produces RFC 4180 CRLF output with CWE-1236 formula protection', () => {
    const report = makeSampleReport();
    report.findings.push({
      ruleId: 'RLS-001',
      family: 'postgres-rls',
      severity: 'error',
      file: '001.sql',
      line: 1,
      message: '=cmd|calc',
      recommendation: '@fix',
    });
    const csv = formatCsv(report);
    assert.ok(csv.endsWith('\r\n'));
    assert.ok(csv.startsWith('severity,ruleId,family,file,line,message,recommendation\r\n'));
    assert.ok(csv.includes("'=cmd|calc"));
    assert.ok(csv.includes("'@fix"));
  });

  it('formatMarkdown renders PASS summary when zero findings', () => {
    const report = scanContent('001.sql', 'CREATE TABLE countries (code text PRIMARY KEY);\n');
    const md = formatMarkdown(report);
    assert.ok(md.includes('**PASS**'));
    assert.ok(md.includes('zero findings'));
  });

  it('formatMarkdown renders FAIL findings table and truncates beyond 50 rows', () => {
    const sql = Array.from({ length: 55 }, (_, i) => `CREATE TABLE t_${i} (id int, tenant_id int);`).join('\n');
    const report = scanContent('many.sql', sql);
    const md = formatMarkdown(report);
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes('Showing first 50 of'));
  });
});
