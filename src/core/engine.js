import { resolveConfig, shouldFailGate } from './config.js';
import {
  ALL_RULES,
  APP_ISOLATION_RULE_IDS,
  RLS_DB_RULE_IDS,
  RULES,
  RULE_MAP,
} from './catalog.js';
import {
  createSqlState,
  finalizeSqlCrossFileChecks,
  scanCodeOrConfigFile,
  scanSqlFile,
} from './rules.js';
import { classifyFile } from './scanner.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'multi-tenant-rls-gate';
export const TOOL_DISPLAY_NAME = 'Multi-Tenant Isolation & Postgres/Supabase RLS PR Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/multi-tenant-rls-gate';
export const PRIVACY_URI =
  'https://datadock-labs.github.io/privacy/github-multi-tenant-rls-gate.html';

export { ALL_RULES, APP_ISOLATION_RULE_IDS, RLS_DB_RULE_IDS, RULES, RULE_MAP };

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    tenantColumns: Array.isArray(config.tenantColumns)
      ? config.tenantColumns
      : ['tenant_id', 'org_id', 'organization_id', 'workspace_id', 'account_id'],
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  const sqlState = createSqlState();
  let filesAnalyzed = 0;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore') continue;
    filesAnalyzed += 1;
    if (file.kind === 'sql') {
      scanSqlFile(file.path, file.content, resolvedConfig, sqlState, rawFindings);
    } else {
      scanCodeOrConfigFile(file.path, file.content, file.kind, rawFindings);
    }
  }

  finalizeSqlCrossFileChecks(sqlState, rawFindings);

  const findings = applyPolicy(rawFindings, resolvedConfig);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  let rlsRisks = 0;
  let appIsolationRisks = 0;

  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;
    if (RLS_DB_RULE_IDS.has(f.ruleId)) rlsRisks += 1;
    if (APP_ISOLATION_RULE_IDS.has(f.ruleId)) appIsolationRisks += 1;
  }

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const counts = {
    filesScanned: (scanResult.files || []).length,
    filesAnalyzed,
    rlsRisks,
    appIsolationRisks,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      mode: scanResult.mode || 'scan',
      status: failed ? 'fail' : 'pass',
      counts,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    mode: scanResult.mode || 'scan',
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(relPath, content, options = {}) {
  const isConfigLike =
    options &&
    typeof options === 'object' &&
    ('policyFile' in options || ('failOn' in options && !('overrides' in options) && !('configPath' in options)));

  const config = isConfigLike
    ? resolveConfig({ overrides: options })
    : resolveConfig({
        rootDir: options.rootDir || process.cwd(),
        configPath: options.configPath || '',
        overrides: options.overrides || options || {},
      });

  const posixRel = toPosixPath(relPath || 'migration.sql');
  const normalized = normalizeLineEndings(content);
  const kind = classifyFile(posixRel);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir: options.rootDir || process.cwd(),
      files: [
        {
          path: posixRel,
          content: normalized,
          kind,
          isBinary: false,
          skippedLarge: false,
        },
      ],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
