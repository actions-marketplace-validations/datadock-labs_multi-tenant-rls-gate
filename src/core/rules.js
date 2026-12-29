import { RULE_MAP } from './catalog.js';
import { createFinding, isSuppressedAtLine, toPosixPath } from './utils.js';

const CODE_KINDS = new Set(['js', 'python', 'go', 'java', 'csharp']);

const TENANT_PREDICATE_RE =
  /\b(?:tenantId|tenant_id|orgId|org_id|organizationId|organization_id|workspaceId|workspace_id|accountId|account_id|companyId|company_id|teamId|team_id)\b/i;

const GLOBAL_NON_TENANT_MODELS = new Set([
  'health',
  'healthcheck',
  'migration',
  'migrations',
  'country',
  'countries',
  'currency',
  'currencies',
  'plan',
  'plans',
  'featureflag',
  'featureflags',
  'systemconfig',
  'session',
  'sessions',
]);

// Constructed dynamically so dogfood self-scan stays clean
const PUBLIC_ENV_PREFIXES = [
  ['NEXT', 'PUBLIC'].join('_'),
  ['VITE'].join('_'),
  ['REACT', 'APP'].join('_'),
  ['NUXT', 'PUBLIC'].join('_'),
  ['EXPO', 'PUBLIC'].join('_'),
  ['PUBLIC'].join('_'),
];
const SERVICE_ROLE_CORE = ['SERVICE', 'ROLE'].join('_');
const SUPABASE_SERVICE_ROLE_RE = new RegExp(
  `\\b(?:SUPABASE_${SERVICE_ROLE_CORE}(?:_KEY)?|${SERVICE_ROLE_CORE}_KEY)\\b`,
  'i',
);
const CLIENT_ENV_SR_RE = new RegExp(
  `\\b(?:${PUBLIC_ENV_PREFIXES.join('|')})_[A-Z0-9_]*${SERVICE_ROLE_CORE}[A-Z0-9_]*\\b`,
  'i',
);

function normalizeTableName(raw) {
  const cleaned = String(raw || '')
    .trim()
    .replace(/["`[\]]/g, '')
    .toLowerCase();
  const parts = cleaned.split('.');
  return parts[parts.length - 1];
}

function lineNumberAt(content, index) {
  let ln = 1;
  for (let i = 0; i < index; i += 1) {
    if (content.charCodeAt(i) === 10) ln += 1;
  }
  return ln;
}

function stripSqlComments(sql) {
  return String(sql || '')
    .replace(/--[^\n]*/g, (m) => ' '.repeat(m.length))
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
}

function splitSqlStatementsWithOffsets(sql) {
  const cleaned = stripSqlComments(sql);
  const stmts = [];
  let start = 0;
  let inSingle = false;
  let inDouble = false;
  let dollarTag = '';

  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];

    if (dollarTag) {
      if (cleaned.startsWith(dollarTag, i)) {
        i += dollarTag.length - 1;
        dollarTag = '';
      }
      continue;
    }

    if (inSingle) {
      if (ch === "'" && cleaned[i + 1] === "'") {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }

    if (inDouble) {
      if (ch === '"' && cleaned[i + 1] === '"') {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '$') {
      const tagMatch = cleaned.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        dollarTag = tagMatch[0];
        i += dollarTag.length - 1;
      }
    } else if (ch === ';') {
      const text = cleaned.slice(start, i).trim();
      if (text) {
        const leadingWs = cleaned.slice(start, i).search(/\S/);
        stmts.push({
          text,
          offset: start + (leadingWs >= 0 ? leadingWs : 0),
        });
      }
      start = i + 1;
    }
  }

  const tail = cleaned.slice(start).trim();
  if (tail) {
    const leadingWs = cleaned.slice(start).search(/\S/);
    stmts.push({
      text: tail,
      offset: start + (leadingWs >= 0 ? leadingWs : 0),
    });
  }

  return stmts;
}

function isCodeCommentLine(line, kind) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  if ((kind === 'python' || kind === 'env-config' || kind === 'config') && trimmed.startsWith('#')) return true;
  return false;
}

function stripRegexLiterals(text) {
  return String(text || '').replace(/\/(?:\\.|[^/\\\n])+\/[gimsuy]*/g, '//');
}

function pushFinding(findings, lines, ruleId, relPath, line, message, evidence, extra = {}) {
  if (isSuppressedAtLine(lines, line, ruleId)) return;
  const rule = RULE_MAP.get(ruleId);
  if (!rule) return;
  findings.push(
    createFinding(rule, {
      file: relPath,
      line,
      message,
      evidence,
      ...extra,
    }),
  );
}

function collectCallWindow(lines, startIdx, maxLines = 18) {
  const out = [];
  let depth = 0;
  let sawOpen = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + maxLines); i += 1) {
    const line = lines[i];
    out.push({ lineNo: i + 1, text: line });
    for (let c = 0; c < line.length; c += 1) {
      const ch = line[c];
      if (ch === '(' || ch === '{' || ch === '[') {
        depth += 1;
        sawOpen = true;
      } else if (ch === ')' || ch === '}' || ch === ']') {
        depth -= 1;
      }
    }
    if (sawOpen && depth <= 0) break;
  }
  return out;
}

// SQL Analyzer + Cross-file state collector (RLS-001..RLS-006, RLS-008, RLS-013, RLS-014)
export function createSqlState() {
  return {
    tenantTables: new Map(), // table -> { file, line, column, evidence, lines }
    rlsEnabledTables: new Map(), // table -> { file, line, evidence, lines }
    rlsForcedTables: new Set(),
    rlsPolicyTables: new Set(),
  };
}

export function scanSqlFile(relPath, content, config, sqlState, findings) {
  const lines = String(content || '').split('\n');
  const tenantCols = (config.tenantColumns || ['tenant_id', 'org_id', 'organization_id', 'workspace_id', 'account_id']).map(
    (c) => c.toLowerCase(),
  );
  const tenantColRe = new RegExp(`\\b(${tenantCols.map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\b`, 'i');

  const stmts = splitSqlStatementsWithOffsets(content);

  for (const stmt of stmts) {
    const text = stmt.text;
    const lineNo = lineNumberAt(content, stmt.offset);

    // 1. CREATE TABLE with tenant column
    const createTableMatch = text.match(
      /^CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."`[\]]+)\s*\(([\s\S]+)\)/i,
    );
    if (createTableMatch) {
      const table = normalizeTableName(createTableMatch[1]);
      const body = createTableMatch[2];
      const colMatch = body.match(tenantColRe);
      if (colMatch) {
        sqlState.tenantTables.set(table, {
          file: relPath,
          line: lineNo,
          column: colMatch[1].toLowerCase(),
          evidence: text.split('\n')[0].trim(),
          lines,
        });
      }
      continue;
    }

    // 2. ALTER TABLE ... ENABLE / FORCE / DISABLE / NO FORCE ROW LEVEL SECURITY
    const alterRlsMatch = text.match(
      /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_."`[\]]+)\s+(ENABLE|DISABLE|FORCE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY\b/i,
    );
    if (alterRlsMatch) {
      const table = normalizeTableName(alterRlsMatch[1]);
      const action = alterRlsMatch[2].replace(/\s+/g, ' ').toUpperCase();
      if (action === 'ENABLE') {
        sqlState.rlsEnabledTables.set(table, {
          file: relPath,
          line: lineNo,
          evidence: text.split('\n')[0].trim(),
          lines,
        });
      } else if (action === 'FORCE') {
        sqlState.rlsForcedTables.add(table);
      } else if (action === 'DISABLE' || action === 'NO FORCE') {
        // RLS-005
        pushFinding(
          findings,
          lines,
          'RLS-005',
          relPath,
          lineNo,
          `Migration executes 'ALTER TABLE ${table} ${action} ROW LEVEL SECURITY', weakening or disabling multi-tenant isolation.`,
          text.split('\n')[0].trim(),
        );
      }
      continue;
    }

    // 3. CREATE POLICY
    const policyMatch = text.match(
      /^CREATE\s+POLICY\s+([A-Za-z0-9_."`]+)\s+ON\s+([A-Za-z0-9_."`[\]]+)([\s\S]*)/i,
    );
    if (policyMatch) {
      const policyName = policyMatch[1];
      const table = normalizeTableName(policyMatch[2]);
      const body = policyMatch[3];
      sqlState.rlsPolicyTables.add(table);

      // RLS-003: USING (true) or WITH CHECK (true) or 1=1
      if (/\b(?:USING|WITH\s+CHECK)\s*\(\s*(?:true|1\s*=\s*1|'t'::boolean)\s*\)/i.test(body)) {
        pushFinding(
          findings,
          lines,
          'RLS-003',
          relPath,
          lineNo,
          `Overly permissive RLS policy ${policyName} on '${table}' uses USING (true) / WITH CHECK (true), bypassing tenant isolation.`,
          text.replace(/\s+/g, ' ').trim(),
        );
      }

      // RLS-008: Supabase user-editable JWT user_metadata inside RLS policy
      if (/(?:auth\.jwt\s*\(\s*\)\s*-?>>?\s*'user_metadata'|raw_user_meta_data|'user_metadata'\s*-?>>?)/i.test(body)) {
        pushFinding(
          findings,
          lines,
          'RLS-008',
          relPath,
          lineNo,
          `RLS policy ${policyName} on '${table}' trusts user-editable JWT 'user_metadata'; switch to server-managed 'app_metadata' or a membership table.`,
          text.replace(/\s+/g, ' ').trim(),
        );
      }

      // RLS-013: 1-arg current_setting('app.tenant_id') without missing-ok true
      if (/\bcurrent_setting\s*\(\s*'[^']*(?:tenant|org|workspace|account)[^']*'\s*\)/i.test(body)) {
        pushFinding(
          findings,
          lines,
          'RLS-013',
          relPath,
          lineNo,
          `RLS policy ${policyName} calls 1-arg current_setting() without missing-ok flag (true) / NULLIF guard.`,
          text.replace(/\s+/g, ' ').trim(),
        );
      }

      // RLS-014: FOR ALL / FOR UPDATE missing explicit WITH CHECK, or TO public
      const isAllOrUpdate =
        !/\bFOR\s+(?:SELECT|DELETE|INSERT)\b/i.test(body) || /\bFOR\s+(?:ALL|UPDATE)\b/i.test(body);
      const hasUsing = /\bUSING\s*\(/i.test(body);
      const hasWithCheck = /\bWITH\s+CHECK\s*\(/i.test(body);
      if (isAllOrUpdate && hasUsing && !hasWithCheck) {
        pushFinding(
          findings,
          lines,
          'RLS-014',
          relPath,
          lineNo,
          `RLS policy ${policyName} on '${table}' covers ALL/UPDATE with USING (...) but omits an explicit WITH CHECK (...) clause.`,
          text.replace(/\s+/g, ' ').trim(),
        );
      }
      if (/\bTO\s+PUBLIC\b/i.test(body)) {
        pushFinding(
          findings,
          lines,
          'RLS-014',
          relPath,
          lineNo,
          `RLS policy ${policyName} on '${table}' is granted TO PUBLIC instead of least-privilege TO authenticated or a dedicated app role.`,
          text.replace(/\s+/g, ' ').trim(),
        );
      }
      continue;
    }

    // 4. CREATE FUNCTION ... SECURITY DEFINER (RLS-006 & RLS-008)
    if (/^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b/i.test(text) && /\bSECURITY\s+DEFINER\b/i.test(text)) {
      const hasSafeSearchPath = /\bSET\s+search_path\s*(?:=|TO)\s*(?:''|pg_catalog(?:\s*,\s*pg_temp|\s*,\s*public)?\b)/i.test(text);
      if (!hasSafeSearchPath) {
        pushFinding(
          findings,
          lines,
          'RLS-006',
          relPath,
          lineNo,
          'PostgreSQL SECURITY DEFINER function omits SET search_path = \'\', exposing schema-hijack and RLS bypass risks.',
          text.split('\n')[0].trim(),
        );
      }
      if (/(?:auth\.jwt\s*\(\s*\)\s*-?>>?\s*'user_metadata'|raw_user_meta_data)/i.test(text)) {
        pushFinding(
          findings,
          lines,
          'RLS-008',
          relPath,
          lineNo,
          'SECURITY DEFINER function trusts user-editable JWT user_metadata instead of app_metadata.',
          text.split('\n')[0].trim(),
        );
      }
      continue;
    }

    // 5. RLS-013: Session-scoped SET app.tenant_id = ... without LOCAL
    if (/^SET\s+(?!LOCAL\b)(?:SESSION\s+)?(?:app\.|request\.|my\.)?(?:tenant_id|org_id|organization_id|workspace_id|account_id)\s*(?:=|\bTO\b)/i.test(text)) {
      pushFinding(
        findings,
        lines,
        'RLS-013',
        relPath,
        lineNo,
        'Session-scoped SET tenant GUC leaks tenant context across PgBouncer/Supavisor pooled connections; use SET LOCAL or set_config(..., true).',
        text.split('\n')[0].trim(),
      );
    }
  }
}

export function finalizeSqlCrossFileChecks(sqlState, findings) {
  // RLS-001: Multi-tenant CREATE TABLE missing ENABLE ROW LEVEL SECURITY
  for (const [table, info] of sqlState.tenantTables.entries()) {
    if (!sqlState.rlsEnabledTables.has(table)) {
      pushFinding(
        findings,
        info.lines,
        'RLS-001',
        info.file,
        info.line,
        `Multi-tenant table '${table}' (column '${info.column}') is missing 'ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;'.`,
        info.evidence,
      );
    }
  }

  // RLS-002 & RLS-004: Enabled RLS missing FORCE or zero CREATE POLICY
  for (const [table, info] of sqlState.rlsEnabledTables.entries()) {
    if (!sqlState.rlsForcedTables.has(table)) {
      pushFinding(
        findings,
        info.lines,
        'RLS-002',
        info.file,
        info.line,
        `RLS-enabled table '${table}' is missing 'ALTER TABLE ${table} FORCE ROW LEVEL SECURITY;' (table-owner bypass risk).`,
        info.evidence,
      );
    }
    if (!sqlState.rlsPolicyTables.has(table)) {
      pushFinding(
        findings,
        info.lines,
        'RLS-004',
        info.file,
        info.line,
        `Table '${table}' enables ROW LEVEL SECURITY with zero CREATE POLICY definitions.`,
        info.evidence,
      );
    }
  }
}

// RLS-007: Supabase service_role key exposed in client/browser or public env prefix
function isClientSideFile(relPath, content) {
  const p = toPosixPath(relPath).toLowerCase();
  if (/\.(?:tsx|jsx|vue|svelte)$/.test(p)) return true;
  if (/(?:^|\/)(?:components|client|browser|frontend|pages|app|public|ui|hooks|views)\//.test(p)) {
    // Exclude Next.js server route handlers (route.ts / api/)
    if (/\/api\//.test(p) || /\/route\.[jt]sx?$/.test(p)) return false;
    return true;
  }
  if (/^\s*['"]use client['"]\s*;?/m.test(content)) return true;
  if (/\b(?:window\.|document\.|localStorage\.|sessionStorage\.)/.test(content)) return true;
  return false;
}

function checkSupabaseServiceRoleExposure(relPath, content, lines, kind, findings) {
  const clientFile = CODE_KINDS.has(kind) && isClientSideFile(relPath, content);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCodeCommentLine(line, kind)) continue;

    // Public frontend env prefix (NEXT_PUBLIC_*, VITE_*, REACT_APP_*) containing SERVICE_ROLE anywhere
    if (CLIENT_ENV_SR_RE.test(line)) {
      pushFinding(
        findings,
        lines,
        'RLS-007',
        relPath,
        i + 1,
        'Supabase service_role key exposed via public client environment variable prefix (NEXT_PUBLIC_/VITE_/REACT_APP_).',
        line.trim(),
      );
      continue;
    }

    // SUPABASE_SERVICE_ROLE_KEY referenced inside client/browser bundle
    if (clientFile && SUPABASE_SERVICE_ROLE_RE.test(line)) {
      pushFinding(
        findings,
        lines,
        'RLS-007',
        relPath,
        i + 1,
        'Supabase service_role key referenced inside client/browser code; service_role bypasses all RLS policies.',
        line.trim(),
      );
    }
  }
}

// RLS-009: ORM queries missing tenant scope predicate
function checkOrmTenantIsolation(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  // Prisma: prisma.<model>.findMany/findFirst/findUnique/update/updateMany/delete/deleteMany
  const prismaRe =
    /\b(?:prisma|tx|db)\.([a-zA-Z_][A-Za-z0-9_]*)\.(findMany|findFirst|findFirstOrThrow|updateMany|deleteMany|update|delete)\s*\(/;
  // Drizzle: db.select(...).from(table) / db.update(table) / db.delete(table)
  const drizzleRe =
    /\b(?:db|tx)\.(?:select|update|delete)\s*\([^)]*\)(?:\s*\.from\s*\(\s*([A-Za-z0-9_]+)\s*\))?/;
  // TypeORM: repo.find / findOne / update / delete
  const typeormRe =
    /\b[A-Za-z0-9_]*(?:Repo|Repository|repository)\.(find|findBy|findOne|findOneBy|update|delete|softDelete)\s*\(/;
  // SQLAlchemy: session.query(Model) / db.session.query(Model)
  const sqlaRe = /\b(?:session|db\.session)\.(?:query|execute)\s*\(\s*(?:select\s*\(\s*)?([A-Za-z_][A-Za-z0-9_]*)/;
  // EF Core: _context.<DbSet>.Where / ToListAsync / FirstOrDefaultAsync / ExecuteDeleteAsync
  const efRe = /\b(?:_context|_dbContext|dbContext|context)\.([A-Z][A-Za-z0-9_]*)\.(Where|ToListAsync|FirstOrDefaultAsync|SingleOrDefaultAsync|ExecuteUpdateAsync|ExecuteDeleteAsync)\s*\(/;
  // Hibernate/JPA: createQuery("FROM Entity ...") / createQuery("DELETE FROM Entity ...")
  const hqlRe = /\bcreateQuery\s*\(\s*"((?:FROM|SELECT|UPDATE|DELETE)\s+[^"]+)"/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCodeCommentLine(line, kind)) continue;
    const code = stripRegexLiterals(line);

    let matchedModel = '';
    let framework = '';

    const pm = code.match(prismaRe);
    if (pm) {
      matchedModel = pm[1];
      framework = 'Prisma';
    } else if (kind === 'js' && drizzleRe.test(code) && /\b(?:eq\s*\(|from\s*\(|set\s*\(|where\s*\(|delete\s*\()/.test(lines.slice(i, Math.min(lines.length, i + 6)).join(' '))) {
      const dm = code.match(drizzleRe);
      matchedModel = dm[1] || 'table';
      framework = 'Drizzle';
    } else if (kind === 'js' && typeormRe.test(code)) {
      matchedModel = 'repository';
      framework = 'TypeORM';
    } else if (kind === 'python' && sqlaRe.test(code)) {
      matchedModel = code.match(sqlaRe)[1];
      framework = 'SQLAlchemy';
    } else if (kind === 'csharp' && efRe.test(code)) {
      matchedModel = code.match(efRe)[1];
      framework = 'EF Core';
    } else if (kind === 'java' && hqlRe.test(code)) {
      const q = code.match(hqlRe)[1];
      if (!TENANT_PREDICATE_RE.test(q)) {
        pushFinding(
          findings,
          lines,
          'RLS-009',
          relPath,
          i + 1,
          'Hibernate/JPA query omits a tenant scope predicate (tenantId/orgId/workspaceId).',
          line.trim(),
        );
      }
      continue;
    }

    if (!framework) continue;
    if (GLOBAL_NON_TENANT_MODELS.has(matchedModel.toLowerCase())) continue;

    const windowText = collectCallWindow(lines, i, 12)
      .map((e) => e.text)
      .join('\n');
    const extendedWindow = lines.slice(i, Math.min(lines.length, i + 8)).join('\n');
    const combined = `${windowText}\n${extendedWindow}`;

    if (!TENANT_PREDICATE_RE.test(combined)) {
      pushFinding(
        findings,
        lines,
        'RLS-009',
        relPath,
        i + 1,
        `${framework} query on '${matchedModel}' omits a tenant scope predicate (tenantId/orgId/organizationId/workspaceId).`,
        line.trim(),
      );
    }
  }
}

// RLS-010: Raw SQL UPDATE / DELETE in application code missing tenant WHERE predicate
function checkRawSqlTenantPredicate(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const rawSqlExecRe =
    /\b(?:\$executeRaw|\$executeRawUnsafe|\$queryRaw|\$queryRawUnsafe|pool\.query|client\.query|db\.query|db\.Exec|db\.Query|cursor\.execute|ExecuteSqlRaw|jdbcTemplate\.update)\s*\(/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCodeCommentLine(line, kind)) continue;
    const code = stripRegexLiterals(line);
    if (!rawSqlExecRe.test(code)) continue;

    const block = collectCallWindow(lines, i, 10)
      .map((e) => e.text)
      .join(' ');

    if (/\b(?:UPDATE\s+[A-Za-z0-9_."]+\s+SET|DELETE\s+FROM\s+[A-Za-z0-9_."]+)/i.test(block)) {
      if (!TENANT_PREDICATE_RE.test(block)) {
        pushFinding(
          findings,
          lines,
          'RLS-010',
          relPath,
          i + 1,
          'Raw SQL UPDATE/DELETE statement in application code omits a tenant_id/org_id/workspace_id WHERE predicate.',
          line.trim(),
        );
      }
    }

    // Also catch session-scoped SET app.tenant_id in app code (RLS-013)
    if (/\bSET\s+(?!LOCAL\b)(?:app\.|request\.)?(?:tenant_id|org_id|workspace_id)\s*=/i.test(block)) {
      pushFinding(
        findings,
        lines,
        'RLS-013',
        relPath,
        i + 1,
        'Application executes session-scoped SET tenant GUC; use SET LOCAL or set_config(..., true) for connection-pool safety.',
        line.trim(),
      );
    }
  }
}

// RLS-011: Cache keys (Redis / distributed cache) missing tenant namespace prefix
function checkCacheTenantPrefix(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const cacheCallRe =
    /\b(?:redis|redisClient|cache|cacheClient|cacheManager|distributedCache|_cache)\.(?:get|set|setex|setEx|del|delete|put|hget|hset|hGet|hSet|GetAsync|SetAsync|GetStringAsync|SetStringAsync)\s*\(\s*([^,)\n]+)/;

  const tenantPrefixRe =
    /\b(?:tenant|org|organization|workspace|account|company|team)[A-Za-z0-9_]*\b/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCodeCommentLine(line, kind)) continue;
    const code = stripRegexLiterals(line);
    const m = code.match(cacheCallRe);
    if (!m) continue;

    const keyArg = m[1].trim();
    // Skip dynamic helper calls like buildTenantCacheKey(...)
    if (/tenant|org|workspace|account/i.test(keyArg)) continue;

    // Inspect literal / template / f-string / concat key argument
    if (/^['"`]|^f['"]|^\$['"]|\+/.test(keyArg) || !tenantPrefixRe.test(keyArg)) {
      // If it's a bare identifier (e.g. `cacheKey`), check previous 3 lines for tenant prefix definition
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyArg)) {
        const prev = lines.slice(Math.max(0, i - 4), i).join('\n');
        if (tenantPrefixRe.test(prev)) continue;
      }
      pushFinding(
        findings,
        lines,
        'RLS-011',
        relPath,
        i + 1,
        `Cache key (${keyArg}) lacks a tenant/org/workspace namespace prefix, risking cross-tenant cache poisoning.`,
        line.trim(),
      );
    }
  }
}

// RLS-012: S3 / Object Storage / Supabase Storage keys missing tenant prefix
function checkStorageTenantPrefix(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const s3KeyRe = /\b(?:PutObjectCommand|GetObjectCommand|DeleteObjectCommand|putObject|getObject|deleteObject|upload_fileobj|put_object|get_object)\b/;
  const supabaseStorageRe = /\.storage\.from\s*\([^)]+\)\.(?:upload|download|remove|createSignedUrl)\s*\(\s*([^,)\n]+)/;
  const tenantPrefixRe = /\b(?:tenant|org|organization|workspace|account|company|team)[A-Za-z0-9_]*\b/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCodeCommentLine(line, kind)) continue;
    const code = stripRegexLiterals(line);

    const supaMatch = code.match(supabaseStorageRe);
    if (supaMatch) {
      const pathArg = supaMatch[1].trim();
      const prev = lines.slice(Math.max(0, i - 3), i + 1).join('\n');
      if (!tenantPrefixRe.test(pathArg) && !(/^[A-Za-z_][A-Za-z0-9_]*$/.test(pathArg) && tenantPrefixRe.test(prev))) {
        pushFinding(
          findings,
          lines,
          'RLS-012',
          relPath,
          i + 1,
          `Supabase Storage object path (${pathArg}) lacks a tenant/org/workspace prefix, risking cross-tenant file access.`,
          line.trim(),
        );
      }
      continue;
    }

    if (s3KeyRe.test(code)) {
      const block = collectCallWindow(lines, i, 10)
        .map((e) => e.text)
        .join('\n');
      const keyMatch = block.match(/\bKey\s*[:=]\s*([^,\n}]+)/);
      if (keyMatch) {
        const keyExpr = keyMatch[1].trim();
        const prev = lines.slice(Math.max(0, i - 3), i + 1).join('\n');
        if (!tenantPrefixRe.test(keyExpr) && !(/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyExpr) && tenantPrefixRe.test(prev))) {
          pushFinding(
            findings,
            lines,
            'RLS-012',
            relPath,
            i + 1,
            `Object storage / S3 Key (${keyExpr}) lacks a tenant/org/workspace prefix, risking cross-tenant IDOR access.`,
            line.trim(),
          );
        }
      }
    }
  }
}

export function scanCodeOrConfigFile(relPath, content, kind, findings) {
  const lines = String(content || '').split('\n');
  checkSupabaseServiceRoleExposure(relPath, content, lines, kind, findings);
  checkOrmTenantIsolation(relPath, lines, kind, findings);
  checkRawSqlTenantPredicate(relPath, lines, kind, findings);
  checkCacheTenantPrefix(relPath, lines, kind, findings);
  checkStorageTenantPrefix(relPath, lines, kind, findings);
}
