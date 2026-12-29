import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  APP_ISOLATION_RULE_IDS,
  RLS_DB_RULE_IDS,
  RULES,
  listRules,
  runPolicyGate,
  scanContent,
} from '../src/index.js';

function ruleIds(report) {
  return report.findings.map((f) => f.ruleId);
}

function scanFiles(fileList, config = {}) {
  return runPolicyGate(
    {
      mode: 'scan',
      rootDir: '/repo',
      files: fileList.map(([filePath, content, kind = 'sql']) => ({
        path: filePath,
        content,
        kind,
        isBinary: false,
        skippedLarge: false,
      })),
    },
    config,
  );
}

describe('M66 Rules Catalog & Policy Controls', () => {
  it('exposes exactly 14 unique rules RLS-001..RLS-014', () => {
    assert.equal(RULES.length, 14);
    const ids = RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, 14);
    for (let i = 1; i <= 14; i += 1) {
      assert.ok(ids.includes(`RLS-${String(i).padStart(3, '0')}`));
    }
    assert.equal(RLS_DB_RULE_IDS.size + APP_ISOLATION_RULE_IDS.size, 14);
  });

  it('listRules supports family filtering', () => {
    const all = listRules();
    assert.equal(all.total, 14);
    assert.equal(all.externalEgress, false);
    const supa = listRules({ family: 'supabase-auth' });
    assert.deepEqual(supa.rules.map((r) => r.id), ['RLS-007', 'RLS-008']);
  });

  it('respects custom tenantColumns, disableRules, and ruleSeverities', () => {
    const sql = 'CREATE TABLE widgets (id uuid PRIMARY KEY, customer_id uuid NOT NULL);\n';
    const custom = scanContent('schema.sql', sql, { tenantColumns: ['customer_id'] });
    assert.ok(ruleIds(custom).includes('RLS-001'));

    const disabled = scanContent('schema.sql', sql, {
      tenantColumns: ['customer_id'],
      disableRules: ['RLS-001'],
    });
    assert.equal(disabled.counts.total, 0);

    const downgraded = scanContent('schema.sql', sql, {
      tenantColumns: ['customer_id'],
      ruleSeverities: { 'RLS-001': 'warning' },
    });
    assert.equal(downgraded.findings[0].severity, 'warning');
    assert.equal(downgraded.status, 'pass');
  });
});

describe('M66 PostgreSQL & Supabase RLS SQL Rules (RLS-001..RLS-006, RLS-008, RLS-013, RLS-014)', () => {
  it('RLS-001 flags multi-tenant CREATE TABLE missing ENABLE ROW LEVEL SECURITY', () => {
    const sql = 'CREATE TABLE invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, amount int);\n';
    const r = scanContent('001.sql', sql);
    assert.ok(ruleIds(r).includes('RLS-001'));
    assert.equal(r.counts.rlsRisks, 1);
    assert.equal(r.status, 'fail');
  });

  it('RLS-001 ignores global table without tenant columns', () => {
    const sql = 'CREATE TABLE countries (code text PRIMARY KEY, name text NOT NULL);\n';
    assert.equal(scanContent('001.sql', sql).counts.total, 0);
  });

  it('RLS-002 warns when RLS is enabled without FORCE ROW LEVEL SECURITY', () => {
    const sql = [
      'CREATE TABLE projects (id uuid PRIMARY KEY, org_id uuid NOT NULL);',
      'ALTER TABLE projects ENABLE ROW LEVEL SECURITY;',
      "CREATE POLICY p_org ON projects FOR SELECT TO authenticated USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);",
    ].join('\n');
    const r = scanContent('001.sql', sql);
    assert.deepEqual(ruleIds(r), ['RLS-002']);
    assert.equal(r.findings[0].severity, 'warning');
  });

  it('cross-file SQL check passes when ENABLE, FORCE, and CREATE POLICY live in separate migrations', () => {
    const r = scanFiles([
      ['migrations/001_tables.sql', 'CREATE TABLE public.docs (id uuid PRIMARY KEY, workspace_id uuid NOT NULL);'],
      ['migrations/002_rls.sql', 'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;\nALTER TABLE public.docs FORCE ROW LEVEL SECURITY;'],
      [
        'migrations/003_policies.sql',
        "CREATE POLICY docs_iso ON docs FOR ALL TO authenticated USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);",
      ],
    ]);
    assert.equal(r.counts.total, 0, JSON.stringify(r.findings, null, 2));
    assert.equal(r.status, 'pass');
  });

  it('cross-file SQL check flags RLS-001 when schema and RLS migrations diverge by table name', () => {
    const r = scanFiles([
      ['migrations/001_tables.sql', 'CREATE TABLE orders (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);'],
      ['migrations/002_rls.sql', 'ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;'],
    ]);
    assert.ok(ruleIds(r).includes('RLS-001'));
    assert.ok(ruleIds(r).includes('RLS-004'));
  });

  it('RLS-003 errors on USING (true), WITH CHECK (true), and 1 = 1 policies', () => {
    const sql1 = 'CREATE POLICY allow_all ON items FOR SELECT TO authenticated USING (true);';
    const sql2 = 'CREATE POLICY allow_ins ON items FOR INSERT TO authenticated WITH CHECK (true);';
    const sql3 = 'CREATE POLICY allow_math ON items FOR SELECT TO authenticated USING (1 = 1);';
    assert.ok(ruleIds(scanContent('a.sql', sql1)).includes('RLS-003'));
    assert.ok(ruleIds(scanContent('b.sql', sql2)).includes('RLS-003'));
    assert.ok(ruleIds(scanContent('c.sql', sql3)).includes('RLS-003'));
  });

  it('RLS-004 errors when ENABLE ROW LEVEL SECURITY has zero CREATE POLICY statements', () => {
    const sql = [
      'CREATE TABLE secrets (id uuid PRIMARY KEY, account_id uuid NOT NULL);',
      'ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;',
      'ALTER TABLE secrets FORCE ROW LEVEL SECURITY;',
    ].join('\n');
    const r = scanContent('001.sql', sql);
    assert.deepEqual(ruleIds(r), ['RLS-004']);
  });

  it('RLS-005 errors on DISABLE ROW LEVEL SECURITY and NO FORCE ROW LEVEL SECURITY', () => {
    assert.ok(ruleIds(scanContent('a.sql', 'ALTER TABLE orders DISABLE ROW LEVEL SECURITY;')).includes('RLS-005'));
    assert.ok(ruleIds(scanContent('b.sql', 'ALTER TABLE orders NO FORCE ROW LEVEL SECURITY;')).includes('RLS-005'));
  });

  it('RLS-006 errors on SECURITY DEFINER function missing SET search_path', () => {
    const bad = [
      'CREATE FUNCTION get_all_orders() RETURNS SETOF orders',
      'LANGUAGE sql SECURITY DEFINER AS $$',
      '  SELECT * FROM orders;',
      '$$;',
    ].join('\n');
    assert.ok(ruleIds(scanContent('fn.sql', bad)).includes('RLS-006'));
  });

  it('RLS-006 allows SECURITY DEFINER function with SET search_path = ""', () => {
    const good = [
      'CREATE OR REPLACE FUNCTION get_tenant_orders() RETURNS SETOF orders',
      "LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$",
      "  SELECT * FROM public.orders WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid;",
      '$$;',
    ].join('\n');
    assert.equal(scanContent('fn.sql', good).counts.total, 0);
  });

  it('RLS-008 errors on user_metadata / raw_user_meta_data in RLS policy and SECURITY DEFINER function', () => {
    const policy = "CREATE POLICY bad_jwt ON docs FOR SELECT TO authenticated USING (org_id = (auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid);";
    const fn = [
      "CREATE FUNCTION f() RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$",
      "  SELECT auth.jwt() -> 'user_metadata' ->> 'role';",
      '$$;',
    ].join('\n');
    assert.ok(ruleIds(scanContent('p.sql', policy)).includes('RLS-008'));
    assert.ok(ruleIds(scanContent('f.sql', fn)).includes('RLS-008'));
  });

  it('RLS-008 allows server-managed app_metadata in RLS policy', () => {
    const good = "CREATE POLICY ok_jwt ON docs FOR SELECT TO authenticated USING (org_id = (auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid);";
    assert.ok(!ruleIds(scanContent('p.sql', good)).includes('RLS-008'));
  });

  it('RLS-013 warns on session-scoped SET app.tenant_id and 1-arg current_setting()', () => {
    const sessionSet = "SET app.tenant_id = '11111111-1111-1111-1111-111111111111';";
    const oneArg = "CREATE POLICY bad_cs ON docs FOR SELECT TO authenticated USING (tenant_id = current_setting('app.tenant_id')::uuid);";
    assert.ok(ruleIds(scanContent('s.sql', sessionSet)).includes('RLS-013'));
    assert.ok(ruleIds(scanContent('c.sql', oneArg)).includes('RLS-013'));
  });

  it('RLS-013 allows SET LOCAL and 2-arg current_setting(..., true)', () => {
    const localSet = "SET LOCAL app.tenant_id = '11111111-1111-1111-1111-111111111111';";
    const twoArg = "CREATE POLICY ok_cs ON docs FOR SELECT TO authenticated USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);";
    assert.ok(!ruleIds(scanContent('s.sql', localSet)).includes('RLS-013'));
    assert.ok(!ruleIds(scanContent('c.sql', twoArg)).includes('RLS-013'));
  });

  it('RLS-014 warns on FOR ALL / FOR UPDATE missing WITH CHECK and TO PUBLIC', () => {
    const noCheck = "CREATE POLICY upd_p ON docs FOR UPDATE TO authenticated USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);";
    const toPub = "CREATE POLICY pub_p ON docs FOR SELECT TO PUBLIC USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);";
    assert.ok(ruleIds(scanContent('u.sql', noCheck)).includes('RLS-014'));
    assert.ok(ruleIds(scanContent('p.sql', toPub)).includes('RLS-014'));
  });

  it('ignores SQL line and block comments when checking tables and policies', () => {
    const sql = [
      '-- CREATE TABLE fake (id int, tenant_id int);',
      '/* ALTER TABLE fake DISABLE ROW LEVEL SECURITY; */',
    ].join('\n');
    assert.equal(scanContent('comments.sql', sql).counts.total, 0);
  });

  it('supports inline suppression comments (-- datadock-ignore-next-line: RLS-001)', () => {
    const sql = [
      '-- datadock-ignore-next-line: RLS-001',
      'CREATE TABLE temp_import (id uuid, tenant_id uuid);',
    ].join('\n');
    assert.equal(scanContent('temp.sql', sql).counts.total, 0);
  });
});

describe('M66 Supabase Client Exposure, ORM, Raw SQL, Cache & Storage Rules (RLS-007, RLS-009..RLS-012)', () => {
  it('RLS-007 errors on NEXT_PUBLIC_/VITE_ service_role env var in any file', () => {
    const pubKey = ['NEXT', 'PUBLIC', 'SUPABASE', 'SERVICE', 'ROLE', 'KEY'].join('_');
    const viteKey = ['VITE', 'SUPABASE', 'SERVICE', 'ROLE', 'KEY'].join('_');
    assert.ok(ruleIds(scanContent('.env.local', `${pubKey}=secret\n`)).includes('RLS-007'));
    assert.ok(ruleIds(scanContent('src/config.ts', `const k = import.meta.env.${viteKey};\n`)).includes('RLS-007'));
  });

  it('RLS-007 errors on SUPABASE_SERVICE_ROLE_KEY in client components, allows API server route', () => {
    const keyName = ['SUPABASE', 'SERVICE', 'ROLE', 'KEY'].join('_');
    const client = `const admin = createClient(url, process.env.${keyName});\n`;
    assert.ok(ruleIds(scanContent('components/Dashboard.tsx', client)).includes('RLS-007'));
    assert.ok(ruleIds(scanContent('src/hooks/useData.ts', `'use client';\n${client}`)).includes('RLS-007'));
    assert.ok(!ruleIds(scanContent('src/app/api/admin/route.ts', client)).includes('RLS-007'));
  });

  it('RLS-009 flags Prisma query missing tenant predicate and allows tenant-scoped query', () => {
    const bad = 'const rows = await prisma.invoice.findMany({ where: { status: "open" } });\n';
    const good = 'const rows = await prisma.invoice.findMany({ where: { tenantId: ctx.tenantId, status: "open" } });\n';
    assert.ok(ruleIds(scanContent('src/invoices.ts', bad)).includes('RLS-009'));
    assert.equal(scanContent('src/invoices.ts', good).counts.total, 0);
  });

  it('RLS-009 ignores global non-tenant Prisma models like country and healthCheck', () => {
    const global = 'const rows = await prisma.country.findMany({ where: { active: true } });\n';
    assert.equal(scanContent('src/ref.ts', global).counts.total, 0);
  });

  it('RLS-009 flags Drizzle, TypeORM, SQLAlchemy, EF Core, and Hibernate queries missing tenant filter', () => {
    const drizzle = 'const rows = await db.select().from(orders).where(eq(orders.status, "paid"));\n';
    const typeorm = 'const rows = await orderRepository.find({ where: { active: true } });\n';
    const sqla = 'rows = session.query(Invoice).filter(Invoice.status == "open").all()\n';
    const ef = 'var rows = await _context.Invoices.Where(x => x.Active).ToListAsync();\n';
    const hql = 'em.createQuery("FROM Invoice i WHERE i.status = :s");\n';

    assert.ok(ruleIds(scanContent('src/d.ts', drizzle)).includes('RLS-009'));
    assert.ok(ruleIds(scanContent('src/t.ts', typeorm)).includes('RLS-009'));
    assert.ok(ruleIds(scanContent('app/repo.py', sqla)).includes('RLS-009'));
    assert.ok(ruleIds(scanContent('Repos/OrderRepo.cs', ef)).includes('RLS-009'));
    assert.ok(ruleIds(scanContent('OrderDao.java', hql)).includes('RLS-009'));
  });

  it('RLS-009 allows Drizzle, TypeORM, SQLAlchemy, EF Core, and Hibernate queries scoped by tenant', () => {
    const drizzle = 'const rows = await db.select().from(orders).where(eq(orders.tenantId, ctx.tenantId));\n';
    const typeorm = 'const rows = await orderRepository.find({ where: { orgId: req.orgId } });\n';
    const sqla = 'rows = session.query(Invoice).filter(Invoice.tenant_id == tid).all()\n';
    const ef = 'var rows = await _context.Invoices.Where(x => x.OrganizationId == orgId).ToListAsync();\n';
    const hql = 'em.createQuery("FROM Invoice i WHERE i.tenantId = :tid");\n';

    assert.equal(scanContent('src/d.ts', drizzle).counts.total, 0);
    assert.equal(scanContent('src/t.ts', typeorm).counts.total, 0);
    assert.equal(scanContent('app/repo.py', sqla).counts.total, 0);
    assert.equal(scanContent('Repos/OrderRepo.cs', ef).counts.total, 0);
    assert.equal(scanContent('OrderDao.java', hql).counts.total, 0);
  });

  it('RLS-010 flags raw SQL UPDATE/DELETE missing tenant WHERE and allows tenant-scoped SQL', () => {
    const bad = 'await pool.query("DELETE FROM invoices WHERE id = $1", [id]);\n';
    const good = 'await pool.query("DELETE FROM invoices WHERE id = $1 AND tenant_id = $2", [id, tenantId]);\n';
    const rBad = scanContent('src/db.ts', bad);
    assert.ok(ruleIds(rBad).includes('RLS-010'));
    assert.equal(rBad.counts.appIsolationRisks, 1);
    assert.equal(scanContent('src/db.ts', good).counts.total, 0);
  });

  it('RLS-010 also catches session-scoped SET app.tenant_id in app code (RLS-013)', () => {
    const bad = 'await client.query("SET app.tenant_id = $1", [tenantId]);\n';
    assert.ok(ruleIds(scanContent('src/db.ts', bad)).includes('RLS-013'));
  });

  it('RLS-011 flags Redis/cache keys missing tenant prefix and allows prefixed keys', () => {
    const bad = 'await redis.set(`user:${userId}`, payload);\n';
    const good = 'await redis.set(`tenant:${tenantId}:user:${userId}`, payload);\n';
    const helper = 'const cacheKey = `org:${orgId}:profile:${id}`;\nawait redis.get(cacheKey);\n';
    assert.ok(ruleIds(scanContent('src/cache.ts', bad)).includes('RLS-011'));
    assert.equal(scanContent('src/cache.ts', good).counts.total, 0);
    assert.equal(scanContent('src/cache.ts', helper).counts.total, 0);
  });

  it('RLS-012 flags S3 PutObjectCommand and Supabase Storage uploads missing tenant prefix', () => {
    const badS3 = 'await s3.send(new PutObjectCommand({ Bucket: b, Key: `uploads/${fileName}`, Body: buf }));\n';
    const goodS3 = 'await s3.send(new PutObjectCommand({ Bucket: b, Key: `tenants/${tenantId}/uploads/${fileName}`, Body: buf }));\n';
    const badSupa = 'await supabase.storage.from("docs").upload(`files/${name}`, data);\n';
    const goodSupa = 'await supabase.storage.from("docs").upload(`workspaces/${workspaceId}/${name}`, data);\n';

    assert.ok(ruleIds(scanContent('src/s3.ts', badS3)).includes('RLS-012'));
    assert.equal(scanContent('src/s3.ts', goodS3).counts.total, 0);
    assert.ok(ruleIds(scanContent('src/storage.ts', badSupa)).includes('RLS-012'));
    assert.equal(scanContent('src/storage.ts', goodSupa).counts.total, 0);
  });
});
