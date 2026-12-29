export const RULES = Object.freeze([
  {
    id: 'RLS-001',
    family: 'postgres-rls',
    title: 'Multi-tenant table missing ALTER TABLE ... ENABLE ROW LEVEL SECURITY',
    defaultSeverity: 'error',
    description:
      'PostgreSQL CREATE TABLE contains a tenant identifier column (tenant_id, org_id, organization_id, workspace_id, account_id) without a matching ALTER TABLE ... ENABLE ROW LEVEL SECURITY statement.',
    recommendation:
      'Add ALTER TABLE <table> ENABLE ROW LEVEL SECURITY; and ALTER TABLE <table> FORCE ROW LEVEL SECURITY; with least-privilege tenant policies.',
  },
  {
    id: 'RLS-002',
    family: 'postgres-rls',
    title: 'RLS-enabled tenant table missing FORCE ROW LEVEL SECURITY',
    defaultSeverity: 'warning',
    description:
      'Table enables ROW LEVEL SECURITY without FORCE ROW LEVEL SECURITY, allowing connections authenticating as the table owner to silently bypass all RLS policies.',
    recommendation:
      'Add ALTER TABLE <table> FORCE ROW LEVEL SECURITY; and run application workloads under a non-superuser role without BYPASSRLS.',
  },
  {
    id: 'RLS-003',
    family: 'postgres-rls',
    title: 'Overly permissive RLS policy USING (true) or WITH CHECK (true)',
    defaultSeverity: 'error',
    description:
      'PostgreSQL CREATE POLICY specifies an unconditionally true predicate (USING (true), WITH CHECK (true), or 1 = 1), disabling tenant isolation for matching rows.',
    recommendation:
      'Replace USING (true) / WITH CHECK (true) with a tenant-scoped predicate such as tenant_id = NULLIF(current_setting(\'app.tenant_id\', true), \'\')::uuid.',
  },
  {
    id: 'RLS-004',
    family: 'postgres-rls',
    title: 'ENABLE ROW LEVEL SECURITY declared with zero CREATE POLICY statements',
    defaultSeverity: 'error',
    description:
      'Table enables ROW LEVEL SECURITY but has zero CREATE POLICY definitions across scanned migrations, causing total query lockouts or tempting service_role bypasses.',
    recommendation:
      'Define explicit tenant-scoped CREATE POLICY statements for SELECT, INSERT, UPDATE, and DELETE on the RLS-enabled table.',
  },
  {
    id: 'RLS-005',
    family: 'postgres-rls',
    title: 'ALTER TABLE ... DISABLE ROW LEVEL SECURITY in migration',
    defaultSeverity: 'error',
    description:
      'Migration executes DISABLE ROW LEVEL SECURITY or NO FORCE ROW LEVEL SECURITY, tearing down multi-tenant database isolation and exposing all tenant rows.',
    recommendation:
      'Never disable RLS in migrations; refine policies cleanly instead of turning off row-level security.',
  },
  {
    id: 'RLS-006',
    family: 'postgres-function',
    title: 'SECURITY DEFINER PostgreSQL function missing SET search_path or bypassing RLS',
    defaultSeverity: 'error',
    description:
      'PostgreSQL SECURITY DEFINER function omits SET search_path = \'\' (search_path hijack risk) or queries tenant tables with owner privileges without an explicit tenant predicate.',
    recommendation:
      'Add SET search_path = \'\' (or pg_catalog, public) on SECURITY DEFINER functions and explicitly verify tenant_id / auth.uid(), or prefer SECURITY INVOKER.',
  },
  {
    id: 'RLS-007',
    family: 'supabase-auth',
    title: 'Supabase service_role key referenced in client/browser or public env code',
    defaultSeverity: 'error',
    description:
      'Supabase service_role key (which bypasses all RLS policies) is exposed via NEXT_PUBLIC_/VITE_/REACT_APP_ public env variables or referenced in client/browser code.',
    recommendation:
      'Keep SUPABASE_SERVICE_ROLE_KEY strictly on server-side backend routes and use the anon key with RLS-enforced user JWTs in client bundles.',
  },
  {
    id: 'RLS-008',
    family: 'supabase-auth',
    title: 'RLS policy trusts user-editable Supabase JWT user_metadata',
    defaultSeverity: 'error',
    description:
      'RLS policy or SQL function reads tenant/role claims from auth.jwt() -> \'user_metadata\' or raw_user_meta_data, which any authenticated user can freely overwrite via auth.updateUser().',
    recommendation:
      'Read tenant and role claims exclusively from auth.jwt() -> \'app_metadata\' (server-managed) or a trusted membership table.',
  },
  {
    id: 'RLS-009',
    family: 'orm-isolation',
    title: 'ORM query on multi-tenant model missing tenant where predicate',
    defaultSeverity: 'error',
    description:
      'Prisma, Drizzle, TypeORM, SQLAlchemy, EF Core, or Hibernate read/write query (findMany, findFirst, updateMany, deleteMany, UPDATE, DELETE) omits a tenantId/orgId/workspaceId/accountId scope filter.',
    recommendation:
      'Include tenantId / orgId / workspaceId in every ORM query where clause or enforce a verified tenant-scoped Prisma extension / EF Core global query filter.',
  },
  {
    id: 'RLS-010',
    family: 'orm-isolation',
    title: 'Raw SQL UPDATE/DELETE in application code missing tenant WHERE predicate',
    defaultSeverity: 'error',
    description:
      'Application executes raw SQL UPDATE or DELETE without filtering on a tenant identifier column (tenant_id, org_id, organization_id, workspace_id, account_id) in its WHERE clause.',
    recommendation:
      'Always constrain raw SQL UPDATE/DELETE statements with AND tenant_id = $tenantId alongside PostgreSQL RLS.',
  },
  {
    id: 'RLS-011',
    family: 'cache-isolation',
    title: 'Cache key (Redis/cache) missing tenant namespace prefix',
    defaultSeverity: 'error',
    description:
      'Redis or distributed cache operation (redis.get/set/del, cache.get/set) constructs a cache key without a tenant/org/workspace namespace prefix, risking cross-tenant cache poisoning and data leakage.',
    recommendation:
      'Prefix every multi-tenant cache key with the verified tenant namespace (e.g. `tenant:${tenantId}:resource:${id}`).',
  },
  {
    id: 'RLS-012',
    family: 'storage-isolation',
    title: 'Object storage / S3 / Supabase Storage key missing tenant prefix',
    defaultSeverity: 'error',
    description:
      'S3, GCS, Azure Blob, or Supabase Storage upload/download/delete key omits a tenant/org/workspace path prefix, enabling cross-tenant IDOR file access or overwrites.',
    recommendation:
      'Scope all object storage keys under a validated tenant prefix (e.g. `tenants/${tenantId}/uploads/${fileId}`) and enforce bucket/storage RLS policies.',
  },
  {
    id: 'RLS-013',
    family: 'postgres-rls',
    title: 'Session-scoped SET tenant GUC or unguarded current_setting() in RLS',
    defaultSeverity: 'warning',
    description:
      'Uses session-scoped SET app.tenant_id (leaks tenant context across PgBouncer/Supavisor pooled connections instead of SET LOCAL / set_config(..., true)) or 1-arg current_setting() without missing-ok flag.',
    recommendation:
      'Use transaction-scoped SET LOCAL / set_config(\'app.tenant_id\', $1, true) and read via NULLIF(current_setting(\'app.tenant_id\', true), \'\').',
  },
  {
    id: 'RLS-014',
    family: 'postgres-rls',
    title: 'RLS policy missing WITH CHECK on ALL/UPDATE or granted TO public',
    defaultSeverity: 'warning',
    description:
      'CREATE POLICY for ALL or UPDATE defines USING (...) without an explicit WITH CHECK (...) clause (risking tenant_id reassignment) or grants policy scope TO public.',
    recommendation:
      'Specify an explicit WITH CHECK (...) matching your USING tenant predicate and scope policies TO authenticated (or a dedicated app role) rather than public.',
  },
]);

export const RLS_DB_RULE_IDS = new Set([
  'RLS-001',
  'RLS-002',
  'RLS-003',
  'RLS-004',
  'RLS-005',
  'RLS-006',
  'RLS-007',
  'RLS-008',
  'RLS-013',
  'RLS-014',
]);

export const APP_ISOLATION_RULE_IDS = new Set([
  'RLS-009',
  'RLS-010',
  'RLS-011',
  'RLS-012',
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((rule) => [rule.id, rule]));
