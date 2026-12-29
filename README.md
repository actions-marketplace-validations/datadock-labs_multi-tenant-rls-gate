# Multi-Tenant Isolation & Postgres/Supabase RLS PR Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that blocks cross-tenant data leaks before merge across **PostgreSQL, Supabase, Prisma, Drizzle, TypeORM, SQLAlchemy, EF Core, Hibernate, Redis/Cache, and S3/Supabase Storage**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`RLS-001`..`RLS-014`)** with cross-file SQL migration correlation
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: Multi-Tenant Isolation & RLS Gate

on:
  pull_request:

jobs:
  rls-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/multi-tenant-rls-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: rls-gate.sarif
          csv-file: rls-gate.csv
          json-file: rls-gate.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: rls-gate.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or file to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `tenant-columns` | `""` | Optional comma-separated list of SQL tenant columns (overrides defaults). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `RLS-002,RLS-014`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `rls-risks` | Count of PostgreSQL/Supabase RLS findings (`RLS-001`..`RLS-008`, `RLS-013`..`RLS-014`). |
| `app-isolation-risks` | Count of ORM, raw SQL, cache & storage isolation findings (`RLS-009`..`RLS-012`). |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repository
node bin/cli.mjs scan .

# Emit SARIF, CSV, and JSON reports
node bin/cli.mjs scan ./supabase --sarif rls.sarif --csv rls.csv --json-file rls.json

# Strict mode (fail on warnings) with rule exclusions
node bin/cli.mjs scan . --strict --disable-rules RLS-002

# Machine-readable JSON output to stdout
node bin/cli.mjs scan . --json

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`RLS-001`..`RLS-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `RLS-001` | `postgres-rls` | `error` | Multi-tenant `CREATE TABLE` (`tenant_id`/`org_id`/`organization_id`/`workspace_id`/`account_id`) missing `ENABLE ROW LEVEL SECURITY`. |
| `RLS-002` | `postgres-rls` | `warning` | RLS-enabled table missing `FORCE ROW LEVEL SECURITY` (table-owner bypass risk). |
| `RLS-003` | `postgres-rls` | `error` | Overly permissive RLS policy `USING (true)` or `WITH CHECK (true)` on tenant table. |
| `RLS-004` | `postgres-rls` | `error` | `ENABLE ROW LEVEL SECURITY` declared with zero `CREATE POLICY` statements for that table. |
| `RLS-005` | `postgres-rls` | `error` | `ALTER TABLE ... DISABLE ROW LEVEL SECURITY` or `NO FORCE ROW LEVEL SECURITY` in migration. |
| `RLS-006` | `postgres-function` | `error` | `SECURITY DEFINER` PostgreSQL function missing `SET search_path = ''` or bypassing RLS. |
| `RLS-007` | `supabase-auth` | `error` | Supabase `service_role` key (`SUPABASE_SERVICE_ROLE_KEY`) exposed in client/browser/NEXT_PUBLIC/VITE code. |
| `RLS-008` | `supabase-auth` | `error` | RLS policy trusts user-editable Supabase JWT `user_metadata` instead of `app_metadata`. |
| `RLS-009` | `orm-isolation` | `error` | ORM query (`findMany`/`findFirst`/`updateMany`/`deleteMany`/Drizzle/TypeORM/SQLAlchemy/EF Core/Hibernate) missing tenant `where` predicate. |
| `RLS-010` | `orm-isolation` | `error` | Raw SQL `UPDATE`/`DELETE` in application code missing tenant `WHERE` predicate. |
| `RLS-011` | `cache-isolation` | `error` | Cache key (`redis.get`/`set`/`del`, `cache.get`/`set`) missing tenant namespace prefix. |
| `RLS-012` | `storage-isolation` | `error` | Object storage / S3 / Supabase Storage key missing tenant prefix. |
| `RLS-013` | `postgres-rls` | `warning` | Session-scoped `SET app.tenant_id` (leaks across connection pools) or unguarded 1-arg `current_setting('app.tenant_id')`. |
| `RLS-014` | `postgres-rls` | `warning` | `CREATE POLICY` for `ALL`/`UPDATE` missing explicit `WITH CHECK` clause or granted `TO public`. |

## Configuration (`.datadock-policy.json`)

```json
{
  "failOn": "error",
  "strict": false,
  "tenantColumns": ["tenant_id", "org_id", "organization_id", "workspace_id", "account_id"],
  "disableRules": [],
  "ruleSeverities": {
    "RLS-002": "error"
  },
  "ignorePaths": ["scripts/seed"]
}
```

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-multi-tenant-rls-gate.html](https://datadock-labs.github.io/privacy/github-multi-tenant-rls-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
