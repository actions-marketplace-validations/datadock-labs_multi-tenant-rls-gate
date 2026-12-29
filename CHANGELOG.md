# Changelog

All notable changes to `@datadock-labs/multi-tenant-rls-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS multi-tenant isolation verifier implementing 14 deterministic rules (`RLS-001`..`RLS-014`) across PostgreSQL SQL, Supabase, Prisma, Drizzle, TypeORM, SQLAlchemy, EF Core, Hibernate, Redis/Cache, and S3/Supabase Storage.
- Cross-file SQL migration correlation tracking `CREATE TABLE` tenant tables against `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and `CREATE POLICY`.
- Detection of `USING (true)` / `WITH CHECK (true)` policies, `DISABLE ROW LEVEL SECURITY`, unsafe `SECURITY DEFINER` functions missing `SET search_path = ''`, Supabase `service_role` key leaks in client/public env code, Supabase JWT `user_metadata` trust in RLS policies, session-level `SET` leaks across connection pools, and missing `WITH CHECK` / `TO public` policies.
- Application isolation checks for ORM queries (`findMany`/`findFirst`/`updateMany`/`deleteMany`), raw SQL `UPDATE`/`DELETE`, Redis/cache keys, and S3/storage object keys missing tenant scope.
- Deterministic reporters: SARIF 2.1.0, RFC 4180 CRLF CSV (with CWE-1236 formula neutralization), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown table with SHA-256 digest.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) and standalone CLI (`bin/cli.mjs`).
