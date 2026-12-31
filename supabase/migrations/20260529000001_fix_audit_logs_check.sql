-- Migration: Fix audit_logs resource_type CHECK constraint
-- Date: 2026-05-29
-- Context: The TypeScript type in src/lib/audit.ts supports
--          'PAYPAL_EVENT' and 'SYSTEM' resource types, but the
--          CHECK constraint in the 20260503000000 migration only
--          allowed 'REPO', 'SCAN', 'AUTH', 'CONFIG', 'BILLING'.
--          This causes INSERT failures when webhook or system
--          operations create audit entries with the new types.

ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_resource_type_check;

ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_resource_type_check
    CHECK (resource_type IN ('REPO', 'SCAN', 'AUTH', 'CONFIG', 'BILLING', 'PAYPAL_EVENT', 'SYSTEM'));
