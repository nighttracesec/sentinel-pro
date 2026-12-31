-- Migration: Fix finding_feedback.verdict CHECK constraint
-- Date: 2026-07-03
-- The SQLite schema uses verdict values ('TP','FP','TN','FN','UNKNOWN','IGNORED')
-- while Supabase had ('LIKE','DISLIKE'). Align to match the SQLite schema,
-- which is comprehensive and supports both automated classification and user feedback.

ALTER TABLE finding_feedback DROP CONSTRAINT IF EXISTS finding_feedback_verdict_check;

ALTER TABLE finding_feedback ADD CONSTRAINT finding_feedback_verdict_check
  CHECK (verdict IN ('TP', 'FP', 'TN', 'FN', 'UNKNOWN', 'IGNORED'));
