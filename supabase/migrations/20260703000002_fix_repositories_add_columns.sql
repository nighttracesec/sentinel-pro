-- Migration: Add missing columns to repositories
-- Date: 2026-07-03
-- Supabase repositories table was missing columns that exist in the SQLite schema.
-- These are needed for Fase 4 (repositories migration).

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS visibility TEXT DEFAULT 'PUBLIC';
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS baseline_risk REAL DEFAULT 0;
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS baseline_breakdown TEXT;
