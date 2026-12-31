-- Migration: rls_auto_enable event trigger — drop redundant SECURITY DEFINER
-- Date: 2026-08-03
--
-- This event trigger only runs on CREATE TABLE in the public schema, and only
-- the table owner (or superuser) can issue DDL anyway. SECURITY DEFINER (owner
-- = postgres) is therefore redundant; SECURITY INVOKER keeps the same behavior
-- with the least privilege. The function keeps search_path pinned to pg_catalog.

ALTER FUNCTION public.rls_auto_enable() SECURITY INVOKER;
