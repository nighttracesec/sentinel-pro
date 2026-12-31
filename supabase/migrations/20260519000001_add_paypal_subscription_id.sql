-- Migration: Add paypal_subscription_id to profiles
-- Date: 2026-05-19
-- Tracks PayPal subscription IDs for recurring billing

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS paypal_subscription_id TEXT;
