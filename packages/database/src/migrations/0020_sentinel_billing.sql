ALTER TABLE sentinel_entitlements ADD COLUMN stripe_subscription_id TEXT UNIQUE, ADD COLUMN billing_event_at TIMESTAMPTZ;
