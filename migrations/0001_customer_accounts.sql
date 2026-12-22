-- SEVEN MARKET customer accounts foundation
-- Additive migration: preserves all existing orders and SEVEN CLUB records.
-- Apply once to the production D1 database after reviewing the deployment plan.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS customer_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  display_name TEXT NOT NULL,
  phone TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  club_member_id INTEGER UNIQUE,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'disabled')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (club_member_id) REFERENCES club_members(id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_accounts_phone
  ON customer_accounts(phone) WHERE phone <> '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_accounts_email
  ON customer_accounts(email) WHERE email <> '';

CREATE TABLE IF NOT EXISTS customer_auth_identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_id INTEGER NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('phone', 'email', 'google')),
  provider_subject TEXT NOT NULL,
  verified_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (customer_id) REFERENCES customer_accounts(id) ON DELETE CASCADE,
  UNIQUE (provider, provider_subject)
);

CREATE INDEX IF NOT EXISTS idx_customer_auth_customer
  ON customer_auth_identities(customer_id);

CREATE TABLE IF NOT EXISTS customer_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (customer_id) REFERENCES customer_accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_customer_sessions_customer
  ON customer_sessions(customer_id, expires_at);

CREATE TABLE IF NOT EXISTS customer_verification_challenges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider TEXT NOT NULL CHECK (provider IN ('phone', 'email')),
  destination TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  consumed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_customer_challenges_destination
  ON customer_verification_challenges(provider, destination, created_at);

-- Existing orders remain intact. This nullable relation is filled only after
-- the customer proves ownership of the order's phone number.
ALTER TABLE orders ADD COLUMN customer_id INTEGER REFERENCES customer_accounts(id);

CREATE INDEX IF NOT EXISTS idx_orders_customer_date
  ON orders(customer_id, created_at);
