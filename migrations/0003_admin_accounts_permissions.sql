-- SEVEN MARKET: independent administrator accounts and authorization
-- Additive migration only. Does not modify existing admin login, POS, products, orders,
-- branches, stock, or customer data. Do not apply to production until worker.js
-- authentication is implemented, reviewed, and tested on a D1 preview database.

CREATE TABLE IF NOT EXISTS admin_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin_two')),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_username
  ON admin_users(lower(username));

-- Enforce the agreed two-account ceiling even under concurrent bootstrap requests.
CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_single_owner
  ON admin_users(role) WHERE role = 'owner';
CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_single_admin_two
  ON admin_users(role) WHERE role = 'admin_two';

CREATE TRIGGER IF NOT EXISTS trg_admin_owner_role_immutable
BEFORE UPDATE OF role ON admin_users
WHEN OLD.role = 'owner' AND NEW.role <> 'owner'
BEGIN
  SELECT RAISE(ABORT, 'owner role is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_admin_users_no_delete
BEFORE DELETE ON admin_users
BEGIN
  SELECT RAISE(ABORT, 'administrator accounts cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS admin_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_user_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at TEXT,
  FOREIGN KEY (admin_user_id) REFERENCES admin_users(id)
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_user_active
  ON admin_sessions(admin_user_id, revoked_at, last_seen_at);

CREATE TABLE IF NOT EXISTS admin_permissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_user_id INTEGER NOT NULL,
  permission_key TEXT NOT NULL,
  is_allowed INTEGER NOT NULL DEFAULT 0 CHECK (is_allowed IN (0, 1)),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_by_admin_id INTEGER,
  FOREIGN KEY (admin_user_id) REFERENCES admin_users(id),
  FOREIGN KEY (updated_by_admin_id) REFERENCES admin_users(id),
  UNIQUE (admin_user_id, permission_key)
);

CREATE INDEX IF NOT EXISTS idx_admin_permissions_user
  ON admin_permissions(admin_user_id, permission_key);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_admin_id INTEGER,
  action_key TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (actor_admin_id) REFERENCES admin_users(id)
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created
  ON admin_audit_logs(created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_actor
  ON admin_audit_logs(actor_admin_id, created_at DESC);

CREATE TABLE IF NOT EXISTS admin_login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  succeeded INTEGER NOT NULL DEFAULT 0 CHECK (succeeded IN (0, 1)),
  attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_admin_login_attempts_lookup
  ON admin_login_attempts(lower(username), attempted_at DESC);

CREATE TABLE IF NOT EXISTS admin_login_challenges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  challenge_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_login_challenges_lookup
  ON admin_login_challenges(lower(username), created_at DESC, used_at);

-- Audit records are append-only; application accounts cannot rewrite history.
CREATE TRIGGER IF NOT EXISTS trg_admin_audit_logs_no_update
BEFORE UPDATE ON admin_audit_logs
BEGIN
  SELECT RAISE(ABORT, 'admin audit logs are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_admin_audit_logs_no_delete
BEFORE DELETE ON admin_audit_logs
BEGIN
  SELECT RAISE(ABORT, 'admin audit logs are immutable');
END;
