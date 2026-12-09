-- SEVEN MARKET STORE: employee accounts and approved shop device
-- Safe foundation only: creates staff/device authentication tables.
-- Does NOT alter products, orders, stock, branches, or create POS sales tables.
-- Apply once to the Cloudflare D1 database after reviewing the deployment plan.

CREATE TABLE IF NOT EXISTS pos_employees (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL,
  pin_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'cashier' CHECK (role IN ('cashier', 'branch_manager')),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  UNIQUE (branch_id, username)
);

CREATE TABLE IF NOT EXISTS pos_terminals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  terminal_code TEXT NOT NULL,
  terminal_name TEXT NOT NULL,
  device_type TEXT NOT NULL DEFAULT 'computer' CHECK (device_type IN ('computer', 'tablet', 'phone')),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  UNIQUE (branch_id, terminal_code)
);

CREATE TABLE IF NOT EXISTS pos_employee_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  employee_id INTEGER NOT NULL,
  terminal_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at TEXT,
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id),
  FOREIGN KEY (terminal_id) REFERENCES pos_terminals(id)
);

CREATE TABLE IF NOT EXISTS pos_login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  username TEXT NOT NULL,
  terminal_code TEXT NOT NULL,
  succeeded INTEGER NOT NULL DEFAULT 0,
  attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_pos_login_attempts_lookup
  ON pos_login_attempts(branch_id, username, terminal_code, attempted_at);

CREATE INDEX IF NOT EXISTS idx_pos_employee_sessions_employee
  ON pos_employee_sessions(employee_id, expires_at, revoked_at);
