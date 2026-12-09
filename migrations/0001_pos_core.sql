-- SEVEN MARKET POS: foundational schema
-- Apply once with: wrangler d1 execute seven7market-db --remote --file=migrations/0001_pos_core.sql
-- This migration creates new POS tables and adds optional product metadata.
-- It does not modify or delete existing products, orders, branches, or stock values.

ALTER TABLE products ADD COLUMN barcode TEXT;
ALTER TABLE products ADD COLUMN search_aliases TEXT NOT NULL DEFAULT '[]';
ALTER TABLE products ADD COLUMN unit_type TEXT NOT NULL DEFAULT 'piece'
  CHECK (unit_type IN ('piece', 'gram'));

CREATE UNIQUE INDEX IF NOT EXISTS idx_products_barcode_unique
  ON products(barcode) WHERE barcode IS NOT NULL AND trim(barcode) <> '';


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

CREATE TABLE IF NOT EXISTS pos_shifts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  terminal_id INTEGER NOT NULL,
  employee_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
  opened_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  closed_at TEXT,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (terminal_id) REFERENCES pos_terminals(id),
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pos_one_open_shift_per_terminal
  ON pos_shifts(terminal_id) WHERE status = 'open';

CREATE TABLE IF NOT EXISTS pos_sales (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  invoice_number TEXT NOT NULL UNIQUE,
  branch_id INTEGER NOT NULL,
  terminal_id INTEGER NOT NULL,
  employee_id INTEGER NOT NULL,
  shift_id INTEGER NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  subtotal_cents INTEGER NOT NULL CHECK (subtotal_cents >= 0),
  discount_cents INTEGER NOT NULL DEFAULT 0 CHECK (discount_cents >= 0),
  total_cents INTEGER NOT NULL CHECK (total_cents >= 0),
  payment_method TEXT NOT NULL DEFAULT 'cash' CHECK (payment_method IN ('cash', 'card', 'mixed')),
  status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partially_returned', 'returned', 'voided')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (terminal_id) REFERENCES pos_terminals(id),
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id),
  FOREIGN KEY (shift_id) REFERENCES pos_shifts(id)
);

CREATE INDEX IF NOT EXISTS idx_pos_sales_branch_date
  ON pos_sales(branch_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pos_sales_employee_date
  ON pos_sales(employee_id, created_at);

CREATE TABLE IF NOT EXISTS pos_sale_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sale_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  product_name_snapshot TEXT NOT NULL,
  barcode_snapshot TEXT,
  unit_type TEXT NOT NULL CHECK (unit_type IN ('piece', 'gram')),
  quantity_base INTEGER NOT NULL CHECK (quantity_base > 0),
  unit_price_cents INTEGER NOT NULL CHECK (unit_price_cents >= 0),
  line_discount_cents INTEGER NOT NULL DEFAULT 0 CHECK (line_discount_cents >= 0),
  line_total_cents INTEGER NOT NULL CHECK (line_total_cents >= 0),
  FOREIGN KEY (sale_id) REFERENCES pos_sales(id),
  FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS pos_stock_movements (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  movement_type TEXT NOT NULL CHECK (movement_type IN ('sale', 'purchase', 'return', 'damage', 'adjustment', 'opening')),
  quantity_delta INTEGER NOT NULL CHECK (quantity_delta <> 0),
  reference_type TEXT NOT NULL,
  reference_id INTEGER NOT NULL,
  employee_id INTEGER,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (product_id) REFERENCES products(id),
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id)
);

CREATE INDEX IF NOT EXISTS idx_pos_stock_movements_product_date
  ON pos_stock_movements(branch_id, product_id, created_at);

CREATE TABLE IF NOT EXISTS pos_suppliers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS pos_purchases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  purchase_number TEXT NOT NULL UNIQUE,
  branch_id INTEGER NOT NULL,
  supplier_id INTEGER,
  supplier_invoice_number TEXT NOT NULL DEFAULT '',
  subtotal_cents INTEGER NOT NULL CHECK (subtotal_cents >= 0),
  paid_cents INTEGER NOT NULL DEFAULT 0 CHECK (paid_cents >= 0),
  notes TEXT NOT NULL DEFAULT '',
  employee_id INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (supplier_id) REFERENCES pos_suppliers(id),
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id)
);

CREATE TABLE IF NOT EXISTS pos_purchase_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  purchase_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  product_name_snapshot TEXT NOT NULL,
  unit_type TEXT NOT NULL CHECK (unit_type IN ('piece', 'gram')),
  quantity_base INTEGER NOT NULL CHECK (quantity_base > 0),
  unit_cost_cents INTEGER NOT NULL CHECK (unit_cost_cents >= 0),
  line_total_cents INTEGER NOT NULL CHECK (line_total_cents >= 0),
  FOREIGN KEY (purchase_id) REFERENCES pos_purchases(id),
  FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS pos_returns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  return_number TEXT NOT NULL UNIQUE,
  sale_id INTEGER NOT NULL,
  branch_id INTEGER NOT NULL,
  employee_id INTEGER NOT NULL,
  approved_by_employee_id INTEGER,
  reason TEXT NOT NULL,
  refund_cents INTEGER NOT NULL CHECK (refund_cents >= 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (sale_id) REFERENCES pos_sales(id),
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id),
  FOREIGN KEY (approved_by_employee_id) REFERENCES pos_employees(id)
);

CREATE TABLE IF NOT EXISTS pos_return_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  return_id INTEGER NOT NULL,
  sale_item_id INTEGER NOT NULL,
  quantity_base INTEGER NOT NULL CHECK (quantity_base > 0),
  restock_quantity_base INTEGER NOT NULL DEFAULT 0 CHECK (restock_quantity_base >= 0),
  item_condition TEXT NOT NULL CHECK (item_condition IN ('resellable', 'damaged', 'opened')),
  refund_cents INTEGER NOT NULL CHECK (refund_cents >= 0),
  FOREIGN KEY (return_id) REFERENCES pos_returns(id),
  FOREIGN KEY (sale_item_id) REFERENCES pos_sale_items(id)
);

CREATE TABLE IF NOT EXISTS pos_audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  employee_id INTEGER,
  terminal_id INTEGER,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id INTEGER,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (employee_id) REFERENCES pos_employees(id),
  FOREIGN KEY (terminal_id) REFERENCES pos_terminals(id)
);

CREATE INDEX IF NOT EXISTS idx_pos_audit_branch_date
  ON pos_audit_logs(branch_id, created_at);
