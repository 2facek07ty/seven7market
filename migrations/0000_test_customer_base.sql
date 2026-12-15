-- SEVEN MARKET isolated customer-test database foundation.
-- Schema only plus clearly labelled sample catalogue data; no production rows or customer data.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS branches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  city TEXT NOT NULL DEFAULT 'Tangier',
  address TEXT NOT NULL DEFAULT '',
  phone TEXT DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  price REAL NOT NULL DEFAULT 0,
  category TEXT NOT NULL,
  image TEXT DEFAULT '',
  description TEXT DEFAULT '',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  parent_product_id INTEGER,
  variant_label TEXT NOT NULL DEFAULT '',
  display_areas TEXT NOT NULL DEFAULT '[]',
  subcategory TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS branch_products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  price REAL NOT NULL DEFAULT 0,
  stock_quantity INTEGER NOT NULL DEFAULT 0,
  is_available INTEGER NOT NULL DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  is_offer INTEGER NOT NULL DEFAULT 0,
  offer_price REAL,
  offer_ends_at TEXT,
  is_new_featured INTEGER NOT NULL DEFAULT 0,
  UNIQUE(branch_id, product_id),
  FOREIGN KEY (branch_id) REFERENCES branches(id),
  FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_number TEXT NOT NULL UNIQUE,
  branch_id INTEGER NOT NULL,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT,
  delivery_method TEXT NOT NULL CHECK (delivery_method IN ('delivery', 'pickup')),
  notes TEXT,
  subtotal REAL NOT NULL,
  delivery_fee REAL NOT NULL DEFAULT 0,
  total REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  archived_at TEXT,
  delivery_zone TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS order_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  product_name TEXT NOT NULL,
  unit_price REAL NOT NULL,
  quantity INTEGER NOT NULL,
  line_total REAL NOT NULL,
  FOREIGN KEY (order_id) REFERENCES orders(id)
);

CREATE INDEX IF NOT EXISTS idx_orders_branch_archived ON orders(branch_id, archived_at, id);
CREATE INDEX IF NOT EXISTS idx_products_parent_product_id ON products(parent_product_id);

INSERT INTO branches (id, name, city, address, phone, is_active)
VALUES (1, 'Seven Market - بيئة تجريبية', 'Tangier', 'عنوان تجريبي', '', 1)
ON CONFLICT(id) DO NOTHING;

INSERT INTO products (id, name, price, category, image, description)
VALUES
 (1, 'ماء معدني 1.5 لتر - تجربة', 5, 'مشروبات', '', 'منتج اختبار في بيئة تجريبية'),
 (2, 'حليب 1 لتر - تجربة', 9, 'مواد غذائية', '', 'منتج اختبار في بيئة تجريبية'),
 (3, 'خبز - تجربة', 2, 'مخبوزات', '', 'منتج اختبار في بيئة تجريبية'),
 (4, 'مناديل ورقية - تجربة', 12, 'منزل ونظافة', '', 'منتج اختبار في بيئة تجريبية')
ON CONFLICT(id) DO NOTHING;

INSERT INTO branch_products (branch_id, product_id, price, stock_quantity, is_available)
VALUES (1,1,5,0,1),(1,2,9,0,1),(1,3,2,0,1),(1,4,12,0,1)
ON CONFLICT(branch_id, product_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS delivery_zones (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  branch_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  fee REAL NOT NULL DEFAULT 0 CHECK (fee >= 0),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(branch_id) REFERENCES branches(id),
  UNIQUE(branch_id, name)
);
CREATE INDEX IF NOT EXISTS idx_delivery_zones_branch_active ON delivery_zones(branch_id, is_active, name);
INSERT INTO delivery_zones (branch_id, name, fee) VALUES
 (1, 'وسط طنجة - تجربة', 10),
 (1, 'بني مكادة - تجربة', 15),
 (1, 'مسنانة - تجربة', 15),
 (1, 'مغوغة - تجربة', 20);
