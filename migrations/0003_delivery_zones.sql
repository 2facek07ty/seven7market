-- Delivery zone configuration and immutable order snapshot.
ALTER TABLE orders ADD COLUMN delivery_zone TEXT NOT NULL DEFAULT '';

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
CREATE INDEX IF NOT EXISTS idx_delivery_zones_branch_active
  ON delivery_zones(branch_id, is_active, name);

INSERT INTO delivery_zones (branch_id, name, fee) VALUES
 (1, 'وسط طنجة - تجربة', 10),
 (1, 'بني مكادة - تجربة', 15),
 (1, 'مسنانة - تجربة', 15),
 (1, 'مغوغة - تجربة', 20);
