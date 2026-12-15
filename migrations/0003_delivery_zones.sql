-- Persist the delivery-zone label and fee snapshot on each order.
ALTER TABLE orders ADD COLUMN delivery_zone TEXT NOT NULL DEFAULT '';
