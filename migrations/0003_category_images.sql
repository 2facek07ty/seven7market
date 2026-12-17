-- Persist custom storefront artwork for each main category.
ALTER TABLE product_categories ADD COLUMN image_url TEXT NOT NULL DEFAULT '';
