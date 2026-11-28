-- ShopLab target database. Runs once when the target-db container first starts.

CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  -- password_plain exists ONLY so the v1 (weak) login can be broken with SQL injection.
  -- Never store plaintext passwords in a real application.
  password_plain TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user'
);

CREATE TABLE products (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  price NUMERIC(10,2) NOT NULL,
  category TEXT NOT NULL
);

CREATE TABLE cart_items (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  product_id INTEGER NOT NULL REFERENCES products(id),
  quantity INTEGER NOT NULL DEFAULT 1,
  UNIQUE(user_id, product_id)
);

CREATE TABLE orders (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  total NUMERIC(10,2) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT now()
);

CREATE TABLE order_items (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id),
  product_id INTEGER NOT NULL REFERENCES products(id),
  quantity INTEGER NOT NULL,
  price NUMERIC(10,2) NOT NULL
);

-- Seed users. Passwords are deliberately weak/common so a small Hydra wordlist can crack them.
-- bcrypt hashes below were generated offline with bcryptjs, cost 10.
INSERT INTO users (email, password_plain, password_hash, role) VALUES
 ('alice@shop.test', 'password123', '$2b$10$nYK0YTVzVw3992X/BjL.VOuPa3wFoz8DyLGHgPRCJRD5.DPX/QRUq', 'user'),
 ('bob@shop.test',   'letmein',     '$2b$10$gDT8hJaRUv4/CrJms2.A8u2nYbPZOPCcZQQ1kAMTcRXD/KAuE89j.', 'user'),
 ('admin@shop.test', 'admin123',    '$2b$10$iVku0L6iPdqdYjW0uHIrZOuyoJKvpl6Z0QXg01mQiUtDrk5DtXHEa', 'admin');

INSERT INTO products (name, description, price, category) VALUES
 ('Wireless Mouse',          'Bluetooth mouse with silent clicks',        19.99, 'accessories'),
 ('Mechanical Keyboard',     'Hot-swappable switches, RGB backlight',     74.50, 'accessories'),
 ('27-inch 4K Monitor',      'IPS panel, USB-C, 60Hz',                   329.00, 'displays'),
 ('USB-C Hub',               '7-in-1 hub with HDMI and card reader',      34.99, 'accessories'),
 ('HD Webcam',               '1080p webcam with privacy shutter',         29.99, 'accessories'),
 ('Noise Cancelling Headphones', 'Over-ear, 30-hour battery',             89.00, 'audio'),
 ('Laptop Stand',            'Aluminium, adjustable height',              24.00, 'accessories'),
 ('Portable SSD 1TB',        'USB 3.2, up to 1050MB/s',                   79.99, 'storage');

-- Seed a couple of orders so the Orders and IDOR demos have data to show.
INSERT INTO orders (user_id, total) VALUES (1, 94.49), (2, 329.00);
INSERT INTO order_items (order_id, product_id, quantity, price) VALUES
 (1, 1, 1, 19.99), (1, 2, 1, 74.50),
 (2, 3, 1, 329.00);
