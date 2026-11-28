# Burp Suite: proxying and testing the target API

Burp Suite Community Edition includes Proxy, Repeater, Intruder, Decoder and Comparer.
It does not include the automated Scanner (that's Pro-only), so this lab uses Repeater
and Intruder for manual testing, and the dashboard's **Tool results** page to log findings
by hand.

## 1. Set up the proxy
1. Open Burp → **Proxy → Proxy settings** and confirm it listens on `127.0.0.1:8080`.
2. Point your HTTP client at that proxy. For curl:
   ```bash
   curl -x http://127.0.0.1:8080 -k http://localhost:4000/v1/products?q=mouse
   ```
   Or set your browser's proxy to `127.0.0.1:8080` and browse the shop at `http://localhost:5173`.
3. Every request now appears in **Proxy → HTTP history** — and still reaches the real target,
   so it's also logged and detected by the dashboard like any other traffic.

## 2. SQL-injection auth bypass with Repeater
1. In HTTP history, find a `POST /v1/login` request and send it to Repeater (Ctrl+R).
2. Change the body to:
   ```json
   {"email": "' OR '1'='1' -- ", "password": "anything"}
   ```
3. Click **Send**. A `200` response with a `token` field means the bypass worked.
4. Try the same body against `/v2/login` — it should fail, because v2 uses a parameterized query.
5. Log the result on the dashboard's **Tool results** page (tool: Burp, endpoint `/v1/login`).

## 3. UNION-based data extraction
Send a GET to Repeater and change the query string to:
```
/v1/products?q=zz' UNION SELECT id,email,password_plain,0,'leak' FROM users--
```
The products table has 5 columns (`id, name, description, price, category`), which is why
the UNION also selects 5 values. A successful response includes real user emails and
plaintext passwords in what looks like a product list.

## 4. Brute force with Intruder (as an alternative to Hydra)
1. Send a `POST /v1/login` request to Intruder (Ctrl+I).
2. Mark the password value as the payload position: `{"email":"admin@shop.test","password":"§admin123§"}`.
3. Load a password list under **Payloads**, then **Start attack**.
4. Sort results by response length or status code — the correct password usually returns a
   different length (it includes a token) than the failed attempts.
5. Repeat against `/v2/login` to see the attack slow down once the rate limiter kicks in.

## 5. IDOR and role checks
Send `GET /v1/orders/1` as bob's token, then as alice's — v1 returns the order either way;
v2 returns 403 for the non-owner. Same idea for `GET /v1/admin/users` vs `/v2/admin/users`
with a non-admin token.
