# ShopLab v2: PostgreSQL edition

Two fully separate apps, each with its own Docker Compose stack, own PostgreSQL database,
and own containers. They only talk to each other over HTTP on a shared Docker network.
**For learning in your own local lab only — never expose this outside your machine.**

```
 target-app/                              dashboard-app/
 ┌───────────┐   logs every   ┌─────────┐  ┌───────────┐   reads    ┌──────────────┐
 │ target-web│──requests to──▶│target-  │─▶│monitor-api│───from────▶│dashboard-web │
 │ (:5173)   │   the shop     │api(:4000)│  │ (:5001)   │  Postgres  │   (:5174)    │
 └───────────┘                └────┬────┘  └─────┬─────┘            └──────────────┘
                                    │             │
                               ┌────▼────┐   ┌────▼─────┐
                               │target-db│   │monitor-db│
                               │(Postgres)   │(Postgres)│
                               └─────────┘   └──────────┘
        Kali / Burp / Hydra / sqlmap attack target-api directly on lab-net
```

- **target-app**: the shop. `/v1` is intentionally vulnerable, `/v2` is hardened. Both share
  one Postgres database (`target-db`), the way a real company often runs an old and a new
  API version against the same data.
- **dashboard-app**: the monitor. It receives a log of every request the target handles,
  raises alerts with SQL queries over a recent time window, runs an active security scan,
  and stores findings you import from Burp Suite, Hydra or OWASP ZAP.
- They are independent projects. You can start, stop, or redeploy either one without
  touching the other, and each keeps its own data.

## Run it
Requires Docker Desktop (or Docker Engine + Compose).

```bash
docker network create lab-net      # once, shared by both projects

cd target-app
docker compose up -d

cd ../dashboard-app
docker compose up -d
```

First start takes a minute or two while `npm install` runs inside the containers. Then open:
- Shop: http://localhost:5173
- Dashboard: http://localhost:5174

Demo logins (also shown on the shop's login page): `alice@shop.test` / `password123`,
`bob@shop.test` / `letmein`, `admin@shop.test` / `admin123`.

To reset all data: `docker compose down -v` in each folder, then `up -d` again.

## Try it
1. On the shop, switch the API toggle between **v1 (weak)** and **v2 (hardened)**.
2. Browse products, add to cart, check out, view orders.
3. On the dashboard's **Overview** page, click **Run security scan** to score both versions.
4. Open **Tool results** and follow `attacks/hydra.md` or `attacks/burp-suite.md` to attack
   the target with real tools, then log or import what you found.

## Attacking it for real
See the `attacks/` folder:
- `hydra.md` — brute-forcing `/login` with Hydra (works on v1, throttled on v2)
- `burp-suite.md` — proxying traffic and testing with Repeater/Intruder
- `sqlmap.md` — optional automated SQL-injection exploitation

All of them assume you're running a Kali container or VM on the same `lab-net` network, or
hitting `127.0.0.1:4000` directly from your host.

## Inspecting the databases directly
```bash
psql -h localhost -p 5433 -U shop -d shopdb    # target database, password: shop_pw
psql -h localhost -p 5434 -U mon  -d mondb     # monitor database, password: mon_pw
```
Useful queries: `select * from users;`, `select * from alerts order by id desc limit 20;`.

## How to extend
- **New shop endpoint**: add it to both `v1` and `v2` routers in `target-app/api/server.js`;
  the logging middleware covers it automatically.
- **New detection rule**: add a check inside `detect()` in `dashboard-app/api/server.js`.
- **New scan test**: add a row to the `TESTS` array (keep weights summing to 100).
- **New dashboard panel**: fetch from a `monitor-api` endpoint in `dashboard-app/web/src`.
- **More products or users**: edit `target-app/db/init.sql` and run `docker compose down -v`
  then `up -d` to reload it.

## Known limits
No registration flow (only seeded users), the monitor API has no auth of its own, and the
dashboard isn't behind a login. These are fine for a local lab but would need fixing before
any real deployment.
