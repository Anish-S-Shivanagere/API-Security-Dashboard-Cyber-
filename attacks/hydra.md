# Hydra: brute-forcing the login endpoint

The login endpoint takes JSON: `POST /v1/login {"email": "...", "password": "..."}` and
replies `{"error":"invalid credentials"}` on failure. Hydra's `http-post-form` module can
send that body and look for the failure string.

Run Hydra from a Kali container on the same Docker network as the lab:
```bash
docker network create lab-net   # only if you haven't already
docker run -it --rm --network lab-net kalilinux/kali-rolling bash
apt update && apt install -y hydra curl
```

## Attack v1 (no rate limit) — should succeed
```bash
hydra -l admin@shop.test -P wordlist.txt target-api -s 4000 http-post-form \
  "/v1/login:{\"email\":\"^USER^\",\"password\":\"^PASS^\"}:F=invalid credentials:H=Content-Type: application/json"
```
`wordlist.txt` just needs to contain `admin123` somewhere in it (see the sample list below).
Hydra should report the cracked password within seconds, because v1 has no throttling.

## Attack v2 (rate limited) — should fail or stall
```bash
hydra -l admin@shop.test -P wordlist.txt target-api -s 4000 http-post-form \
  "/v2/login:{\"email\":\"^USER^\",\"password\":\"^PASS^\"}:F=invalid credentials:H=Content-Type: application/json"
```
After 5 attempts in a minute, v2 starts returning HTTP 429, which doesn't contain the string
Hydra is matching on — so Hydra may misreport those attempts. That's expected: the point of
this run is to see the dashboard raise `RATE_LIMITED` alerts and the login attempts slow to a
crawl, not to get a clean crack. Compare this against the v1 run above.

## Sample wordlist (`wordlist.txt`)
```
password123
letmein
admin123
123456
qwerty
```

## Logging the result
Run Hydra with `-o hydra-out.txt`, then open the dashboard's **Tool results** page and paste
the file's contents into the Hydra import box. Lines with `host: ... login: ... password: ...`
are parsed automatically into the findings table.
