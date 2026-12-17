# DiffAuth

**A differential authorization tester: finds broken access control (IDOR/BOLA) by replaying
each user's requests under another user's session.**

> **Use only on applications you own or are explicitly authorised to test** (your own app, a
> lab, or an in-scope bug bounty target). `--i-have-authorization` is required on every run as
> a reminder. DiffAuth refuses to run outside the hosts listed in your scope file, and defaults
> to 2 requests/second so it never hammers a target.

## The idea

Most authorization bugs (IDOR, BOLA, "OWASP API Security Top 10 #1") happen because an endpoint
checks *who you are logged in as* but not *whether you're allowed to touch this specific object*.
DiffAuth automates the classic manual test: log in as two users, then try user A's requests
using user B's session. If B gets back the same data A would, that endpoint is broken.

```
samples/requests.json (what Alice legitimately does)
        |
        v
  replay under Alice's session  ---> baseline (expected: success)
  replay under Bob's session    ---> comparison
        |
        v
  compare status + response size ---> vulnerable / safe / inconclusive / skipped
```

## Try it in under a minute (safe local demo)

A deliberately vulnerable demo API ships in `samples/` (stdlib only, no install needed):

```bash
python3 samples/vulnerable_app.py 8765 &     # starts a local API with 2 users: alice, bob
python3 -m diffauth run --scope samples/scope.json --requests samples/requests.json \
  --i-have-authorization
```

Expected result: 3 "VULNERABLE" findings on `/api/orders/*` and `/api/profile/*` (no ownership
check), and 1 "SAFE" on `/api/secure-orders/*` (ownership is checked), showing the tool tells
real bugs apart from fixed code.

```bash
# HTML report
python3 -m diffauth run --scope samples/scope.json --requests samples/requests.json \
  --i-have-authorization --format html -o report.html

# CI mode: exit 1 if anything is vulnerable
python3 -m diffauth run --scope samples/scope.json --requests samples/requests.json \
  --i-have-authorization --fail-on vulnerable
```

## Using it on a real (authorised) target

1. **Capture two sessions.** Log in to the target as two different test accounts in your
   browser, open DevTools -> Application -> Cookies (or Network -> a request -> Headers), and
   copy each account's session cookie/token.
2. **Write `scope.json`:**
   ```json
   {
     "base_url": "https://staging.example.com",
     "allowed_hosts": ["staging.example.com"],
     "max_requests_per_second": 1,
     "sessions": {
       "userA": { "cookies": { "session": "PASTE_A_TOKEN" } },
       "userB": { "headers": { "Authorization": "Bearer PASTE_B_TOKEN" } }
     }
   }
   ```
3. **Write `requests.json`:** one entry per action worth testing, e.g. `GET /api/orders/1001`
   performed by `userA`. Favor requests that include an object id (order, invoice, document,
   user id) in the path or body, since those are where IDOR lives.
4. Run it, read the HTML report, and **manually confirm every "vulnerable" result** by opening
   the request in Burp/your browser before writing it up. DiffAuth finds *candidates*; you
   verify them. Never submit an automated finding you haven't personally confirmed.

## How a verdict is decided

| Owner result | Other user's result | Verdict |
|---|---|---|
| 2xx | 2xx, response size within 25% of owner's | **vulnerable** (DA-001) |
| 2xx | 2xx, but a very different size | **inconclusive** (DA-002) - check manually, may be redacted |
| 2xx | 401 / 403 / 404 | **safe** - correctly blocked |
| not 2xx | (any) | **skipped** - not a valid baseline |

## Limitations (be ready to say this in an interview)

- Compares **status code and response size only**, not field-by-field content. A same-size
  response that happens to differ in content is still flagged vulnerable; always verify by hand.
- Can't log in for you. You supply two valid sessions yourself.
- Only replays requests you list; it doesn't crawl or guess endpoints.
- A "safe" verdict is not proof there's no bug elsewhere in the app.

## Resume-worthy roadmap

- Sequential/incremented object-id fuzzing (try `/orders/1001` -> `/orders/1002..1010`)
- HAR-file import so you can capture requests from the browser with no manual JSON writing
- Body diffing (not just size) for JSON responses

## Tests

```bash
python3 -m unittest discover -s tests -v
```
18 tests, including a live end-to-end run against the bundled vulnerable demo app.
