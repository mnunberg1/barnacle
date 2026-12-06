# Client app: slow paths

The pages in `client-app/` whose SQL is slow, why it is slow, and whether
Barnacle can cache it. All views are in `client-app/shop/views.py`.

Times are MySQL's own averages (`performance_schema`, schema `shop`) from the
demo cluster under k6 load, on 2026-12-03. They move with the slowdowns in
README.md 2.5.

- **exact**: the statement never changes; cache it as it ran.
- **template**: a value in it changes per request; cache it **as template**.

## Slow statements

| page | view | avg | rows examined | why | cache |
|---|---|---|---|---|---|
| `/reports/traders/` | `traders` | ~4.1 s | ~4.7 M | sales × purchases per user in one `annotate()`, then a sort over every user | exact |
| `/reports/breeds/<slug>/` | `breed_stats` | ~2.5–11 s | ~2.7–6.5 M | one breed's goats × its reviews in one `annotate()` | template (slug, one per breed) |
| `/reports/leaderboard/` | `leaderboard` | ~2.2 s | ~2.8 M | goats × reviews since `LEADERBOARD_SINCE` per dairy breed | exact |
| `/reports/purpose/<purpose>/` | `purpose_board` | seconds | millions | the leaderboard's join for any purpose | template (4 purposes) |
| `/reports/regions/` | `regions` | ~200–260 ms | ~136 K | goats × offers × transfers per region | exact |
| `/reports/origins/` | `origins` | ~230 ms | ~236 K | goats × offers × transfers per country of birth | exact |
| `/reports/ratings/` | `ratings` | ~80 ms | ~50 K | every review grouped by breed and star | exact |
| `/reports/prices/` | `prices` | ~35–80 ms | ~48 K | every goat for sale grouped by breed | exact |
| `/search/?q=...` | `search` | ~77 ms | ~100 K | `REGEXP_LIKE` on unindexed `description`: scans every goat | template (`q`) |

## Cheap but frequent

Fast on their own, but they run on nearly every request, so they make up most
of MySQL's queries per second. Caching them lowers op/s more than caching the
slow statements above does.

| statement | from | avg | runs | cache |
|---|---|---|---|---|
| `COUNT(*) FROM shop_goat WHERE for_sale = ?` | `home` | ~6 ms | ~20 K | exact |
| `COUNT(*) ... WHERE for_sale AND breed slug AND distance_km <= ?` | `goat_list` (paginator) | ~7 ms | ~18 K | poor: many filter combinations |
| `SELECT DISTINCT origin FROM shop_goat` | `goat_list` | | every catalogue page | exact |
| `shop_breed ORDER BY name` | `home`, `goat_list`, `breed_list`, `reports` | | ~1.1 M | exact |
| `COUNT(*) FROM auth_user` | `home` | <1 ms | ~20 K | exact |

## Who hits them

From `k6/load.js`, per 7 VUs:

| VUs | kind | slow pages |
|---|---|---|
| 3 | browse | `/`, `/goats/?...` (catalogue), `/goats/<tag>/`, two `/breeds/<slug>/`, `/search/` |
| 2 | trade | `/goats/<tag>/`, offers |
| 2 | reports | every `/reports/...` page above, in order |

The slowest statements come from the reports VUs, so they are a small share
of MySQL's query count even while they take most of its time.

## N+1 lookups

`SELECT ... FROM shop_breed WHERE id = ? LIMIT 21` is about half of every
query MySQL receives, and `shop_location WHERE id = ?` another ~9%: Django
looks up each row's breed and town separately. Both are `breed-by-id` and
`location-by-id` in `barnacle/client-app-statements.yaml`, with the other
frequent statements above.

## Added slowness

See README.md 2.5.

| method | affects |
|---|---|
| starved MySQL | every statement |
| rewriter rule | `COUNT(*) FROM shop_goat WHERE for_sale = ?`: `home` and the unfiltered catalogue sleep 3 s |
| table locker (`shop_review`) | `leaderboard`, `purpose_board`, `breed_stats`, `ratings`, `/breeds/<slug>/` |
