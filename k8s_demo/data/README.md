# Shared goat data

`goats.sqlite3.xz` is the client app's starting data: 100,000 goats, 100
keepers (one per 1,000 goats, plus `user`/`user`), reviews, past trades and
open offers. It lives here, outside the cluster, so it survives a cluster
teardown. The `migrate` init container of `client-app` loads it into MySQL the
first time; after that it is not used.

The file records the app's database schema (its Django migrations). If the
schema changes, loading refuses the old file and it must be rebuilt.

It is generated, not hand-written, and the same `--goats` always produces the
same file. To rebuild it, or make a different size, from the repository root:

```bash
docker build -t client-app:1 k8s_demo/client-app
docker run --rm -v "$PWD/k8s_demo/data:/data" client-app:1 python3 manage.py makedata --goats 100000
```

Every pre-loaded keeper's password is `goats`; their usernames are
`goatfan2` … `goatfan100`.
