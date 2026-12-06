# Barnacle demo on Kubernetes

Barnacle caches the results of slow MySQL queries in Valkey, without changing
or restarting the application that makes them. This demo runs it against two
workloads on a local Kubernetes cluster, watched by Percona Monitoring and
Management (PMM):

- **client app**: a Django marketplace where keepers buy, sell and swap
  goats, with k6 for load;
- **sysbench**: MySQL's standard read-only benchmark.

Without Barnacle, PMM shows MySQL busy, the workload slow, and Valkey idle.
With Barnacle attached, the cached statements stop reaching MySQL, the
workload speeds up, and Valkey answers the requests instead.

Every step below is a command you type. Run them from the repository root, in
order. The only script is the table-lock loop in [Table locking](#table-locking).

There are three parts:

1. [MySQL, Valkey, PMM and Barnacle](#part-1-mysql-valkey-pmm-and-barnacle)
2. [The client app](#part-2-the-client-app)
3. [sysbench](#part-3-sysbench)

| credentials | |
|---|---|
| PMM | `admin` / `admin` |
| client app | `user` / `user` |
| MySQL | `root` / `root`; the workloads connect as `user` / `user` |

| file | what |
|---|---|
| `kind.yaml` | the cluster |
| `mysql/values.yaml`, `mysql/starved.yaml` | Percona Server for MySQL, normal and starved |
| `manifests/valkey.yaml` | Percona Valkey |
| `pmm/values.yaml` | PMM |
| `barnacle/barnacle.conf`, `barnacle/statements.yaml`, `manifests/barnacle.yaml` | Barnacle |
| `pmm-plugin/` | the PMM plugins and dashboards |
| `data/` | the client app's shared data |
| `client-app/`, `manifests/client-app.yaml` | the client app |
| `k6/load.js`, `manifests/k6.yaml` | load on the client app |
| `lock-tables.sh`, `manifests/locker.yaml` | the table locker |
| `barnacle/client-app-statements.yaml` | the client app's slow statements |
| `sysbench/`, `manifests/sysbench.yaml` | sysbench |
| `barnacle/sysbench-statements.yaml` | sysbench's statements |

## Before you start

- Docker Desktop running, with at least 8 GB of memory and 4 CPUs
  (Settings → Resources).
- Homebrew.
- About 6 GB of free disk for images.

## Kubernetes in five commands

Kubernetes runs *pods* (one or more containers), usually created by a
*Deployment* or *StatefulSet* that keeps them running. A *Service* gives a set
of pods a stable name, such as `client-app` or `valkey`, which other pods use
as a hostname. *Helm* installs prepackaged applications (charts) such as the
Percona operator and PMM. An *operator* runs an application from a short
description of what you want.

| command | what it does |
|---|---|
| `kubectl get pods` | list pods and whether they are running and ready |
| `kubectl describe pod NAME` | details and recent events, which show why a pod is stuck |
| `kubectl logs -f NAME` | follow a pod's output. `deploy/NAME` works too |
| `kubectl exec -it NAME -- sh` | a shell inside a pod |
| `kubectl apply -f FILE` | create or update what FILE describes |

Everything lives in one namespace, `demo`. Creating the cluster makes it the
default, so none of the commands need `-n demo`.

***

# Part 1: MySQL, Valkey, PMM and Barnacle

## 1.1 The cluster

kind runs a Kubernetes cluster inside a Docker container.

```bash
brew install kind helm
```

```bash
kind create cluster --config k8s_demo/kind.yaml
kubectl create namespace demo
kubectl config set-context --current --namespace demo
```

```bash
kubectl get nodes
```

The node shows `Ready` within a minute. `kind.yaml` maps three ports to the Mac:
<http://localhost:8000> for the client app, <https://localhost:8443> for PMM,
and <http://localhost:5665> for k6's dashboard. It also mounts `k8s_demo/data`
into the cluster, for part 2.

## 1.2 Percona MySQL

The Percona operator runs MySQL. `mysql/values.yaml` asks for one MySQL server,
an Orchestrator, the `root` / `root` login, and a user `user` / `user` with the
databases `shop` (client app) and `sbtest` (sysbench). The operator reads that
user's password from a secret, so make it first:

```bash
kubectl create secret generic mysql-user --from-literal=password=user
```

```bash
helm repo add percona https://percona.github.io/percona-helm-charts/
helm repo update
helm install ps-operator percona/ps-operator
helm install mysql percona/ps-db -f k8s_demo/mysql/values.yaml
```

Wait until `STATE` reads `ready`. This takes a couple of minutes:

```bash
kubectl get ps -w
```

(ctrl-c to stop watching.) Other pods reach MySQL at `mysql-mysql-proxy:3306`.

A MySQL shell:

```bash
kubectl exec -it mysql-mysql-0 -c mysql -- mysql -uroot -proot
```

The server writes every statement it receives to its general log:

```bash
kubectl exec mysql-mysql-0 -c mysql -- tail -f /var/lib/mysql/general.log
```

## 1.3 Percona Valkey

Percona's Valkey image, one node, default settings, no password. Percona does
not publish a Valkey operator, so it is a plain StatefulSet:

```bash
kubectl apply -f k8s_demo/manifests/valkey.yaml
kubectl rollout status sts/valkey
```

```bash
kubectl exec valkey-0 -- valkey-cli INFO server
```

Other pods reach it at `valkey:6379`.

## 1.4 Percona Monitoring and Management

```bash
helm install pmm percona/pmm -f k8s_demo/pmm/values.yaml
kubectl wait --for=condition=ready pod/pmm-0 --timeout=10m
```

PMM's API answers a little after the pod is ready:

```bash
until curl -skf -u admin:admin https://localhost:8443/graph/api/health; do sleep 5; done
```

Open <https://localhost:8443>. The browser warns about the self-signed
certificate; accept it. Log in as `admin` / `admin`.

PMM's own agent monitors MySQL over the network, as the operator's `monitor`
user, and reads Query Analytics from performance_schema:

```bash
kubectl exec pmm-0 -c pmm -- pmm-admin add mysql \
  --server-url=https://admin:admin@127.0.0.1:8443/ --server-insecure-tls \
  --username=monitor --password=monitor \
  --host=mysql-mysql-proxy.demo.svc.cluster.local --port=3306 \
  --query-source=perfschema --tls --tls-skip-verify --service-name=mysql
```

And Valkey:

```bash
kubectl exec pmm-0 -c pmm -- pmm-admin add valkey \
  --server-url=https://admin:admin@127.0.0.1:8443/ --server-insecure-tls \
  --service-name=valkey --host=valkey.demo.svc.cluster.local --port=6379
```

Check:

```bash
kubectl exec pmm-0 -c pmm -- pmm-admin list --server-url=https://admin:admin@127.0.0.1:8443/ --server-insecure-tls
```

`mysql` is listed with a `mysqld_exporter` and a `mysql_perfschema_agent`, and
`valkey` with a `valkey_exporter`, all `Running`. In the PMM UI, **MySQL** and
**Valkey** in the sidebar show live dashboards, and **Query Analytics** lists
every statement MySQL runs.

## 1.5 Barnacle

Barnacle runs as a DaemonSet: one pod per node, in the node's PID namespace,
so it can see the workloads' processes and attach to them. Only one Barnacle
daemon can run per kernel.

The pod is not privileged. `manifests/barnacle.yaml` drops every capability
and adds back only:

| capability | for |
|---|---|
| `BPF`, `PERFMON` | loading and attaching its BPF programs |
| `NET_ADMIN` | its socket programs |
| `SYS_PTRACE` | attaching to a process |
| `DAC_READ_SEARCH` | reading the `/proc` files of a process owned by another user, such as the client app's |

It also runs without an AppArmor profile (`Unconfined`), and mounts the node's
`/sys/fs/bpf` to keep its state across restarts.

Build the image. The first command builds the toolchain image that the second
one compiles in:

```bash
docker build -t barnacle-ctl dev
docker build -t barnacle:1 -f k8s_demo/barnacle/Dockerfile .
kind load docker-image barnacle:1 --name demo
```

### Configure

Two files, loaded into the cluster as the ConfigMap `barnacle`:

- `barnacle/barnacle.conf`, the daemon's settings:
  - `intercept_port`: the MySQL port to intercept.
  - `intercept_cli`: the processes to attach to, one line each: the client
    app's gunicorn workers, and sysbench. `on_demand` attaches when the
    process connects to MySQL.
  - `valkey_uri`: the Valkey service.
  - `statement_match_path`: the statement file (below), on the node so it can
    be edited while Barnacle runs.
  - `admin_http`: the port the PMM plugin talks to.
- `barnacle/statements.yaml`, the statements Barnacle may serve from the
  cache. It starts with none; they are added in parts 2 and 3. Its
  `defaults:` send every hit to Valkey (`storage: remote-only`), which is what
  makes PMM's Valkey dashboards move, expire entries after 5 minutes, and keep
  at most 100 instances of each template (`max_variants`).

See `doc/config-options.md` and `doc/statement-matching.md` for every option.

```bash
kubectl create configmap barnacle --from-file=k8s_demo/barnacle/barnacle.conf \
  --from-file=k8s_demo/barnacle/statements.yaml
kubectl apply -f k8s_demo/manifests/barnacle.yaml
kubectl rollout status ds/barnacle
kubectl logs ds/barnacle -c daemon
```

```
daemon: admin http on 0.0.0.0:8099
daemon: ready, 1024 dpipes, 0 statement(s)
valkey: connected to valkey:6379
```

It starts unconfigured: monitoring is off, there are no statements, and
nothing is attached.

The pod copies both files to the node's `/var/lib/barnacle` the first time it
starts, and the daemon reads those copies, so `barnacle cli`, `port` and
`stmt` (and the PMM plugin) can change them while it runs. To start again from
the files in `k8s_demo/barnacle/`, load them and start fresh (below):

```bash
kubectl create configmap barnacle --from-file=k8s_demo/barnacle/barnacle.conf \
  --from-file=k8s_demo/barnacle/statements.yaml --dry-run=client -o yaml | kubectl apply -f -
```

### Attach and detach

The `barnacle` command works inside the pod. Shorten it first:

```bash
alias barnacle='kubectl exec ds/barnacle -c daemon -- barnacle'
```

| command | what it does |
|---|---|
| `barnacle status` | the daemon (with its CPU and memory use), the attached processes, and the statements with their hits, Valkey keys and variants |
| `barnacle procs` | every process matching `intercept_cli`, with its state: `attached`, `detached` or `unattached` |
| `barnacle monitor on` | attach to matching processes as they connect to MySQL |
| `barnacle attach` | attach to every matching process now; `attach PID` for one |
| `barnacle enable` | serve from the cache in every attached process; `enable PID` for one |
| `barnacle detach` | stop serving from the cache everywhere: queries go to MySQL again; `detach PID` for one |
| `barnacle monitor off` | stop attaching to new processes |
| `barnacle stmt add NAME QUERY` | cache a statement |
| `barnacle stmt rm NAME` | stop caching it |
| `barnacle cli add\|rm RULE` | add or remove an `intercept_cli` rule, e.g. `'on_demand,"sysbench"'` |
| `barnacle port add\|rm PORT` | add or remove an `intercept_port` |
| `barnacle config` | the config and statement files the daemon reads |

To start Barnacle, as the **Start** button in PMM does:

```bash
barnacle monitor on
barnacle attach
barnacle enable
```

To stop it, as **Stop** does:

```bash
barnacle detach
barnacle monitor off
```

The daemon pins its BPF maps under the node's `/sys/fs/bpf/barnacle`, so a
restarted daemon picks up where the last one left off: attached processes
reconnect by themselves and keep their cache. To start completely fresh, with
no pins and no statements:

```bash
docker exec demo-control-plane rm -rf /sys/fs/bpf/barnacle /var/lib/barnacle
kubectl rollout restart ds/barnacle
```

## 1.6 PMM plugins

`pmm-plugin/` has two Grafana plugins, in plain JavaScript with no build step:

- `barnacle-app`: a Barnacle page in PMM, and the route through which PMM
  reaches Barnacle's admin port.
- `barnacle-panel`: the panels on the Barnacle dashboards.

PMM's sidebar lists each database type's extra dashboards under **Other
dashboards**, so that is where they appear:

| dashboard | sidebar | what it does |
|---|---|---|
| **Barnacle** | Valkey → Other dashboards | **Start**, **Stop** and **Reload**; the daemon's CPU and memory; every process matching the configuration, with its PID, pod, state and an **Attach** or **Detach** button; the statements with their state, hits, Valkey key, variants and a **Remove** button; a form to add a statement; the command lines and ports to intercept, with **Add** and **Remove** |
| **Slow MySQL queries → Barnacle** | MySQL → Other dashboards | the heaviest statements from Query Analytics, each with a **Cache with Barnacle** button |
| **Client app load (k6)** | MySQL → Other dashboards | the client app's response time and requests per page, virtual users, and failed requests |

On the slow queries dashboard:

- **Cache with Barnacle** caches the statement exactly as it ran: QAN's example
  of it.
- **as template** caches every variant: QAN's fingerprint, with a `?` for each
  value and `LIMIT ?` left out. Barnacle refuses a fingerprint it cannot use,
  and says why.
- A statement Barnacle already has is marked **in Barnacle**.
- **All queries** / **Not in Barnacle** switches between every statement and
  only those Barnacle does not have yet. The panel's **Slow MySQL queries:
  show** option sets which one the dashboard opens with.

`pmm/values.yaml` already lets Grafana load both plugins unsigned. Copy them
into PMM and restart Grafana:

```bash
kubectl cp k8s_demo/pmm-plugin/barnacle-app pmm-0:/srv/grafana/plugins/barnacle-app -c pmm
kubectl cp k8s_demo/pmm-plugin/barnacle-panel pmm-0:/srv/grafana/plugins/barnacle-panel -c pmm
kubectl exec pmm-0 -c pmm -- supervisorctl restart grafana
until curl -skf -u admin:admin https://localhost:8443/graph/api/health; do sleep 3; done
```

Enable the app and tell it where Barnacle is:

```bash
curl -sk -u admin:admin -H 'Content-Type: application/json' \
  -d '{"enabled":true,"pinned":true,"jsonData":{"url":"http://barnacle:8099"}}' \
  https://localhost:8443/graph/api/plugins/barnacle-app/settings
```

Create the dashboards: Barnacle in PMM's Valkey folder, the other two in its
MySQL folder:

```bash
VALKEY_FOLDER=$(curl -sk -u admin:admin 'https://localhost:8443/graph/api/search?type=dash-folder&query=Valkey' \
  | jq -r '.[] | select(.title=="Valkey") | .uid')
MYSQL_FOLDER=$(curl -sk -u admin:admin 'https://localhost:8443/graph/api/search?type=dash-folder&query=MySQL' \
  | jq -r '.[] | select(.title=="MySQL") | .uid')
jq --arg f "$VALKEY_FOLDER" '.folderUid = $f' k8s_demo/pmm-plugin/barnacle-dashboard.json \
  | curl -sk -u admin:admin -H 'Content-Type: application/json' -d @- https://localhost:8443/graph/api/dashboards/db
jq --arg f "$MYSQL_FOLDER" '.folderUid = $f' k8s_demo/pmm-plugin/slow-mysql-dashboard.json \
  | curl -sk -u admin:admin -H 'Content-Type: application/json' -d @- https://localhost:8443/graph/api/dashboards/db
jq --arg f "$MYSQL_FOLDER" '.folderUid = $f' k8s_demo/pmm-plugin/load-dashboard.json \
  | curl -sk -u admin:admin -H 'Content-Type: application/json' -d @- https://localhost:8443/graph/api/dashboards/db
```

They are also at <https://localhost:8443/graph/d/barnacle>,
<https://localhost:8443/graph/d/barnacle-slow-mysql> and
<https://localhost:8443/graph/d/client-app-load>. The Barnacle app page is at
<https://localhost:8443/graph/a/barnacle-app>.

To update the plugins after editing them, delete the old copies first:

```bash
kubectl exec pmm-0 -c pmm -- rm -rf /srv/grafana/plugins/barnacle-app /srv/grafana/plugins/barnacle-panel
```

then run the `kubectl cp` and restart commands above again.

***

# Part 2: The client app

A Django marketplace in `client-app/`: accounts, profile pictures, a breed you
identify with, a herd of goats, and offers and swaps between keepers. Django
writes all of its SQL.

## 2.1 The data

The app starts with 100,000 goats (each with a name, breed, age, place of
origin, home town and distance), 100 keepers (one per 1,000 goats), reviews,
past trades and open offers. This data is shared, not generated at start-up:
it is `data/goats.sqlite3.xz`, kept outside the cluster so it survives a
teardown.

How it gets into Django:

1. `manage.py makedata` builds it once: a SQLite file with the app's tables,
   written directly (not through the app), compressed to
   `data/goats.sqlite3.xz`. `data/README.md` says how to rebuild it or make a
   different size.
2. `kind.yaml` mounts `k8s_demo/data` into the cluster's node at `/data`.
3. The client app's pod starts with an init container, `migrate`, which
   mounts `/data`, creates the tables in MySQL (`manage.py migrate`), and copies
   every row from the SQLite file into them (`manage.py loadgoats`). It does
   nothing if the data is already there.
4. The app's own container starts only after `migrate` has exited.

The SQLite file records the app's schema (its Django migrations). If the
schema changes, `loadgoats` refuses the old file, and `makedata` must build it
again.

## 2.2 Deploy

Build the image and copy it into the cluster. kind cannot see images in Docker
Desktop until they are loaded:

```bash
docker build -t client-app:1 k8s_demo/client-app
kind load docker-image client-app:1 --name demo
```

```bash
kubectl apply -f k8s_demo/manifests/client-app.yaml
kubectl rollout status deploy/client-app
kubectl logs deploy/client-app -c migrate
```

The first start loads the data in about 10 seconds. Open
<http://localhost:8000> and log in as **user** / **user**. The other keepers
are `goatfan2` … `goatfan100`, password `goats`.

After changing the app:

```bash
docker build -t client-app:1 k8s_demo/client-app
kind load docker-image client-app:1 --name demo
kubectl rollout restart deploy/client-app
```

## 2.3 Load with k6

`k6/load.js` keeps three kinds of visitor busy at once. Of every 7 virtual
users (VUs), 3 are one kind, 2 another and 2 the third:

- **browse (3):** anonymous visitors on the home page, the catalogue with
  filters, goats, two breeds and a search.
- **trade (2):** keepers who log in, look at their herd and offers, make
  offers, and accept some.
- **reports (2):** the leaderboard, top traders and statistics pages.

The k6 operator runs it. Install the operator:

```bash
helm repo add grafana https://grafana.github.io/helm-charts
helm repo update
helm install k6-operator grafana/k6-operator --set namespace.create=false
```

Load the script and start the test run:

```bash
kubectl create configmap k6 --from-file=k8s_demo/k6/load.js
kubectl apply -f k8s_demo/manifests/k6.yaml
kubectl get testrun k6 -w
```

When `STAGE` reads `started`, k6 is running in the pod of job `k6-1`. Open
<http://localhost:5665> for k6's live dashboard. k6 also sends its numbers to
PMM, for the **Client app load (k6)** dashboard.

It starts with 7 VUs (`VUS` in `manifests/k6.yaml`). Change the number while
it runs, up to 100:

```bash
kubectl exec job/k6-1 -- k6 scale --vus 21
```

Pause and resume it:

```bash
kubectl exec job/k6-1 -- k6 pause
kubectl exec job/k6-1 -- k6 resume
```

```bash
kubectl exec job/k6-1 -- k6 status
```

To change the script, or the number of VUs it starts with, edit the file and
start a new run:

```bash
kubectl create configmap k6 --from-file=k8s_demo/k6/load.js --dry-run=client -o yaml | kubectl apply -f -
kubectl delete testrun k6
kubectl apply -f k8s_demo/manifests/k6.yaml
```

## 2.4 Seeing what is slow and what got faster

- **The page itself.** Every page ends with a line like *Rendered in 1,842 ms ·
  6 SQL queries · 1,820 ms waiting on the database*.
- **From a terminal:**

  ```bash
  curl -s -o /dev/null -w '%{time_total}s\n' http://localhost:8000/reports/leaderboard/
  ```

- **k6:** <http://localhost:5665>, or **MySQL → Other dashboards → Client app
  load (k6)** in PMM: response time per page, as the load sees it.
- **PMM Query Analytics**, or **MySQL → Other dashboards → Slow MySQL queries
  → Barnacle**: each statement's average time and load on the server.
- **MySQL** dashboards in PMM: queries per second and threads running.
- **Valkey → Command details** in PMM: Barnacle's cache hits are Valkey
  `GET`s.

## 2.5 Make MySQL slow

Four ways, each usable on its own. All but the first slow only some queries.

### Starve the server

A 64 MB buffer pool for over 100 MB of data, and half a CPU. **Every** query
gets slower.

```bash
helm upgrade mysql percona/ps-db -f k8s_demo/mysql/values.yaml -f k8s_demo/mysql/starved.yaml
```

The operator restarts MySQL with the new settings, which takes about a minute:

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "SELECT @@innodb_buffer_pool_size/1048576 AS mb"
```

To put it back:

```bash
helm upgrade mysql percona/ps-db -f k8s_demo/mysql/values.yaml
```

### Bad ORM queries (always on)

Three pages in `client-app/shop/views.py` use Django ORM patterns that produce
bad SQL:

| page | what is wrong | time |
|---|---|---|
| `/reports/leaderboard/` | two unrelated reverse joins in one `annotate()`: goats × recent reviews per breed | ~3s |
| `/reports/traders/` | the same mistake: sales × purchases per keeper, then a sort over every keeper | ~1s |
| `/search/?q=...` | `iregex` on an unindexed `TEXT` column, which scans every goat | ~0.05s |

No setup is needed. Starving the server makes them much slower.

### Query rewriter plugin

The Rewriter plugin changes chosen statements as they arrive at the server.
This rule makes the count of goats for sale sleep 3 seconds. The count is on
the home page and the unfiltered catalogue, so both take 3 seconds; other
pages are left alone.

Install the plugin once:

```bash
kubectl exec mysql-mysql-0 -c mysql -- sh -c "mysql -uroot -proot < /usr/share/mysql/install_rewriter.sql"
```

Add the rule. The pattern is the exact statement Django sends, copied from the
general log:

```bash
kubectl exec -i mysql-mysql-0 -c mysql -- mysql -uroot -proot <<'EOF'
INSERT INTO query_rewrite.rewrite_rules (pattern, replacement, pattern_database) VALUES (
  'SELECT COUNT(*) AS `__count` FROM `shop_goat` WHERE `shop_goat`.`for_sale` = ?',
  'SELECT COUNT(*) AS `__count` FROM `shop_goat`, (SELECT SLEEP(3)) AS `nap` WHERE `shop_goat`.`for_sale` = ?',
  'shop');
CALL query_rewrite.flush_rewrite_rules();
EOF
```

Turn the rule off, then back on:

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "UPDATE query_rewrite.rewrite_rules SET enabled = 'NO'; CALL query_rewrite.flush_rewrite_rules();"
```

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "UPDATE query_rewrite.rewrite_rules SET enabled = 'YES'; CALL query_rewrite.flush_rewrite_rules();"
```

Query Analytics shows a rewritten statement as MySQL ran it, `SLEEP` and all,
so cache the original from `barnacle/client-app-statements.yaml` instead.

### Table locking

`lock-tables.sh` holds a write lock on one table for a few seconds, releases
it, and repeats. Any query touching that table waits while the lock is held;
queries that don't touch it run normally. With `shop_review` locked, the breed
pages and the leaderboard stall, while the home page, the catalogue, goats and
keepers don't.

The script runs in its own pod, `locker`:

```bash
kubectl create configmap locker --from-file=k8s_demo/lock-tables.sh
kubectl apply -f k8s_demo/manifests/locker.yaml
kubectl logs -f deploy/locker
```

```
04:36:01 lock shop_review for 5s
04:36:06 unlocked, next lock in 10s
```

The table, hold time and pause are the `args` line in `manifests/locker.yaml`:
`["shop_review", "5", "10"]`. Edit them and `kubectl apply` again.

Stop and start it:

```bash
kubectl scale deploy/locker --replicas=0
kubectl scale deploy/locker --replicas=1
```

## 2.6 The demo: find the slow queries and cache them

Open three tabs:

- a page of the client app, such as
  <http://localhost:8000/reports/leaderboard/>, with its timing line at the
  bottom;
- **MySQL → Other dashboards → Slow MySQL queries → Barnacle**;
- **Valkey → Other dashboards → Barnacle**.

k6 keeps the app busy throughout.

1. **Show the problem.**
   - **The leaderboard page:** reload it. It takes about 3 seconds, almost all
     of it *waiting on the database*.
   - **Slow MySQL queries:** the same statement is near the top, alongside top
     traders.
   - **The k6 graph** under it: those pages take seconds while the rest of the
     app answers in milliseconds.
   - **Valkey:** idle.

2. **Start Barnacle.** On the Barnacle dashboard, press **Start**. *Attached
   processes* lists the app's gunicorn workers: running processes, attached
   without a restart. Nothing is cached yet, because there are no statements.

3. **Cache the slow statements.** On Slow MySQL queries, press **Cache with
   Barnacle** on the leaderboard and top traders rows. Each turns into **in
   Barnacle … cached** as soon as the app runs it again.

   The other slow statements are templates (searches, a breed page's reviews)
   or are rewritten by the rewriter rule. For those, use the ready-made
   queries in `barnacle/client-app-statements.yaml`: paste each `name` and
   `query` into **Add a statement** on the Barnacle dashboard, or from a
   terminal:

   ```bash
   barnacle stmt add goats-for-sale \
     'SELECT COUNT(*) AS `__count` FROM `shop_goat` WHERE `shop_goat`.`for_sale` = 1'
   ```

4. **Show the result.**
   - **The leaderboard page:** reload it. It renders in a few milliseconds.
   - **The k6 graph:** those pages fall from seconds to milliseconds.
   - **Query Analytics:** the cached statements stop arriving.
   - **Valkey → Command details:** the `GET` rate climbs:

     ```bash
     kubectl exec valkey-0 -- valkey-cli --scan --pattern 'bncl:*'
     ```

5. **Combine with the slowdowns.**
   - **The rewriter rule:** with it on and `goats-for-sale` cached, the home
     page loses its 3-second wait.
   - **`locker`:** while it runs, the breed pages and the leaderboard keep
     working through each `shop_review` lock, because their cached statements
     never reach the table.

6. **Prove it is Barnacle.** **Stop** detaches every process, and the pages
   are slow again at once. **Start** brings the speed back. **Remove** takes
   one statement out of the cache. Add virtual users (2.3) to show the
   difference under heavier load.

***

# Part 3: sysbench

sysbench runs its "broad" workload (`sysbench/broad.lua`) against the
`sbtest` database: four tables of 1,000,000 rows, and six aggregation queries
over them, grouping and joining whole tables. Eight connections run them at
random, which is enough to saturate MySQL: each query takes seconds. Barnacle
attaches to the running sysbench process, the same way as to the client app.

The queries are broad on purpose. Barnacle keeps one cache entry per distinct
statement, so it caches a few sweeping queries well, and millions of lookups
of single rows badly. Five of the queries are fixed; the sixth, `sb-part`,
reads one of 10 partitions of a table, so all six need at most 15 cache
entries.

`manifests/sysbench.yaml` has two parts:

- `sysbench-prepare`, a Job that creates and fills the tables, one thread per
  table, then exits;
- `sysbench`, a Deployment that runs the workload until it is stopped.

Barnacle needs plain statements over TLS, so sysbench runs with
`--db-ps-mode=disable` (no prepared statements) and `--mysql-ssl=on`.

## 3.1 Deploy

```bash
docker build -t sysbench:1 k8s_demo/sysbench
kind load docker-image sysbench:1 --name demo
```

```bash
kubectl apply -f k8s_demo/manifests/sysbench.yaml
kubectl wait --for=condition=complete job/sysbench-prepare --timeout=10m
kubectl logs -f deploy/sysbench
```

Filling the tables takes about 15 seconds. Every 10 seconds sysbench prints
its throughput and latency:

```
[ 160s ] thds: 8 tps: 2.10 qps: 2.10 (r/w/o: 2.10/0.00/0.00) lat (ms,95%): 11523.48 err/s: 0.00 reconn/s: 0.00
```

`qps` is queries per second; `lat (ms,95%)` is how long a query takes.

## 3.2 Control the workload

The parameters are the `args` in `manifests/sysbench.yaml`:

| argument | where | what |
|---|---|---|
| `--threads=8` | `sysbench` | concurrent connections |
| `--tables=4` | `sysbench-prepare` | tables; the queries use all four |
| `--table_size=1000000` | `sysbench-prepare` | rows in each table |

The queries themselves are in `sysbench/broad.lua`; rebuild the image after
changing them. Edit and apply again:

```bash
kubectl apply -f k8s_demo/manifests/sysbench.yaml
```

To fill the tables again, with a new size, empty the database and rerun the
Job:

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "DROP DATABASE sbtest; CREATE DATABASE sbtest"
kubectl delete job sysbench-prepare
kubectl apply -f k8s_demo/manifests/sysbench.yaml
```

Stop and start the workload:

```bash
kubectl scale deploy/sysbench --replicas=0
kubectl scale deploy/sysbench --replicas=1
```

sysbench and the client app share the one MySQL server, so while sysbench runs
uncached, the client app slows down too.

## 3.3 The demo: cache sysbench

1. **Show the problem.** sysbench's log shows a few queries per second, each
   taking seconds. In PMM, **MySQL** shows the server busy, **Query
   Analytics** lists the nine statements, and **Valkey** is idle.

2. **Start Barnacle**, as in part 2: **Start** on the Barnacle dashboard, or

   ```bash
   barnacle monitor on
   barnacle attach
   barnacle enable
   ```

   `barnacle status` lists the sysbench process.

3. **Cache sysbench's statements.** They are in
   `barnacle/sysbench-statements.yaml`. Press **Cache with Barnacle** on each
   sysbench row of Slow MySQL queries (**as template** for `sb-part` and
   `sb-band-top`), paste
   them into **Add a statement** on the Barnacle dashboard, or from a
   terminal:

   ```bash
   barnacle stmt add sb-bands 'SELECT k DIV 50000 AS band, COUNT(*) AS n, AVG(LENGTH(pad)) AS pad_len FROM sbtest1 GROUP BY band ORDER BY band'
   barnacle stmt add sb-join-bands 'SELECT a.k DIV 50000 AS band, COUNT(*) AS n, SUM(b.k) AS total FROM sbtest1 a JOIN sbtest3 b ON b.id = a.k GROUP BY band ORDER BY band'
   barnacle stmt add sb-distinct-k 'SELECT COUNT(DISTINCT k) AS distinct_k FROM sbtest4'
   barnacle stmt add sb-join-parts 'SELECT a.id DIV 100000 AS part, MAX(a.k) AS max_k, MIN(b.k) AS min_k FROM sbtest2 a JOIN sbtest4 b ON b.id = a.id GROUP BY part ORDER BY part'
   barnacle stmt add sb-part 'SELECT COUNT(*) AS n, AVG(k) AS avg_k, MAX(c) AS max_c FROM sbtest3 WHERE id DIV 100000 = ?'
   barnacle stmt add sb-stats 'SELECT COUNT(*) AS n, AVG(k) AS avg_k, STDDEV(k) AS sd_k, MIN(k) AS min_k, MAX(k) AS max_k FROM sbtest3'
   barnacle stmt add sb-digits 'SELECT LEFT(c, 1) AS digit, COUNT(*) AS n, AVG(k) AS avg_k FROM sbtest4 GROUP BY digit ORDER BY digit'
   barnacle stmt add sb-band-peers 'SELECT a.k DIV 100000 AS band, COUNT(DISTINCT a.k) AS keys_n, AVG(b.k) AS avg_peer FROM sbtest2 a JOIN sbtest1 b ON b.id = a.id GROUP BY band ORDER BY band'
   barnacle stmt add sb-band-top 'SELECT id, k FROM sbtest2 WHERE k DIV 100000 = ? ORDER BY k DESC, id LIMIT 10'
   ```

4. **Show the result.** Within a minute, sysbench goes from a few queries per
   second taking seconds each to hundreds per second taking under a
   millisecond. In PMM, MySQL's query rate drops and Valkey's `GET` rate
   climbs. `barnacle status` shows the nine statements, `cached`, with 10
   variants of `sb-part` and 8 of `sb-band-top`.

5. **Prove it is Barnacle.** **Stop**, and sysbench falls back to its earlier
   numbers.

***

## Tear down

```bash
kind delete cluster --name demo
```

That removes everything in the cluster, including MySQL's data. The shared
data in `k8s_demo/data` and the images in Docker Desktop stay.
