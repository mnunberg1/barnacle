# Demo cheat sheet

Commands only. Run them from the repository root. README.md explains each one.

```bash
alias barnacle='kubectl exec ds/barnacle -c daemon -- barnacle'
```

## Barnacle

| what | command |
|---|---|
| start | `barnacle monitor on && barnacle attach && barnacle enable` |
| stop | `barnacle detach && barnacle monitor off` |
| status | `barnacle status` |
| matching processes | `barnacle procs` |
| attach / enable one | `barnacle attach PID && barnacle enable PID` |
| detach one | `barnacle detach PID` |
| cache a statement | `barnacle stmt add NAME 'QUERY'` |
| stop caching one | `barnacle stmt rm NAME` |
| intercept rules | `barnacle cli add\|rm 'on_demand,"sysbench"'` |
| intercept ports | `barnacle port add\|rm PORT` |
| config in use | `barnacle config` |
| logs | `kubectl logs -f ds/barnacle -c daemon` |
| cache keys | `kubectl exec valkey-0 -- valkey-cli --scan --pattern 'bncl:*'` |

Restart, keeping state:

```bash
kubectl rollout restart ds/barnacle
```

Start fresh from `k8s_demo/barnacle/`:

```bash
kubectl create configmap barnacle --from-file=k8s_demo/barnacle/barnacle.conf \
  --from-file=k8s_demo/barnacle/statements.yaml --dry-run=client -o yaml | kubectl apply -f -
docker exec demo-control-plane rm -rf /sys/fs/bpf/barnacle /var/lib/barnacle
kubectl rollout restart ds/barnacle
```

Rebuild after a code change:

```bash
docker build -t barnacle:1 -f k8s_demo/barnacle/Dockerfile .
kind load docker-image barnacle:1 --name demo
kubectl rollout restart ds/barnacle
```

## k6 (client app load)

| what | command |
|---|---|
| start | `kubectl apply -f k8s_demo/manifests/k6.yaml` |
| stop | `kubectl delete testrun k6` |
| state | `kubectl get testrun k6 -w` |
| pause | `kubectl exec job/k6-1 -- k6 pause` |
| resume | `kubectl exec job/k6-1 -- k6 resume` |
| change VUs (max 100) | `kubectl exec job/k6-1 -- k6 scale --vus 21` |
| status | `kubectl exec job/k6-1 -- k6 status` |
| logs | `kubectl logs -f job/k6-1` |
| dashboard | <http://localhost:5665> |

Change the script or the starting VUs (`VUS` in `manifests/k6.yaml`):

```bash
kubectl create configmap k6 --from-file=k8s_demo/k6/load.js --dry-run=client -o yaml | kubectl apply -f -
kubectl delete testrun k6
kubectl apply -f k8s_demo/manifests/k6.yaml
```

## sysbench

| what | command |
|---|---|
| stop | `kubectl scale deploy/sysbench --replicas=0` |
| start | `kubectl scale deploy/sysbench --replicas=1` |
| logs | `kubectl logs -f deploy/sysbench` |

Change `--threads` (in `manifests/sysbench.yaml`), then:

```bash
kubectl apply -f k8s_demo/manifests/sysbench.yaml
```

Change `--tables` / `--table_size` (refill the tables):

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "DROP DATABASE sbtest; CREATE DATABASE sbtest"
kubectl delete job sysbench-prepare
kubectl apply -f k8s_demo/manifests/sysbench.yaml
```

Change the queries (`sysbench/broad.lua`):

```bash
docker build -t sysbench:1 k8s_demo/sysbench
kind load docker-image sysbench:1 --name demo
kubectl rollout restart deploy/sysbench
```

## Table locker

| what | command |
|---|---|
| stop | `kubectl scale deploy/locker --replicas=0` |
| start | `kubectl scale deploy/locker --replicas=1` |
| logs | `kubectl logs -f deploy/locker` |

Change the table, hold or pause (`args` in `manifests/locker.yaml`), then:

```bash
kubectl apply -f k8s_demo/manifests/locker.yaml
```

## Query rewriter rule

Off:

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "UPDATE query_rewrite.rewrite_rules SET enabled = 'NO'; CALL query_rewrite.flush_rewrite_rules();"
```

On:

```bash
kubectl exec mysql-mysql-0 -c mysql -- mysql -uroot -proot -e "UPDATE query_rewrite.rewrite_rules SET enabled = 'YES'; CALL query_rewrite.flush_rewrite_rules();"
```

## Starved MySQL

On:

```bash
helm upgrade mysql percona/ps-db -f k8s_demo/mysql/values.yaml -f k8s_demo/mysql/starved.yaml
```

Off:

```bash
helm upgrade mysql percona/ps-db -f k8s_demo/mysql/values.yaml
```

## Client app

| what | command |
|---|---|
| stop | `kubectl scale deploy/client-app --replicas=0` |
| start | `kubectl scale deploy/client-app --replicas=1` |
| logs | `kubectl logs -f deploy/client-app` |
| page time | `curl -s -o /dev/null -w '%{time_total}s\n' http://localhost:8000/reports/leaderboard/` |

Rebuild after a change:

```bash
docker build -t client-app:1 k8s_demo/client-app
kind load docker-image client-app:1 --name demo
kubectl rollout restart deploy/client-app
```

## MySQL and PMM

| what | command |
|---|---|
| MySQL shell | `kubectl exec -it mysql-mysql-0 -c mysql -- mysql -uroot -proot` |
| general log | `kubectl exec mysql-mysql-0 -c mysql -- tail -f /var/lib/mysql/general.log` |
| restart Grafana | `kubectl exec pmm-0 -c pmm -- supervisorctl restart grafana` |

Update the PMM plugins after editing them:

```bash
kubectl exec pmm-0 -c pmm -- rm -rf /srv/grafana/plugins/barnacle-app /srv/grafana/plugins/barnacle-panel
kubectl cp k8s_demo/pmm-plugin/barnacle-app pmm-0:/srv/grafana/plugins/barnacle-app -c pmm
kubectl cp k8s_demo/pmm-plugin/barnacle-panel pmm-0:/srv/grafana/plugins/barnacle-panel -c pmm
kubectl exec pmm-0 -c pmm -- supervisorctl restart grafana
```

| page | URL |
|---|---|
| client app | <http://localhost:8000> (`user` / `user`) |
| PMM | <https://localhost:8443> (`admin` / `admin`) |
| Barnacle dashboard | <https://localhost:8443/graph/d/barnacle> |
| slow queries | <https://localhost:8443/graph/d/barnacle-slow-mysql> |
| k6 load | <https://localhost:8443/graph/d/client-app-load> |
