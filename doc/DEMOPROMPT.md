# Barnacle Demo 2.0 (Kubernetes)

## Overview

This Barnacle Demo will feature a deployment of Barnacle and MySQL running
against self-contained applications:

* Django-based web application running its own dataset, coupled with a
  load generator (to generate traffic) and a query decelrator (to slow down
  certain queries)
* Sysbench stress tester, which is a self-contained application that issues
  predefined workloads for a MySQL server. Apparently this was originally a
  Percona software, so it's kind of a dogfood!


The goal of this demo, as with the previous demo is to deploy a real-world
application (i.e. something that would run against a normal MySQL deployment
in production) and run a workload in which some or all MySQL queries are slow.

It should be demonstrated that Barnacle speeds these queries up by caching
the results of slow queries and placing them into Valkey. The demo should
clearly demonstrate, via PMM, that without Barnacle

1) MySQL Workload is high
2) Application is slow
3) Valkey is idle or near-idle

And with Barnacle activated:

1) MySQL Workload is less (it can still be active)
2) Application is faster
3) Valkey is actively receiving and returning cache requests

The difference should be visible in PMM. The speedup should ONLY happen due to
Barnacle and the slowdown should happen due to the nature of the workload.

### README Output

In addition to generating the files, you will generate a README with
instructions of how to recreate these configurations in order to demonstrate

- Installation of MySQL
- Installation of Valkey
- Installation of PMM
- Installation of Barnacle
  - Configuring Barnacle parameters
  - Attaching Barnacle
  - Detaching Barnacle
- Installation of Client Application (synthetic workload)
  - Running the workload
  - Controlling workload parameters


For all the following steps, unless otherwise specified, you should write
standard instructions of how to do them, but also do them yourself, to verify
those instructions.

For this specific machine (the one you're running on) it's ok to generate
shell scripts, as long as those shell scripts don't *replace* the instructions.

### Config Files

As a course of generating the demo, you will generate config files.

The config files should be human-readable and should contain as minimal a
configuration as possible. This allows users to inspect the settings and make
sense of them. It also gives users an understanding of how disruptive and/or
minimal a configuration may be.

### Credentials

- Administrator consoles should be `admin:admin`
- Normal users should be `user:user`
- Root login should be `root:root`


### Naming

Use simple and intuitive names for containers and workload generators.

### Setup and Components

The setup should be split into three basic steps:

1. Installation of MySQL, Barnacle, and PMM
2. Installation of webapp components
   - running of webapp workload etc
3. Installation of sysbench components
   - running of sysbench workload

The server components: MySQL, Valkey, and PMM, should use a 
different Linux kernel than Barnacle and the webapp/workload components.

Barnacle is meant to attach to the application, and the more separation that
exists between Barnacle and the servers, the better.

***

## Common Components

### Set up kubernetes

Set up Kubernetes (or use an existing cloud instance). I don't know how to
use kubernetes myself.

### Percona MySQL on Kubernetes

Install the Percona MySQL distribution to kubernetes. It will be used as the
database for the Python-Django application.

### Percona Valkey on Kubernetes

Set it up... default settings

### Percona Monitoring & Management (PMM)

Install PMM to kubernetes and connect it to the MySQL Instance and the Valkey
instance.

### Barnacle

Install Barnacle either on the Kubernetes host, or in a container. Leave
barnacle unconfigured...

The Barnacle container must not be `privileged`. Grant it only:

- `hostPID: true`
- Capabilities `BPF`, `PERFMON`, `NET_ADMIN` and `SYS_PTRACE`; drop all others
- AppArmor profile `Unconfined`, on nodes with AppArmor enabled
- The host's `/sys/fs/bpf`, if mounted (optional, for restart survival)

Its config file should also limit `max_variants` to `100` or so. 

### PMM Plugin for Barnacle

You should author a PMM plugin for Barnacle. This will allow Barnacle to be
controlled by PMM.

Controls:
- Start/Stop (toggle)
- Pause/Unpause (toggle)
- Reload

Process List (derive from Barnacle monitor)

For each (monitored) PID:
- Attach
- Detach
- State

Configuration:
- Add/Remove command line pattern
- Add/Remove monitored port

Statements:
- Add statement
- Remove statement
- Display statement (with hit count)
- Display statement valkey key
- Display statement children

Resources:
- Show daemon CPU usage and memory

### PMM For Slow MySQL Queries

Modify/Add MySQL PMM to automatically delegate slow queries over to Barnacle,
by adding a button 'Cache with Barnacle'. 

![img.png](img.png) using an icon version of this image.

The dashboard should be configured to either show all queries, or only those
not yet added to Barnacle.

The slow queries can be sorted by the time they took to execute.

Allow filtering of slow queries within the last <N> seconds or minutes too.

Do not show K6 response time.

***

## Web Application

You will write a sample e-commerce and inventory/storefront application which
sells different breeds of goats. The application will be written in Python
using Django. Django is the framework of choice because it uses its own SQL
statements, and I don't want the LLM (you) to write raw SQL.


#### App Data

You will create a database of a configurable number of goats, the default should
be 100,000 -- this database should be stored in an SQLite or even MySQL DB, but
it should be compact. the goats should vary by name, age, place of
origin, location, distance, and so on.

The data should also come pre-loaded with users, proportional to the number of
goats, e.g. 1 user for every 1000 goats.

It should be treated as a 'shared data' part of the project, and not generated
in real time, but generated separately, and then copied and loaded by the demo
(when run for the first time). Having this data as static reduces load times.

This should be built outside of the ORM, and is considered an independent data
set. It should be saved between reruns and cluster teardowns/destroys and should
be versioned -- a change in the schema means the data must be rebuilt.

Explain in the readme how the data is loaded from the datafile into Django.
The data should live in the `k8s_demo/data` and be mounted to a migration
container, somehow, which exits when the migration is complete -- and only then
can the app run.

#### App Container

The container name should be called `client-app` and not `goat`-anything.

#### UI

The goat application should feature a nice, modern UI

#### Users and Purchases

The Goat application should set up a user registration model, and also allow
users to trade goats with each other. The database should come pre-loaded with
existing users and goats. The manual user should be user/user (user/password).

Users can set a profile picture or avatar, and select which goat breed they
identify with... (why not.. eh?)

### Deploy the Django-Python application to kubernetes.

The application should run within the kubernetes framework. Document how to
deploy the application to Kubernetes, including command line steps. Do NOT
write a wrapper script for the documentation. This should be completely doable
by the user without LLM assistance

### Configure MySQL to be slow.

Configure MySQL in a way that *some* queries are *deterministically*
slow. It should affect some specific queries made from Django, but not all
queries.

Several options are available for slowing down queries:

#### Changing Performance Settings

This will make MySQL slower, but for the entire database. Is probably the most
realistic scenario, but will cover all queries and slow everything down. It will
need a substantial workload in order to see true slowdown, OR it will need to
be starved of resources (e.g. a ridiculously low amount of RAM)

Document the steps you used to make MySQL slow with no long explanation or
custom scripts. The steps should be self explanatory, e.g. a command which sets
the total cache memory to 256mb

#### Modifying Django/Application-Side Settings

Maybe there's a way to make Django issue a really slow query by generating
awful SQL


#### Plugins

The rewriter plugin can be used at the server-side to rewrite certain queries
based on matching criteria. Certain queries could be written with an ERTL-loaded
SLEEP in them. Easy and targeted, but very synthetic.

#### Table Locking

You can lock tables periodically, either from within the MySQL pod/host, OR
from within another pod specifically designated for this purpose (you wil
need to write a script for this), OR directly on the host.

Table locking allows specific tables to be made slow, and allow a way to limit
the slowness to some but not all queries (e.g. queries which don't touch a
specific table are not slowed down). I personally like this option the most
because it's quite organic (e.g. a wayward application has a tendency to lock
a table inadvertently, thereblly slowing down all other queries which touch the
table).

This should be done using a simple shell script, e.g. loop, run the mysql
shell and run 'lock table <....>', then sleep for a period, and then unlock.

the shell script should be used to make this repeatable

### Load Testing (k6)

k6 should be used to generate load on the django application. I don't know how
the application is structured -- figure something out. Some kind of web portal
would be nice.

Install the k6 kubernetes operator

Document how to initialize and/or adjust the number of virtual users from the
commandline either via kind or kubectl

## Sysbench Components

Sysbench is a MySQL workload generator. It should be configured to hammer
SQL hard enough where queries are noticeably slow. When Barnacle is attached,
sysbench will transparently become quicker.

In this workload, Barnacle should be attached to sysbench.

Sysbench should be configured to make a limited set of BROAD queries over a
large workload, and only those queries should be cached. Otherwise Barnacle will
end up instantiating a new statement object for each and every individual query
and it will slow the entire system down.

Sysbench should log once every 2 seconds, maybe this can be configurable from
the command line as well.

## Generation Notes

When generating data, use the resources and memory of the host machine in order
to save wall time.

Queries that Barnacle should cache should be more sweeping aggregation-style
queries rather than specific queries for specific IDs. Avoid placeholders
unless you know in advance that the possible number of instantiations will
be fairly low.

It is ok to run both k6/client app and sysbench at the same time, but ensure
that sufficient resources are allocated to each. Or just pause the client
application while sysbench is running.