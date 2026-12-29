# Load test

Linux only, on one machine: client, service and database share its processors. Data is synthetic.
The tool drops and makes the schema `shinkai_load`. Give it a database of its own.

```sh
docker compose -f test/load/compose.yaml up -d --wait
docker compose -f test/load/compose.yaml exec db createdb -U postgres bench
D='postgres://postgres:local-only@127.0.0.1:55470/bench?sslmode=disable'
go build -trimpath -o /tmp/after .                                   # this version
git worktree add --detach /tmp/w 50ad6fb && (cd /tmp/w && go build -trimpath -o /tmp/before .); git worktree remove /tmp/w
```

Run one at a time, with nothing else on the machine.

**A. What does singleflight save?** About 15 minutes. The last table has both binaries, for round trips of 0, 1 and 5 ms.

```sh
go run ./test/load -dsn "$D" -old /tmp/before -bin /tmp/after -run '^share$' -json a.json -md a.md
```

**B. Which `session_ttl`?** About 20 minutes. The second command calculates the answer again from the file, without a database.

```sh
go run ./test/load -dsn "$D" -bin /tmp/after -run '^sweep$' -rate 6000 -sweep sweep.json -md b.md
go run ./test/load -analyse sweep.json
```

**Which `session_max`?** The report of B says how many entries are alive. To see what a smaller limit costs, about 12 minutes for three limits and a T of 22 s:

```sh
for n in 5000 15000 30000; do go run ./test/load -dsn "$D" -bin /tmp/after -run '^sweep$' -rate 6000 -ttls 22s -max $n -sweep max-$n.json; done
```

**C. The whole load test with the chosen values.** About 17 minutes, 10 of them the soak. Without `-ttl` the settings have no cache block, as binaries before the cache need it.

```sh
go run ./test/load -dsn "$D" -bin /tmp/after -ttl 22s -max 50000 -soak 10m -json c.json -md c.md
```

## The access patterns

| Name | What |
|---|---|
| uniform | every check for a random one of all sessions: nothing is shared |
| zipf | user number r asks 1/r^`-zipf` as often as the first |
| pages | a user opens a page with `-k` checks at once, then is quiet for an exponential time with mean `-think` |
| one hot token | 256 connections, one session |

`-seed` decides all of them. In the open loads `-rate` is fixed and the latency counts from the planned time. `-rate`, `-k` and `-think` give the number of users.

## How the best T is found

The formulas are at the top of [ttl.go](ttl.go). The recommendation is the knee of the curve between 0 and 60 s: the point furthest above the straight line. If no point is 0.1 above it, there is no knee and the answer is 0. This is a rule, not a law of nature: it does not know what a query costs you, or what an ended session that still works costs you.

Each T starts with a cache as it is after a long time, then has three parts of T (at least `-d`) in one server. So the three values are three periods, not three starts.
