package main

import (
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// Everything in this file is arithmetic on measured numbers. Nothing here is a measurement.

const (
	page      = 8192
	day       = 86400.0
	gcmLimit  = 1 << 31   // encryptions with one key, .docs/architecture/security.md
	tableMax  = 1<<32 - 1 // pages of one table: 32 TB
	freezeAge = 200e6     // autovacuum_freeze_max_age
)

// reads is counted from the statements: one leaf page of every index they use, and one page of every table.
const reads = `- pages read from the disk, if the inner pages are in memory and nothing else is:
  - session check: 4 (leaf of access_hash, session, leaf of accounts, account); unknown token: 1
  - finding an account by email: 6 (leaf of lookup, identifier, leaf of accounts, account, leaf of identifiers_pkey, leaf of devices),
    8 with the page of a known device and the leaf of factors; unknown address: 1
  - a whole login: 10 to 13, that is the above and the leaves of attempts, sessions_pkey, access_hash and refresh_hash, and the old session
  - registration: 1 (leaf of lookup), because the other keys grow with the time; and that page is written again
`

// Rel is one table or index, measured with pg_table_size and pgstatindex.
type Rel struct {
	Name, Table    string
	Index          bool
	Rows, Bytes    int64
	Leaf, Internal int64
	Levels         int     // pages from the root to a leaf, both counted
	Density        float64 // percent of the leaf pages that is used
}

func (r Rel) perRow() float64 { return float64(r.Bytes) / float64(max(r.Rows, 1)) }

// fanout is how many pages one inner page points to: leaf / (f-1) = all inner pages.
func (r Rel) fanout() float64 {
	if r.Internal <= 1 { // only a root, or not even that: its fanout is not full
		return 100
	}
	return float64(r.Leaf)/float64(r.Internal) + 1
}

// size at so many rows: the same bytes per row. Heap rows don't get bigger. An index with random keys swings
// between half full and full pages, so its range is 90% (just rebuilt) to 50% (every page just split).
func (r Rel) size(rows float64) (low, mid, high float64) {
	mid = rows * r.perRow()
	if !r.Index || r.Density == 0 {
		return mid * .97, mid, mid * 1.03
	}
	return min(mid, mid*r.Density/90), mid, max(mid, mid*r.Density/50)
}

// tree is the depth (root and leaf counted) and the inner pages of a B-tree.
func tree(leaves, fanout float64) (levels int, inner float64) {
	levels = 1
	for n := math.Ceil(leaves); n > 1; levels++ {
		n = math.Ceil(n / fanout)
		inner += n
	}
	return levels, inner
}

func days(n, perSecond float64) float64 { return n / perSecond / day }

// hashDays: n passwords, each takes sec on one core.
func hashDays(n, sec, cores float64) float64 { return n * sec / cores / day }

// sameHash is the chance that two of n random values of so many bits are equal.
func sameHash(n, bits float64) float64 { return n * n / math.Exp2(bits+1) }

// sameUUID: github.com/google/uuid puts the time in steps of 1/4096 ms into a UUIDv7, then 62 random bits. Only ids
// of the same step can meet, and inside one process the steps never repeat, so this is for many processes.
func sameUUID(n, perSecond float64) float64 { return n * perSecond / 4096e3 / 2 / math.Exp2(62) }

func human(b float64) string {
	for _, u := range []string{"B", "kB", "MB", "GB"} {
		if math.Abs(b) < 1000 {
			return fmt.Sprintf("%.3g %s", b, u)
		}
		b /= 1000
	}
	return fmt.Sprintf("%.3g TB", b)
}

// Step is what one size gave.
type Step struct {
	Users     int64
	Every     int64 // one session and one device for every so many users
	Fill      string
	Rels      []Rel
	Results   []Result
	Plans     []string
	Facts     [][2]string
	HashSec   float64 // seconds for one password
	CreateSec float64 // most accounts per second without password
	XIDs      float64 // per account
	Members   float64 // multixact members per account, at the most callers without password
	WAL       float64 // bytes per account
	PurgeSec  float64
}

func (s Step) rows(r Rel, users float64) float64 {
	return users * float64(r.Rows) / float64(max(s.Users, 1))
}

// trend is the rate at n accounts, if every further factor in size costs as much as the last one did.
func trend(a, b Step, n float64) float64 {
	if a.CreateSec <= 0 || b.CreateSec >= a.CreateSec || b.Users <= a.Users {
		return b.CreateSec
	}
	return b.CreateSec * math.Pow(b.CreateSec/a.CreateSec, math.Log(n/float64(b.Users))/math.Log(float64(b.Users)/float64(a.Users)))
}

func printModel(w io.Writer, steps []Step) {
	if len(steps) == 0 {
		return
	}
	last := steps[len(steps)-1]
	if len(steps) > 1 {
		prev := steps[len(steps)-2]
		fmt.Fprintf(w, "\n## Check of the model: %d users predicted from %d\n\n| | predicted | measured | error |\n|---|---|---|---|\n", last.Users, prev.Users)
		var p, m float64
		for _, r := range last.Rels {
			for _, o := range prev.Rels {
				if o.Name == r.Name && r.Bytes > 0 {
					_, mid, _ := o.size(float64(r.Rows))
					p, m = p+mid, m+float64(r.Bytes)
					line := fmt.Sprintf("| %s | %s | %s | %+.1f%% |", r.Name, human(mid), human(float64(r.Bytes)), 100*(mid/float64(r.Bytes)-1))
					if r.Index {
						levels, _ := tree(mid/page, o.fanout())
						line += fmt.Sprintf(" depth %d, measured %d", levels, r.Levels)
					}
					fmt.Fprintln(w, line)
				}
			}
		}
		fmt.Fprintf(w, "| **all** | %s | %s | %+.1f%% |\n", human(p), human(m), 100*(p/m-1))
	}
	for _, n := range []float64{1e9, 1e10} {
		fmt.Fprintf(w, "\n## CALCULATED, not measured: %.0f users, from %d\n\n", n, last.Users)
		fmt.Fprint(w, "size = users * measured bytes per user; index range = 90% to 50% full pages; depth = ceil(log(leaf pages) / log(fanout))\n\n")
		fmt.Fprint(w, "| | low | middle | high | depth | inner pages |\n|---|---|---|---|---|---|\n")
		var sum, base [3]float64
		var inner float64
		for _, r := range last.Rels {
			var s [3]float64
			s[0], s[1], s[2] = r.size(last.rows(r, n))
			for i := range s {
				sum[i] += s[i]
				if !strings.Contains(r.Table, "sessions") && !strings.Contains(r.Table, "devices") {
					base[i] += s[i]
				}
			}
			depth, in := "", ""
			if r.Index {
				l, _ := tree(s[0]/page, r.fanout())
				h, p := tree(s[2]/page, r.fanout())
				inner += p * page
				depth, in = fmt.Sprintf("%d to %d", l, h), human(p*page)
			}
			fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", r.Name, human(s[0]), human(s[1]), human(s[2]), depth, in)
			if !r.Index && s[2]/page > tableMax {
				fmt.Fprintf(w, "| ^ over the limit of 32 TB for one table | | | | | |\n")
			}
		}
		fmt.Fprintf(w, "| **accounts only** | %s | %s | %s | | |\n", human(base[0]), human(base[1]), human(base[2]))
		fmt.Fprintf(w, "| **and 1 session and device for every %d users** | %s | %s | %s | | %s |\n\n", last.Every, human(sum[0]), human(sum[1]), human(sum[2]), human(inner))
		fmt.Fprintf(w, "- with a session and a device for everybody: %s to %s\n", human(base[0]+(sum[0]-base[0])*float64(last.Every)), human(base[2]+(sum[2]-base[2])*float64(last.Every)))
		fmt.Fprint(w, reads)
		if last.CreateSec > 0 {
			slow := last.CreateSec
			if len(steps) > 1 {
				slow = trend(steps[len(steps)-2], last, n)
			}
			fmt.Fprintf(w, "- without passwords: %.1f days at the measured %.0f a second, %.1f days at %.0f a second, if the loss between the last two sizes goes on\n",
				days(n, last.CreateSec), last.CreateSec, days(n, slow), slow)
		}
		if last.HashSec > 0 {
			fmt.Fprintf(w, "- hashing alone at %.0f ms:", last.HashSec*1000)
			for _, c := range []float64{32, 256, 1024} {
				fmt.Fprintf(w, " %.0f cores %.1f days;", c, hashDays(n, last.HashSec, c))
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "- transaction ids: %.1f times around the 32-bit counter, %.0f vacuums against wraparound for every table\n",
			n*last.XIDs/(1<<32), n*last.XIDs/freezeAge)
		fmt.Fprintf(w, "- multixact members: %.1f times around the 32-bit counter\n", n*last.Members/(1<<32))
		fmt.Fprintf(w, "- WAL: %s\n", human(n*last.WAL))
		fmt.Fprintf(w, "- encryptions (email, password): %.0f, that is %.1f times the limit of 2^31 for one key\n", 2*n, 2*n/gcmLimit)
		fmt.Fprintf(w, "- one Purge that finds nothing, if it grows like the tables: %s\n",
			time.Duration(last.PurgeSec*n/float64(last.Users)*1e9).Round(time.Second))
		fmt.Fprintf(w, "- chance of two equal hashes (256 bits) %.0e, of two equal ids at 10000 a second %.0e\n", sameHash(n, 256), sameUUID(n, 1e4))
	}
}
