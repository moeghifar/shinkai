package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Statement is one SQL text of the product.
type Statement struct {
	Line int
	SQL  string
}

var isSQL = regexp.MustCompile(`(?is)\A\s*(--[^\n]*\n\s*)?(SELECT|INSERT|UPDATE|DELETE|WITH)\s`)

// statements reads every SQL text from a Go file: the arguments of calls and the lists of texts. It puts together
// constants, variables and functions that only return one text. unread are places that can't be put together.
func statements(file string) (out []Statement, unread []string, err error) {
	set := token.NewFileSet()
	f, err := parser.ParseFile(set, file, nil, 0)
	if err != nil {
		return nil, nil, err
	}
	names := map[string]ast.Expr{}
	funcs := map[string]*ast.FuncDecl{}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok {
					for i, n := range v.Names {
						if i < len(v.Values) {
							names[n.Name] = v.Values[i]
						}
					}
				}
			}
		case *ast.FuncDecl:
			if d.Recv == nil {
				funcs[d.Name.Name] = d
			}
		}
	}
	var text func(ast.Expr, map[string]ast.Expr) (string, bool)
	text = func(e ast.Expr, local map[string]ast.Expr) (string, bool) {
		switch e := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(e.Value)
			return s, err == nil && e.Kind == token.STRING
		case *ast.BinaryExpr:
			a, ok1 := text(e.X, local)
			b, ok2 := text(e.Y, local)
			return a + b, ok1 && ok2
		case *ast.Ident:
			if x := local[e.Name]; x != nil {
				return text(x, nil)
			}
			if x := names[e.Name]; x != nil {
				return text(x, nil)
			}
		case *ast.CallExpr:
			n, _ := e.Fun.(*ast.Ident)
			if n == nil || funcs[n.Name] == nil || len(funcs[n.Name].Body.List) != 1 {
				return "", false
			}
			fn, args := funcs[n.Name], map[string]ast.Expr{}
			for i, p := range fn.Type.Params.List {
				if len(p.Names) == 1 && i < len(e.Args) {
					args[p.Names[0].Name] = e.Args[i]
				}
			}
			if r, ok := fn.Body.List[0].(*ast.ReturnStmt); ok && len(r.Results) == 1 {
				return text(r.Results[0], args)
			}
		}
		return "", false
	}
	seen := map[string]bool{}
	add := func(e ast.Expr) {
		at := set.Position(e.Pos())
		if s, ok := text(e, nil); ok {
			if isSQL.MatchString(s) && !seen[s] {
				seen[s] = true
				out = append(out, Statement{at.Line, s})
			}
		} else if b, ok := e.(*ast.BinaryExpr); ok && b.Op == token.ADD {
			unread = append(unread, at.String())
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			for _, a := range n.Args {
				add(a)
			}
		case *ast.CompositeLit:
			for _, a := range n.Elts {
				add(a)
			}
		}
		return true
	})
	slices.SortFunc(out, func(a, b Statement) int { return a.Line - b.Line })
	return out, unread, nil
}

// plan is a part of the answer of EXPLAIN.
type plan struct {
	Type  string  `json:"Node Type"`
	Rel   string  `json:"Relation Name"`
	Index string  `json:"Index Name"`
	Cond  string  `json:"Index Cond"`
	Cost  float64 `json:"Total Cost"`
	Plans []plan  `json:"Plans"`
}

// scans are the parts that read a whole table or a whole index.
func (p plan) scans() (out []string) {
	whole := p.Type == "Seq Scan" || (p.Type == "Index Scan" || p.Type == "Index Only Scan" || p.Type == "Bitmap Index Scan") && p.Cond == ""
	if whole && p.Rel != "shinkai_keys" {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s on %s %s", p.Type, p.Rel, p.Index)))
	}
	for _, c := range p.Plans {
		out = append(out, c.scans()...)
	}
	return out
}

// smallTables gives the tables that -fill leaves empty enough rows for the planner to care, as after a busy day.
const smallTables = `
CREATE TEMP TABLE picked ON COMMIT DROP AS SELECT id, sha256(id::text::bytea) AS h, row_number() OVER () AS n FROM (SELECT id FROM shinkai_accounts LIMIT 50000) a;
INSERT INTO shinkai_attempts (kind, lookup_hash, tries, reset_at) SELECT 'identifier_password', h, 1, now() + interval '7 days' FROM picked;
INSERT INTO shinkai_logins (ticket_hash, account_id, login_version, first_method, device_type, device_key, expires_at)
    SELECT h, id, 1, 'identifier_password', 'web', decode(repeat('00', 65), 'hex'), now() + interval '15 min' - n * interval '1 s' FROM picked;
INSERT INTO shinkai_factors (id, account_id, kind, status, secret, key_id)
    SELECT id, id, 'totp', CASE WHEN n % 100 = 0 THEN 'pending' ELSE 'active' END, 'x', (SELECT min(id) FROM shinkai_keys) FROM picked;
INSERT INTO shinkai_recovery_codes (account_id, code_hash) SELECT id, h FROM picked;
INSERT INTO shinkai_otp (lookup_hash, lane, account_id, ticket_hash, channel, purpose, locale, status, next_at, requested_at, resend_at, day_start, day_sends)
    SELECT h, 'open', id, h, 'email', 'login', 'en', CASE WHEN n % 100 = 0 THEN 'waiting' ELSE 'sent' END, now(), now() - n * interval '1 s', now(), now(), 1 FROM picked;
INSERT INTO shinkai_notices (lookup_hash, name, account_id, address, key_id, locale, events, first_at, status, next_at, day_start)
    SELECT h, 'new_device', id, 'x', (SELECT min(id) FROM shinkai_keys), 'en', 1, now(), CASE WHEN n % 100 = 0 THEN 'waiting' ELSE 'sent' END, now() - n * interval '1 s', now() FROM picked;
ANALYZE shinkai_attempts, shinkai_logins, shinkai_factors, shinkai_recovery_codes, shinkai_otp, shinkai_notices`

// explain lists every statement whose plan reads a whole table or index, and whether an index could help at all.
// It changes nothing: the rows for the small tables are rolled back.
func explain(ctx context.Context, pool *pgxpool.Pool, list []Statement) (out []string, err error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, smallTables, pgx.QueryExecModeSimpleProtocol); err != nil {
		return nil, err
	}
	for _, s := range list {
		var found [2][]string
		var cost float64
		for i, mode := range []string{"on", "off"} {
			res := tx.Conn().PgConn().Exec(ctx, "SET LOCAL enable_seqscan = "+mode+"; EXPLAIN (GENERIC_PLAN, FORMAT JSON) "+s.SQL)
			all, err := res.ReadAll() // the simple protocol: $1 stays open
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", s.Line, err)
			}
			var top []struct{ Plan plan }
			if err := json.Unmarshal(all[1].Rows[0][0], &top); err != nil {
				return nil, err
			}
			found[i] = top[0].Plan.scans()
			if i == 0 {
				cost = top[0].Plan.Cost
			}
		}
		if len(found[0]) > 0 {
			help := "NO INDEX HELPS"
			if len(found[1]) == 0 {
				help = "an index exists, the planner prefers the scan here"
			}
			first := strings.Join(strings.Fields(s.SQL), " ")
			out = append(out, fmt.Sprintf("store_pgx.go:%d %s, %s, cost %.0f: %s", s.Line, strings.Join(found[0], ", "), help, cost, first[:min(len(first), 90)]))
		}
	}
	return out, nil
}
