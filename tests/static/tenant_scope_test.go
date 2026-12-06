// Package static holds source-level checks that need no database.
package static

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// tenantTables are the tenant-owned tables (docs/database.md). Every
// statement that touches one must constrain or carry tenant_id.
var tenantTables = []string{"tenant_users", "roles", "role_permissions", "user_roles", "sessions", "refresh_tokens", "audit_logs"}

var sqlMethods = map[string]bool{"ExecContext": true, "QueryContext": true, "QueryRowContext": true}

// TestTenantOwnedQueriesMentionTenantID parses every non-test Go file under
// internal/ and resolves the SQL text passed to ExecContext, QueryContext
// and QueryRowContext (string literals, package constants and their
// concatenations). A statement that names a tenant-owned table without
// tenant_id fails the test, as does SQL the test cannot resolve, so new
// repository code stays statically checkable (ADR 0006).
//
// This is a guard against omissions, not a proof: the PostgreSQL isolation
// tests check behavior.
func TestTenantOwnedQueriesMentionTenantID(t *testing.T) {
	root := filepath.Join("..", "..", "internal")
	tables := make([]*regexp.Regexp, 0, len(tenantTables))
	for _, name := range tenantTables {
		tables = append(tables, regexp.MustCompile(`\b`+name+`\b`))
	}
	checked := 0

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Migration runner SQL is schema DDL, not tenant data access.
			if d.Name() == "migrate" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		consts := stringConsts(file)
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !sqlMethods[sel.Sel.Name] || len(call.Args) < 2 {
				return true
			}
			pos := fset.Position(call.Pos())
			query, ok := resolve(call.Args[1], consts)
			if !ok {
				t.Errorf("%s: cannot resolve the SQL passed to %s; use literals or constants", pos, sel.Sel.Name)
				return true
			}
			checked++
			for i, re := range tables {
				if re.MatchString(query) && !strings.Contains(query, "tenant_id") {
					t.Errorf("%s: statement touches %s without tenant_id:\n%s", pos, tenantTables[i], strings.Join(strings.Fields(query), " "))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 20 {
		t.Fatalf("checked only %d statements; the walk is not finding repository code", checked)
	}
}

// stringConsts collects package-level string constants declared in file.
func stringConsts(file *ast.File) map[string]ast.Expr {
	out := map[string]ast.Expr{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					out[name.Name] = vs.Values[i]
				}
			}
		}
	}
	return out
}

func resolve(e ast.Expr, consts map[string]ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.Ident:
		c, ok := consts[v.Name]
		if !ok {
			return "", false
		}
		return resolve(c, consts)
	case *ast.ParenExpr:
		return resolve(v.X, consts)
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		l, ok := resolve(v.X, consts)
		if !ok {
			return "", false
		}
		r, ok := resolve(v.Y, consts)
		return l + r, ok
	}
	return "", false
}
