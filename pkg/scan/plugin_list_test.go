package scan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// TestAllServicePluginsRegistered guards against a recurring bug: a service
// plugin is implemented with an init() that calls plugins.RegisterPlugin, but
// its package is never blank-imported in plugin_list.go, so init() never runs
// and the plugin is silently disabled. For every package under
// pkg/plugins/services that contains a RegisterPlugin call, this test asserts
// the package is blank-imported (name "_") in plugin_list.go. Comments and
// other non-import text do not count.
func TestAllServicePluginsRegistered(t *testing.T) {
	const importPrefix = "github.com/praetorian-inc/nerva/pkg/plugins/services/"
	servicesDir := filepath.Join("..", "plugins", "services")

	listBytes, err := os.ReadFile("plugin_list.go")
	if err != nil {
		t.Fatalf("read plugin_list.go: %v", err)
	}

	walkServiceSources(t, func(path string, src []byte) {
		calls, err := sourceCallsRegisterPlugin(path, src)
		require.NoError(t, err)
		if !calls {
			return
		}
		rel, err := filepath.Rel(servicesDir, filepath.Dir(path))
		require.NoError(t, err)
		importPath := importPrefix + filepath.ToSlash(rel)
		blank, err := hasBlankImport("plugin_list.go", listBytes, importPath)
		require.NoError(t, err)
		if !blank {
			t.Errorf("service package %q calls plugins.RegisterPlugin but is not blank-imported in pkg/scan/plugin_list.go; add:\n\t_ %q", rel, importPath)
		}
	})
}

// walkServiceSources calls visit for every non-test Go file under
// pkg/plugins/services, skipping testdata.
func walkServiceSources(t *testing.T, visit func(path string, src []byte)) {
	t.Helper()
	servicesDir := filepath.Join("..", "plugins", "services")
	err := filepath.WalkDir(servicesDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		visit(path, src)
		return nil
	})
	require.NoError(t, err, "walk %s", servicesDir)
}

// A plugin that opens its own socket bypasses --proxy and the engine's dialer.
func TestServicePluginsDoNotDialDirectly(t *testing.T) {
	walkServiceSources(t, func(path string, src []byte) {
		refs, err := directDialRefs(path, src)
		require.NoError(t, err)
		for _, ref := range refs {
			t.Errorf("%s opens its own socket, bypassing --proxy; use the conn it was given, Target.FollowupTCP, FollowupService, FollowupUDP or DialFollowup", ref)
		}
	})
}

func TestDirectDialRefs(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want bool
	}{
		{name: "plain", src: `import "net"; func f() { net.DialTimeout("tcp", "", 0) }`, want: true},
		{name: "aliased", src: `import t "crypto/tls"; func f() { t.DialWithDialer(nil, "tcp", "", nil) }`, want: true},
		{name: "dot import", src: `import . "net"; func f() { Dial("tcp", "") }`, want: true},
		{name: "tls.Dialer literal", src: `import "crypto/tls"; var d = &tls.Dialer{}`, want: true},
		{name: "unconnected socket", src: `import "net"; func f() { net.ListenPacket("udp", ":0") }`, want: true},
		{name: "http helper", src: `import "net/http"; func f() { http.Get("http://x") }`, want: true},
		{name: "http default client", src: `import "net/http"; var c = http.DefaultClient`, want: true},
		{name: "ssh dial", src: `import "golang.org/x/crypto/ssh"; func f() { ssh.Dial("tcp", "", nil) }`, want: true},
		{name: "grpc client", src: `import "google.golang.org/grpc"; func f() { grpc.NewClient("x") }`, want: true},
		{name: "grpc dial", src: `import "google.golang.org/grpc"; func f() { grpc.DialContext(nil, "x") }`, want: true},
		{name: "ssh over a given conn", src: `import "golang.org/x/crypto/ssh"; func f() { ssh.NewClientConn(nil, "", nil); ssh.NewClient(nil, nil, nil) }`},
		{name: "http over a given transport", src: `import "net/http"; func f(rt http.RoundTripper) { http.NewRequest("GET", "", nil); _ = http.Client{Transport: rt} }`},
		{name: "grpc dial option", src: `import "google.golang.org/grpc"; var o []grpc.DialOption`},
		{name: "comment only", src: `import "net"; var _ net.Conn // net.Dial("tcp", "")`},
		{name: "target.DialTCP", src: `import "net"; var _ net.Conn; func f(target T) { target.DialTCP("", 0) }`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			refs, err := directDialRefs("svc.go", []byte("package svc; "+test.src))
			require.NoError(t, err)
			assert.Equal(t, test.want, len(refs) > 0, "refs: %v", refs)
		})
	}
}

// dialers maps a package to its members that open a socket of their own.
var dialers = map[string]*regexp.Regexp{
	"net":                     regexp.MustCompile(`^(Dial|Listen)`),
	"crypto/tls":              regexp.MustCompile(`^(Dial|Listen)`),
	"net/http":                regexp.MustCompile(`^(Get|Head|Post|PostForm|DefaultClient|DefaultTransport)$`),
	"golang.org/x/crypto/ssh": regexp.MustCompile(`^Dial`),
	// Not ^Dial: grpc.DialOption is only a type.
	"google.golang.org/grpc": regexp.MustCompile(`^(Dial|DialContext|NewClient)$`),
}

// directDialRefs returns the position of every reference in src to a member
// listed in dialers, and of every dot import of such a package.
func directDialRefs(filename string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var refs []string
	names := map[string]*regexp.Regexp{} // by local package name
	for _, imp := range f.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		members, ok := dialers[importPath]
		if !ok {
			continue
		}
		name := path.Base(importPath)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "." {
			refs = append(refs, fset.Position(imp.Pos()).String()+" dot import of "+importPath)
		}
		names[name] = members
	}

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && names[pkg.Name] != nil && names[pkg.Name].MatchString(sel.Sel.Name) {
			refs = append(refs, fset.Position(sel.Pos()).String()+" "+sel.Sel.Name)
		}
		return true
	})
	return refs, nil
}

// The fast lane runs claimants of a port in Priority() order and stops at the
// first detection, so a second claimant of 9229 with a lower priority could
// silently displace nodeinspector.
func TestNodeInspectorIsSoleTCPClaimantOfPort9229(t *testing.T) {
	var claimants []string
	for _, plugin := range plugins.Plugins[plugins.TCP] {
		if plugin.PortPriority(9229) {
			claimants = append(claimants, plugin.Name())
		}
	}

	assert.Equal(t, []string{plugins.ProtoNodeInspector}, claimants)
}

func TestCommentedImportPathNotCounted(t *testing.T) {
	const importPath = "github.com/praetorian-inc/nerva/pkg/plugins/services/example"
	commented := "package scan\n\n// _ \"" + importPath + "\"\n"
	got, err := hasBlankImport("plugin_list.go", []byte(commented), importPath)
	require.NoError(t, err)
	assert.False(t, got)

	named := "package scan\n\nimport svc \"" + importPath + "\"\n"
	got, err = hasBlankImport("plugin_list.go", []byte(named), importPath)
	require.NoError(t, err)
	assert.False(t, got)

	blank := "package scan\n\nimport _ \"" + importPath + "\"\n"
	got, err = hasBlankImport("plugin_list.go", []byte(blank), importPath)
	require.NoError(t, err)
	assert.True(t, got)
}

func TestCommentedRegisterPluginNotCall(t *testing.T) {
	commented := "package svc\n\n// plugins.RegisterPlugin(\n"
	got, err := sourceCallsRegisterPlugin("svc.go", []byte(commented))
	require.NoError(t, err)
	assert.False(t, got)

	called := "package svc\n\nfunc init() { plugins.RegisterPlugin(nil) }\n"
	got, err = sourceCallsRegisterPlugin("svc.go", []byte(called))
	require.NoError(t, err)
	assert.True(t, got)
}

func sourceCallsRegisterPlugin(filename string, src []byte) (bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.SkipObjectResolution)
	if err != nil {
		return false, err
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if isRegisterPluginCall(call.Fun) {
			found = true
			return false
		}
		return true
	})
	return found, nil
}

func isRegisterPluginCall(fun ast.Expr) bool {
	switch fn := fun.(type) {
	case *ast.Ident:
		return fn.Name == "RegisterPlugin"
	case *ast.SelectorExpr:
		return fn.Sel.Name == "RegisterPlugin"
	default:
		return false
	}
}

func hasBlankImport(filename string, src []byte, importPath string) (bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.SkipObjectResolution)
	if err != nil {
		return false, err
	}
	for _, imp := range f.Imports {
		if imp.Name == nil || imp.Name.Name != "_" {
			continue
		}
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return false, err
		}
		if path == importPath {
			return true, nil
		}
	}
	return false, nil
}
