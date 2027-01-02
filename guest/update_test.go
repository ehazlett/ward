package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const oldClient = "#!/bin/sh\necho old\n"

// client is a stand-in for a release's client, which says it is a version.
func client(version string) string {
	return fmt.Sprintf("#!/bin/sh\n[ \"$1\" = version ] && echo 'ward %s (abc1234)'\n", version)
}

func sum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// github is a release on a server of this test's own, and an installed client to update from it.
type github struct {
	*httptest.Server
	u updater
	// What is served at each path, and what was asked for.
	serve map[string]http.HandlerFunc
	asked []string
}

func text(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(s)) }
}

const latest, files = "/releases/latest", "/releases/download/v1.10.0/"

func release(t *testing.T) *github {
	t.Helper()
	g := &github{serve: map[string]http.HandlerFunc{}}
	g.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.asked = append(g.asked, r.URL.Path)
		if h := g.serve[r.URL.Path]; h != nil {
			h(w, r)
		} else {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.Close)
	g.serve[latest] = http.RedirectHandler(g.URL+"/releases/tag/v1.10.0", http.StatusFound).ServeHTTP
	arm, amd := client("1.10.0")+"# arm64\n", client("1.10.0")+"# amd64\n"
	g.serve[files+"ward-linux-arm64"], g.serve[files+"ward-linux-amd64"] = text(arm), text(amd)
	g.serve[files+checksums] = text(sum(arm) + "  ward-linux-arm64\n" + sum(amd) + "  ward-linux-amd64\n")

	path := filepath.Join(t.TempDir(), "ward")
	if err := os.WriteFile(path, []byte(oldClient), 0o755); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(g.Certificate())
	g.u = updater{site: g.URL, version: "1.9.0 (abc1234)", system: "linux", arch: "arm64", path: path, uid: 1000, roots: roots}
	return g
}

// untouched checks that an update failed and left nothing behind, and gives back why it failed.
func (g *github) untouched(t *testing.T) string {
	t.Helper()
	said, err := g.u.update()
	if err == nil {
		t.Fatalf("it said %q", said)
	}
	g.same(t)
	return err.Error()
}

func (g *github) same(t *testing.T) {
	t.Helper()
	if now, err := os.ReadFile(g.u.path); err != nil || string(now) != oldClient {
		t.Errorf("the client is %q, %v", now, err)
	}
	g.alone(t)
}

func (g *github) alone(t *testing.T) {
	t.Helper()
	path, _ := filepath.EvalSymlinks(g.u.path)
	if all, err := os.ReadDir(filepath.Dir(path)); err != nil || len(all) != 1 {
		t.Errorf("there are other files: %v, %v", all, err)
	}
}

func TestUpdate(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		for _, mode := range []os.FileMode{0o755, 0o700, 0o775} {
			t.Run(fmt.Sprint(arch, mode), func(t *testing.T) {
				g := release(t)
				g.u.arch = arch
				file := g.u.path
				if err := os.Chmod(file, mode); err != nil {
					t.Fatal(err)
				}
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(file, link); err != nil {
					t.Fatal(err)
				}
				g.u.path = link
				said, err := g.u.update()
				if err != nil || said != "Updated Ward from 1.9.0 to 1.10.0.\n" {
					t.Fatalf("it said %q, %v", said, err)
				}
				if now, _ := os.ReadFile(file); string(now) != client("1.10.0")+"# "+arch+"\n" {
					t.Errorf("the client is %q", now)
				}
				if to, err := os.Readlink(link); err != nil || to != file {
					t.Errorf("the link leads to %q, %v", to, err)
				}
				if i, _ := os.Stat(file); i.Mode() != mode {
					t.Errorf("its mode is %v", i.Mode())
				}
				g.alone(t)
			})
		}
	}
}

// Root can give files away, and others can only change the group, to one of theirs.
func TestUpdateKeepsTheOwner(t *testing.T) {
	g := release(t)
	uid, gid := 12345, 12345
	if os.Getuid() != 0 {
		uid = os.Getuid()
		i, err := os.Stat(g.u.path)
		if err != nil {
			t.Fatal(err)
		}
		groups, _ := os.Getgroups()
		at := slices.IndexFunc(groups, func(n int) bool { return n != int(i.Sys().(*syscall.Stat_t).Gid) })
		if at < 0 {
			t.Skip("this user is in no other group")
		}
		gid = groups[at]
	}
	if err := os.Chown(g.u.path, uid, gid); err != nil {
		t.Fatal(err)
	}
	if _, err := g.u.update(); err != nil {
		t.Fatal(err)
	}
	i, err := os.Stat(g.u.path)
	if err != nil {
		t.Fatal(err)
	}
	if s := i.Sys().(*syscall.Stat_t); int(s.Uid) != uid || int(s.Gid) != gid {
		t.Errorf("it belongs to %d:%d, not %d:%d", s.Uid, s.Gid, uid, gid)
	}
}

func TestNothingNewer(t *testing.T) {
	for version, want := range map[string]string{
		"1.10.0 (abc1234)": "Ward 1.10.0 is the latest version.\n",
		"1.10.0":           "Ward 1.10.0 is the latest version.\n",
		"1.10.1 (abc1234)": "Ward 1.10.1 is newer than the latest release, 1.10.0.\n",
		"2.0.0 (abc1234)":  "Ward 2.0.0 is newer than the latest release, 1.10.0.\n",
	} {
		t.Run(version, func(t *testing.T) {
			g := release(t)
			g.u.version = version
			if said, err := g.u.update(); err != nil || said != want {
				t.Errorf("it said %q, %v", said, err)
			}
			g.same(t)
			if !slices.Equal(g.asked, []string{latest}) {
				t.Errorf("it asked for %v", g.asked)
			}
		})
	}
}

func TestFailedUpdates(t *testing.T) {
	arm := files + "ward-linux-arm64"
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	// is serves a client with the checksum that goes with it.
	is := func(g *github, c string) {
		g.serve[arm], g.serve[files+checksums] = text(c), text(sum(c)+"  ward-linux-arm64\n")
	}
	leads := func(to string) func(*github) {
		return func(g *github) { g.serve[latest] = http.RedirectHandler(to, http.StatusFound).ServeHTTP }
	}
	for name, c := range map[string]struct {
		change func(g *github)
		want   string
	}{
		"nobody there":        {func(g *github) { g.Close() }, "refused"},
		"latest is an error":  {func(g *github) { g.serve[latest] = status(503) }, "503"},
		"latest is a page":    {func(g *github) { g.serve[latest] = text("hello") }, "/releases"},
		"latest is no tag":    {leads("/releases"), "by hand"},
		"latest is odd":       {leads("/releases/tag/v1.10.0-rc1"), "by hand"},
		"latest is a word":    {leads("/releases/tag/next"), "by hand"},
		"latest has more":     {leads("/releases/tag/v1.10.0/../x"), "by hand"},
		"repository moved":    {leads("https://github.com/someone/else/releases/latest"), "by hand"},
		"no checksums":        {func(g *github) { delete(g.serve, files+checksums) }, "404"},
		"checksums too long":  {func(g *github) { g.serve[files+checksums] = text(strings.Repeat("x", longestChecksums+1)) }, "larger"},
		"no checksum":         {func(g *github) { g.serve[files+checksums] = text(sum("x") + "  ward-linux-amd64\n") }, "0 checksums"},
		"two checksums":       {func(g *github) { l := sum("x") + "  ward-linux-arm64\n"; g.serve[files+checksums] = text(l + l) }, "2 checksums"},
		"a different one":     {func(g *github) { g.serve[arm] = text(client("1.10.0")) }, "not what its checksum says"},
		"no client":           {func(g *github) { delete(g.serve, arm) }, "404"},
		"a client with a 206": {func(g *github) { g.serve[arm] = status(206) }, "206"},
		"cut short": {func(g *github) {
			g.serve[arm] = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "1000")
				w.Write([]byte("#!/bin/sh\n"))
			}
		}, "could not download"},
		"too large": {func(g *github) {
			g.serve[arm] = func(w http.ResponseWriter, _ *http.Request) {
				for block, n := make([]byte, 1<<20), 0; n <= longestClient; n += len(block) {
					if _, err := w.Write(block); err != nil {
						return
					}
				}
			}
		}, "larger"},
		"does not run":    {func(g *github) { is(g, "\x7fELF not really") }, "does not run"},
		"fails":           {func(g *github) { is(g, client("1.10.0")+"exit 1\n") }, "does not run"},
		"another version": {func(g *github) { is(g, client("1.10.01")) }, "does not say that it is 1.10.0"},
		"says nothing":    {func(g *github) { is(g, "#!/bin/sh\n") }, "does not say that it is 1.10.0"},
	} {
		t.Run(name, func(t *testing.T) {
			g := release(t)
			c.change(g)
			if why := g.untouched(t); !strings.Contains(why, c.want) {
				t.Errorf("it said %q, which lacks %q", why, c.want)
			}
		})
	}
}

func TestStoppedUpdates(t *testing.T) {
	for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(s.String(), func(t *testing.T) {
			g := release(t)
			arm := files + "ward-linux-arm64"
			g.serve[arm] = func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("#!/bin/sh\n"))
				w.(http.Flusher).Flush()
				syscall.Kill(os.Getpid(), s)
				<-r.Context().Done()
			}
			start := time.Now()
			if why := g.untouched(t); !strings.Contains(why, "stopped") {
				t.Errorf("it said %q", why)
			}
			if !slices.Contains(g.asked, arm) || time.Since(start) > 10*time.Second {
				t.Errorf("it did not stop during the download: %v", g.asked)
			}
		})
	}
}

// The new client is there by then, and is being tried.
func TestStoppedWhileTryingTheNewClient(t *testing.T) {
	g := release(t)
	c := "#!/bin/sh\nkill -TERM $PPID\nsleep 20\necho 'ward 1.10.0 (abc1234)'\n"
	g.serve[files+"ward-linux-arm64"], g.serve[files+checksums] = text(c), text(sum(c)+"  ward-linux-arm64\n")
	start := time.Now()
	if why := g.untouched(t); !strings.Contains(why, "stopped") || time.Since(start) > 10*time.Second {
		t.Errorf("it said %q after %v", why, time.Since(start))
	}
}

func TestNoPermission(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere, so this takes another user")
	}
	g := release(t)
	dir := filepath.Dir(g.u.path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	real, _ := filepath.EvalSymlinks(g.u.path)
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(name, "")
	}
	if why := g.untouched(t); !strings.HasSuffix(why, "Run: sudo "+real+" update") {
		t.Errorf("it said %q", why)
	}
	if !slices.Equal(g.asked, []string{latest}) {
		t.Errorf("it asked for %v", g.asked)
	}
}

func TestWhatDeniedSays(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(name, "")
	}
	no := &fs.PathError{Op: "open", Path: "x", Err: syscall.EPERM}
	user, root := updater{uid: 1000}, updater{uid: 0}
	if got := user.denied(no, "/a b/it's").Error(); !strings.HasSuffix(got, `Run: sudo '/a b/it'\''s' update`) {
		t.Errorf("it said %q", got)
	}
	t.Setenv("HTTPS_PROXY", "http://me:secret@proxy")
	t.Setenv("no_proxy", "localhost")
	if got := user.denied(no, "/w").Error(); !strings.HasSuffix(got, "Run: sudo --preserve-env=HTTPS_PROXY,no_proxy /w update") || strings.Contains(got, "secret") {
		t.Errorf("it said %q", got)
	}
	if got := root.denied(no, "/w"); got != error(no) {
		t.Errorf("root was told %q", got)
	}
	if other := errors.New("read-only"); user.denied(other, "/w") != other {
		t.Error("another error got advice")
	}
}

// These use the client that releases have, with at most the test server's certificate added.
func TestOnlyCheckedHTTPS(t *testing.T) {
	t.Run("a certificate that nobody vouches for", func(t *testing.T) {
		g := release(t)
		g.u.roots = nil
		if why := g.untouched(t); !strings.Contains(why, "certificate") || len(g.asked) != 0 {
			t.Errorf("it said %q, and asked for %v", why, g.asked)
		}
		g.u.roots = x509.NewCertPool()
		if why := g.untouched(t); !strings.Contains(why, "ca-certificates") {
			t.Errorf("it said %q", why)
		}
	})
	arm := files + "ward-linux-arm64"
	for _, path := range []string{arm, files + checksums} {
		t.Run("a redirect to HTTP of "+filepath.Base(path), func(t *testing.T) {
			g := release(t)
			reached := false
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true }))
			defer plain.Close()
			g.serve[path] = http.RedirectHandler(plain.URL, http.StatusFound).ServeHTTP
			if why := g.untouched(t); !strings.Contains(why, "not HTTPS") || reached {
				t.Errorf("it said %q, reached: %v", why, reached)
			}
		})
	}
	t.Run("redirects without end", func(t *testing.T) {
		g := release(t)
		g.serve[arm] = http.RedirectHandler(arm, http.StatusFound).ServeHTTP
		if why := g.untouched(t); !strings.Contains(why, "without end") {
			t.Errorf("it said %q", why)
		}
	})
	t.Run("a redirect to HTTPS, as GitHub does", func(t *testing.T) {
		g := release(t)
		g.serve["/elsewhere"] = g.serve[arm]
		g.serve[arm] = http.RedirectHandler("/elsewhere", http.StatusFound).ServeHTTP
		if _, err := g.u.update(); err != nil {
			t.Error(err)
		}
	})
}

func TestUpdateRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		change func(u *updater)
		want   string
	}{
		"source":      {func(u *updater) { u.version = "built from source" }, "not from a release"},
		"two numbers": {func(u *updater) { u.version = "1.9" }, "not from a release"},
		"more":        {func(u *updater) { u.version = "1.9.0 (abc) x" }, "not from a release"},
		"a Mac":       {func(u *updater) { u.system = "darwin" }, "darwin"},
		"riscv64":     {func(u *updater) { u.arch = "riscv64" }, "riscv64"},
	} {
		t.Run(name, func(t *testing.T) {
			g := release(t)
			c.change(&g.u)
			if why := g.untouched(t); !strings.Contains(why, c.want) || len(g.asked) != 0 {
				t.Errorf("it said %q, and asked for %v", why, g.asked)
			}
		})
	}
}

func TestUpdateCommand(t *testing.T) {
	for _, args := range [][]string{{"update", "x"}, {"update", "--help"}, {"update", "--", "x"}} {
		if code, out, errs := call(args...); code != exitUsage || out != "" || errs != usage {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	// This test's program is built from source, so it goes no further than that.
	if code, out, errs := call("update"); code != exitOther || out != "" || !strings.HasPrefix(errs, "ward: this client ") {
		t.Errorf("%d %q %q", code, out, errs)
	}
	if !strings.Contains(usage, "ward update ") {
		t.Error("the help lacks it")
	}
}
