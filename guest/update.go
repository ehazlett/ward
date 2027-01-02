package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// Where updates come from. Nothing outside this file can change it, as that would let others choose what
	// root installs.
	site = "https://github.com/ehazlett/ward"
	// What a release has: the client for each architecture, and a line of shasum -a 256 for each.
	checksums = "ward-linux.sha256"
	// The most that is read of each, and how long all of it may take.
	longestChecksums, longestClient = 64 << 10, 64 << 20
	updatePatience                  = 5 * time.Minute
	// How long the new client has to say its version.
	tryPatience = 10 * time.Second
)

// updater replaces the installed client with the one of the latest release. Tests fill in other values.
type updater struct {
	site, version, system, arch string
	// path is the client's file, and may be a link to it.
	path string
	uid  int
	// roots are the certificates to trust: the system's, if nil.
	roots *x509.CertPool
}

func newUpdater() (updater, error) {
	path, err := os.Executable()
	return updater{site: site, version: version, system: runtime.GOOS, arch: runtime.GOARCH, path: path, uid: os.Geteuid()}, err
}

func (u updater) releases() string { return u.site + "/releases" }

// update gives back what to say once it is done. Until the last step, the installed client stays as it is.
func (u updater) update() (string, error) {
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	// Under nohup it goes on when the connection drops.
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	person, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()
	ctx, cancel := context.WithTimeout(person, updatePatience)
	defer cancel()

	said, err := u.replace(ctx)
	switch {
	case err == nil:
		return said, nil
	case person.Err() != nil:
		return "", errors.New("stopped. Nothing was changed.")
	case ctx.Err() != nil:
		return "", fmt.Errorf("the update took more than %v, so it was stopped. Nothing was changed.", updatePatience)
	}
	return "", err
}

func (u updater) replace(ctx context.Context) (string, error) {
	if u.system != "linux" {
		return "", fmt.Errorf("this client only updates itself on Linux, and this is %s.", u.system)
	}
	if u.arch != "arm64" && u.arch != "amd64" {
		return "", fmt.Errorf("there are no releases for %s. What there is: %s", u.arch, u.releases())
	}
	m := released.FindStringSubmatch(u.version)
	if m == nil {
		return "", fmt.Errorf("this client is not from a release (%s), so it does not update itself. Releases are at %s", u.version, u.releases())
	}
	installed := m[1]
	latest, err := u.latest(ctx)
	if err != nil {
		return "", err
	}
	switch slices.Compare(numbers(installed), numbers(latest)) {
	case 0:
		return fmt.Sprintf("Ward %s is the latest version.\n", installed), nil
	case 1:
		return fmt.Sprintf("Ward %s is newer than the latest release, %s.\n", installed, latest), nil
	}

	// A link stays one: what it leads to is replaced.
	path, err := filepath.EvalSymlinks(u.path)
	if err != nil {
		return "", err
	}
	old, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	// Made before anything is downloaded, so that missing permission shows at once.
	file, err := os.CreateTemp(filepath.Dir(path), ".ward.new-*")
	if err != nil {
		return "", u.denied(err, path)
	}
	// Once it is renamed, there is nothing left to remove.
	defer os.Remove(file.Name())
	defer file.Close()

	name := "ward-linux-" + u.arch
	from := u.releases() + "/download/v" + latest + "/"
	var lines bytes.Buffer
	if err := u.download(ctx, from+checksums, &lines, longestChecksums); err != nil {
		return "", err
	}
	want, err := checksum(lines.String(), name)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	if err := u.download(ctx, from+name, io.MultiWriter(file, hash), longestClient); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return "", fmt.Errorf("%s is not what its checksum says, so it was not installed.", name)
	}

	if err := keepOwner(file, old); err != nil {
		return "", u.denied(err, path)
	}
	if err := file.Chmod(old.Mode() & 0o777); err != nil {
		return "", u.denied(err, path)
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := try(ctx, file.Name(), latest); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return "", u.denied(err, path)
	}
	return fmt.Sprintf("Updated Ward from %s to %s.\n", installed, latest), nil
}

// released is what a release's version looks like, as scripts/build-guest.sh sets it.
var released = regexp.MustCompile(`^([0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9})( \([0-9a-f]+\))?$`)

// numbers takes what released matched.
func numbers(version string) []int {
	var out []int
	for _, part := range strings.Split(version, ".") {
		n, _ := strconv.Atoi(part)
		out = append(out, n)
	}
	return out
}

// client checks certificates, and only ever uses HTTPS.
func (u updater) client() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: u.roots}
	return &http.Client{Transport: transport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return errors.New("it leads to an address that is not HTTPS")
		}
		if len(via) >= 10 {
			return errors.New("it leads from one address to another without end")
		}
		return nil
	}}
}

var tag = regexp.MustCompile(`/releases/tag/v([0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9})$`)

// latest reads the version from where GitHub's page for the latest release leads. Its API would do too, but
// limits how often the VMs behind one address may ask.
func (u updater) latest(ctx context.Context) (string, error) {
	client := u.client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r, err := fetch(ctx, client, u.releases()+"/latest")
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode >= 400 {
		return "", fmt.Errorf("%s/latest answered %s.", u.releases(), r.Status)
	}
	m := tag.FindStringSubmatch(r.Header.Get("Location"))
	if r.StatusCode < 300 || m == nil {
		return "", fmt.Errorf("could not tell which version is the latest. If this goes on, replace this client by hand with one from %s", u.releases())
	}
	return m[1], nil
}

func (u updater) download(ctx context.Context, url string, to io.Writer, most int64) error {
	r, err := fetch(ctx, u.client(), url)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s.", url, r.Status)
	}
	n, err := io.Copy(to, io.LimitReader(r.Body, most+1))
	if err != nil {
		return fmt.Errorf("could not download %s: %w", url, err)
	}
	if n > most {
		return fmt.Errorf("%s is larger than a release can be, so it was not installed.", url)
	}
	return nil
}

func fetch(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	r, err := client.Do(q)
	var unknown x509.UnknownAuthorityError
	var roots x509.SystemRootsError
	if errors.As(err, &unknown) || errors.As(err, &roots) {
		err = fmt.Errorf("%w\nIf this system has no certificates, install its ca-certificates package.", err)
	}
	return r, err
}

// checksum finds the one for a file in the output of shasum -a 256.
func checksum(lines, name string) (string, error) {
	var found []string
	for _, line := range strings.Split(lines, "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			found = append(found, strings.ToLower(f[0]))
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%s has %d checksums for %s and not one, so nothing was installed.", checksums, len(found), name)
	}
	return found[0], nil
}

// keepOwner gives a file the owner and group of another, if it has different ones.
func keepOwner(file *os.File, old fs.FileInfo) error {
	now, err := file.Stat()
	if err != nil {
		return err
	}
	is, ok := now.Sys().(*syscall.Stat_t)
	was, okay := old.Sys().(*syscall.Stat_t)
	if !ok || !okay || is.Uid == was.Uid && is.Gid == was.Gid {
		return nil
	}
	return file.Chown(int(was.Uid), int(was.Gid))
}

// try runs the new client before it replaces one that works.
func try(ctx context.Context, path, version string) error {
	ctx, cancel := context.WithTimeout(ctx, tryPatience)
	defer cancel()
	c := exec.CommandContext(ctx, path, "version")
	c.WaitDelay = time.Second // For what it may have started that keeps its output open.
	out, err := c.Output()
	if err != nil {
		return fmt.Errorf("the new client does not run here, so it was not installed: %w", err)
	}
	if !strings.HasPrefix(string(out), "ward "+version+" (") {
		return fmt.Errorf("the new client does not say that it is %s, so it was not installed.", version)
	}
	return nil
}

var plain = regexp.MustCompile(`^[A-Za-z0-9._@/+-]+$`)

// denied adds to an error for missing permission how to get it. Root has it all, so there it is something else.
func (u updater) denied(err error, path string) error {
	if !errors.Is(err, fs.ErrPermission) || u.uid == 0 {
		return err
	}
	if !plain.MatchString(path) {
		path = "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
	}
	// sudo drops these unless told. Only the names, as a proxy's address may have a password in it.
	var keep []string
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		if os.Getenv(name) != "" {
			keep = append(keep, name)
		}
	}
	sudo := "sudo "
	if len(keep) > 0 {
		sudo += "--preserve-env=" + strings.Join(keep, ",") + " "
	}
	return fmt.Errorf("%w\nThis user may not replace the client. Run: %s%s update", err, sudo, path)
}
