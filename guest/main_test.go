package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stand answers one connection after another as Ward's socket would, and gives back what was asked.
func stand(t *testing.T, serve func(conn net.Conn)) <-chan string {
	t.Helper()
	// Not t.TempDir, which can be too long for a socket.
	dir, err := os.MkdirTemp("", "w")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	t.Setenv("WARD_SOCKET", path)
	asked := make(chan string, 16)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			asked <- line
			serve(conn)
			conn.Close()
		}
	}()
	return asked
}

func says(text string) func(net.Conn) { return func(c net.Conn) { c.Write([]byte(text)) } }

func call(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := run(args, &out, &errs, 2*time.Second)
	return code, out.String(), errs.String()
}

func TestValues(t *testing.T) {
	for name, value := range map[string]string{
		"plain": "hunter2", "empty": "", "lines": "a\nb\n", "quotes": `"a" \ 'b'`, "other": "grüße, 日本 \U0001F511 \u2028 \x01",
		"markup": "<a&b>", "long": strings.Repeat("x\n\"é", 1<<18),
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(map[string]string{"value": value})
			if err != nil {
				t.Fatal(err)
			}
			asked := stand(t, says(string(data)+"\n"))
			code, out, errs := call("get", "TOKEN")
			if code != 0 || out != value+"\n" || errs != "" {
				t.Fatalf("code %d, %d bytes, stderr %q", code, len(out), errs)
			}
			if got := <-asked; got != `{"v":1,"get":"TOKEN"}`+"\n" {
				t.Fatalf("asked %q", got)
			}
		})
	}
}

func TestFailures(t *testing.T) {
	for _, c := range []struct {
		answer string
		code   int
	}{
		{`{"error":"bad request"}` + "\n", 1}, {`{"error":"unavailable"}` + "\n", 1}, {`{"error":"busy"}` + "\n", 1},
		{`{"error":"not allowed"}` + "\n", 3}, {`{"error":"refused"}` + "\n", 4}, {`{"error":"timed out"}` + "\n", 5},
		{`{"error":"cannot ask"}` + "\n", 6}, {"", 7},
		// Cut short, or nothing that Ward would say.
		{`{"value":"hunt`, 1}, {`{"value":"hunter2"}`, 1}, {"{}\n", 1}, {"no\n", 1}, {`{"error":"new"}` + "\n", 1}, {`{"value":"a"}` + "\nmore", 1},
		{strings.Repeat("x", limit+2), 1},
	} {
		stand(t, says(c.answer))
		code, out, errs := call("get", "TOKEN")
		if code != c.code || out != "" || !strings.HasPrefix(errs, "ward: ") {
			t.Errorf("%.40q: code %d, stdout %q, stderr %q", c.answer, code, out, errs)
		}
	}
}

func TestNobodyThere(t *testing.T) {
	t.Setenv("WARD_SOCKET", filepath.Join(t.TempDir(), "none"))
	if code, out, errs := call("get", "TOKEN"); code != 7 || out != "" || !strings.Contains(errs, "nothing answers") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestNoAnswerInTime(t *testing.T) {
	gone := make(chan bool, 1)
	stand(t, func(c net.Conn) {
		// Its side stays open until it gives up.
		_, err := c.Read(make([]byte, 1))
		gone <- err != nil
	})
	var out, errs bytes.Buffer
	if code := run([]string{"get", "TOKEN"}, &out, &errs, 300*time.Millisecond); code != 5 || out.Len() != 0 {
		t.Fatalf("code %d, stdout %q", code, out.String())
	}
	if !<-gone {
		t.Fatal("the connection was not ended")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"get"}, {"get", ""}, {"get", "-x"}, {"get", "A", "B"}, {"ls"}, {"version", "x"}} {
		if code, out, errs := call(args...); code != 2 || out != "" || !strings.Contains(errs, "Usage:") {
			t.Errorf("%q: code %d, stdout %q", args, code, out)
		}
	}
	if code, out, _ := call("version"); code != 0 || out != "ward "+version+"\n" {
		t.Errorf("version: code %d, %q", code, out)
	}
	if code, out, _ := call("help"); code != 0 || out != usage {
		t.Errorf("help: code %d", code)
	}
}
