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
	for _, args := range [][]string{{}, {"get"}, {"get", ""}, {"get", "-x"}, {"get", "A", "-x"}, {"get", "--json"}, {"get", "A", "--why"}, {"get", "A", "--why", "a", "--why", "b"}, {"ls", "A"}, {"ls", "--json"}, {"version", "x"}} {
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

func TestSeveral(t *testing.T) {
	both := says(`{"values":{"A":"1 <&>","B":"two"}}` + "\n")
	for _, c := range []struct {
		args  []string
		asked string
		out   string
	}{
		{[]string{"B", "A", "B"}, `{"v":1,"names":["B","A"]}`, "B=two\nA=1 <&>\n"},
		{[]string{"A", "--why", `say "hi" <&>`, "B"}, `{"v":1,"names":["A","B"],"why":"say \"hi\" <&>"}`, "A=1 <&>\nB=two\n"},
		{[]string{"--json", "B", "A"}, `{"v":1,"names":["B","A"]}`, `{"A":"1 <&>","B":"two"}` + "\n"},
		{[]string{"A", "--why", strings.Repeat("é", 120)}, `{"v":1,"names":["A"],"why":"` + strings.Repeat("é", 120) + `"}`, "1 <&>\n"},
	} {
		asked := stand(t, both)
		code, out, errs := call(append([]string{"get"}, c.args...)...)
		if code != 0 || out != c.out || errs != "" {
			t.Errorf("%q: code %d, stdout %q, stderr %q", c.args, code, out, errs)
		}
		if got := <-asked; got != c.asked+"\n" {
			t.Errorf("%q: asked %q", c.args, got)
		}
	}
	asked := stand(t, says(`{"value":"a\nb"}`+"\n"))
	if code, out, _ := call("get", "A", "A", "--json"); code != 0 || out != `{"A":"a\nb"}`+"\n" {
		t.Errorf("one as JSON: code %d, %q", code, out)
	}
	if got := <-asked; got != `{"v":1,"get":"A"}`+"\n" {
		t.Errorf("one as JSON: asked %q", got)
	}
}

func TestLineBreaks(t *testing.T) {
	for _, b := range []string{"\n", "\r", "\u2028"} {
		data, _ := json.Marshal(map[string]map[string]string{"values": {"A": "1", "B": "x" + b + "A=2"}})
		stand(t, says(string(data)+"\n"))
		if code, out, errs := call("get", "A", "B"); code != 1 || out != "" || !strings.Contains(errs, "B has a line break") {
			t.Errorf("%q: code %d, stdout %q, stderr %q", b, code, out, errs)
		}
		if code, out, _ := call("get", "A", "B", "--json"); code != 0 || !strings.HasPrefix(out, `{"A":"1","B":"x\`) {
			t.Errorf("%q: code %d, stdout %q", b, code, out)
		}
	}
}

func TestList(t *testing.T) {
	asked := stand(t, says(`{"names":["B","A"]}`+"\n"))
	if code, out, errs := call("ls"); code != 0 || out != "A\nB\n" || errs != "" {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errs)
	}
	if got := <-asked; got != `{"v":1,"list":true}`+"\n" {
		t.Errorf("asked %q", got)
	}
	stand(t, says(`{"names":[]}`+"\n"))
	if code, out, errs := call("ls"); code != 0 || out != "" || errs != "" {
		t.Errorf("none: code %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestWhatAnErrorSays(t *testing.T) {
	for _, c := range []struct {
		answer string
		args   []string
		code   int
		text   string
	}{
		{`{"error":"not allowed","name":"B"}`, []string{"get", "A", "B"}, 3, "not allowed B, or it is not there. ward ls"},
		{`{"error":"not allowed"}`, []string{"get", "A"}, 3, "ward guest allow VM --space SPACE"},
		{`{"error":"not allowed","name":"\u001b[2J"}`, []string{"get", "A", "B"}, 3, "not allowed that,"},
		{`{"error":"not allowed"}`, []string{"ls"}, 3, "may not list variables"},
		{`{"error":"ambiguous","name":"B"}`, []string{"get", "A", "B"}, 1, "different values of B."},
		{`{"error":"ambiguous"}`, []string{"get", "A"}, 1, "different values of A."},
		{`{"error":"too long"}`, []string{"get", "A", "B"}, 1, "fewer at a time"},
		{`{"error":"unavailable","name":"A"}`, []string{"get", "A", "B"}, 1, "could not give A."},
		{`{"error":"bad request"}`, []string{"get", "A", "B"}, 1, "may be older"},
		{`{"error":"bad request"}`, []string{"get", "A", "--why", "x"}, 1, "may be older"},
		{`{"error":"bad request"}`, []string{"ls"}, 1, "may be older"},
		{`{"values":{"A":"1"}}`, []string{"get", "A", "B"}, 1, "makes no sense"},
		{`{"value":"1"}`, []string{"get", "A", "B"}, 1, "makes no sense"},
		{`{"value":"1"}`, []string{"ls"}, 1, "makes no sense"},
	} {
		stand(t, says(c.answer+"\n"))
		if code, out, errs := call(c.args...); code != c.code || out != "" || !strings.Contains(errs, c.text) {
			t.Errorf("%s to %q: code %d, stdout %q, stderr %q", c.answer, c.args, code, out, errs)
		}
	}
}

// What Ward would refuse is not sent.
func TestWhatIsNotSent(t *testing.T) {
	t.Setenv("WARD_SOCKET", filepath.Join(t.TempDir(), "none"))
	many := []string{"get"}
	for _, c := range strings.Split("ABCDEFGHIJKLMNOPQ", "") {
		many = append(many, c)
	}
	long := []string{"get"}
	for _, c := range strings.Split("ABCDEFGHI", "") {
		long = append(long, strings.Repeat(c, 128))
	}
	for _, c := range []struct {
		args []string
		text string
	}{
		{[]string{"get", "A B"}, "not a variable's name"}, {[]string{"get", "A", "1"}, "not a variable's name"}, {[]string{"get", strings.Repeat("A", 129)}, "not a variable's name"},
		{many, "fewer"}, {long, "fewer"}, {[]string{"get", "A", "--why", ""}, "a reason"}, {[]string{"get", "A", "--why", strings.Repeat("é", 121)}, "a reason"},
		{[]string{"get", "A", "--why", "\xff"}, "a reason"},
	} {
		if code, out, errs := call(c.args...); code != 2 || out != "" || !strings.Contains(errs, c.text) {
			t.Errorf("%.60q: code %d, stdout %q, stderr %q", c.args, code, out, errs)
		}
	}
}
