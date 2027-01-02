// Command ward, in a VM, asks the Mac's Ward for variables over a socket that the VM platform or SSH
// brings in. The person is asked on the Mac. docs/usage.md says how to set it up.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var version = "built from source"

const (
	defaultSocket = "/run/host/ward.sock"
	// Ward gives up after 60 seconds, and a reply has 10.
	patience = 75 * time.Second
	// Values of 1 MiB, with every byte escaped, and some room.
	limit = 8 << 20
	// What Ward takes: variables at once, a reason's length, and a whole request's.
	mostNames, longestWhy, longestRequest = 16, 120, 1024
)

const usage = `Read variables from Ward on the Mac that this VM runs on.

Usage:
  ward get NAME...   Print variables. Ward may ask the person on the Mac first, once for all of them
  ward ls            List the names of the variables that this VM may ask for
  ward update        Update this client to the latest release
  ward version       Print the version
  ward help          Show this

Options for get:
  --why TEXT         Say what it is for, in up to 120 characters. The person sees it
  --json             Print a JSON object. Several are NAME=value lines without it

On the Mac, let this VM read a variable with: ward guest allow VM NAME
Or let it list and ask for anything in a space: ward guest allow VM --space SPACE
The socket is $WARD_SOCKET, or ` + defaultSocket + `.

Exit codes for get and ls:
  1 error, 2 bad usage, 3 not allowed or not there, 4 denied, 5 timed out, 6 could not ask, 7 nothing answered
`

// The exit codes, which are those of ward get on the Mac.
const (
	exitOther = 1 + iota
	exitUsage
	exitNotAllowed
	exitRefused
	exitTimedOut
	exitCannotAsk
	exitNoAnswer
)

// failure is why there is no value, and the code to exit with.
type failure struct {
	code int
	text string
}

func (f failure) Error() string { return f.text }

// What Ward says instead of a value.
var problems = map[string]failure{
	"bad request": {exitOther, "Ward did not take that as a variable's name."},
	"not allowed": {exitNotAllowed, "this VM is not allowed %s, or it is not there. ward ls lists what it may ask for.\n" +
		"On the Mac: ward guest allow VM NAME, or to let it ask for anything in a space: ward guest allow VM --space SPACE"},
	"refused":     {exitRefused, "refused. After a no, Ward refuses this VM's requests for a while."},
	"timed out":   {exitTimedOut, "nobody answered on the Mac."},
	"cannot ask":  {exitCannotAsk, "the Mac could not ask anyone. Is it locked, or its lid closed?"},
	"unavailable": {exitOther, "Ward could not give %s. On the Mac, ward log says why."},
	"busy":        {exitOther, "too many requests at once. Try again in a few seconds."},
	"ambiguous":   {exitOther, "there are different values of %s. Say which on the Mac: ward guest allow VM NAME --set SET"},
	"too long":    {exitOther, "that is too long to show in one prompt on the Mac. Ask for fewer at a time."},
}

// older is added where Ward takes a request that one from before it had would refuse so.
const older = "\nWard on the Mac may be older than this client, and only know ward get NAME."

// request is one line to Ward: one variable, several or with a reason, or the list.
type request struct {
	V     int      `json:"v"`
	Get   string   `json:"get,omitempty"`
	Names []string `json:"names,omitempty"`
	Why   string   `json:"why,omitempty"`
	List  bool     `json:"list,omitempty"`
}

func (r request) line() ([]byte, error) {
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	err := e.Encode(r)
	return out.Bytes(), err
}

type answer struct {
	Value  *string           `json:"value"`
	Values map[string]string `json:"values"`
	Names  []string          `json:"names"`
	Error  string            `json:"error"`
	Name   string            `json:"name"`
}

// ask sends a request and gives back the answer, which is no error. The connection stays open until it is
// there, as Ward takes its prompt down when it ends.
func ask(r request, wait time.Duration) (answer, error) {
	var none answer
	socket := os.Getenv("WARD_SOCKET")
	if socket == "" {
		socket = defaultSocket
	}
	text, err := r.line()
	if err != nil {
		return none, failure{exitOther, err.Error()}
	}
	conn, err := net.DialTimeout("unix", socket, wait)
	if err != nil {
		return none, failure{exitNoAnswer, fmt.Sprintf("nothing answers on %s: %v\nIs the socket brought into this VM, and Ward running on the Mac?", socket, err)}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(wait))

	// A failed write says little: Ward may have answered and closed already.
	_, _ = conn.Write(text)

	line, err := io.ReadAll(io.LimitReader(conn, limit+1))
	var timeout net.Error
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return none, failure{exitTimedOut, "no answer in time."}
	case len(line) == 0:
		return none, failure{exitNoAnswer, "the connection ended without an answer. Is Ward running on the Mac, and is this VM still allowed there?"}
	case len(line) > limit:
		return none, failure{exitOther, "the answer is too long."}
	case err != nil || bytes.IndexByte(line, '\n') != len(line)-1:
		return none, failure{exitOther, "the answer was cut short."}
	}
	var a answer
	if err := json.Unmarshal(line, &a); err != nil {
		return none, failure{exitOther, "the answer makes no sense."}
	}
	if a.Error == "" {
		return a, nil
	}
	f, ok := problems[a.Error]
	if !ok {
		return none, failure{exitOther, fmt.Sprintf("Ward said something this client does not know: %q", a.Error)}
	}
	if strings.Contains(f.text, "%s") {
		what := "that"
		if r.Get != "" {
			what = r.Get
		} else if slices.Contains(r.Names, a.Name) {
			what = a.Name
		}
		f.text = fmt.Sprintf(f.text, what)
	}
	switch {
	case a.Error == "bad request" && r.Get == "":
		f.text = "Ward did not take that request." + older
	case a.Error == "not allowed" && r.List:
		f.text = "this VM may not list variables. On the Mac: ward guest allow VM --space SPACE"
	}
	return none, f
}

// get asks for variables. One without a reason is asked for as every Ward knows it.
func get(names []string, why string, wait time.Duration) (map[string]string, error) {
	r := request{V: 1, Names: names, Why: why}
	if len(names) == 1 && why == "" {
		r = request{V: 1, Get: names[0]}
	}
	if text, err := r.line(); err != nil || len(text) > longestRequest+1 {
		return nil, failure{exitUsage, "that is too long for one request. Ask for fewer variables at a time, or give a shorter reason."}
	}
	a, err := ask(r, wait)
	if err != nil {
		return nil, err
	}
	if r.Get != "" && a.Value != nil {
		return map[string]string{r.Get: *a.Value}, nil
	}
	for _, n := range names {
		if _, ok := a.Values[n]; !ok {
			return nil, failure{exitOther, "the answer makes no sense."}
		}
	}
	return a.Values, nil
}

func list(wait time.Duration) ([]string, error) {
	a, err := ask(request{V: 1, List: true}, wait)
	if err == nil && a.Names == nil {
		err = failure{exitOther, "the answer makes no sense."}
	}
	slices.Sort(a.Names)
	return a.Names, err
}

var variable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// getArgs takes what follows get. ok is false for what is no usage of it, and err says what is wrong with a value.
func getArgs(args []string) (names []string, why string, asJSON, ok bool, err error) {
	hasWhy := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--json":
			asJSON = true
		case a == "--why" && i+1 < len(args) && !hasWhy:
			i++
			why, hasWhy = args[i], true
		case a == "" || a[0] == '-':
			return nil, "", false, false, nil
		case !slices.Contains(names, a):
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		return nil, "", false, false, nil
	}
	for _, n := range names {
		if !variable.MatchString(n) {
			return nil, "", false, true, failure{exitUsage, fmt.Sprintf("%q is not a variable's name.", n)}
		}
	}
	if len(names) > mostNames {
		return nil, "", false, true, failure{exitUsage, fmt.Sprintf("that is more than %d variables. Ask for fewer at a time.", mostNames)}
	}
	if hasWhy && (why == "" || !utf8.ValidString(why) || utf8.RuneCountInString(why) > longestWhy) {
		return nil, "", false, true, failure{exitUsage, fmt.Sprintf("a reason is text of up to %d characters.", longestWhy)}
	}
	return names, why, asJSON, true, nil
}

// printed is how get prints values.
func printed(names []string, values map[string]string, asJSON bool) (string, error) {
	if asJSON {
		var out bytes.Buffer
		e := json.NewEncoder(&out)
		e.SetEscapeHTML(false)
		err := e.Encode(values)
		return out.String(), err
	}
	if len(names) == 1 {
		return values[names[0]] + "\n", nil
	}
	var out strings.Builder
	for _, n := range names {
		// What reads the lines would take a part of a value for the whole, or for another variable.
		if strings.ContainsAny(values[n], "\n\r\v\f\u0085\u2028\u2029") {
			return "", failure{exitOther, fmt.Sprintf("the value of %s has a line break. Add --json to get them all.", n)}
		}
		fmt.Fprintf(&out, "%s=%s\n", n, values[n])
	}
	return out.String(), nil
}

func run(args []string, out, errs io.Writer, wait time.Duration) int {
	verb := ""
	if len(args) > 0 {
		verb = args[0]
	}
	// done prints what there is, or says why there is nothing.
	done := func(text string, err error) int {
		if err == nil {
			_, err = io.WriteString(out, text)
		}
		if err == nil {
			return 0
		}
		fmt.Fprintf(errs, "ward: %v\n", err)
		var f failure
		if errors.As(err, &f) {
			return f.code
		}
		return exitOther
	}
	switch {
	case verb == "get":
		names, why, asJSON, ok, err := getArgs(args[1:])
		if !ok {
			break
		}
		var values map[string]string
		if err == nil {
			values, err = get(names, why, wait)
		}
		if err != nil {
			return done("", err)
		}
		return done(printed(names, values, asJSON))
	case verb == "ls" && len(args) == 1:
		names, err := list(wait)
		if len(names) == 0 {
			return done("", err)
		}
		return done(strings.Join(names, "\n")+"\n", err)
	case verb == "update" && len(args) == 1:
		u, err := newUpdater()
		if err != nil {
			return done("", err)
		}
		return done(u.update())
	case len(args) == 1 && (verb == "version" || verb == "--version"):
		fmt.Fprintf(out, "ward %s\n", version)
		return 0
	case len(args) == 1 && (verb == "help" || verb == "--help" || verb == "-h"):
		fmt.Fprint(out, usage)
		return 0
	}
	fmt.Fprint(errs, usage)
	return exitUsage
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, patience))
}
