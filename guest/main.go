// Command ward, in a VM, asks the Mac's Ward for a variable over a socket that the VM platform or SSH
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
	"time"
)

var version = "built from source"

const (
	defaultSocket = "/run/host/ward.sock"
	// Ward gives up after 60 seconds, and a reply has 10.
	patience = 75 * time.Second
	// A value of 1 MiB, with every byte escaped, and some room.
	limit = 8 << 20
)

const usage = `Read variables from Ward on the Mac that this VM runs on.

Usage:
  ward get NAME   Print a variable. Ward may ask the person on the Mac first
  ward version    Print the version
  ward help       Show this

On the Mac, allow it first with: ward guest allow VM NAME
The socket is $WARD_SOCKET, or ` + defaultSocket + `.

Exit codes for get:
  1 error, 2 bad usage, 3 not allowed, 4 denied, 5 timed out, 6 could not ask, 7 nothing answered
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
	"not allowed": {exitNotAllowed, "this VM is not allowed that. On the Mac: ward guest allow VM NAME"},
	"refused":     {exitRefused, "refused. After a no, Ward refuses this VM's requests for a while."},
	"timed out":   {exitTimedOut, "nobody answered on the Mac."},
	"cannot ask":  {exitCannotAsk, "the Mac could not ask anyone. Is it locked, or its lid closed?"},
	"unavailable": {exitOther, "Ward could not give that. On the Mac, ward log says why."},
	"busy":        {exitOther, "too many requests at once. Try again in a few seconds."},
}

// get asks for one variable. The connection stays open until the answer is there, as Ward takes its
// prompt down when it ends.
func get(socket, name string, wait time.Duration) (string, error) {
	conn, err := net.DialTimeout("unix", socket, wait)
	if err != nil {
		return "", failure{exitNoAnswer, fmt.Sprintf("nothing answers on %s: %v\nIs the socket brought into this VM, and Ward running on the Mac?", socket, err)}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(wait))

	request, err := json.Marshal(struct {
		V   int    `json:"v"`
		Get string `json:"get"`
	}{1, name})
	if err != nil {
		return "", failure{exitOther, err.Error()}
	}
	// A failed write says little: Ward may have answered and closed already.
	_, _ = conn.Write(append(request, '\n'))

	line, err := io.ReadAll(io.LimitReader(conn, limit+1))
	var timeout net.Error
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return "", failure{exitTimedOut, "no answer in time."}
	case len(line) == 0:
		return "", failure{exitNoAnswer, "the connection ended without an answer. Is Ward running on the Mac, and is this VM still allowed there?"}
	case len(line) > limit:
		return "", failure{exitOther, "the answer is too long."}
	case err != nil || bytes.IndexByte(line, '\n') != len(line)-1:
		return "", failure{exitOther, "the answer was cut short."}
	}
	var answer struct {
		Value *string `json:"value"`
		Error string  `json:"error"`
	}
	if err := json.Unmarshal(line, &answer); err != nil {
		return "", failure{exitOther, "the answer makes no sense."}
	}
	if answer.Value != nil {
		return *answer.Value, nil
	}
	if f, ok := problems[answer.Error]; ok {
		return "", f
	}
	return "", failure{exitOther, fmt.Sprintf("Ward said something this client does not know: %q", answer.Error)}
}

func run(args []string, out, errs io.Writer, wait time.Duration) int {
	verb := ""
	if len(args) > 0 {
		verb = args[0]
	}
	switch {
	case verb == "get" && len(args) == 2 && args[1] != "" && args[1][0] != '-':
		socket := os.Getenv("WARD_SOCKET")
		if socket == "" {
			socket = defaultSocket
		}
		value, err := get(socket, args[1], wait)
		if err != nil {
			fmt.Fprintf(errs, "ward: %v\n", err)
			var f failure
			if errors.As(err, &f) {
				return f.code
			}
			return exitOther
		}
		if _, err := io.WriteString(out, value+"\n"); err != nil {
			fmt.Fprintf(errs, "ward: %v\n", err)
			return exitOther
		}
		return 0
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
