#!/bin/bash
# The whole program with throwaway keys: a build that answers its own prompts, a private sshd and
# the real ssh and ssh-add. Touches nothing outside a temporary folder.
set -euo pipefail
cd "$(dirname "$0")/.."
swift build --build-path .build-testing -Xswiftc -DWARD_TESTING --product ward --quiet
W=$PWD/.build-testing/debug/ward
command -v go >/dev/null || { echo "Go is needed for the VMs' client: https://go.dev/dl" >&2; exit 1; }
T=$(mktemp -d /tmp/ward-e2e.XXXX)
export WARD_HOME=$T/w WARD_TEST_BREW=$T/brew # Never the real Homebrew, which would update the installed Ward.
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null; rm -rf "$T"' EXIT
fails=0
ok() { if [[ "$2" == *"$3"* ]]; then echo "ok    $1"; else echo "FAIL  $1: got [$2], wanted [$3]"; fails=1; fi; }
# With FILES it starts with that limit of open files.
serve() { ([ -z "${FILES-}" ] || ulimit -Sn "$FILES"; exec "$W" serve "$@") >"$T/out" 2>"$T/prompts" & pids+=($!); SERVER=$!; for _ in $(seq 100); do [ -S "$WARD_HOME/ward.sock" ] && "$W" status >/dev/null 2>&1 && return; sleep 0.1; done; cat "$T/out" "$T/prompts"; exit 1; }
code() { local c=0; "$@" >/dev/null 2>&1 || c=$?; echo "exit $c"; }
asked() { grep -c PROMPT "$T/prompts" || true; }
stop() { kill "$SERVER"; wait "$SERVER" 2>/dev/null || true; }

ok "version" "$("$W" version)$("$W" --version)" "ward built from sourceward built from source"
# ward update, with an app and a Homebrew of this test's own, which writes down what it is told.
mkdir -p "$T/brew/bin" "$T/brew/Caskroom/ward" "$T/Ward.app/Contents/MacOS"
A=$T/Ward.app/Contents; cp "$W" "$A/MacOS/ward"; ln -s "$A/MacOS/ward" "$T/brew/bin/ward"
plutil -create xml1 "$A/Info.plist"; plutil -insert CFBundleShortVersionString -string 1.0.0 "$A/Info.plist"
brew() { printf '#!/bin/sh\necho "$*" >>"%s"\n%s\n' "$T/brew/log" "$1" >"$T/brew/bin/brew"; chmod +x "$T/brew/bin/brew"; rm -f "$T/brew/log"; }
told() { cat "$T/brew/log" 2>/dev/null || echo nothing; }
# Runs a command on a terminal of its own, types the keys once it says READY, and prints what it said and its exit code.
cat >"$T/type.py" <<'PY'
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0: os.execv(sys.argv[2], sys.argv[2:])
said, typed, end = b"", False, time.time() + 20
while time.time() < end:
    if not select.select([fd], [], [], 0.2)[0]: continue
    try: more = os.read(fd, 4096)
    except OSError: break
    if not more: break
    said += more
    if b"READY" in said and not typed: typed = True; os.write(fd, sys.argv[1].encode().decode("unicode_escape").encode())
else: os.kill(pid, 9); said += b"HUNG"
print(said.decode(), "exit", os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY
onTerminal() { python3 "$T/type.py" "$@" | tr -d '\r'; }
brew "[ \$1 = update ] || plutil -replace CFBundleShortVersionString -string 1.1.0 '$A/Info.plist'"
ok "a build of one's own does not update itself" "$("$W" update 2>&1 || true)$(code "$W" update)$(told)" "brew install --cask ehazlett/tap/wardexit 1nothing"
ok "update with anything after it is for keys" "$(code "$T/brew/bin/ward" update --always)$(code "$T/brew/bin/ward" update --global)$(code "$T/brew/bin/ward" update -- x)$(code "$T/brew/bin/ward" update --)$(told)" "exit 2exit 2exit 2exit 2nothing"
ok "update has Homebrew do it" "$("$T/brew/bin/ward" update)$(told)" "Updated Ward from 1.0.0 to 1.1.0."
ok "with these commands" "$(told)" "update
upgrade --cask ehazlett/tap/ward"
ok "nothing newer" "$("$T/brew/bin/ward" update)" "Ward is still 1.1.0"
brew 'exit 1'
ok "a failed brew update says so" "$("$T/brew/bin/ward" update 2>&1 || true)$(told), no more" "brew update failed or was stopped, so Ward may not be the latest version. Homebrew says why above.update, no more"
ok "and exits 1" "$(code "$T/brew/bin/ward" update)" "exit 1"
brew '[ $1 = update ]'
ok "so does a failed upgrade" "$("$T/brew/bin/ward" update 2>&1 || true)$(code "$T/brew/bin/ward" update)" "brew upgrade --cask ehazlett/tap/ward failed or was stopped, so Ward may not be the latest version. Homebrew says why above.exit 1"
brew '[ $1 = update ] && exit; echo READY; read -r answer; echo "got $answer"'
ok "Homebrew can ask something" "$(onTerminal 'yes\n' "$T/brew/bin/ward" update)" "got yes
Ward is still 1.1.0: Homebrew installed nothing newer.
 exit 0"
brew "echo \$\$ >'$T/brew/pid'; echo READY; sleep 15; echo went on"
ok "Ctrl-C stops Homebrew too" "$(onTerminal '\x03' "$T/brew/bin/ward" update)$(kill -0 "$(cat "$T/brew/pid")" 2>/dev/null && echo "still there")$(told)" "brew update failed or was stopped, so Ward may not be the latest version. Homebrew says why above.
 exit 1update"
brew "trap '' INT; echo READY; sleep 1"
ok "and what would come next" "$(onTerminal '\x03' "$T/brew/bin/ward" update | tail -1)$(told), no more" " exit 1update, no more"

ok "not set up says so" "$("$W" status 2>&1 || true)" "ward init"
CODE=$("$W" init | grep -E '^ +[0-9A-Z]{4}-' | tr -d ' ')
ok "recovery code" "${#CODE}" 39
ok "not running says so" "$("$W" status 2>&1 || true)" "not running"
serve
ok "second server is refused" "$("$W" serve 2>&1 || true)" "running already"

ssh-keygen -q -t ed25519 -N '' -C one -f "$T/k1"; ssh-keygen -q -t rsa -b 3072 -N '' -C two -f "$T/k2"
ok "add a key" "$("$W" add "$T/k1" one --global)" "Added one to global: ssh-ed25519"
ok "add an RSA key" "$("$W" add "$T/k2" two --global --always)" "ssh-rsa"
ok "public key" "$("$W" pub one)" "$(cut -d' ' -f2 "$T/k1.pub")"
rm "$T/k1" "$T/k2"

export SSH_AUTH_SOCK=$WARD_HOME/agent.sock
ok "ssh-add lists them" "$(ssh-add -l)" "(RSA)"
ok "ssh-add cannot remove them" "$(ssh-add -D 2>&1 || true)" "ailed"

ssh-keygen -q -t ed25519 -N '' -f "$T/host"
PORT=$((20000 + RANDOM % 20000))
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMaxStartups 200\n' $PORT "$T/host" "$T/authorized" >"$T/sshd"
# Only so is a key in its log that it was offered and didn't take. And it is not to turn logins away by itself.
echo 'LogLevel VERBOSE' >>"$T/sshd"
if (cat "$T/sshd"; echo 'PerSourcePenalties no') >"$T/sshd2"; /usr/sbin/sshd -t -f "$T/sshd2" 2>/dev/null; then mv "$T/sshd2" "$T/sshd"; fi
printf '[127.0.0.1]:%s %s\n' $PORT "$(cat "$T/host.pub")" >"$T/known"
/usr/sbin/sshd -D -e -f "$T/sshd" 2>"$T/sshd.log" & pids+=($!)
for _ in $(seq 50); do nc -z 127.0.0.1 $PORT 2>/dev/null && break; sleep 0.1; done
login() { ssh -F none -o UserKnownHostsFile="$T/known" -o GlobalKnownHostsFile=/dev/null -o IdentityFile=none -o BatchMode=yes -p $PORT 127.0.0.1 echo logged-in-ok 2>&1 || true; }
"$W" lock >/dev/null
cp "$T/k1.pub" "$T/authorized"; ok "ssh logs in from locked (Ed25519)" "$(login)" "logged-in-ok"
ok "the prompt names ssh and the key" "$(tail -1 "$T/prompts")" 'sign in with "one" (ssh'
ok "and first what it opens" "$(tail -1 "$T/prompts")" 'PROMPT open the SSH key "one" of global to your programs for 1 hour, for '
before=$(asked); ok "the next one asks nobody" "$(login)$(( $(asked) - before ))" "logged-in-ok0"
ok "only the key is open" "$("$W" status)" "Locked    global"
ok "status lists it" "$("$W" status)" "Approved  global/one, "
ok "ls marks it" "$("$W" ls | grep 'one ')" "approved, "
ok "the log has what was opened" "$("$W" log 20)" "global/one for 1 hour"
"$W" lock >/dev/null; before=$(asked); ok "a lock ends it" "$(login)$(( $(asked) - before ))" "logged-in-ok1"
cp "$T/k2.pub" "$T/authorized"; ok "ssh logs in (RSA, always asks)" "$(login)" "logged-in-ok"
ok "its prompt says once" "$(tail -1 "$T/prompts")" "this once"

printf 'TOKEN=hunter2\nPLAIN="a b"\n' >"$T/.env"; "$W" set --file "$T/.env" --global >/dev/null
ok "run gives the variables" "$("$W" run -- sh -c 'echo "$TOKEN/$PLAIN"')" "hunter2/a b"
before=$(asked); ok "and again without asking" "$("$W" run -- sh -c 'echo "$TOKEN/$PLAIN"')$("$W" get TOKEN --use-unlock --global)$(( $(asked) - before ))" "hunter2/a bhunter20"
ok "its prompt has the set first and the command last" "$(grep 'open 2 variables' "$T/prompts" | tail -1)" 'PROMPT open 2 variables of global/default to your programs for 1 hour, for '
ok "with no quote of the command's own" "$(grep 'open 2 variables' "$T/prompts" | tail -1)" "to run \"sh -c echo '\$TOKEN/\$PLAIN'\""
ok "status lists a set's" "$("$W" status)" "Approved  global/default: PLAIN, TOKEN, "
before=$(asked); ok "changing one still asks" "$(printf 'a b\n' | "$W" set PLAIN --global >/dev/null; echo $(( $(asked) - before )))" 1
ok "run keeps the exit code" "$("$W" run -- sh -c 'exit 7' || echo $?)" 7
echo prod | "$W" set KEY --set prod --space other >/dev/null
ok "another space's set by name" "$("$W" run --set prod --space other -- sh -c 'echo $KEY')" "prod"
ok "and only when asked for" "$("$W" run --set prod -- true 2>&1 || true)" "no variables named prod"
ok "ls shows names" "$("$W" ls)" "TOKEN"
ok "ls marks what always asks" "$("$W" ls)" "always asks"
ok "ls --json" "$("$W" ls --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" 4
ok "get" "$("$W" get TOKEN)" "hunter2"
"$W" lock >/dev/null; before=$(asked)
ok "ls NAME, while locked" "$(code "$W" ls TOKEN --global --set default)$("$W" ls TOKEN)" "TOKEN"
if "$W" ls TOKEN | grep -q PLAIN; then echo "FAIL  ls NAME shows others"; fails=1; fi
ok "ls NAME, of none" "$(code "$W" ls NOPE --global)" "exit 3"
ok "a key is not a variable" "$(code "$W" ls one)$(code "$W" ls one --set default)" "exit 0exit 3"
ok "get, of none" "$(code "$W" get NOPE --global)" "exit 3"
ok "none of those asked" "$(asked)" "$before"
ok "get with an unlock adds nothing" "$("$W" get PLAIN --use-unlock --global | xxd -p)" "$(printf 'a b' | xxd -p)"
"$W" get PLAIN --use-unlock >/dev/null; ok "and asks once" "$(( $(asked) - before ))" 1
"$W" get TOKEN --use-unlock >/dev/null; ok "another asks for itself" "$(( $(asked) - before ))" 2
"$W" lock >/dev/null; before=$(asked)
ok "several at once, in the order asked for" "$("$W" get TOKEN PLAIN TOKEN --use-unlock --global | tr '\n' '|')" "TOKEN=hunter2|PLAIN=a b|"
ok "with one prompt that names them" "$(( $(asked) - before ))$(tail -1 "$T/prompts")" "1PROMPT open TOKEN, PLAIN of global/default to your programs for 1 hour, for "
ok "then each by itself asks nobody" "$("$W" get PLAIN --use-unlock --global)$("$W" get PLAIN TOKEN --use-unlock --global --json | python3 -c 'import json,sys; print(sorted(json.load(sys.stdin).items()))')$(( $(asked) - before ))" "a b[('PLAIN', 'a b'), ('TOKEN', 'hunter2')]1"
ok "the log names them" "$("$W" log 20)" "TOKEN, PLAIN of global/default: SHOW them"
ok "without an unlock it is for once" "$("$W" get TOKEN PLAIN --global | wc -l | tr -d ' ')$(tail -1 "$T/prompts")" "2PROMPT use TOKEN, PLAIN of global/default just this once, for "
before=$(asked); ok "one that isn't there fails them all" "$("$W" get TOKEN NOPE --global 2>/dev/null || echo "exit $?")$(( $(asked) - before ))" "exit 30"
A=A$(printf '%080d' 0); printf '1\n2\n' | "$W" set "$A" LAST --set long --global >/dev/null; before=$(asked)
ok "nor are names that don't fit asked for" "$("$W" get "$A" LAST --set long --global 2>&1 || echo "exit $?")$(( $(asked) - before ))" "or for the whole set.
exit 10"
printf 'LINES="a\\nTOKEN=x"\nREST=1\n' >"$T/lines.env"; "$W" set --file "$T/lines.env" --set lines --global >/dev/null
ok "a line break needs --json" "$("$W" get REST LINES --set lines --global 2>&1 || echo "exit $?")" "ward: The value of LINES has a line break. Add --json to get them all.
exit 1"
ok "which has it whole" "$("$W" get REST LINES --set lines --global --json | python3 -c 'import json,sys; print(json.load(sys.stdin))')" "{'LINES': 'a\\nTOKEN=x', 'REST': '1'}"
"$W" rm --set long --global >/dev/null; "$W" rm --set lines --global >/dev/null
# As swamp runs it: under a program of that name, which no agent started. Its parent is gone by then.
named() { "$W" lock >/dev/null; rm -f "$T/named"; ( (exec -a "$1" bash -c 'sleep 0.5; "$0" get TOKEN --use-unlock --global --as "Nightly build" >/dev/null; echo "$?" > "$1"' "$W" "$T/named") & ); for _ in $(seq 100); do [ -s "$T/named" ] && break; sleep 0.1; done; tail -1 "$T/prompts"; "$W" log 3; }
ok "an automation says what it is for" "$(named swamp)" "Nightly build"
ok "another program can't" "$(named other | grep -c "Nightly build" || true)" 0
ok "a whole set at once" "$("$W" get --use-unlock --global --json | python3 -c 'import json,sys; print(sorted(json.load(sys.stdin).items()))')" "[('PLAIN', 'a b'), ('TOKEN', 'hunter2')]"
ok "ls --json has what programs use" "$("$W" ls --json | python3 -c 'import json,sys; print([sorted(i) for i in json.load(sys.stdin) if i["kind"]=="env"][0])')" "['always', 'kind', 'name', 'space', 'updated', 'variables']"
ok "options may come first" "$(code "$W" --space nowhere get TOKEN)" "exit 3"
bash -c 'exec -a swamp bash -c "$0 get TOKEN --global >/dev/null; true"' "$W"; ok "the prompt names swamp" "$(tail -1 "$T/prompts")" "swamp"
ok "a value on the command line is refused" "$("$W" set A=b 2>&1 || true)" "Leave the value out"
printf '1\n2\n' | "$W" set EXTRA1 EXTRA2 --global >/dev/null
ok "rm one variable" "$("$W" rm EXTRA1 --global)$("$W" run -- sh -c 'echo "/${EXTRA1-gone}/$EXTRA2"')" "/gone/2"
ok "always off" "$("$W" update two --no-always)$("$W" ls)" "global/two doesn't ask every time"
if "$W" ls | grep 'two ' | grep -q always; then echo "FAIL  still always asks"; fails=1; fi
ok "always on" "$("$W" update one --always)$("$W" ls | grep 'one ')" "always asks"
ok "always for a set" "$("$W" update --set prod --space other --always)" "other/prod asks every time"
ok "a variable's name points to its set" "$("$W" update TOKEN --always 2>&1 || true)" "ward update --set default --always"
ok "update needs to know what" "$("$W" update one 2>&1 || true)" "--always or --no-always"
"$W" update one --no-always >/dev/null; "$W" update --set prod --space other --no-always >/dev/null
printf '1\n2\n' | "$W" set S1 S2 --global >/dev/null
ok "put variables in a set" "$("$W" update S1 S2 --set aws --always)$("$W" run --set aws -- sh -c 'echo $S1$S2')" "global/aws, which asks every time.12"
ok "its prompt says so" "$(grep -c 'PUT in global/aws, to ask EVERY time: S1, S2' "$T/prompts")" 1
ok "they left the default one" "$("$W" run -- sh -c 'echo "/${S1-gone}"')$("$W" get S1 2>&1 || true)" "/goneward: There is no variable S1 in global. It is in the set aws"
ok "in two sets" "$("$W" update S1 --set dep)$("$W" run --set dep -- sh -c 'echo $S1')" "global/dep, which asks every time.1"
printf 'new\n' | "$W" set S1 --set dep --global >/dev/null
ok "with one value" "$("$W" get S1 --set aws)" "new"
ok "rm from one of two sets says how" "$("$W" rm S1 --set dep --global 2>&1 || true)" "ward update S1 --rm-set dep"
ok "out of a set" "$("$W" update S1 --rm-set dep)$(code "$W" get S1 --set dep)" "Now in: awsexit 3"
ok "sets need a name" "$(code "$W" update --rm-set aws)$(code "$W" update S1 --set a --rm-set b)" "exit 2exit 2"
ok "mv to another space" "$("$W" mv S1 --to other)$("$W" get S1 --space other --set aws)" "Moved to other/aws, which asks every time.new"
ok "mv a whole set" "$("$W" mv --set aws --global --to third)$("$W" get S2 --space third --set aws)" "Moved to third/aws, which asks every time.2"
ok "mv needs to know where" "$(code "$W" mv S1)" "exit 2"
"$W" rm S1 --space other >/dev/null; "$W" rm S2 --space third >/dev/null
ok "mv a key" "$("$W" mv two --to other)$("$W" mv two --space other --to global)$("$W" pub two --global)" "ssh-rsa"
ok "rename a key" "$("$W" rename two second)$("$W" pub second)" "Renamed global/two to second.ssh-rsa"
ok "its prompt says so" "$(tail -1 "$T/prompts")" "RENAME the SSH key global/two to second"
ok "ssh lists the new name" "$(ssh-add -l)" "second (RSA)"
ok "ssh logs in after the rename" "$(login)" "logged-in-ok"
ok "the old name is gone" "$("$W" rename two third 2>&1 || true)" "no key named two in"
ok "rename refuses a taken name" "$("$W" rename second one 2>&1 || true)" "has a key named one already"
ok "rename needs both names" "$(code "$W" rename second)" "exit 2"
"$W" rename second two >/dev/null
ok "rm a key" "$("$W" rm two --global)$("$W" pub two 2>&1 || true)" "no key named two"
ok "rm a set" "$("$W" rm --set prod --space other)" "Removed the set prod"
if "$W" ls | grep -q hunter2; then echo "FAIL  ls shows a value"; fails=1; fi
ok "the log has it" "$("$W" log 200)" "signed"
"$W" lock >/dev/null; "$W" get TOKEN --use-unlock >/dev/null
ok "watch has what is approved" "$("$W" watch | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["unlocked"], [(h["what"], h["seconds"] > 3500) for h in d["holds"]])')" "{} [('global/default/TOKEN', True)]"
"$W" unlock --global >/dev/null
ok "watch" "$("$W" watch | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["pending"], list(d["unlocked"]))')" "[] ['global']"
ok "mobile --check" "$("$W" mobile --check)" "ward-phone-v1"
ok "phone --check, its name before" "$("$W" phone --check)" "ward-phone-v1"
ok "a phone sees the state" "$(echo '{"kind":"watch"}' | "$W" phone)" '"paired":false'
ok "one that is not paired gets no further" "$(printf '{"kind":"offer"}\nnonsense\n' | "$W" phone)" "not paired"
ok "no phone wants them" "$("$W" push)" "No phone wants"
ok "push off" "$("$W" push off)" "sends no notifications"
ok "push while off" "$("$W" push 2>&1 || true)" "are off on this Mac"
ok "a relay needs https" "$("$W" push on --relay http://example.com 2>&1 || true)" "starts with https"
ok "push on" "$("$W" push on)" "can send notifications"
ok "unpair needs a phone" "$("$W" unpair "Test device" 2>&1 || true)" "No phone named"
ok "a copy has everything" "$(cmp "$WARD_HOME/keyring.json" "$(ls "$WARD_HOME"/copies/*.json | tail -1)" && echo same)" "same"
if grep -rqs hunter2 "$WARD_HOME"; then echo "FAIL  a value is on disk"; fails=1; else echo "ok    no value on disk"; fi
mkdir "$T/usb"
ok "back up" "$("$W" backup "$T/usb")" "Backed up"
B=$(ls "$T"/usb/ward-*.json)
ok "the recovery code opens the backup" "$(echo "$CODE" | "$W" backup --check "$B")" "global/one"
ok "another code does not" "$(echo "${CODE//[2-9]/A}" | "$W" backup --check "$B" 2>&1 || true)" "recovery code"
ok "a backup never replaces what is there" "$(echo "$CODE" | "$W" recover --from "$B" 2>&1 || true)" "set up already"
ok "a new Mac from the backup" "$(echo "$CODE" | WARD_HOME=$T/w2 "$W" recover --from "$B")" "Everything is back"
stop
WARD_HOME=$T/w2 serve
ok "has the variables" "$(WARD_HOME=$T/w2 "$W" run -- sh -c 'echo $TOKEN')" "hunter2"
ok "and the key" "$(WARD_HOME=$T/w2 "$W" pub one)" "$(cut -d' ' -f2 "$T/k1.pub")"
stop

export WARD_TEST_ANSWER=no; serve; unset WARD_TEST_ANSWER
cp "$T/k1.pub" "$T/authorized"; ok "refusing stops ssh" "$(login)" "ermission denied"
ok "and run" "$("$W" run -- true 2>&1 || true)" "Refused"
ok "refused has its code" "$(code "$W" get TOKEN --use-unlock --global)" "exit 4"
ok "but ls does not ask" "$(code "$W" ls TOKEN --global)" "exit 0"
stop
export WARD_TEST_ANSWER=locked; serve; unset WARD_TEST_ANSWER
ok "a locked Mac without a phone gives up at once" "$(code "$W" get TOKEN --use-unlock --global)" "exit 6"; stop
ok "not running has its code" "$(code "$W" get TOKEN --global)$(code "$W" ls TOKEN)$(code "$W" ls)" "exit 7exit 7exit 7"
serve --unlock 2s; "$W" get TOKEN --use-unlock --global >/dev/null; before=$(asked)
ok "an approval lasts as long as an unlock" "$("$W" status)" "Approved  global/default: TOKEN, "
sleep 2.2; ok "and then ends" "$("$W" status | grep -c Approved || true)$("$W" get TOKEN --use-unlock --global)$(( $(asked) - before ))" "0hunter21"; stop
serve; before=$(asked); ok "none outlasts a restart" "$("$W" status | grep -c Approved || true)$("$W" get TOKEN --use-unlock --global)$(( $(asked) - before ))" "0hunter21"; stop
serve --no-prompt
(code "$W" run -- sh -c 'echo "never run"' >"$T/denied") & pids+=($!); DENIED=$!
for _ in $(seq 50); do [ -n "$("$W" pending)" ] && break; sleep 0.1; done
ok "pending names the set before the command" "$("$W" pending)" ": use global/default to run \"sh -c echo 'never run'\""
ok "watch says what a yes does" "$("$W" watch | python3 -c 'import json,sys; p=json.load(sys.stdin)["pending"][0]; print(p["effect"], p["once"], p["seconds"], p["spaces"])')" "hold False 3600 ['global']"
"$W" deny "$("$W" pending | head -1 | cut -d' ' -f1)" >/dev/null; wait $DENIED; ok "a denied run does not start" "$(cat "$T/denied")$("$W" pending)" "exit 1"; stop
serve --no-prompt --hold 1s; ok "nobody answering has its code" "$(code "$W" get TOKEN --use-unlock --global)" "exit 5"; stop

# VMs: the client that runs in one, built for this Mac, and a relay in between as a VM platform has.
(cd guest && go build -trimpath -o "$T/vm/ward" .)
cat >"$T/relay.py" <<'PY'
import os, socket, sys, threading
there, here = sys.argv[1:]
if os.path.exists(here): os.unlink(here)
s = socket.socket(socket.AF_UNIX); s.bind(here); s.listen(64)
def pump(a, b):
    try:
        while data := a.recv(65536): b.sendall(data)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
def serve(c):
    with c, socket.socket(socket.AF_UNIX) as w:
        try: w.connect(there)
        except OSError: return
        t = threading.Thread(target=pump, args=(c, w)); t.start(); pump(w, c)
        try: c.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        t.join()
while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
PY
python3 "$T/relay.py" "$WARD_HOME/guest/dev.sock" "$T/vm.sock" & pids+=($!)
for _ in $(seq 50); do [ -S "$T/vm.sock" ] && break; sleep 0.1; done
vm() { WARD_SOCKET=$T/vm.sock "$T/vm/ward" "$@"; }
serve
ok "no VM yet" "$("$W" guest ls)$(code vm get TOKEN)" "VM NAMEexit 7"
ok "allow a VM" "$("$W" guest allow dev TOKEN PLAIN --global)" "$WARD_HOME/guest/dev.sock"
ok "its prompt has all of it" "$(tail -1 "$T/prompts")" "PROMPT let VM dev read UNTIL REVOKED, each for 1 hour per yes, from global/default: TOKEN, PLAIN (asked by "
ok "a VM reads it" "$(vm get TOKEN)" "hunter2"
ok "its prompt names the VM first" "$(tail -1 "$T/prompts" | tr A-Z a-z)" "prompt open token of global/default to vm dev for 1 hour, through python"
before=$(asked); ok "and again without asking" "$(vm get TOKEN)$(( $(asked) - before ))" "hunter20"
ok "another asks for itself" "$(vm get PLAIN)$(( $(asked) - before ))" "a b1"
ok "the Mac's own programs still ask" "$("$W" get TOKEN --use-unlock --global)$(( $(asked) - before ))" "hunter22"
ok "status lists a VM's apart" "$("$W" status)" "Approved  VM dev: global/default/TOKEN, "
"$W" lock >/dev/null; vm get TOKEN >/dev/null
ok "ls does not mark it" "$("$W" ls | grep -c approved || true)" 0
ok "guest ls" "$("$W" guest ls | grep TOKEN)" "approved, "
ok "guest ls --json" "$("$W" guest ls --json | python3 -c 'import json,sys; print([(p["name"], p["state"]) for p in json.load(sys.stdin)["guests"][0]["permissions"]])')" "[('PLAIN', 'not checked'), ('TOKEN', 'ok')]"
before=$(asked); ok "what is not allowed looks the same" "$(code vm get KEY)$(code vm get NOPE)$(( $(asked) - before ))" "exit 3exit 30"
ok "nor may it list or ask for another with one it may" "$(code vm ls)$(code vm get TOKEN NOPE)$(( $(asked) - before ))" "exit 3exit 30"
ok "a VM asks for several at once" "$(vm get PLAIN TOKEN | tr '\n' '|')$(( $(asked) - before ))$(tail -1 "$T/prompts" | tr A-Z a-z)" "PLAIN=a b|TOKEN=hunter2|1prompt open plain, token of global/default to vm dev for 1 hour, through python"
ok "the socket knows no command" "$(printf '{"verb":"status"}\n' | nc -U "$WARD_HOME/guest/dev.sock")" '{"error":"bad request"}'
"$W" guest allow dev TOKEN --global --always >/dev/null; before=$(asked)
ok "always asks each time" "$(vm get TOKEN)$(vm get TOKEN)$(( $(asked) - before ))" "hunter2hunter22"
printf '1\n2\n' | "$W" set LAX STRICT --set mixed --global >/dev/null; echo 3 | "$W" set OTHER --set strict --always --global >/dev/null
"$W" update STRICT --from mixed --set strict --global >/dev/null
ok "allow says that a set asks each time" "$("$W" guest allow dev OTHER --set strict --global)" "Each read asks you, as its set does."
ok "and so does its prompt" "$(tail -1 "$T/prompts")" "PROMPT let VM dev read UNTIL REVOKED, asking each time, from global/strict: OTHER (asked by "
ok "or which of them do" "$("$W" guest allow dev LAX STRICT --set mixed --global)" "Each read of STRICT asks you, as its set does. For the others, the first read of each does."
ok "in its prompt too" "$(tail -1 "$T/prompts")" "each for 1 hour per yes, from global/mixed: LAX; asking each time: STRICT (asked by "
"$W" guest revoke dev OTHER LAX STRICT >/dev/null; vm get TOKEN >/dev/null
ok "the log has the VM" "$("$W" log 3)" "VM dev: global/default/TOKEN, through "
python3 -c "print('LONG=' + 'é\"x' * (1 << 18), end='')" >"$T/long.env" # A MiB, in quotes that stay as they are.
"$W" set --file "$T/long.env" --global >/dev/null; "$W" guest allow dev LONG --global >/dev/null
ok "a long value arrives whole" "$(vm get LONG | shasum)" "$("$W" get LONG --global | shasum)"
stop; serve
ok "a restart needs nothing done" "$(vm get TOKEN)" "hunter2"
# What connects and writes only after a while is answered, on each kind of socket.
ok "a slow writer is answered" "$(python3 - "$WARD_HOME" <<'PY'
import json, socket, struct, sys, time
def ask(path, text):
    s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1] + path); time.sleep(0.5)
    s.sendall(text[:3]); time.sleep(0.5); s.sendall(text[3:])
    return s.recv(5 + 65536)
framed = lambda b: struct.pack(">I", len(b)) + b
print(ask("/agent.sock", framed(b"\x0b"))[4], ask("/ward.sock", framed(b'{"verb":"status"}'))[4:5], ask("/guest/dev.sock", b'{"v":1,"get":"TOKEN"}\n'))
PY
)" "12 b'{' b'{\"value\":\"hunter2\"}"
# Killed, it can take nothing away itself.
"$W" guest allow ci PLAIN --global >/dev/null; kill -9 "$SERVER"; wait "$SERVER" 2>/dev/null || true
python3 -c 'import json,sys; p=sys.argv[1]; f=json.load(open(p)); del f["guests"]["ci"]; [p.update(always=True) for p in f["guests"]["dev"] if p["name"] == "PLAIN"]; json.dump(f, open(p, "w"))' "$WARD_HOME/guests.json"
ok "a killed Ward leaves its sockets" "$(ls "$WARD_HOME/guest" | tr '\n' ' ')" "ci.sock dev.sock "
rm "$WARD_HOME/ward.sock"; serve
ok "and the next one makes its own" "$(vm get TOKEN)$(ls "$WARD_HOME/guest")$(stat -f %Lp "$WARD_HOME/guest" "$WARD_HOME/guest/dev.sock" "$WARD_HOME/guests.json" | tr '\n' ' ')" "hunter2dev.sock700 600 600 "
ok "a line changed by hand gives nothing" "$(code vm get PLAIN)$(tail -1 "$T/prompts")$("$W" unlock --global)$("$W" guest ls | grep PLAIN)" "exit 1PROMPT use PLAIN of global/default just this once, for VM dev, "
ok "and ls says so" "$("$W" guest ls | grep PLAIN)" "not genuine"
"$W" guest allow dev PLAIN --global >/dev/null
ok "revoke one" "$("$W" guest revoke dev LONG)$(code vm get LONG)" "may no longer read LONG.exit 3"
"$W" rm LONG --global >/dev/null # Too long for a command's environment.
ok "revoke the VM" "$("$W" guest revoke dev)$(code vm get TOKEN)$(ls "$WARD_HOME/guest")" "may read nothing any more.exit 7"
ok "revoke of none" "$("$W" guest revoke dev 2>&1 || true)" "No VM named dev"
# A VM that may ask for anything in some spaces.
printf 'one\n' | "$W" set TOKEN --space web >/dev/null; echo ghp | "$W" set GH_TOKEN --space web >/dev/null; printf 'L="a\\nb"\n' >"$T/line.env"; "$W" set --file "$T/line.env" --space web >/dev/null
before=$(asked)
ok "what is no usage of guest allow" "$(code "$W" guest allow dev)$(code "$W" guest allow dev --space web --always)$(code "$W" guest allow dev --global --set prod)$(code "$W" guest allow dev TOKEN --space web --global)$(code "$W" guest revoke dev --space web --set prod)" "exit 2exit 2exit 2exit 2exit 2"
ok "its message has both forms" "$("$W" guest allow dev 2>&1 || true)" "ward guest allow dev API_TOKEN
Or where it may ask for anything, as in: ward guest allow dev --space web"
ok "none of those asked" "$(code "$W" guest allow dev --space nowhere)$(( $(asked) - before ))" "exit 10"
ok "allow a VM to ask, in the order typed" "$("$W" guest allow dev --global --space web)" "until you revoke it: global, web"
ok "its prompt has all of it" "$(tail -1 "$T/prompts")" "PROMPT let VM dev ask for ANY variable in global, web and list them, UNTIL REVOKED. Gives no value yet (asked by "
"$W" guest revoke dev --global >/dev/null; "$W" guest allow dev --global >/dev/null
ok "one that is allowed again comes last" "$("$W" guest ls | grep 'may ask' | tr '\n' '|')" "  may ask from web  not checked|  may ask from global  ok|"
before=$(asked); ok "the VM lists names" "$(vm ls | grep TOKEN | tr '\n' '|')$(vm ls | grep -c hunter2 || true)$(( $(asked) - before ))" "GH_TOKEN|TOKEN|00"
ok "and gets one after a yes" "$(vm get GH_TOKEN --why 'file an "issue"')$(vm get GH_TOKEN)$(( $(asked) - before ))" "ghpghp1"
ok "its prompt says so" "$(tail -1 "$T/prompts" | tr A-Z a-z)" "prompt give vm dev new access to gh_token of web/default for 1 hour, through python"
ok "and ends with the reason" "$(tail -1 "$T/prompts")" ". The VM says: \"file an 'issue'\""
ok "the first space's value" "$(vm get TOKEN)" "one"
ok "several from both" "$(vm get PLAIN TOKEN --json)$(tail -1 "$T/prompts")" '{"PLAIN":"a b","TOKEN":"one"}PROMPT give VM dev NEW ACCESS to PLAIN of global/default and TOKEN of web/default for 1 hour, '
ok "a line break needs --json" "$(vm get TOKEN L 2>/dev/null || echo "exit $?")$(vm get L TOKEN --json)" 'exit 1{"L":"a\nb","TOKEN":"one"}'
ok "guest ls has what was asked for" "$("$W" guest ls)" "  asked for web/default/GH_TOKEN  approved, "
ok "guest ls --json has the spaces" "$("$W" guest ls --json | python3 -c 'import json,sys; print([(s["space"], s["state"]) for s in json.load(sys.stdin)["guests"][0]["spaces"]])')" "[('web', 'ok'), ('global', 'ok')]"
"$W" guest allow dev PLAIN --global >/dev/null
ok "take one space back" "$("$W" guest revoke dev --global)$(code vm get LAX)$(vm get PLAIN)" "VM dev may no longer ask from global.
VM dev may still read PLAIN of global/default. To end that too: ward guest revoke dev PLAINexit 3a b"
stop; serve; ok "which a restart keeps" "$("$W" guest ls | grep 'may ask')" "  may ask from web  not checked"
ok "take the rest" "$("$W" guest revoke dev PLAIN)$("$W" guest revoke dev --space web)$(ls "$WARD_HOME/guest")$("$W" guest revoke dev --space web 2>&1 || true)" "VM dev may no longer read PLAIN.VM dev may no longer ask from web.ward: No VM named dev"
# A VM's SSH keys: its own ssh and git, through a relay, with a server that says which keys it was offered.
for k in github deploy infra; do ssh-keygen -q -t ed25519 -N '' -C $k -f "$T/$k"; "$W" add "$T/$k" $k --global >/dev/null; rm "$T/$k"; done
print() { ssh-keygen -lf "$T/$1.pub" | cut -d' ' -f2; }
takes() { cat "${@/#/$T/}" >"$T/authorized"; } # The server, from now on.
python3 "$T/relay.py" "$WARD_HOME/guest/dev.ssh.sock" "$T/vm-ssh.sock" & pids+=($!)
for _ in $(seq 50); do [ -S "$T/vm-ssh.sock" ] && break; sleep 0.1; done
printf 'Host git\n  HostName 127.0.0.1\n  Port %s\n  UserKnownHostsFile %s\n  GlobalKnownHostsFile /dev/null\n  IdentityFile none\n  BatchMode yes\n' $PORT "$T/known" >"$T/config"
vmlogin() { SSH_AUTH_SOCK=$T/vm-ssh.sock ssh -F "$T/config" git echo logged-in-ok 2>&1 || true; }
vmgit() { SSH_AUTH_SOCK=$T/vm-ssh.sock GIT_SSH_COMMAND="ssh -F $T/config" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$T/clone" -c user.name=x -c user.email=x@example.com "$@"; }
mark() { LOGGED=$(wc -l <"$T/sshd.log"); }
offered() { sleep 0.3; tail -n +$((LOGGED + 1)) "$T/sshd.log" | grep -c "$1 publickey .*$(print "$2")" || true; }
# In whatever way: one that the server takes is there as an accepted key before anything is signed with it.
seen() { sleep 0.3; tail -n +$((LOGGED + 1)) "$T/sshd.log" | grep -qF "$(print "$1")" && echo seen || echo unseen; }
many() { seq "$1" | xargs -P "$2" -I{} sh -c 'ssh -F "$0" git echo logged-in-ok 2>&1' "$T/config" | grep -c logged-in-ok || true; }
before=$(asked)
ok "what is no usage of --ssh" "$(code "$W" guest allow dev TOKEN --ssh github)$(code "$W" guest allow dev --ssh github --set prod)$(code "$W" guest allow dev --ssh github --global --space web)$(code "$W" guest allow --ssh github)$(code "$W" guest revoke dev TOKEN --ssh github)$(code "$W" guest revoke dev --ssh github --global)$(code "$W" guest revoke dev --ssh github --set prod)$(code "$W" guest allow dev --ssh)" "exit 2exit 2exit 2exit 2exit 2exit 2exit 2exit 2"
ok "none of those asked, nor does a key that isn't there" "$(code "$W" guest allow dev --ssh nope)$(( $(asked) - before ))" "exit 10"
ok "allow a VM two keys" "$("$W" guest allow dev --ssh github --ssh deploy --global)" "VM dev may use the SSH keys github, deploy until you revoke it. The first signature with each asks you.
Its SSH agent is $WARD_HOME/guest/dev.ssh.sock"
ok "its prompt has all of it" "$(tail -1 "$T/prompts")" "PROMPT let VM dev USE SSH keys UNTIL REVOKED, each for 1 hour per yes, of global: github, deploy (asked by "
ok "both sockets are its own" "$(ls "$WARD_HOME/guest" | tr '\n' ' ')$(stat -f %Lp "$WARD_HOME/guest/dev.ssh.sock")" "dev.sock dev.ssh.sock 600"
"$W" lock >/dev/null; before=$(asked)
ok "the VM lists those two only" "$(SSH_AUTH_SOCK=$T/vm-ssh.sock ssh-add -l | cut -d' ' -f2,3 | tr '\n' '|')$(( $(asked) - before ))" "$(print github) github|$(print deploy) deploy|0"
ok "and can't add or remove any" "$(SSH_AUTH_SOCK=$T/vm-ssh.sock ssh-add -D 2>&1 || true)" "ailed"
git init -q --bare "$T/repo.git"; git init -q "$T/clone"; vmgit remote add origin "git:$T/repo.git"
takes github.pub; vmgit commit -q --allow-empty -m one
ok "git push from the VM" "$(vmgit push -q origin HEAD:refs/heads/main 2>&1 || echo failed)$(git -C "$T/repo.git" log --format=%s main)" "one"
ok "its prompt names the VM and the key" "$(tail -1 "$T/prompts" | tr A-Z a-z)" 'prompt open the ssh key "github" of global to vm dev for 1 hour, through python'
ok "git fetch, which asks nobody now" "$(vmgit fetch -q origin 2>&1 || echo failed)$(vmgit log --format=%s origin/main)$(( $(asked) - before ))" "one1"
# A key that it isn't allowed, while that is approved on the Mac. The ones it has are refused, and the log says so.
takes infra.pub; ok "the Mac logs in with another key" "$(login)" "logged-in-ok"
mark; before=$(asked); ok "the VM can't" "$(vmlogin)$(( $(asked) - before ))" "ermission denied"
ok "and never offered it" "$(offered Failed github)$(offered Failed deploy)$(seen infra)" "11unseen"
mark; ok "which the Mac still does" "$(login)$(offered Accepted infra)$(seen infra)" "logged-in-ok1seen"
ok "guest ls has the keys" "$("$W" guest ls)" "  SSH agent  $WARD_HOME/guest/dev.ssh.sock
  SSH key github  global  approved, "
ok "the log has the VM and the key" "$("$W" log 20)" "VM dev: global/github, through "
# Too much at once waits, and isn't failed.
export SSH_AUTH_SOCK=$T/vm-ssh.sock; takes github.pub; before=$(asked)
ok "24 logins at once" "$(many 24 24) $(( $(asked) - before ))" "24 0"
ok "100 in a row" "$(many 100 1) $(( $(asked) - before ))" "100 0"
"$W" lock >/dev/null; ok "24 at once with one prompt" "$(many 24 24) $(( $(asked) - before ))" "24 1"
export SSH_AUTH_SOCK=$WARD_HOME/agent.sock
# One of the two is taken back, with the relay still there.
ok "take a key back" "$("$W" guest revoke dev --ssh github)" "Taken back: github of global $(print github)
VM dev may still use: deploy of global $(print deploy)"
mark; ok "git fetch fails" "$(vmgit fetch -q origin 2>&1 || echo failed)" "failed"
takes deploy.pub; ok "a login with the other key goes on" "$(vmlogin)" "logged-in-ok"
ok "the one taken back was never offered" "$(seen github) $(offered Failed deploy) $(offered Accepted deploy)" "unseen 1 1"
stop; serve; ok "nor is it after a restart" "$(SSH_AUTH_SOCK=$T/vm-ssh.sock ssh-add -l | cut -d' ' -f3)" "deploy"
ok "with the last one goes the agent" "$("$W" guest revoke dev --ssh deploy)$(ls "$WARD_HOME/guest")$(vmlogin)" "VM dev may use no SSH key now."
ok "and none is left" "$(ls "$WARD_HOME/guest" | wc -l | tr -d ' ')$(vmlogin)" "0"
"$W" guest allow dev --ssh github --global --always >/dev/null; takes github.pub; before=$(asked)
ok "allowed again, it signs again, asking each time" "$(vmlogin)$(vmlogin)$(( $(asked) - before ))" "logged-in-oklogged-in-ok2"
"$W" guest revoke dev >/dev/null; stop
# With few files allowed at the start, and all VMs' connections taken.
FILES=256 serve
for i in $(seq 16); do "$W" guest allow vm$i --ssh github --global >/dev/null; done
ok "Ward answers with all VMs' connections taken" "$(python3 - "$WARD_HOME" <<'PY'
import resource, socket, struct, sys, time
resource.setrlimit(resource.RLIMIT_NOFILE, (1024, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
framed = lambda b: struct.pack(">I", len(b)) + b
def dial(path):
    s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1] + path); return s
def ask(s, b):
    s.sendall(framed(b)); n, = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))
    return s.recv(n, socket.MSG_WAITALL)[:1]
agents = [dial(f"/guest/vm{i % 16 + 1}.ssh.sock") for i in range(256)]
print(sum(ask(s, b"\x0b") == b"\x0c" for s in agents), end=" ")
more = [dial(f"/guest/vm{i + 1}.ssh.sock") for i in range(16)]
variables = [dial(f"/guest/vm{i // 8 + 1}.sock") for i in range(32)]; time.sleep(0.5) # Until they are all taken.
print(dial("/guest/vm16.sock").recv(100), end=" ")
print(ask(dial("/agent.sock"), b"\x0b"), ask(dial("/ward.sock"), b'{"verb":"status"}'), ask(agents[-1], b"\x0b"))
PY
)" "256 b'{\"error\":\"busy\"}\n' b'\x0c' b'{' b'\x0c'"
for i in $(seq 16); do "$W" guest revoke vm$i >/dev/null; done; cp "$T/k1.pub" "$T/authorized"
for k in github deploy infra; do "$W" rm $k --global >/dev/null; done
"$W" guest allow dev TOKEN --global >/dev/null; stop
export WARD_TEST_ANSWER=no; serve; unset WARD_TEST_ANSWER
ok "a refusal has its code" "$(code vm get TOKEN)" "exit 4"; before=$(asked)
ok "and a while without asking" "$(code vm get TOKEN)$(( $(asked) - before ))$("$W" guest ls)" "exit 40dev  $WARD_HOME/guest/dev.sock
  paused, "; stop
export WARD_TEST_ANSWER=locked; serve; unset WARD_TEST_ANSWER; ok "a locked Mac has its code" "$(code vm get TOKEN)" "exit 6"; stop
export WARD_TEST_ANSWER=wait; serve; unset WARD_TEST_ANSWER
WARD_SOCKET=$T/vm.sock "$T/vm/ward" get TOKEN >/dev/null 2>&1 & VM=$!
for _ in $(seq 50); do [ "$(asked)" = 1 ] && break; sleep 0.1; done
ok "pending names the VM" "$("$W" pending)" "VM dev: read TOKEN from global/default, through "
kill $VM; wait $VM 2>/dev/null || true; sleep 2
ok "a client that is stopped takes its prompt down" "$(tail -1 "$T/prompts")$("$W" pending)" "TAKEN DOWN"; stop
serve --hold 1s --no-prompt; ok "nobody answering a VM" "$(code vm get TOKEN)" "exit 5"; stop
ok "no Ward" "$(code vm get TOKEN)" "exit 7"
echo '{' >"$WARD_HOME/guests.json"; serve
ok "a damaged file of VMs stops nothing" "$("$W" guest ls)$("$W" pub one)" "guests-damaged.json"; stop

echo '{' >"$WARD_HOME/keyring.json"
ok "a damaged keyring says what to do" "$("$W" serve 2>&1 || true)" "recover --from-copy"
ok "recover from a copy" "$(echo "$CODE" | "$W" recover --from-copy)" "can unlock Ward again"
serve; ok "it is all there" "$("$W" pub one)" "$(cut -d' ' -f2 "$T/k1.pub")"; stop
serve
ok "everything is back" "$("$W" run -- sh -c 'echo $TOKEN')" "hunter2"
"$W" status
exit $fails
