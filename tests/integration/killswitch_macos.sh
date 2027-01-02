#!/bin/bash
# Runs the kill switch against the real pf of a macOS machine that may be
# thrown away, such as a CI runner, and shows what it does. Never run this
# on a machine you need: for a short time it may cut the machine off.
#
#   phase 0  pfctl alone, without the program: what the program relies on
#   phase 1  enable, look, enable again, disable
#   phase 2  the same with pf on before, and a main rule set that is loaded
#            anew while the kill switch is on
#
# A phase that fails does not stop the next one. While rules are in place
# nothing is printed to the terminal, because the place that collects the
# output may be out of reach: each phase writes to a file that is shown after
# it. The files are in $RUNNER_TEMP/killswitch, so that CI can still show them
# when this script hangs.
set -u
trap '' PIPE

ANCHOR=openconnect-saml-killswitch
TEST_ANCHOR=openconnect-saml-test
ALLOWED=1.1.1.1
OTHER=1.0.0.1
DIR=${RUNNER_TEMP:-$(mktemp -d)}/killswitch
mkdir -p "$DIR/www"
PROBLEMS=$DIR/problems
: >"$PROBLEMS"

problem() {
    echo "PROBLEM $*"
    echo "$*" >>"$PROBLEMS"
}

reach() {
    if curl --silent --insecure --output /dev/null --max-time 5 "$1"; then
        echo reached
    else
        echo "not reached"
    fi
}

# Connections that are there before the rules are: 3 over loopback, 4 to the
# address that will be blocked.
hold() {
    old_there=
    if [ "$loopback_before" = reached ]; then
        if { exec 3<>"/dev/tcp/127.0.0.1/$PORT"; } 2>/dev/null; then
            old_there=yes
        else
            echo "no old connection on loopback"
        fi
    fi
    [ "$other_http" = reached ] || return
    { exec 4<>"/dev/tcp/$OTHER/80"; } 2>/dev/null || other_http="not reached"
}

# held NUMBER: whether an answer still comes through it.
held() {
    local line=
    { printf 'GET / HTTP/1.0\r\n\r\n' >&"$1" && read -r -t 5 line <&"$1"; } 2>/dev/null
    if [ -n "$line" ]; then echo "goes on"; else echo cut; fi
}

# measure PHASE: what gets through while the rules are in place.
measure() {
    local allowed other loopback old
    allowed=$(reach "https://$ALLOWED/")
    other=$(reach "https://$OTHER/")
    loopback="not tested"
    [ "$loopback_before" != reached ] || loopback=$(reach "http://127.0.0.1:$PORT/")
    old="not tested"
    [ -z "$old_there" ] || old=$(held 3)
    echo "--- connections while it is on"
    echo "allowed server $allowed, other address $other, loopback $loopback, old connection $old"
    if [ "$other_http" = reached ]; then
        echo "INFO phase $1: an old connection to the other address: $(held 4)"
    else
        echo "INFO phase $1: an old connection to the other address: not tested, there was none"
    fi
    { exec 3>&- 4>&-; } 2>/dev/null
    [ "$other" = "not reached" ] || problem "phase $1: the other address is NOT blocked"
    [ "$allowed" = reached ] || problem "phase $1: the allowed server is blocked"
    case $loopback in
        reached) ;;
        "not tested") problem "phase $1: loopback was not tested, the local server did not answer before" ;;
        *) problem "phase $1: loopback is blocked" ;;
    esac
    case $old in
        "goes on") ;;
        "not tested") problem "phase $1: a connection that was there before was not tested, there was none" ;;
        *) problem "phase $1: a connection that was there before is cut" ;;
    esac
}

# The loaded rules and whether pf is on, without the time it has been on.
snapshot() {
    echo "[main rule set]"
    sudo pfctl -sr 2>/dev/null
    echo "[translation rules]"
    sudo pfctl -sn 2>/dev/null
    echo "[dummynet rules]"
    sudo pfctl -s dummynet 2>/dev/null
    echo "[anchor]"
    sudo pfctl -a "$ANCHOR" -sr 2>/dev/null
    echo "[status]"
    sudo pfctl -si 2>/dev/null | awk '/^Status:/ { print $1, $2 }'
}

# Only shown, not compared: it changes by itself, or this pfctl may not have it.
more() {
    echo "[dummynet rules, with errors]"
    sudo pfctl -s dummynet
    echo "[who asked for pf]"
    sudo pfctl -s References
    echo "[flags of lo0]"
    sudo pfctl -v -s Interfaces -i lo0
    echo "[number of states]"
    sudo pfctl -s states 2>/dev/null | wc -l
}

# same FILE FILE WHAT: the state must be as it was.
same() {
    if diff "$1" "$2"; then
        echo "$3: all as before"
    else
        problem "$3: pf is not as it was before"
    fi
}

# Opens the network again, whatever state the rules are in. pf is switched on
# again if it was on when this script started.
reopen() {
    sudo pfctl -d
    sudo pfctl -f /etc/pf.conf
    sudo pfctl -a "$ANCHOR" -F rules
    sudo pfctl -a "$TEST_ANCHOR" -F rules
    [ -z "$on_at_start" ] || sudo pfctl -e
}

# watch NAME, unwatch NAME: between them the network is opened again after a
# minute, and then every 20 seconds, because rules can be loaded after the
# first time. A pfctl that hangs is ended, so that the next step can run.
watch() {
    (
        sleep 60
        while :; do
            touch "$DIR/watchdog-$1"
            sudo pkill -9 pfctl
            reopen
            sleep 20
        done
    ) >/dev/null 2>&1 &
    watchdog=$!
}
unwatch() {
    { kill "$watchdog" && wait "$watchdog"; } 2>/dev/null
    if [ -e "$DIR/watchdog-$1" ]; then
        problem "$1: inconclusive, it took too long and the watchdog opened the network"
    fi
}

# phase NUMBER
phase() {
    watch "phase $1"
    "phase_$1" >"$DIR/phase$1.log" 2>&1
    reopen >/dev/null 2>&1
    unwatch "phase $1" >>"$DIR/phase$1.log"
    cat "$DIR/phase$1.log"
}

# try WHAT ARGUMENTS: whether pfctl takes the text from stdin. All of these
# only check it (-n) and load nothing.
try() {
    echo "--- check: $1"
    shift
    sudo pfctl "$@" -f - 2>&1
    rc=$?
    echo "exit code: $rc"
    return "$rc"
}

# What the program relies on, each part by itself.
checks() {
    sudo pfctl -sr 2>/dev/null | cat >"$DIR/rules"
    sudo pfctl -sn 2>/dev/null | cat >"$DIR/translation"
    sed '/^scrub-anchor/s/ fragment reassemble//' "$DIR/rules" >"$DIR/rules-short"
    grep -v '^scrub' "$DIR/rules" >"$DIR/rules-filter"
    usable=
    try "main rule set as shown, -R" -n -R <"$DIR/rules" && usable=$DIR/rules
    try "the same without the options of scrub-anchor, -R" -n -R <"$DIR/rules-short" &&
        usable=${usable:-$DIR/rules-short}
    try "the same without scrub-anchor, -R" -n -R <"$DIR/rules-filter" &&
        usable=${usable:-$DIR/rules-filter}
    try "translation rules as shown, -N" -n -N <"$DIR/translation" ||
        problem "phase 0: pfctl does not take the translation rules as it shows them"
    try "the reference alone, -R" -n -R <<<"anchor \"$ANCHOR\" all" ||
        problem "phase 0: pfctl does not take the reference"
    try "rule for an interface" -n -R <<<"pass out quick on utun15 all flags any no state"
    try "rule for a server" -n -R \
        <<<"pass out quick proto { tcp udp } to $ALLOWED port 443 flags any no state"
    try "rule for a network" -n -R <<<"pass out quick to 10.0.0.0/8 flags any no state"
    try "rule that blocks" -n -R <<<"block return-icmp out quick all"
    python3 -c '
import sys
from openconnect_saml.killswitch import KillSwitch, KillSwitchConfig
config = KillSwitchConfig(dns_servers=["192.0.2.53"], allow_lan=True, sudo="")
print(KillSwitch(config)._pf_render_rules([sys.argv[1]]))' "$ALLOWED" |
        grep -v '^set ' >"$DIR/program-rules" # the program does not load options
    cat "$DIR/program-rules"
    try "all rules of the program, in the anchor" -a "$ANCHOR" -n -R <"$DIR/program-rules" ||
        problem "phase 0: pfctl does not take the rules of the program"
    try "the same with -o none" -a "$ANCHOR" -n -o none -R <"$DIR/program-rules"
    grep '^scrub' "$DIR/rules" | cat - "$DIR/translation" "$DIR/rules-filter" >"$DIR/all"
    try "everything in one text, without -R and -N" -n <"$DIR/all"
    echo "--- check: an anchor that was never there"
    sudo pfctl -a "$ANCHOR" -sr
    echo "exit code: $?"
}

# load_anchor OPTIONS: load the rules of the program into the test anchor in
# one way, and show everything that came of it. Nothing refers to the anchor
# yet, so nothing is blocked. pfctl may end with 0 and have loaded nothing.
load_anchor() {
    echo "--- load the test anchor: pfctl ${1:+$1 }-f -"
    # shellcheck disable=SC2086 # more than one option
    sudo pfctl -a "$TEST_ANCHOR" $1 -f - <"$DIR/program-rules"
    echo "exit code: $?"
    echo "[test anchor]"
    sudo pfctl -a "$TEST_ANCHOR" -sr | tee "$DIR/test-anchor"
    echo "[tables of the test anchor]"
    sudo pfctl -a "$TEST_ANCHOR" -s Tables
    echo "[flags of lo0]"
    sudo pfctl -v -s Interfaces -i lo0
    grep -q '^block ' "$DIR/test-anchor"
}

# load_main OPTIONS: the same for a main rule set that has two like rules. When
# pfctl does not load it, the filter rules that were there can be gone.
load_main() {
    echo "--- load a main rule set with two like rules: pfctl ${1:+$1 }-f -"
    # shellcheck disable=SC2086
    printf 'pass out proto tcp to 192.0.2.%s port 80\n' 1 2 | cat "$usable" - | sudo pfctl $1 -f -
    echo "exit code: ${PIPESTATUS[2]}"
    echo "[main rule set]"
    sudo pfctl -sr | tee "$DIR/main-rules"
    if grep -q '192\.0\.2\.2' "$DIR/main-rules"; then
        echo "INFO phase 0: main rule set with two like rules, pfctl ${1:+$1 }-f -: loaded"
    elif diff "$DIR/rules" "$DIR/main-rules"; then
        echo "INFO phase 0: main rule set with two like rules, pfctl ${1:+$1 }-f -: NOT loaded, the old one stays"
    else
        echo "INFO phase 0: main rule set with two like rules, pfctl ${1:+$1 }-f -: NOT loaded, and the old one is NOT there any more"
    fi
    sudo pfctl -R -f - <"$usable"
    echo "exit code: $?"
}

phase_0() {
    echo "=== phase 0: pfctl alone"
    checks
    if [ -z "$usable" ]; then
        problem "phase 0: pfctl takes the main rule set in no form, nothing was loaded"
        return
    fi
    [ "$usable" = "$DIR/rules" ] ||
        problem "phase 0: pfctl does not take the main rule set as it shows it"
    snapshot >"$DIR/before0"
    for options in "-R" "-o none -R"; do
        echo "--- load $(basename "$usable") without a change: pfctl $options -f -"
        # shellcheck disable=SC2086
        sudo pfctl $options -f - <"$usable"
        echo "exit code: $?"
        snapshot >"$DIR/loaded0"
        same "$DIR/before0" "$DIR/loaded0" "phase 0: after loading the same again, pfctl $options -f -"
    done

    load_main "-R"
    load_main "-o none -R"
    snapshot >"$DIR/loaded0"
    same "$DIR/before0" "$DIR/loaded0" "phase 0: after a main rule set with two like rules"

    way=none
    for options in "-o none -R" "" "-R"; do
        if load_anchor "$options"; then
            echo "INFO phase 0: test anchor, pfctl ${options:+$options }-f -: the rules are there"
            [ "$way" != none ] || way=$options
        else
            echo "INFO phase 0: test anchor, pfctl ${options:+$options }-f -: the rules are NOT there"
        fi
        sudo pfctl -a "$TEST_ANCHOR" -F rules
        echo "[tables of the test anchor without its rules]"
        sudo pfctl -a "$TEST_ANCHOR" -s Tables
    done
    if [ "$way" = none ]; then
        problem "phase 0: the rules are in the anchor in no way, nothing was blocked"
        return
    fi

    echo "--- an anchor with a reference to it"
    hold
    load_anchor "$way" || problem "phase 0: the rules are not in the anchor the second time"
    awk -v line="anchor \"$TEST_ANCHOR\" all" '
        !done && !/^(no )?scrub/ { print line; done = 1 }
        { print }
        END { if (!done) print line }' "$usable" | sudo pfctl -R -f -
    echo "exit code: ${PIPESTATUS[1]}"
    echo "--- pfctl -E"
    sudo pfctl -E 2>&1 | tee "$DIR/token"
    echo "exit code: ${PIPESTATUS[0]}"
    token=$(sed -n 's/.*Token *: *\([0-9][0-9]*\).*/\1/p' "$DIR/token")
    snapshot
    echo "[test anchor]"
    sudo pfctl -a "$TEST_ANCHOR" -sr
    more
    measure 0

    echo "--- pfctl -X ${token:-(no token)}"
    sudo pfctl -X "${token:-0}"
    echo "exit code: $?"
    sudo pfctl -R -f - <"$usable"
    echo "exit code: $?"
    sudo pfctl -a "$TEST_ANCHOR" -F rules
    snapshot >"$DIR/after0"
    same "$DIR/before0" "$DIR/after0" "phase 0: after taking it out again"
}

killswitch() {
    echo "--- killswitch $*"
    openconnect-saml killswitch "$@"
    rc=$?
    echo "exit code: $rc"
}

# expect CODE WHAT: the last command must have ended with this code.
expect() {
    [ "$rc" -eq "$1" ] || problem "$2 ended with $rc instead of $1"
}

phase_1() {
    echo "=== phase 1: the program, with pf as it was"
    snapshot >"$DIR/before1"
    hold
    killswitch enable --server "$ALLOWED"
    expect 0 "phase 1: enable"
    if [ "$rc" -eq 0 ]; then
        killswitch status
        expect 0 "phase 1: status while it is on"
        echo "--- pf while it is on"
        snapshot
        more
        measure 1
        killswitch enable --server "$ALLOWED" --ks-allow-dns 192.0.2.53
        expect 0 "phase 1: a second enable"
        echo "[anchor]"
        sudo pfctl -a "$ANCHOR" -sr 2>/dev/null | tee "$DIR/second"
        grep -qF 192.0.2.53 "$DIR/second" ||
            problem "phase 1: a second enable did not replace the rules"
        other=$(reach "https://$OTHER/")
        echo "after the second enable: other address $other"
        [ "$other" = "not reached" ] ||
            problem "phase 1: the other address is NOT blocked after a second enable"
    fi
    killswitch disable
    expect 0 "phase 1: disable"
    echo "--- pf after disable"
    snapshot | tee "$DIR/after1"
    more
    same "$DIR/before1" "$DIR/after1" "phase 1: after disable"
    killswitch status
    expect 0 "phase 1: status after disable"
}

phase_2() {
    echo "=== phase 2: pf on before, with two like rules of another program that keep states"
    sudo pfctl -e
    if [ -n "$usable" ]; then
        printf 'pass out proto tcp to %s port 80\n' "$OTHER" 192.0.2.1 |
            cat "$usable" - | sudo pfctl -o none -R -f -
        echo "exit code: ${PIPESTATUS[2]}"
    fi
    snapshot | tee "$DIR/before2"
    grep -qF 192.0.2.1 "$DIR/before2" ||
        problem "phase 2: a main rule set with like rules was not tested, it could not be loaded"
    hold
    echo "[states to the other address]"
    sudo pfctl -s states 2>/dev/null | grep -F "$OTHER"
    killswitch enable --server "$ALLOWED"
    expect 0 "phase 2: enable"
    if [ "$rc" -eq 0 ]; then
        snapshot
        measure 2
        [ "$(reach "http://$OTHER/")" = "not reached" ] ||
            problem "phase 2: the rule of another program lets new traffic through"
    fi
    killswitch disable
    expect 0 "phase 2: disable"
    snapshot | tee "$DIR/after2"
    same "$DIR/before2" "$DIR/after2" "phase 2: after disable"

    echo "--- the main rule set is loaded anew while it is on"
    sudo pfctl -f /etc/pf.conf
    snapshot >"$DIR/before2"
    killswitch enable --server "$ALLOWED"
    expect 0 "phase 2: enable"
    if [ "$rc" -eq 0 ]; then
        sudo pfctl -f /etc/pf.conf
        killswitch status
        expect 30 "phase 2: status without the reference"
    fi
    killswitch disable
    expect 0 "phase 2: disable without the reference"
    snapshot | tee "$DIR/after2"
    same "$DIR/before2" "$DIR/after2" "phase 2: after disable without the reference"
}

usable=
on_at_start=
watch start
# Not "python3 -m http.server": that one looks up the name of its own address
# before it shows the port, which can take longer than the wait below.
python3 -u -c '
import functools, http.server, socketserver, sys
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
server.daemon_threads = True
print("port", server.server_address[1])
server.serve_forever()' "$DIR/www" >"$DIR/server" 2>&1 &
server=$!
PORT=
loopback_before="not reached"
begin=$SECONDS
while [ $((SECONDS - begin)) -lt 30 ]; do
    PORT=$(sed -n 's/^port \([0-9][0-9]*\)$/\1/p' "$DIR/server" | head -1)
    [ -z "$PORT" ] || loopback_before=$(reach "http://127.0.0.1:$PORT/")
    [ "$loopback_before" != reached ] || break
    sleep 0.5
done
echo "local server: port ${PORT:-not known}, $loopback_before after $SECONDS s"
if [ "$loopback_before" != reached ]; then
    kill -0 "$server" && echo "it is running"
    echo "--- what it said"
    cat "$DIR/server"
    if [ -n "$PORT" ]; then
        echo "--- what curl says"
        curl --verbose --max-time 5 "http://127.0.0.1:$PORT/" 2>&1
    fi
fi

sw_vers
echo "--- /etc/pf.conf"
cat /etc/pf.conf
echo "--- interfaces"
ifconfig -l
echo "--- pf before"
snapshot | tee "$DIR/before"
if grep -q "^Status: Enabled" "$DIR/before"; then
    on_at_start=yes
    echo "INFO pf was on at the start, and is switched on again after each phase"
fi
more 2>&1
before="$(reach "https://$ALLOWED/"), $(reach "https://$OTHER/"), $loopback_before"
echo "before: allowed server, other address, loopback: $before"
[ "$before" = "reached, reached, reached" ] ||
    problem "start: inconclusive, an address was not reachable before the test"
other_http=$(reach "http://$OTHER/")
echo "before: other address over HTTP, for an old connection: $other_http"
unwatch start

phase 0
phase 1
phase 2

watch end
{ kill "$server" && wait "$server"; } 2>/dev/null
snapshot >"$DIR/after"
same "$DIR/before" "$DIR/after" "end: with /etc/pf.conf loaded again"
unwatch end
echo "after: allowed server $(reach "https://$ALLOWED/"), other address $(reach "https://$OTHER/")"

for number in 0 1 2; do
    grep -q "^phase $number:" "$PROBLEMS" || echo "RESULT: phase $number is good"
done
if [ -s "$PROBLEMS" ]; then
    sed 's/^/RESULT: /' "$PROBLEMS"
    exit 1
fi
echo "RESULT: the kill switch blocks, and disable brings everything back"
