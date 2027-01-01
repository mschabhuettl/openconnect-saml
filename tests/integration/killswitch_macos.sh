#!/bin/bash
# Runs the kill switch against the real pf of a macOS machine that may be
# thrown away, such as a CI runner, and shows what it does. Never run this
# on a machine you need: for a short time it may cut the machine off.
#
# While the rules are in place nothing is printed to the terminal, because
# the place that collects the output may be out of reach. Everything goes
# to a file that is shown at the end.
set -u

ANCHOR=openconnect-saml-killswitch
ALLOWED=1.1.1.1
OTHER=1.0.0.1
DIR=$(mktemp -d)
LOG=$DIR/log
PROBLEMS=$DIR/problems
touch "$PROBLEMS"

reach() {
    if curl --silent --output /dev/null --max-time 5 "https://$1/"; then
        echo reached
    else
        echo "not reached"
    fi
}

# The loaded rules and whether pf is on, without the time it has been on.
snapshot() {
    echo "[main rule set]"
    sudo pfctl -sr 2>/dev/null
    echo "[translation rules]"
    sudo pfctl -sn 2>/dev/null
    echo "[anchor]"
    sudo pfctl -a "$ANCHOR" -sr 2>/dev/null
    echo "[status]"
    sudo pfctl -si 2>/dev/null | awk '/^Status:/ { print $1, $2 }'
}

# Only shown, not compared: it is not known whether this pfctl has all of it.
more() {
    echo "[dummynet rules]"
    sudo pfctl -s dummynet
    echo "[who asked for pf]"
    sudo pfctl -s References
    echo "[flags of lo0]"
    sudo pfctl -v -s Interfaces -i lo0
}

# try WHAT FILTER ARGUMENTS: whether pfctl takes the text from stdin. All of
# these only check it (-n) and load nothing.
try() {
    echo "--- check: $1"
    sed "$2" | sudo pfctl "${@:3}" -f - 2>&1
    echo "exit code: ${PIPESTATUS[1]}"
}

# What the program relies on, each part by itself: one run answers all of it,
# also when enable stops at the first.
checks() {
    sudo pfctl -sr 2>/dev/null >"$DIR/rules"
    sudo pfctl -sn 2>/dev/null >"$DIR/translation"
    try "main rule set as shown, -R" "" -n -R <"$DIR/rules"
    try "the same without the options of scrub-anchor, -R" \
        "/^scrub-anchor/s/ fragment reassemble//" -n -R <"$DIR/rules"
    try "translation rules as shown, -N" "" -n -N <"$DIR/translation"
    try "the reference alone, -R" "" -n -R <<<"anchor \"$ANCHOR\" all"
    grep scrub "$DIR/rules" | cat - "$DIR/translation" <(grep -v scrub "$DIR/rules") >"$DIR/all"
    try "everything in one text, without -R and -N" "" -n <"$DIR/all"
    echo "--- check: an anchor that was never there"
    sudo pfctl -a "$ANCHOR" -sr
    echo "exit code: $?"
}

# Opens the network again, whatever state the rules are in.
reopen() {
    sudo pfctl -d
    sudo pfctl -f /etc/pf.conf
    sudo pfctl -a "$ANCHOR" -F rules
}

# Whatever happens below, the network is open again after a minute.
start_watchdog() {
    (sleep 60; touch "$DIR/watchdog"; reopen) >/dev/null 2>&1 &
    watchdog=$!
}

killswitch() {
    echo "--- killswitch $*"
    openconnect-saml killswitch "$@"
    rc=$?
    echo "exit code: $rc"
}

# expect CODE WHAT: the last command must have ended with this code.
expect() {
    [ "$rc" -eq "$1" ] || echo "$2 ended with $rc instead of $1" >>"$PROBLEMS"
}

# same FILE FILE WHEN: the state must be as it was.
same() {
    if diff "$1" "$2"; then
        echo "$3: all as before"
    else
        echo "$3: pf is not as it was before" >>"$PROBLEMS"
    fi
}

sw_vers
echo "--- /etc/pf.conf"
cat /etc/pf.conf
echo "--- interfaces"
ifconfig -l
echo "--- pf before"
snapshot | tee "$DIR/before"
more 2>&1
checks 2>&1
before_allowed=$(reach "$ALLOWED")
before_other=$(reach "$OTHER")
echo "before: allowed server $before_allowed, other address $before_other"

start_watchdog
{
    echo "=== 1. pf as it was"
    killswitch enable --server "$ALLOWED"
    enable_rc=$rc
    killswitch status
    expect 0 "status while it is on"
    echo "--- pf while it is on"
    snapshot
    more
    echo "--- connections while the kill switch says it is on"
    during_allowed=$(reach "$ALLOWED")
    during_other=$(reach "$OTHER")
    echo "allowed server $during_allowed, other address $during_other"
    killswitch enable --server "$ALLOWED"
    expect 0 "a second enable"
    killswitch disable
    expect 0 disable
    echo "--- pf after disable"
    snapshot | tee "$DIR/after"
    more
    same "$DIR/before" "$DIR/after" "after disable"
    killswitch status
    expect 0 "status after disable"
} >"$LOG" 2>&1
kill "$watchdog" 2>/dev/null

start_watchdog
{
    echo "=== 2. pf on before, and the main rule set loaded anew meanwhile"
    sudo pfctl -e
    snapshot >"$DIR/before2"
    killswitch enable --server "$ALLOWED"
    expect 0 "enable with pf on"
    sudo pfctl -f /etc/pf.conf
    killswitch status
    expect 30 "status without the reference"
    killswitch disable
    expect 0 "disable without the reference"
    snapshot | tee "$DIR/after2"
    same "$DIR/before2" "$DIR/after2" "after disable with pf on before"
} >>"$LOG" 2>&1
kill "$watchdog" 2>/dev/null
reopen >/dev/null 2>&1

cat "$LOG"
echo "after: allowed server $(reach "$ALLOWED"), other address $(reach "$OTHER")"

if [ "$before_allowed" != reached ] || [ "$before_other" != reached ]; then
    echo "RESULT: inconclusive, an address was not reachable before the test"
    exit 1
elif [ -e "$DIR/watchdog" ]; then
    echo "RESULT: inconclusive, it took too long and the watchdog opened the network"
    exit 1
elif [ "$enable_rc" -ne 0 ]; then
    echo "RESULT: enable failed, see its message above"
    exit 1
elif [ "$during_allowed" != reached ] || [ "$during_other" != "not reached" ]; then
    echo "RESULT: the kill switch does NOT block as it says"
    exit 1
elif [ -s "$PROBLEMS" ]; then
    echo "RESULT: the kill switch blocks, but:"
    cat "$PROBLEMS"
    exit 1
fi
echo "RESULT: the kill switch blocks, and disable brings everything back"
