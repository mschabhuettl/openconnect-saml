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
LOG=$(mktemp)

reach() {
    if curl --silent --output /dev/null --max-time 5 "https://$1/"; then
        echo reached
    else
        echo "not reached"
    fi
}

sw_vers
before_allowed=$(reach "$ALLOWED")
before_other=$(reach "$OTHER")
echo "before: allowed server $before_allowed, other address $before_other"
sudo pfctl -si 2>/dev/null | head -1

# Whatever happens below, the rules go away after a minute.
(sleep 60; sudo pfctl -a "$ANCHOR" -F all) >/dev/null 2>&1 &
watchdog=$!

{
    echo "--- killswitch enable"
    openconnect-saml killswitch enable --server "$ALLOWED"
    enable_rc=$?
    echo "exit code of enable: $enable_rc"
    echo "--- killswitch status"
    openconnect-saml killswitch status
    echo "exit code of status: $?"
    echo "--- pfctl -si"
    sudo pfctl -si | head -1
    echo "--- pfctl -sr (main rule set)"
    sudo pfctl -sr
    echo "--- pfctl -a $ANCHOR -sr"
    sudo pfctl -a "$ANCHOR" -sr
    echo "--- connections while the kill switch says it is on"
    during_allowed=$(reach "$ALLOWED")
    during_other=$(reach "$OTHER")
    echo "allowed server $during_allowed, other address $during_other"
    echo "--- killswitch disable"
    openconnect-saml killswitch disable
    echo "exit code of disable: $?"
    echo "--- pfctl -a $ANCHOR -sr after disable"
    sudo pfctl -a "$ANCHOR" -sr
} >"$LOG" 2>&1

kill "$watchdog" 2>/dev/null
cat "$LOG"
echo "after: allowed server $(reach "$ALLOWED"), other address $(reach "$OTHER")"

if [ "$before_allowed" != reached ] || [ "$before_other" != reached ]; then
    echo "RESULT: no answer, an address was not reachable before the test"
    exit 1
elif [ "$enable_rc" -ne 0 ]; then
    echo "RESULT: enable failed, see its message above"
    exit 1
elif [ "$during_allowed" = reached ] && [ "$during_other" = "not reached" ]; then
    echo "RESULT: the kill switch blocks"
else
    echo "RESULT: the kill switch does NOT block as it says"
    exit 1
fi
