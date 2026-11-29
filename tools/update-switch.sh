#!/bin/sh
# Copy dist/eosview.py to one or more switches and install it with 'eosview.py update'
# (keeps a .bak, restarts the daemon, rolls back automatically if it does not come up).
#
#   tools/update-switch.sh <user> <switch> [<switch> ...]
#
# Uses scp + ssh, so you are asked for the password twice per switch unless you use SSH keys.
set -u
if [ $# -lt 2 ]; then
    echo "usage: $0 <user> <switch> [<switch> ...]" >&2
    exit 2
fi
user=$1; shift
here=$(cd "$(dirname "$0")/.." && pwd)
file="$here/dist/eosview.py"
[ -f "$file" ] || { echo "missing $file (run: python3 build.py)" >&2; exit 2; }
echo "EOSView to install: $(python3 "$file" --version)"
rc=0
for sw in "$@"; do
    echo "=== $sw"
    if scp -q "$file" "$user@$sw:/mnt/flash/eosview.py.new" &&
       ssh "$user@$sw" "bash sudo python3 /mnt/flash/eosview.py.new update"; then
        echo "=== $sw: OK"
    else
        echo "=== $sw: FAILED (see the output above)"; rc=1
    fi
done
exit $rc
