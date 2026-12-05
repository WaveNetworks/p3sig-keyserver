#!/usr/bin/env bash
# CI: the p3sig_agent role on 3 throwaway containers against a fake enrollMachine.
# Needs docker, ansible-core + community.docker, and P3SIG_BIN (a linux build).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export P3SIG_TOKEN="p3e_ci_$RANDOM$RANDOM"
export ANSIBLE_ROLES_PATH="$here/.." ANSIBLE_HOST_KEY_CHECKING=false ANSIBLE_STDOUT_CALLBACK=default
: "${P3SIG_BIN:?build p3sig first}"
names=(p3sig-ci-1 p3sig-ci-2 p3sig-ci-3)

python3 "$here/fake_server.py" 8099 "$P3SIG_TOKEN" & srv=$!
cleanup() { kill $srv 2>/dev/null || true; docker rm -f "${names[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
for n in "${names[@]}"; do
  docker run -d --name "$n" --network host python:3.12-slim sleep infinity >/dev/null
done
inv="$(mktemp)"
printf '[fleet]\n%s\n\n[fleet:vars]\nansible_connection=community.docker.docker\n' "$(printf '%s\n' "${names[@]}")" > "$inv"

echo "── run 1: enroll"
ansible-playbook -i "$inv" "$here/test.yml" | tee /tmp/run1.log
echo "── run 2: rerun must change nothing"
ansible-playbook -i "$inv" "$here/test.yml" | tee /tmp/run2.log

for n in "${names[@]}"; do
  grep -Eq "^$n +: ok=[0-9]+ +changed=0 +unreachable=0 +failed=0" /tmp/run2.log \
    || { echo "FAIL: rerun changed or failed on $n"; exit 1; }
  grep -Eq "^$n +: ok=[0-9]+ +changed=[1-9]" /tmp/run1.log || { echo "FAIL: run 1 changed nothing on $n"; exit 1; }
  unit="$(docker exec "$n" cat /etc/systemd/system/p3sig-agent.service)"
  grep -q -- "--machine m[1-3] " <<<"$unit" || { echo "FAIL: unit without machine id on $n"; echo "$unit"; exit 1; }
  grep -q -- "--root SHA256:ci-test-pin --require-signed" <<<"$unit" || { echo "FAIL: root not pinned on $n"; exit 1; }
  docker exec "$n" test "$(docker exec "$n" stat -c %a /etc/p3sig/machine.key)" = 600 || { echo "FAIL: key mode on $n"; exit 1; }
done
grep -q "$P3SIG_TOKEN" /tmp/run1.log /tmp/run2.log && { echo "FAIL: token in ansible output"; exit 1; }

state="$(curl -fsS http://127.0.0.1:8099/)"
python3 - "$state" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
ids = sorted(m['machine_id'] for m in s['machines'].values())
enrolled = [l for l in s['log'] if l.startswith('enrolled:')]
again = [l for l in s['log'] if l.startswith('again:')]
assert ids == ['m1', 'm2', 'm3'], ids
assert len(enrolled) == 3 and len(again) == 3, s['log']
assert all(m['labels'] == ['ci', 'fleet'] and m['approval'] == 'waiting' for m in s['machines'].values())
print('OK: 3 machines enrolled waiting for approval, labels ci,fleet; rerun spent no use; root pinned; changed=0 on rerun')
PY

echo "── a 4th machine on the used-up token is refused"
docker run -d --name p3sig-ci-4 --network host python:3.12-slim sleep infinity >/dev/null
names+=(p3sig-ci-4)
printf '[fleet]\np3sig-ci-4\n\n[fleet:vars]\nansible_connection=community.docker.docker\n' > "$inv"
if ansible-playbook -i "$inv" "$here/test.yml" > /tmp/run4.log 2>&1; then echo "FAIL: 4th enrollment passed"; exit 1; fi
curl -fsS http://127.0.0.1:8099/ | grep -q used-up || { echo "FAIL: server did not refuse the 4th"; exit 1; }
echo "OK: 4th machine refused (max uses 3)"
