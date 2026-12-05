# Enrolling a fleet with Ansible or cloud-init

`p3sig_agent` installs p3sig, enrolls the machine with a **reusable scoped
enrollment token**, and runs the agent with the policy root pinned.

```sh
p3sig enroll-token create --name web-fleet --max-uses 500 --hours 72 --labels web,eu-west   # token on stdout
ansible-playbook -i inventory site.example.yml -e p3sig_enroll_token=@vault   # see site.example.yml
p3sig machine waiting                                   # they show up here, with NO grants
p3sig machine approve --bundle web-secrets --all-waiting # one approval seals the bundle to all of them
```

| variable | default | |
|---|---|---|
| `p3sig_enroll_token` | — | needed only for machines not enrolled yet; passed in the environment, never argv; `no_log` |
| `p3sig_labels` | `[]` | added to the token's own labels |
| `p3sig_version` / `p3sig_release_sha256` | — | release to install; checked against the release `checksums.txt`, or against your own pinned sha256 |
| `p3sig_binary_src` | — | a binary on the controller instead (air-gapped fleets, CI) |
| `p3sig_root_pin` | — | `SHA256:…` from `p3sig root status`; the agent then applies only policy signed by that root (`--root … --require-signed`) |
| `p3sig_sshd_dropin` | `false` | write `/etc/ssh/sshd_config.d/p3sig.conf` (turn on once machines are approved) |
| `p3sig_attestation` | — | attestation blob for tokens made with `--require-attestation` |

**Idempotent.** A rerun keeps the machine key, spends no token use (`p3sig init`
prints `p3sig: unchanged`), and reports `changed=0`. CI proves it on 3
containers: `packaging/ansible/tests/run.sh` (enroll, rerun = no change, a 4th
machine on a used-up token is refused).

**What a leaked token can and can't do.** It can register machines up to its max
uses before it expires or you revoke it. Those machines get **nothing**: no
secrets, no SSH principals, until an admin approves them with the dongle or
vault key. They sit in "Waiting for approval" with their hostname, IP and
labels, so a stranger stands out. It cannot read secrets, approve machines, or
touch existing ones.

cloud-init: `packaging/cloud-init/p3sig-enroll.yaml` (same steps at first boot).
Needs the first release that has `p3sig init --token` (after v0.5.0).
