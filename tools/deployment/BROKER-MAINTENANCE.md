# Scheduled certificate replacement and broker failback

Run two independent Linux controllers outside the three voters. Each needs
Python 3.12 or newer, cryptography 48.0.0, OpenSSL, OpenSSH and systemd.
Install a pinned copy of the tools and its venv under /opt/lit-maintenance,
owned by root. Create a dedicated lit-maintenance user and group with a
private /var/lib/lit-maintenance state directory. Either timer can renew certificates
and return authority to the primary. Maintenance requires two
distinct consensus voters and two agreeing gateways. Renewal requires
control of the healthy current holder. Failback requires both broker
hosts. Losing either broker leaves the other without a failover target.
The standby watcher runs independently of both controllers.

## Enroll the Linux fleet

Provision independent policy observers on both broker hosts. Each
lit-broker-policy-alt service needs its own working GitHub CLI login,
observer certificate and key, server trust, manifest and both broker URLs.
Check for fresh policy events on both. Generate scheduler, manager and
quorum client keys independently on each controller. Enroll their public certificates and
the backup recipient public certificate. Keep the decryption key offline.
Disable previous desktop jobs and remove desktop pins and trust during
enrollment. Remove the previous timer and trust bundle before enabling the pair.

Give each controller a distinct SSH key. Pin verified host keys in
/etc/lit-maintenance/known_hosts. In a root-owned ssh_config alongside it,
set User to the restricted node account, IdentityFile to the controller
key, UserKnownHostsFile to that pin file, GlobalKnownHostsFile to /dev/null
and ForwardAgent to no. Check access from the service account without a
login session or SSH agent.

On each remote inventory host, install root-owned broker_install.py under
/opt/lit-maintenance. Use a separate locked-password account, root-owned
authorized_keys and one entry per controller with `restrict`, `from` limited to the
controller and the following forced command. Authorize only this exact
Python invocation and arguments via passwordless sudo.

```
/usr/bin/sudo -n /usr/bin/python3 -I -B /opt/lit-maintenance/broker_install.py
```

Create a root-owned /etc/lit-maintenance/node.json with two fields.
`inventory` contains the exact subset of named rows for this SSH destination
without sha256 or new. Exclude controller-owned rows. `units` lists only services assigned to this node.
Allow consensus and replica on voters, broker and policy on broker hosts,
and watch on the standby only. Use an empty list on worker-only hosts.
Review paths, file ownership, pin roles and parent directories before
enrollment. A controller can replace trust and interrupt service, so
protect its account as a cluster administrator.

## Configure both controllers

Use a private directory (0700) and a JSON configuration file (0600).
Keep the entire directory out of Git, including the inventory, sealed
backups, takeover records and pending certificate generation.

| Field | Value |
| --- | --- |
| controllers | Two distinct non-voter SSH destinations in the same order on both hosts |
| controller | This controller’s entry from controllers, the only field that differs |
| members | SSH destinations for primary, standby and third voter, in order |
| backup | Absolute path to a direct quorum backup job with the pinned cluster ID, manifest, manager and three distinct gateway URLs |
| probe | Object with primary and standby HTTPS origins and absolute paths for ca, cert and key of an authorized scheduler |
| ssh_config | Absolute path to the dedicated OpenSSH client configuration |
| days | Leaf lifetime in days (14 through 180) |
| renew_before | Days remaining when replacement becomes due, positive and below half the lifetime |
| expires | Earliest enrolled certificate expiry as Unix seconds at enrollment |
| inventory | Object mapping unique item names to the file descriptions below |

Each item needs a host (member or controller SSH destination), absolute path, SHA-256
of the exact enrolled bytes in `sha256`, and a kind. Enroll only independently
verified public certificates and broker or replica configuration files.
Use separate trust groups for servers, clients and quorum. Include every
consumer of each trust anchor. Unlisted consumers lose access at cutover.

- `trust` identifies a CA file and its `group`. All copies within a group must agree.
- `leaf` identifies an existing public certificate and its `group`. Its
  corresponding .key file must be alongside it. Set `map` to `actors` for
  gateway clients or `principals` for broker clients. Omit it for unpinned
  certificates such as quorum peers.
- `pins` identifies a broker or gateway configuration with `map` set to
  `principals` or `actors`. Include both brokers and all three gateways.
  Pin maps must match the complete corresponding set of client certificates.

The deployment expects the Linux systemd services lit-task-broker,
lit-broker-watch, lit-broker-policy-alt, lit-task-replica and
lit-broker-consensus. Check the paths in broker_fleet.py before enrollment.
Use the direct quorum backup recipient separately from transport credentials.

Give each controller its own inventory rows. Mark the service account's
local trust and leaf files with `"owned": true`. Other clients on that host
use its own restricted SSH helper. Only the three voters may store pin
maps. Use identical config paths and backup job settings on both controllers.
Keep the enrollment files fixed. The live hashes and expiration advance in
the journal.

## Initialize once at enrollment

With both timers stopped and no operation pending, verify every enrolled
file against its SHA-256. Create the same root-owned, mode 0600 JSON file
at /etc/lit-maintenance/state.json on each voter. This is independent of
the consensus service, which stops during renewal. Populate it with the
following values from the reviewed enrollment.

| Field | Initial value |
| --- | --- |
| seq | 0 |
| binding | `broker_coordination.binding(config)` from the installed tools |
| hashes | Every inventory name mapped to its sha256 |
| public | Controller inventory names mapped to exact public PEM text, including final newlines |
| expires | The enrollment expiration |
| pending, stable | JSON null for both fields |

Never reseed after a failure. Before enabling either timer run
`check` with all hosts online and no pending operation. This enrolls the
complete voter and broker inventory against the pinned hashes in the private
journal. Each member's SSH destination must match its gateway and consensus
hostname. Both controllers need verified SSH keys for all three hosts.

Each controller attempts the three locks in member order. Any two form a
majority. An occupied lock ends the competing tick with `peer_active`.
Each node accepts operations only on its lock-owning connection. EOF or
150 seconds of idle reading releases the lock. Each intent must persist
on all locked hosts before execution. An interrupted write can advance a
replica by one step with a matching parent hash. For a longer absence the
returning sequence and digest must match the retained history.
Stop and investigate any other disagreement. Preserve all copies privately.
The records include pending configuration data and the latest receipt.

## Operate

Install the four lit-maintenance service and timer files from this
directory in /etc/systemd/system. Place config.json, backup.json and a
private vault directory in /var/lib/lit-maintenance. Make them accessible
to lit-maintenance. The backup job needs its own local transport files.
Use absolute paths outside home directories. Keep the independent backup
on a different host.

```sh
cd /opt/lit-maintenance
CONFIG=/var/lib/lit-maintenance/config.json
sudo -u lit-maintenance venv/bin/python3 -B broker_maintenance.py check --config "$CONFIG"
sudo systemctl daemon-reload
sudo systemctl start lit-maintenance-backup.service
sudo systemctl enable --now lit-maintenance.timer lit-maintenance-backup.timer
sudo systemctl list-timers 'lit-maintenance*'
```

The check reconciles this controller's public files first, then prepares
a disposable generation without installing it. The timer
runs a tick 30 seconds after boot and 60 seconds after each completion.
Use `issue` in place of `check` for an immediate cutover. Monitor service
exit status, blocked events, backup receipts and certificate deadlines
independently. The backup timer runs hourly at minute 51 UTC.

Issuance preserves endpoint keys, SANs, client identities and roles. It
creates a new issuer per trust group in memory and discards the signing
keys. Previous CA keys cannot sign for the new generation. Adding a new
identity requires a separately reviewed enrollment. The tool does not
bootstrap a new cluster or rotate endpoint private keys.

Replacement causes a planned service interruption. After checking the
checkpoint and sealing a backup, the job stops the watcher, brokers,
gateways and voters. It replaces and reads back the voter files and its
own files. It records the peer's replacement public files and deferred
host inventory on the locked voters.
The peer's old credentials stop working immediately. Its next successful
lock acquisition reconciles its local files before any TLS operation.
A returning host needs its original private keys and SSH access only.
Only the new generation is trusted. It restarts the quorum, checks the
checkpoint, restarts available observers and the current holder and
seals another backup. A pending operation resumes on the next tick.
Keep all journals intact and investigate any unexpected file
change before retrying. Never restore a subset of a previous generation.

Failover runs independently on the standby. For failback the controller
requires the takeover journal to match quorum, at least two agreeing gateways,
healthy primary dependencies, a fresh standby controller cycle, a quiet
checkpoint and two matching observations 30 to 150 seconds apart. It seals
a backup and transfers authority through the quorum before restarting the
primary. The old epoch is fenced. If activation fails the controller
attempts a fenced return to the standby and enters a hold. Resolve the
cause, verify the actual holder and preserve the journal for operator
review before resuming. Loss of quorum blocks authority changes.

## Single host outage

When a host cannot be locked, renewal checks that its gateway, consensus
and applicable broker endpoints are unreachable. An SSH failure with an
endpoint still serving blocks renewal. Keep the absent host isolated until
it can reconcile. All responding gateways must agree. A conflicting answer
or unexpected cluster ID blocks work.

For primary loss, wait for the watcher to promote the standby. Renewal
on the standby checks its takeover request against quorum and leaves
authority there. For standby loss, the primary renews and records that the
watcher needs rearming. Both paths use the same due timer and immediate
issuance command. A service restart on a single remaining broker entails
downtime.

Restore SSH and allow the next tick to validate journal ancestry and
reconcile the returning host. For a missed generation it stops local
services, verifies old hashes, installs and reads back the current files,
then starts consensus, gateway and policy services. The watcher is armed
only for a healthy primary. Automatic failback waits for the normal stable
observations. Verify matching journals, all three voters and gateways,
both observers, the watcher epoch and backup receipts. Investigate drift
before retrying. Never add an old trust anchor to reconnect a stale member.
