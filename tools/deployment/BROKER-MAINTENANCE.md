# Scheduled certificate replacement and broker failback

Run one Linux controller outside the three voters. The controller needs
Python 3.12 or newer, cryptography 48.0.0, OpenSSL, OpenSSH and systemd.
Install a pinned copy of the tools and its venv under /opt/lit-maintenance,
owned by root. Create a dedicated lit-maintenance user and group with a
private /var/lib/lit-maintenance state directory. Keep the controller
online. Losing it delays renewal and failback. The standby watcher still
runs independently.

## Enroll the Linux fleet

Provision independent policy observers on both broker hosts. Each
lit-broker-policy-alt service needs its own working GitHub CLI login,
observer certificate and key, server trust, manifest and both broker URLs.
Check for fresh policy events on both. Generate scheduler, manager and
quorum client keys on the controller. Enroll their public certificates and
the backup recipient public certificate. Keep the decryption key offline.
Disable previous desktop jobs and remove desktop pins and trust during
enrollment. Do not retain a second scheduler or a fallback trust bundle.

Give the controller a dedicated SSH key. Pin verified host keys in
/etc/lit-maintenance/known_hosts. In a root-owned ssh_config alongside it,
set User to the restricted node account, IdentityFile to the controller
key, UserKnownHostsFile to that pin file, GlobalKnownHostsFile to /dev/null
and ForwardAgent to no. Check access from the service account without a
login session or SSH agent.

On each remote inventory host, install root-owned broker_install.py under
/opt/lit-maintenance. Use a separate locked-password account, root-owned
authorized_keys and a key restricted with `restrict`, `from` limited to the
controller and the following forced command. Authorize only this exact
Python invocation and arguments via passwordless sudo.

```
/usr/bin/sudo -n /usr/bin/python3 -I -B /opt/lit-maintenance/broker_install.py
```

Create a root-owned /etc/lit-maintenance/node.json with two fields.
`inventory` contains the exact subset of named rows for this SSH destination
without sha256 or new. `units` lists only services assigned to this node.
Allow consensus and replica on voters, broker and policy on broker hosts,
and watch on the standby only. Use an empty list on worker-only hosts.
Review paths, file ownership, pin roles and parent directories before
enrollment. A controller can replace trust and interrupt service, so
protect its account as a cluster administrator.

## Configure the controller

Use a private directory (0700) and a JSON configuration file (0600).
Keep the entire directory out of Git, including the inventory, sealed
backups, takeover records and pending certificate generation.

| Field | Value |
| --- | --- |
| members | SSH destinations for primary, standby and third voter, in order |
| backup | Absolute path to a direct quorum backup job with the pinned cluster ID, manifest, manager and three distinct gateway URLs |
| probe | Object with primary and standby HTTPS origins and absolute paths for ca, cert and key of an authorized scheduler |
| ssh_config | Absolute path to the dedicated OpenSSH client configuration |
| days | Leaf lifetime in days (14 through 180) |
| renew_before | Days remaining when replacement becomes due, positive and below half the lifetime |
| expires | Earliest enrolled certificate expiry as Unix seconds, updated after each cutover |
| inventory | Object mapping unique item names to the file descriptions below |

Each item needs a host (SSH destination or `local` for the Linux controller), absolute path, SHA-256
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

The check prepares a disposable generation without installation. The timer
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
gateways and voters, replaces the entire inventory and reads it back.
Only the new generation is trusted. It restarts the quorum, checks the
checkpoint, restarts observers and the primary, rearms the watcher and
seals another backup. A pending operation resumes on the next tick.
Keep pending.json intact and fix any unreachable host or unexpected file
change before retrying. Never restore a subset of a previous generation.

Failover runs independently on the standby. For failback the controller
requires the takeover journal to match quorum, three agreeing gateways,
healthy primary dependencies, a fresh standby controller cycle, a quiet
checkpoint and two matching observations 30 to 150 seconds apart. It seals
a backup and transfers authority through the quorum before restarting the
primary. The old epoch is fenced. If activation fails the controller
attempts a fenced return to the standby and enters a hold. Resolve the
cause, verify the actual holder and preserve the journal for operator
review before resuming. Loss of quorum blocks authority changes.
