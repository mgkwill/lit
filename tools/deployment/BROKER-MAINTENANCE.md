# Scheduled certificate replacement and broker failback

Run one maintenance process on a trusted operator machine outside the three
voters. It requires Python 3.12 or newer, cryptography 48.0.0, OpenSSH,
noninteractive service management and the installed broker tools on Linux.
Run from a pinned installation, outside any mutable development checkout.
The operator must be able to run privileged Python on the managed hosts.
Protect access to its account and SSH configuration accordingly.

## Configure the operator

Use a private directory (0700) and a JSON configuration file (0600).
Keep the entire directory out of Git, including the inventory, sealed
backups, takeover records and pending certificate generation.

| Field | Value |
| --- | --- |
| members | SSH destinations for primary, standby and third voter, in order |
| backup | Absolute path to a direct quorum backup job with the pinned cluster ID, manifest, manager and three distinct gateway URLs |
| probe | Object with primary and standby HTTPS origins and absolute paths for ca, cert and key of an authorized scheduler |
| observer_restart | Argument vector to restart the operator's policy observer after a certificate change |
| days | Leaf lifetime in days (14 through 180) |
| renew_before | Days remaining when replacement becomes due, positive and below half the lifetime |
| expires | Earliest enrolled certificate expiry as Unix seconds, updated after each cutover |
| inventory | Object mapping unique item names to the file descriptions below |

Each item needs a host (SSH destination or `local`), absolute path, SHA-256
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

Run the following from the installed tools directory. Set CONFIG to the
private configuration path.

```sh
python3 -B broker_maintenance.py check --config "$CONFIG"
python3 -B broker_maintenance.py tick --config "$CONFIG"
```

The check prepares a disposable generation without installation. Schedule
`tick` every 60 seconds. Use `issue` instead of `tick` for an immediate
cutover. The operator must be running and reachable before expiry. A user
LaunchAgent runs only while the user is logged in. Monitor exit status,
blocked events, backup receipts and certificate deadlines independently.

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

Failover runs independently on the standby. For failback the operator
requires the takeover journal to match quorum, three agreeing gateways,
healthy primary dependencies, a fresh standby controller cycle, a quiet
checkpoint and two matching observations 30 to 150 seconds apart. It seals
a backup and transfers authority through the quorum before restarting the
primary. The old epoch is fenced. If activation fails the controller
attempts a fenced return to the standby and enters a hold. Resolve the
cause, verify the actual holder and preserve the journal for operator
review before resuming. Loss of quorum blocks authority changes.
