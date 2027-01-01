# Live sandbox maintenance on 2027-01-01

The broker runtime matched PR #7 on main at `9c09a92`. The operator job ran
outside the voters. All times below are UTC. The controller received three
additional regression fixes between the two fault injections, covering an
unreachable gateway between observations, an early poll and a newer
checkpoint before promotion.

## Issuance

A user LaunchAgent ran the due check on load and then at 60-second
intervals. The earliest expiry was under the 29-day threshold. The job
sealed a backup and stopped the services. Installation started at 22:17:55.
The watcher was rearmed and the second backup completed at 22:18:12.
This interval excludes initial checks and draining. The operation requires
downtime.

The complete 64-file inventory comprised 27 endpoint certificates, 32 CA
copies and five configurations. Fresh issuers replaced all three trust
groups. Only public certificates and identity maps changed. Endpoint
private keys remained on their hosts. OpenSSL checked 30 certificate uses,
including both purposes of the three peer certificates. All new certificates
verified and all previous certificates failed against the new trust stores.
Five worker identities read their claims. The direct and offsite backup
jobs both sealed the checkpoint without blockers.

## Automatic handoffs

The live watcher promoted the standby in both runs. The separate scheduled
controller returned authority. Neither drill sent a manual promotion request.

- With the primary broker, gateway, voter and policy observer stopped,
  the standby became healthy in 15.96 seconds at epoch 17. Maintenance
  declined to return while a gateway was down at 22:19:13. Only the three
  supporting services were restarted by the drill. The controller observed
  a stable standby at 22:20:15, advanced to epoch 18 at 22:21:17 and
  completed primary activation and watcher rearming at 22:21:25.
- With only the primary process suspended, the standby became healthy
  in 39.59 seconds at epoch 19. The resumed primary returned 503 for
  both health and status while the standby returned 200 on both routes.
  The operator job observed the stable standby at 22:22:28, transferred
  authority at 22:23:31 and finished rearming the watcher at 22:23:36.

All three gateways agreed on epoch 20, revision 3364. The checkpoint stayed
at SHA-256 `30e94ae808f1dfd572b758115e97d2cee82e9ab9aee7c62f251866d6261a1a33`.
Ordered row hashes matched for 573 claims, 567 proposals, 564 publications,
503 integrations, 677 actions, 528 publication jobs and 455 registration jobs.
Both backup locations sealed epoch 20 without recovery blockers.

These are two observed sandbox runs. They do not measure host power loss,
majority loss or a new publication during transfer. Automatic return and
renewal depend on a running, logged-in operator session with SSH access.
The standby watcher does not depend on that session. The next scheduled
replacement is due 29 days before the March 2 certificate expiry.
See the [operator procedure](../tools/deployment/BROKER-MAINTENANCE.md).
