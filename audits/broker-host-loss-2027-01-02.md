# Broker host loss qualification on 2027-01-02

The sandbox used main at `b152e64` with the paired maintenance changes in
this branch. All times are UTC. Both controllers verified the 70 inventory
entries, watcher and checkpoint and sealed backups before each drill.
Host loss was simulated by isolating a broker from all four deployment
peers in both directions and stopping its broker, policy observer, replica
gateway, consensus voter and, where installed, watcher. The hosts stayed
powered on. A separate administration path remained available to collect
evidence and remove the isolation rules.

## Loss of the primary

The primary was isolated at 05:47:54 at epoch 32. By 05:48:34 the standby
watcher reported promotion to epoch 33. An immediate issuance job started
at 05:48:40. Installation began at 05:49:11. The standby waited for a fresh
policy observation before healthy cycles resumed. The controller completed
renewal at 05:49:53 without contacting the missing primary. The two active
journals were at sequence 49 and the primary was still at 43.

We removed only the network isolation at 05:50:04. The next controller
tick reconciled the missed files, started the primary's supporting services
and recorded a stable standby at 05:50:23.
The next transfer completed automatically at 05:51:34. Both controllers
verified a healthy primary and an armed watcher at epoch 34. The three
journals matched at sequence 54. No operator started a service or issued
a promotion during recovery.

## Loss of the standby

At 05:51:54 the standby host lost peer connectivity and all five Lit
services were inactive. Both controllers independently timed out reaching
its SSH endpoint. A second immediate issuance job began at 05:52:13,
with installation at 05:52:44.
Renewal completed at 05:53:26 at epoch 34. The two available journals
recorded sequence 60 and a deferred watcher restart. The standby was
still at sequence 54. We removed the isolation at 05:53:34. The scheduled
controller restored the standby's files and services. At 05:53:38 the
watcher reported monitoring the primary. The deferred restart flag cleared.

## Evidence and limits

After each rejoin both controllers checked all 70 hashes and verified
all 29 new leaves against the replacement issuers. Previous leaves failed
under the new issuers and old and new pin sets were disjoint. Both
controllers sealed backups. All four worker identities read claims.
After the second drill the three journal digests matched at sequence 61,
no operation was pending, both policy observers reported acceptance,
and the watcher was armed at epoch 34. Temporary network rules and their
failsafe timers were removed.

Across epochs 32 through 34 the seven ordered table hashes matched.
The checkpoint remained at revision 3364 with SHA-256
`30e94ae808f1dfd572b758115e97d2cee82e9ab9aee7c62f251866d6261a1a33`.

These drills used explicit issuance through the normal maintenance path,
scheduled recovery and a quiet checkpoint. They cover loss of all Lit
services and deployment connectivity on one broker at a time. Power loss,
simultaneous failures and writes during the handoffs were outside scope.
Renewal causes downtime. Between drills we also fixed retirement of an
unstarted renewal after authority moved away from an unavailable holder.
