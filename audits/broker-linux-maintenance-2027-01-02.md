# Live Linux broker maintenance on 2027-01-02

The sandbox ran the broker from main at `e0f7317` with the Linux maintenance
changes in this branch. All times are UTC. The controller runs outside
the three voters. The standby watcher handles failover. Both broker hosts
run policy observers with separate GitHub CLI logins. The Linux controller
and a separate backup host seal quorum snapshots independently.

The desktop maintenance, policy, backup and watcher jobs were disabled and
unloaded. Enrollment removed the desktop worker and replaced the remaining
desktop identities with new Linux keys. The recovery decryption key was
not needed. The inventory contained 26 leaf certificates, 33 copies of
trust anchors and five pin maps across three trust groups.

## Isolation and method

The Mac stayed powered on for logging and GitHub access. Temporary packet
filter rules blocked traffic in both directions between the Mac and all
five deployment addresses. We tested SSH connectivity before, during and
after isolation. Linux timers scheduled the drill before isolation. The
drill recorded the checkpoint and inventory, waited for renewal, then
checked all 64 installed hashes, later leaf expiries, signatures under
the new issuers, rejection of all preceding leaves under those issuers
and disjoint old and new fingerprint sets.

After renewal the drill stopped the primary broker, voter, gateway and
observer. It held the outage for at least 57 seconds after detecting a
healthy standby. Recovery restarted only the voter, gateway and observer.
The drill sent no promotion request and never started the primary broker.

## Due renewal and return

The first isolation window ran from 01:10:54 to 01:17:00 with 25 blocked
connection samples on each host. The systemd maintenance timer saw a
14-day bootstrap generation inside the 29-day renewal margin. Installation
started at 01:11:43 and the 60-day renewal completed at 01:12:02.
The primary outage began at 01:12:05. The standby was healthy 14.29 seconds
later at epoch 21. A tick at 01:13:03 failed closed with ReplicaUnavailable
while one gateway was down. Support returned at 01:13:17. The controller
recorded a stable standby at 01:14:06, moved authority at 01:15:10 and
completed at 01:15:15. The independent backup sealed epoch 22 at 01:16:15
without recovery blockers.

Between drills the node installer gained stricter checks for mixed reads
and writes, partial pin reuse and malformed certificates. The controller
now retires an unstarted renewal plan if quorum advances before draining.
The installed scripts matched the updated source by SHA-256.

## Repeat on the final scripts

The second window ran from 01:18:26 to 01:24:32 with 25 blocked samples
per host. A one-shot Linux timer requested immediate issuance. Installation
began at 01:18:53 and the operation completed at 01:19:10. Both runs
required planned downtime. Installation times exclude preflight and drain.
The new generation expires March 3 at 01:18:52 UTC. Automatic renewal is
due February 2.

The primary outage began at 01:19:12. The standby was healthy 14.97 seconds
later at epoch 23. Two maintenance ticks blocked on the missing gateway.
Supporting services returned at 01:20:26. The normal timer recorded a
stable standby at 01:21:23, advanced to epoch 24 at 01:22:25 and finished
at 01:22:36. The watcher was rearmed at epoch 24. The independent backup
sealed both epochs 23 and 24 without recovery blockers.

## Final checks and limits

Across epochs 20 through 24 the revision remained 3364 with checkpoint
SHA-256 `30e94ae808f1dfd572b758115e97d2cee82e9ab9aee7c62f251866d6261a1a33`.
Ordered row hashes matched across claims, proposals, publications,
integrations, actions, publication jobs and registration jobs. The three
gateways agreed, all voters were active and both policy observers recorded
accepted observations. All four remaining worker identities read claims.
The temporary packet filter rules were removed and connectivity returned.

This tests isolation from the deployment, service outages and quiet
checkpoint transfers. Physical power loss, controller loss, a majority
outage and concurrent writes during handoff were outside these drills.
The Linux controller must be available for scheduled renewal and return.
See the [deployment procedure](../tools/deployment/BROKER-MAINTENANCE.md).
