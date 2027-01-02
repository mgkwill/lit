# Controller loss qualification on 2027-01-02

The sandbox ran the broker from main at `ec270b9` with paired maintenance
from this branch. All times are UTC. Both non-voting Linux hosts used
separate SSH, manager, scheduler and quorum keys. Enrollment added a second
set of public certificates to the closed inventory. Before fault injection
each controller checked the primary, voter-backed checkpoint, watcher and
inventory and sealed a backup at epoch 24.

## Renewal interrupted after drain

A 14-day enrollment was inside the 29-day renewal window. A normal tick on
the original controller selected a fresh 60-day generation. At 02:49:43
we sent SIGKILL to its service and SSH processes after drain. Its timers
were stopped. All three voter hosts independently showed sequence 5,
phase install and the same operation ID. The peer timer was scheduled
before the kill. Its unit denied IP access to the original controller.

The peer started at 02:49:55 and completed at 02:50:17. Sequence 9 held
the original operation ID in the receipt and no pending work. We checked
all 29 new leaf signatures, rejected each preceding certificate against
its new issuer and verified disjoint pin maps. The 70 inventory hashes
covered voter files, the executing host and the deferred public data for
the unavailable host. The original controller still had its old manager
certificate. OpenSSL rejected that certificate against the installed CA.

## Failback with the original controller unavailable

At 02:50:24 we stopped the primary broker, observer, gateway and voter.
The independent watcher promoted the standby at 02:50:40. The peer sealed
epoch 25 at 02:51:01 and refused to transfer authority at 02:51:19 while
one gateway was down. A scheduled job restarted only the three supporting
services at 02:51:47. The peer timer observed a stable standby at 02:52:23,
transferred authority at 02:53:27 and completed at 02:53:37. The watcher
was armed at epoch 26. The original controller had not run since the kill.

## Loss after transfer

We stopped just the primary broker at 02:54:18. The watcher promoted the
standby at 02:54:35. The peer observed epoch 27 at 02:54:40.
At 02:55:43 we killed the peer service and its SSH sessions after transfer
to epoch 28. The restart had already reached the primary. Its first cycles
blocked, then the primary was healthy at 02:56:13. The journal remained
at sequence 17 in activation, with the watcher inactive and the standby
process still running. The standby failed its health check.

The original controller's timer had been scheduled before the outage.
Its unit denied IP access to the peer.
It started at 02:56:38, refreshed its stale public files and finished
activation at 02:56:48 without another promotion. The watcher was rearmed
at epoch 28. Both controllers sealed backups without recovery blockers.

## Final state and limits

The three journal files matched byte for byte at sequence 19, with no
pending operation. Both hosts verified the new generation and all four
workers read claims. Both pairs of timers were active and the temporary
network restrictions were removed. Across epochs 24 through 28 the seven
ordered table hashes matched and the checkpoint stayed at revision 3364,
SHA-256 `30e94ae808f1dfd572b758115e97d2cee82e9ab9aee7c62f251866d6261a1a33`.

These were controller process kills with peer access blocked for the
surviving service. The machines stayed powered on. Maintenance requires
all three voter hosts and at least one controller. The tests used a quiet
checkpoint. They did not cover simultaneous controller loss or power loss.
Between renewal and failback we tightened journal parent checks, isolated
saved state from later mutations and added a backup after failback.
