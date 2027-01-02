# Single voter loss qualification on 2027-01-02

The sandbox ran the broker from main at `fa6331e` with the maintenance
changes in this branch. Times are UTC. Both controllers verified the
70-file inventory, seven table hashes, watcher and backups at epoch 28.
The controllers enrolled the third voter’s ten public and configuration
files from the checked generation at journal sequence 20.

## Third voter unavailable

At 03:23:18 we stopped the third consensus voter and replica gateway.
Both systemd maintenance services and the immediate issuance job denied
IP access to that host. SSH timed out as expected. The two remaining
voters and gateways served the checkpoint. Installation began at 03:23:51
and issuance completed at 03:24:35. This includes the quorum restart
and backup, excluding initial checks and drain. A scheduled tick reported
AuthorityBusy during the manual job. Scheduled local contention now exits
cleanly while explicit issuance still refuses a competing job.

We stopped only the primary broker at 03:24:49. The watcher promoted the
standby at 03:25:02. The controller recorded a stable standby at 03:25:31.
The first promotion attempt received HTTP 503 from both serving gateways.
The client also spent 45 seconds trying the isolated endpoint. The other
controller resumed the recorded request and succeeded at 03:27:50. Automatic
failback completed at 03:28:06 at epoch 30. No manual promotion was sent.
The two active journals were at sequence 31 while the isolated host
remained at 20. After this attempt we restricted promotion to the gateways
that just returned matching heads. Every new head read probes all three.

At 03:29:07 the timer reached the third host again. The voter and gateway
were active at 03:29:14. All journals matched byte for byte at sequence 31.
Both controllers verified all 70 hashes, the 29 renewed leaves, rejection
of the previous leaves under the new issuers and disjoint pin maps.

## Voter unavailable on the primary broker host

At 03:29:37 we stopped the primary host's voter and gateway and configured
systemd to refuse their manual restart. The broker control path remained
available. Installation began at 03:29:39. Both units refused restart at
03:29:51 and the two surviving voters completed renewal at 03:30:00.

We stopped the primary broker at 03:30:06. The watcher promoted the standby
at 03:30:24 and maintenance observed a stable epoch 31 at 03:30:25.
Automatic return advanced to epoch 32 at 03:31:20 and completed at
03:31:31 with the primary host's voter and gateway still inactive.
We removed the temporary service restrictions and restored both at 03:31:40.

## Final checks and limits

Both controllers verified the 29 renewed leaves, disjoint identity pins,
all 70 file hashes and watcher epoch 32. Both sealed backups. Three voter
and three gateway units were active. All journals matched at sequence 42
with no pending work. All four workers read claims. Across epochs 28–32
the seven ordered table hashes matched and the checkpoint remained at
revision 3364 with SHA-256
`30e94ae808f1dfd572b758115e97d2cee82e9ab9aee7c62f251866d6261a1a33`.

Both drills used immediate issuance and scheduled failback. The hosts
stayed powered on. These tests covered loss of a voter and its gateway
with both broker control paths available. They did not cover concurrent
writes, majority loss or a full broker host outage during renewal.
