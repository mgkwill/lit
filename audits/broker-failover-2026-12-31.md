# Live broker recovery and failover on 2026-12-31

The sandbox used the broker runtime from main `f6eaad5` and the certificate
replacement tool from `a482f83`. All three replica gateways agreed that
the standby held epoch 11 at revision 3363. The existing watcher journal
matched that handoff. No provider writer was pending. A sealed copy of
the quorum state was taken before intervention.

Expired mTLS certificates blocked the broker, gateways, watcher, observers
and backup jobs. Both brokers and all gateways were stopped. Five server
certificates and 15 pinned client certificates were replaced with the same
public keys under the existing issuers. No CA key moved. Each configured
fingerprint was replaced exactly once per map with its role and owner
unchanged. The initial startup advanced the checkpoint to revision 3364.
Both direct and offsite encrypted backups completed without recovery blockers.

## Live fault injections

The independent systemd watcher used three consecutive misses at four-second
poll intervals. Elapsed seconds include the remote fault command and polling
until the new holder answered an authenticated probe with a recent successful
controller cycle. Times are single observations.

| Injected fault | Epoch change | Seconds | Result |
| --- | --- | ---: | --- |
| Suspended primary broker process | 12 → 13 | 40.91 | Resumed old holder returned HTTP 503 on health and status. Standby returned 200 on both. |
| Stopped primary broker, replica gateway, voter and Linux observer | 14 → 15 | 14.09 | Two surviving voters retained authority. The independent observer supplied policy and the standby returned 200. |

Each promotion came from the watcher. An operator returned authority after
each drill. The primary held epoch 16 after the second return and the watcher
was armed for that epoch. All three gateways agreed on revision 3364.
The same snapshot SHA-256 held through both promotions and returns.

`30e94ae808f1dfd572b758115e97d2cee82e9ab9aee7c62f251866d6261a1a33`

Ordered row hashes matched the pre-cutover state for 573 claims, 567 proposals,
564 publications, 503 integrations, 677 actions, 528 publication jobs and
455 registration jobs. The drills used live services on separate machines.
They did not power off a host, remove a majority, create a GitHub proposal
or exercise automatic failback. No release was published.
