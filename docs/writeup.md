# past_peers: write-up

## Why

The first questions after a break-in are about the network: where did it connect, who connected to it, when? On Linux,
Volatility 3 answers for sockets that are still open. Most malicious connections are not: a download, a beacon, a
finished shell. This plugin set reads two kernel records that outlive the socket.

- **TCP metrics cache.** When a TCP connection is closed normally, the kernel saves its round-trip time and window for
  the next connection to the same host, with a timestamp. It is on by default and needs no firewall. A search of public
  code on 30 December 2026 found no other Volatility plugin that reads it.
- **Connection tracking.** Every flow the firewall saw, including UDP, NAT and traffic that was only forwarded, which
  has no socket on this machine at all.

Both can be emptied with one command each. So the plugins also look for records which are in neither table any more, and
show them as `carved`.

## How carved records are found

Every record of both kinds points to the `struct net` (network namespace) it belongs to. The plugin searches physical
memory once for those pointers, and tests what surrounds each hit: address families, protocol, direction flags, TCP
state, and a timestamp between boot and now. It does not follow slab lists, so it also finds records in pages which
were already given back.

A removed container's namespace is freed too, so its address is in no list. The plugin finds the slab pages of the
`net_namespace` cache through their pointer to that cache, and takes the addresses of the freed objects as further
search terms. Those records are shown with the namespace state `gone`.

## Times

`TcpMetrics` has the time of the last update, written when a connection closes. `Conntrack` stores only when a flow
will expire. The plugin works out which timeout the last packet had set and subtracts it. For TCP that follows the
choice the kernel makes: the state's own timeout, or a shorter one when data is unacknowledged, retransmitted too often,
or the window is zero. The values are read from the namespace's own settings, so changed ones are respected. The clock rate and the wall clock come from the kernel's timekeeper.

## Validation

`sample/` builds a small virtual machine that makes harmless connections to addresses reserved for documentation,
prints what `conntrack`, `ip` and `/proc` say, wipes the records, and prints them again. `tests/check.py` compares.

| Kernel (Debian cloud) | Checks passed | Largest time error: metrics / flows |
|---|---|---|
| 5.10.0-32 | 18 of 18 | 1.15 s / 1.90 s |
| 6.1.0-59 | 18 of 18 | 0.41 s / 1.14 s |
| 6.12.122+deb13 | 18 of 18 | 1.28 s / 2.05 s |
| 7.3.8+deb13 | 18 of 18 | 1.11 s / 1.88 s |

The tools print whole seconds (`conntrack`, `date`), which accounts for part of that error. All 11 wiped flows and all
3 wiped metrics of the host were recovered on each kernel. The traffic includes a connection whose data is never
acknowledged and a UDP conversation of a few seconds, which use other timers.

A removed container leaves one flow and one metric. The checks ask for at least one of them, because either can be
overwritten by later traffic; over the runs made, sometimes only one was left.

### How long do wiped records last?

400 connections to 200 hosts, a wipe, then more use of the machine (256 MB). Share of the 200 hosts still identified:

| After | 5.10 run 1 | 5.10 run 2 | 6.12 run 1 | 6.12 run 2 | 7.3 |
|---|---|---|---|---|---|
| the wipe | 100% | 100% | 100% | 100% | 100% |
| 5 more seconds | 100% | 100% | 100% | 100% | 100% |
| 100 new connections | 73.5% | 100% | 100% | 90% | 99.5% |
| 110 MB written to a RAM disk | 71.5% | 97.5% | 100% | 90% | 99.5% |
| 600 more connections (700 in all) | 0% | 36.5% | 98.5% | 56% | 28.5% |

So: right after a wipe everything was still there, and what destroys it is new connections, which take the same slots. The
result varies a lot from run to run. No image contained a record with an address outside the test's own networks.

## Limits

- `carved` means found in memory but not in the kernel's table. Usually the record was deleted. In a damaged or smeared
  image it can be a live one whose list could not be read; the plugins warn when that happens. It does not say who or
  what deleted a record: they also expire by themselves.
- An empty result is not proof that nothing happened: records get overwritten, as the table shows.
- Connection tracking exists only if the module is loaded and a rule uses it. The metrics cache holds TCP only.
  Connections that end with a reset or a timeout may leave nothing in it. It keeps few entries per hash bucket, and is off if `net.ipv4.tcp_no_metrics_save` is set.
- Neither record names a process. `Peers` names one only while its socket is open.
- A flow handled by a hardware or software flowtable has no last-packet time.
- Last-packet times are wrong for a flow whose timer was set by hand (`conntrack -U`) or by a firewall timeout policy.
- Times count back from the moment of capture, so suspending the machine, pausing it or setting its clock shifts
  earlier ones.
- If a new namespace takes the memory of a removed one, the old records are shown under the new one. `Peers` groups by the
  address of the `struct net`, since namespace numbers are given out again.
- For a removed container with no metric left, `Peers` cannot tell its own address from a peer and lists both.
- `--carve` took 40 to 49 seconds on a 2 GB image, and the time grows with memory size. Larger images were not tested.
- Tested on virtual machines with Debian's cloud kernels only, stopped during the capture. Images taken from a running
  machine (LiME, AVML) were not tested. No real intrusion image was used.
- Removed namespaces are found on SLUB kernels only.
- Volatility 3 does not support 5-level page tables, so neither does this.

## Related work

- `linux.sockstat` and `linux.sockscan` (Volatility 3): sockets. `Peers` uses `sockstat` for the open ones.
- [volatility-K8s](https://github.com/KKudroK/volatility-K8s) reads live connection tracking entries for Kubernetes.
- [orochi_plugins](https://github.com/dadokkio/orochi_plugins) has a plugin for the ARP table, a further trace of local peers.

## Two things noticed in Volatility 3 on the way

- `timeliner.Timeliner` prints the times of a plugin's last event in every row of that plugin (2.28.2 and 2.29.0). In its
  `_generator`, `times` is not looked up again in the second loop. The body file is right. As a workaround these
  plugins repeat the time in the description.
- On kernel 7.3, `linux.sockstat` printed `::` as the destination of an IPv6 socket connected to an IPv4 address. The
  address is still in `skc_daddr`, which `Peers` reads.
