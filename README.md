# past_peers: who did this machine talk to, after the sockets are gone?

Three Volatility 3 plugins that recover a Linux machine's past network peers from memory: after the connections
were closed, after an intruder flushed the records, and after the container which made them was removed.

| Plugin | What it shows |
|---|---|
| `linux.past_peers.Peers` | Start here. One row per remote address: when it was last seen, whether a process still has a socket to it, and which evidence says so. |
| `linux.past_peers.TcpMetrics` | The kernel's TCP metrics cache (`ip tcp_metrics`): hosts with which a TCP connection was closed normally, when, and the round-trip time. |
| `linux.past_peers.Conntrack` | The connection tracking table (`conntrack -L`): addresses, ports, NAT, state, and the time of the last packet. |

`--carve` adds records that are in memory but in no kernel table any more: expired, flushed, or left by a network namespace
that no longer exists.

## The problem

`linux.sockstat` lists sockets that processes hold. A reverse shell that ended a minute ago is not there. The kernel
remembers it in two other places, but `conntrack -F` and `ip tcp_metrics flush` empty both. In the sample, the machine
does exactly that. Its own tools then list none of these connections, and neither do the plugins without `--carve`. With it (some
columns and rows left out):

```
$ vol -p plugins -s <isf dir> -f after.elf linux.past_peers.Peers --carve
NetNS       state  Remote         Last seen            Socket  Evidence                              Details
4026531840  live   203.0.113.10   2026-12-30 14:25:45  no      conntrack:carved,tcp_metrics:carved   TCP 192.0.2.1:48196>203.0.113.10:443
4026531840  live   203.0.113.54   2026-12-30 14:25:53  no      conntrack:carved                      UDP 192.0.2.1:39554>203.0.113.54:53
4026531840  live   198.51.100.7   2026-12-30 14:25:58  no      conntrack:carved,tcp_metrics:carved   TCP 192.0.2.1:43550>198.51.100.7:4444
4026531840  live   198.51.100.66  2026-12-30 14:26:04  no      conntrack:carved                      TCP 198.51.100.66:56114>192.0.2.1:8443 to 192.168.56.20:22
4026531840  live   203.0.113.99   2026-12-30 14:26:09  yes     conntrack:carved,socket               TCP 192.0.2.1:34824>203.0.113.99:22
4026532231  gone   203.0.113.200  2026-12-30 14:26:07  no      conntrack:carved,tcp_metrics:carved   TCP 10.77.0.2:37874>203.0.113.200:8080
```

The fourth row is an outside host reaching a machine behind this one through a port forward. The last row belongs to a
container that was removed before the image was taken.

## Install and run

Needs Volatility 3 (tested with release 2.28.2 and framework 2.29.0) and the kernel's symbol file (ISF), made with
dwarf2json from the kernel's debug package. x86-64 only. No other dependency.

```
vol -p plugins -s <isf dir> -f <image> linux.past_peers.Peers [--carve]
vol -p plugins -s <isf dir> -f <image> timeliner.Timeliner --plugin-filter past_peers
```

`TcpMetrics` and `Conntrack` feed `timeliner`. How it works, the measurements and the limits: [docs/writeup.md](docs/writeup.md).

## Check it

```
VOL=vol python3 tests/check.py demo <folder with before.elf, after.elf, serial.log> <isf dir>
```

compares every record with what the machine itself printed before the image was taken. `tests/sabotage.sh` breaks the
plugin in seven places, one at a time, and expects the checks to fail each time.

The memory images, symbol files and logs are in the [release](https://github.com/Aadarsh-T/vol3-past-peers/releases/tag/v1.0.0).
Unpack each `.elf.zst` with `zstd -d`, and rename one kernel's files to `before.elf`, `after.elf` and `serial.log`. Put
the two `.json.xz` files in a folder named `linux` and pass its parent with `-s`.

## License

Volatility Software License 1.0, see [LICENSE.txt](LICENSE.txt).
