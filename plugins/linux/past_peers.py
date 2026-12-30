# This file is Copyright 2026 its author and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Who did this machine talk to after the sockets were closed?

Three plugins read the kernel's own memory of past network peers:

  linux.past_peers.TcpMetrics   the TCP metrics cache (what `ip tcp_metrics` prints)
  linux.past_peers.Conntrack    the connection tracking table, NAT included (`conntrack -L`)
  linux.past_peers.Peers        both merged, one row per remote address, with the live
                                sockets that still exist and the last time it was seen

With --carve, records which are in memory but in no list any more are shown as well, as
"carved". They were deleted: they expired, somebody flushed them, or their network
namespace (a container, for example) was removed. In a damaged image, a record can also be
carved because the list which holds it could not be read.
"""

import datetime
import ipaddress
import logging
import struct
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, objects, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.layers import scanners
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.linux import network
from volatility3.plugins import timeliner
from volatility3.plugins.linux import pslist, sockstat

vollog = logging.getLogger(__name__)

AF_INET, AF_INET6 = 2, 10
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 33: "DCCP", 47: "GRE", 58: "ICMPv6", 132: "SCTP"}
# enum tcp_conntrack, include/uapi/linux/netfilter/nf_conntrack_tcp.h
TCP_STATES = (
    "NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT",
    "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2",
)  # fmt: skip
# enum ip_conntrack_status, include/uapi/linux/netfilter/nf_conntrack_common.h
STATUS_BITS = {1: "SEEN_REPLY", 2: "ASSURED", 3: "CONFIRMED", 4: "SNAT", 5: "DNAT", 9: "DYING", 14: "OFFLOAD"}  # fmt: skip
IPS_SEEN_REPLY, IPS_ASSURED, IPS_CONFIRMED, IPS_OFFLOAD = 1 << 1, 1 << 2, 1 << 3, 1 << 14
# More indexes of nf_tcp_net.timeouts, and a flag of ip_ct_tcp_state
TCP_ESTABLISHED, TCP_CLOSE, TCP_RETRANS, TCP_UNACK = 3, 8, 12, 13
TCP_FLAG_DATA_UNACKNOWLEDGED = 0x10
MASK32 = 0xFFFFFFFF
PROC_DYNAMIC_FIRST = 0xF0000000  # the first number a namespace can get
MAX_TIMEOUT_DAYS = 30
READ_ERRORS = (exceptions.InvalidAddressException, exceptions.LayerException)


class TcpMetric(NamedTuple):
    state: str  # "live": in the kernel's table, "carved": found elsewhere in memory
    offset: int
    netns: Optional[int]
    netns_state: str  # "live", "gone" or "unknown"
    net: int  # address of the struct net
    local: str
    remote: str
    last_used: Optional[datetime.datetime]
    rtt_ms: Optional[float]


class Flow(NamedTuple):
    state: str
    offset: int
    netns: Optional[int]
    netns_state: str  # "live", "gone" or "unknown"
    net: int  # address of the struct net
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    reply_src: str
    reply_sport: int
    reply_dst: str
    reply_dport: int
    tcp_state: str
    status: str
    last_packet: Optional[datetime.datetime]


class NetHistory:
    """Reads past-peer records from one memory image."""

    # A jiffies value from the future is not a timestamp; allow for the other CPUs' lag.
    _future_slack = 2

    def __init__(self, context, kernel_name: str) -> None:
        self.context = context
        self.kernel = context.modules[kernel_name]
        self.layer = context.layers[self.kernel.layer_name]
        self.physical_name = self.layer.config.get("memory_layer")
        network.NetSymbols.apply(context.symbol_space[self.kernel.symbol_table_name])

        self.jiffies = int(self.kernel.object_from_symbol("jiffies_64"))
        self.hz = self._ticks_per_second()
        # jiffies starts at INITIAL_JIFFIES: five minutes before the 32-bit wrap
        self.first_jiffy = (-300 * self.hz) & MASK32
        self.now = self._acquisition_time()
        self.namespaces = self._namespaces()
        self.dead_namespaces: Dict[int, int] = {}

    # -- clocks -------------------------------------------------------------------------

    def _timekeeper(self):
        if self.kernel.has_symbol("timekeeper_data"):  # kernels >= 6.17
            return self.kernel.object_from_symbol("timekeeper_data")[0].timekeeper
        return self.kernel.object_from_symbol("tk_core").timekeeper

    def _ticks_per_second(self) -> int:
        """CONFIG_HZ, from the length of a tick in nanoseconds."""
        if self.kernel.has_symbol("tick_nsec"):
            tick = int(self.kernel.object_from_symbol("tick_nsec"))
        else:  # removed by kernel 7.3; ntp_tick is the same in 32.32 fixed point
            tick = int(self._timekeeper().ntp_tick) >> 32
        # NTP may trim the tick by up to 500 parts per million
        return min((100, 250, 300, 1000), key=lambda hz: abs(hz - 1_000_000_000 / tick))

    def _acquisition_time(self) -> Optional[datetime.datetime]:
        """The wall clock when memory was captured."""
        try:
            keeper = self._timekeeper()
            fraction = (int(keeper.tkr_mono.xtime_nsec) >> int(keeper.tkr_mono.shift)) / 1e9
            return datetime.datetime.fromtimestamp(
                int(keeper.xtime_sec) + fraction, datetime.timezone.utc
            )
        except (AttributeError, exceptions.SymbolError, *READ_ERRORS):
            vollog.debug("No timekeeper: times are not available")
            return None

    def wall_time(self, stamp: int) -> Optional[datetime.datetime]:
        """Converts a jiffies value into a wall-clock time."""
        if self.now is None:
            return None
        return self.now - datetime.timedelta(seconds=(self.jiffies - stamp) / self.hz)

    # -- helpers ------------------------------------------------------------------------

    def _namespaces(self) -> Dict[int, int]:
        """Address of every struct net, and its namespace number."""
        result = {}
        head = self.kernel.object_from_symbol("net_namespace_list")
        for net in head.to_list(self.kernel.symbol_table_name + "!net", "list"):
            result[int(net.vol.offset)] = int(net.get_inode())
        return result

    def _find_dead_namespaces(self) -> Dict[int, int]:
        """Freed struct net objects, which deleted records still point to.

        A destroyed namespace leaves its struct net in the slab until another one takes the
        place. The slab pages are found through their pointer to the "net_namespace" cache.
        """
        try:
            cache_address = int(self.kernel.object_from_symbol("net_cachep"))
            vmemmap = int(self.kernel.object_from_symbol("vmemmap_base"))
            direct_map = int(self.kernel.object_from_symbol("page_offset_base"))
            pages = int(self.kernel.object_from_symbol("max_pfn"))
        except (exceptions.SymbolError, *READ_ERRORS):
            vollog.debug("Cannot look for destroyed network namespaces on this kernel")
            return {}
        # struct slab was split from struct page in kernel 5.17
        slab_type = "slab" if self.kernel.has_type("slab") else "page"
        cache_offset = self._member_offset(slab_type, "slab_cache")
        page_size = self.kernel.get_type("page").size
        cache = self._object("kmem_cache", cache_address)
        if not self.kernel.get_type("kmem_cache").has_member("oo"):
            vollog.debug("Not a SLUB kernel: destroyed network namespaces are not looked for")
            return {}
        order_objects = int(cache.oo.x)
        slab_bytes = self.layer.page_size << (order_objects >> 16)
        step, count = int(cache.size), order_objects & 0xFFFF
        needle = struct.pack("<Q", self.layer.canonicalize(cache_address))
        start = vmemmap & self.layer.address_mask
        result = {}
        for hit in self.layer.scan(
            self.context, scanners.BytesScanner(needle), sections=[(start, pages * page_size)]
        ):
            if (hit - start) % page_size != cache_offset:
                continue
            physical = (hit - start) // page_size * self.layer.page_size
            if physical % slab_bytes:
                continue
            for index in range(count):
                address = (direct_map + physical + index * step) & self.layer.address_mask
                if address in self.namespaces:
                    continue
                try:
                    number = int(self._object("net", address).get_inode())
                except (AttributeError, *READ_ERRORS):
                    continue
                if number > PROC_DYNAMIC_FIRST:
                    result[address] = number
        return result

    def _member_offset(self, type_name: str, member: str) -> int:
        """Offset of a member, also when it is inside anonymous structures."""

        def search(template, base):
            if template.has_member(member):
                return base + template.relative_child_offset(member)
            for name in template.vol.members:
                if name.startswith("unnamed_field"):
                    offset, child = template.vol.members[name]
                    found = search(child, base + offset) if hasattr(child, "has_member") else None
                    if found is not None:
                        return found
            return None

        offset = search(self.kernel.get_type(type_name), 0)
        if offset is None:
            raise exceptions.SymbolError(member, type_name, f"No {member} in {type_name}")
        return offset

    def _net(self, field) -> Tuple[Optional[int], str, int]:
        """Number, state and address of the namespace in a struct net * or possible_net_t."""
        if not isinstance(field, objects.Pointer):
            field = field.net
        address = int(field) & self.layer.address_mask
        if address in self.namespaces:
            return self.namespaces[address], "live", address
        if address in self.dead_namespaces:
            return self.dead_namespaces[address], "gone", address
        return None, "unknown", address

    def _object(self, type_name: str, offset: int, physical: bool = False):
        """An object at a virtual address or, for carving, at a physical one."""
        return self.context.object(
            self.kernel.symbol_table_name + "!" + type_name,
            layer_name=self.physical_name if physical else self.layer.name,
            offset=offset,
            native_layer_name=self.layer.name,
        )

    @staticmethod
    def _address(family: int, raw: bytes) -> str:
        if family == AF_INET:
            return str(ipaddress.IPv4Address(raw[:4]))
        address = ipaddress.IPv6Address(raw[:16])
        return str(address.ipv4_mapped or address)

    @staticmethod
    def _bytes(obj, length: int) -> bytes:
        layer = obj._context.layers[obj.vol.layer_name]
        return layer.read(obj.vol.offset, length)

    def _physical(self, address: int) -> int:
        return self.layer.translate(address)[0]

    def _net_pointers(self) -> Iterator[Tuple[int, int]]:
        """Every aligned pointer to a struct net in physical memory.

        Both record types hold one, so a single pass finds the records in slabs, in free
        objects and in pages which already went back to the page allocator.
        """
        needles = {struct.pack("<Q", self.layer.canonicalize(net)): net for net in (*self.namespaces, *self.dead_namespaces)}
        physical = self.context.layers[self.physical_name]
        scanner = scanners.MultiStringScanner(list(needles))
        for offset, needle in physical.scan(self.context, scanner):
            if offset % 8 == 0:
                yield offset, needles[needle]

    # -- TCP metrics cache --------------------------------------------------------------

    def _parse_metric(self, block, state: str) -> Optional[TcpMetric]:
        netns, netns_state, net = self._net(block.tcpm_net)
        local, remote = block.tcpm_saddr, block.tcpm_daddr
        family = int(remote.family)
        if family not in (AF_INET, AF_INET6) or int(local.family) != family:
            return None
        stamp = int(block.tcpm_stamp)
        plausible = self.first_jiffy <= stamp <= self.jiffies + self._future_slack * self.hz
        # What the kernel's own table holds is shown even if the image is inconsistent
        if state != "live" and (netns is None or not plausible):
            return None
        remote_address = self._address(family, self._bytes(remote, 16))
        if ipaddress.ip_address(remote_address).is_unspecified:
            return None
        rtt = int(block.tcpm_vals[0]) / 8000  # TCP_METRIC_RTT: microseconds, times 8
        return TcpMetric(
            state,
            int(block.vol.offset),
            netns,
            netns_state,
            net,
            self._address(family, self._bytes(local, 16)),
            remote_address,
            self.wall_time(stamp) if plausible else None,
            rtt if 0 < rtt < 600_000 else None,
        )

    def live_metrics(self) -> Iterator[TcpMetric]:
        """Walks tcp_metrics_hash, as `ip tcp_metrics show` does."""
        table = int(self.kernel.object_from_symbol("tcp_metrics_hash"))
        buckets = 1 << int(self.kernel.object_from_symbol("tcp_metrics_hash_log"))
        size = self.kernel.get_type("tcpm_hash_bucket").size
        for index in range(buckets):
            try:
                pointer = int(self._object("tcpm_hash_bucket", table + index * size).chain)
                seen: Set[int] = set()
                while pointer and pointer not in seen:
                    seen.add(pointer)
                    block = self._object("tcp_metrics_block", pointer)
                    record = self._parse_metric(block, "live")
                    if record:
                        yield record
                    pointer = int(block.tcpm_next)
            except READ_ERRORS:
                self._warn_unreadable("TCP metrics")

    # -- connection tracking ------------------------------------------------------------

    def _tuple(self, entry) -> Optional[Tuple[int, int, str, int, str, int]]:
        family, proto = int(entry.src.l3num), int(entry.dst.protonum)
        if family not in (AF_INET, AF_INET6) or proto not in PROTOCOLS:
            return None
        ports = [
            struct.unpack(">H", self._bytes(side.u, 2))[0] for side in (entry.src, entry.dst)
        ]
        if proto not in (6, 17, 33, 132):
            ports = [0, 0]  # ICMP keeps its id, type and code here
        source, target = (
            self._address(family, self._bytes(side.u3, 16)) for side in (entry.src, entry.dst)
        )
        return family, proto, source, ports[0], target, ports[1]

    def _flow_timeout(self, net_address: int, proto: int, conn, status: int) -> Optional[int]:
        """The timeout which the last packet of this flow armed, in jiffies."""
        if status & IPS_OFFLOAD:
            return None
        settings = self._object("net", net_address).ct.nf_ct_proto
        try:
            if proto == 6:
                return self._tcp_timeout(settings.tcp, conn.proto.tcp, status)
            if proto == 17:
                short, long = int(settings.udp.timeouts[0]), int(settings.udp.timeouts[1])
                # The long timeout is for streams: ASSURED, and older than stream_ts, which is
                # two seconds after the first packet. Kernels before 6.1 set ASSURED earlier.
                since = (int(conn.timeout) - short - int(conn.proto.udp.stream_ts)) & MASK32
                return long if status & IPS_ASSURED and 0 < since < 1 << 31 else short
            if proto == 1:
                return int(settings.icmp.timeout)
            if proto == 58:
                return int(settings.icmpv6.timeout)
        except (AttributeError, IndexError, *READ_ERRORS):
            pass
        return None

    @staticmethod
    def _tcp_timeout(settings, tcp, status: int) -> int:
        """The choice nf_conntrack_tcp_packet() makes for the timer of the last packet."""
        timeouts = [int(value) for value in settings.timeouts]
        state = int(tcp.state)
        normal, retrans, unacked = timeouts[state], timeouts[TCP_RETRANS], timeouts[TCP_UNACK]
        flags = int(tcp.seen[0].flags) | int(tcp.seen[1].flags)
        if int(tcp.retrans) >= int(settings.tcp_max_retrans) and normal > retrans:
            chosen = retrans
        elif state == TCP_CLOSE:
            chosen = normal
        elif flags & TCP_FLAG_DATA_UNACKNOWLEDGED and normal > unacked:
            chosen = unacked
        elif int(tcp.last_win) == 0 and normal > retrans:
            chosen = retrans
        else:
            chosen = normal
        if not status & IPS_SEEN_REPLY and state == TCP_ESTABLISHED:
            chosen = min(chosen, unacked)
        return chosen

    def _parse_flow(self, conn, state: str) -> Optional[Flow]:
        netns, netns_state, net = self._net(conn.ct_net)
        status = int(conn.status)
        if state != "live" and (netns is None or not status & IPS_CONFIRMED):
            return None
        original = self._tuple(conn.tuplehash[0].tuple)
        reply = self._tuple(conn.tuplehash[1].tuple)
        if not original or not reply or original[:2] != reply[:2]:
            return None
        if int(conn.tuplehash[0].tuple.dst.dir) != 0 or int(conn.tuplehash[1].tuple.dst.dir) != 1:
            return None
        proto = original[1]
        tcp_state = "-"
        if proto == 6:
            number = int(conn.proto.tcp.state)
            if number >= len(TCP_STATES):
                return None
            tcp_state = TCP_STATES[number]
        last_packet = None
        armed = None if netns is None else self._flow_timeout(net, proto, conn, status)
        # A freed namespace may have lost its settings: then the time stays unknown
        if armed is not None and 0 < armed <= MAX_TIMEOUT_DAYS * 86400 * self.hz:
            # ct->timeout is a 32-bit jiffies value: packet time + timeout
            age = (self.jiffies - (int(conn.timeout) - armed)) & MASK32
            if age < 1 << 31 and age <= self.jiffies - self.first_jiffy:
                last_packet = self.wall_time(self.jiffies - age)
        flags = ",".join(name for bit, name in STATUS_BITS.items() if status >> bit & 1)
        return Flow(
            state, int(conn.vol.offset), netns, netns_state, net, PROTOCOLS[proto],
            *original[2:], *reply[2:], tcp_state, flags, last_packet,
        )  # fmt: skip

    def live_flows(self) -> Iterator[Flow]:
        """Walks nf_conntrack_hash, as `conntrack -L` does."""
        if not self.kernel.has_type("nf_conn"):
            vollog.warning("The symbol file has no struct nf_conn: no connection tracking")
            return
        table, buckets = self._conntrack_table()
        if not table:
            return
        size = self.kernel.get_type("hlist_nulls_head").size
        node_offset = self.kernel.get_type("nf_conntrack_tuple_hash").relative_child_offset("hnnode")
        first_tuple = self.kernel.get_type("nf_conn").relative_child_offset("tuplehash")
        for index in range(buckets):
            try:
                node = int(self._object("hlist_nulls_head", table + index * size).first)
                seen: Set[int] = set()
                while node and not node & 1 and node not in seen:
                    seen.add(node)
                    entry = self._object("nf_conntrack_tuple_hash", node - node_offset)
                    if int(entry.tuple.dst.dir) == 0:  # each flow is hashed twice
                        conn = self._object("nf_conn", node - node_offset - first_tuple)
                        record = self._parse_flow(conn, "live")
                        if record:
                            yield record
                    node = int(entry.hnnode.next)
            except READ_ERRORS:
                self._warn_unreadable("connection tracking")

    @staticmethod
    def _warn_unreadable(table: str) -> None:
        vollog.warning(f"Part of the {table} table is unreadable: carved records may be live ones")

    def _conntrack_table(self) -> Tuple[int, int]:
        """Address and size of nf_conntrack_hash; it is in a module on most distributions."""
        try:
            return (
                int(self.kernel.object_from_symbol("nf_conntrack_hash")),
                int(self.kernel.object_from_symbol("nf_conntrack_htable_size")),
            )
        except exceptions.SymbolError:
            pass
        wanted = {"nf_conntrack_hash": 0, "nf_conntrack_htable_size": 0}
        head = self.kernel.object_from_symbol("modules")
        for module in head.to_list(self.kernel.symbol_table_name + "!module", "list"):
            try:
                if module.get_name() != "nf_conntrack":
                    continue
                for name, address in module.get_symbols_names_and_addresses():
                    if name in wanted:
                        wanted[name] = address
            except READ_ERRORS:
                continue
        if not all(wanted.values()):
            vollog.warning(
                "The connection tracking table was not found: nf_conntrack is not loaded, or its "
                "symbols are damaged. Carved flows may then be live ones."
            )
            return 0, 0
        pointer = self.layer.read(wanted["nf_conntrack_hash"], 8)
        size = self.layer.read(wanted["nf_conntrack_htable_size"], 4)
        return struct.unpack("<Q", pointer)[0], struct.unpack("<I", size)[0]

    # -- carved records ----------------------------------------------------------------

    def collect(
        self, metrics: bool = True, flows: bool = True, carve: bool = False
    ) -> Tuple[List[TcpMetric], List[Flow]]:
        """All the records; those outside the kernel's tables only with carve."""
        found_metrics = list(self.live_metrics()) if metrics else []
        found_flows = list(self.live_flows()) if flows else []
        if not carve:
            return found_metrics, found_flows

        self.dead_namespaces = self._find_dead_namespaces()
        live = {self._physical(record.offset) for record in found_metrics + found_flows}
        kinds = []
        if metrics:
            offset = self.kernel.get_type("tcp_metrics_block").relative_child_offset("tcpm_net")
            kinds.append(("tcp_metrics_block", offset, self._parse_metric, found_metrics))
        if flows and self.kernel.has_type("nf_conn"):
            offset = self.kernel.get_type("nf_conn").relative_child_offset("ct_net")
            kinds.append(("nf_conn", offset, self._parse_flow, found_flows))
        for hit, _net in self._net_pointers():
            for type_name, offset, parse, output in kinds:
                if hit < offset or hit - offset in live:
                    continue
                try:
                    record = parse(self._object(type_name, hit - offset, physical=True), "carved")
                except READ_ERRORS:
                    continue
                if record:
                    output.append(record)
        return found_metrics, found_flows


def _requirements(carve_help: str) -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.ModuleRequirement(
            name="kernel", description="Linux kernel", architectures=["Intel64"]
        ),
        requirements.VersionRequirement(
            name="NetSymbols", component=network.NetSymbols, version=(1, 0, 0)
        ),
        requirements.VersionRequirement(
            name="timeliner", component=timeliner.TimeLinerInterface, version=(1, 0, 0)
        ),
        requirements.VersionRequirement(
            name="bytes_scanner", component=scanners.BytesScanner, version=(1, 0, 0)
        ),
        requirements.VersionRequirement(
            name="multi_string_scanner", component=scanners.MultiStringScanner, version=(1, 0, 0)
        ),
        requirements.BooleanRequirement(
            name="carve", description=carve_help, default=False, optional=True
        ),
    ]


def _be32_bytes(context, obj) -> bytes:
    """The four bytes of a __be32, in network order."""
    return context.layers[obj.vol.layer_name].read(obj.vol.offset, 4)


def _or_missing(value):
    return renderers.NotAvailableValue() if value is None else value


class TcpMetrics(plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Lists remote hosts from the TCP metrics cache, which outlives the connections."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return _requirements("Also show entries which are in no list any more (carved)")

    def _records(self) -> List[TcpMetric]:
        history = NetHistory(self.context, self.config["kernel"])
        return history.collect(flows=False, carve=self.config.get("carve", False))[0]

    def _generator(self):
        for r in self._records():
            yield 0, (
                r.state, format_hints.Hex(r.offset), _or_missing(r.netns), r.netns_state, r.local, r.remote,
                _or_missing(r.last_used), _or_missing(r.rtt_ms),
            )  # fmt: skip

    def generate_timeline(self):
        for r in self._records():
            if r.last_used:
                yield (
                    f"TCP with {r.remote} from {r.local} closed or updated its metrics "
                    f"at {r.last_used:%Y-%m-%d %H:%M:%S} UTC ({r.state})",
                    timeliner.TimeLinerType.MODIFIED,
                    r.last_used,
                )

    def run(self):
        columns = [
            ("Record", str), ("Offset", format_hints.Hex), ("NetNS", int), ("NetNS state", str), ("Local", str),
            ("Remote", str), ("Last used", datetime.datetime), ("RTT ms", float),
        ]  # fmt: skip
        return renderers.TreeGrid(columns, self._generator())


class Conntrack(plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Lists tracked connections, NAT and forwarded ones included."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return _requirements("Also show connections which are in no list any more (carved)")

    def _records(self) -> List[Flow]:
        history = NetHistory(self.context, self.config["kernel"])
        return history.collect(metrics=False, carve=self.config.get("carve", False))[1]

    def _generator(self):
        for r in self._records():
            yield 0, (
                r.state, format_hints.Hex(r.offset), _or_missing(r.netns), r.netns_state, r.proto, r.src, r.sport, r.dst,
                r.dport, r.reply_src, r.reply_sport, r.reply_dst, r.reply_dport,
                renderers.NotApplicableValue() if r.tcp_state == "-" else r.tcp_state,
                r.status, _or_missing(r.last_packet),
            )  # fmt: skip

    def generate_timeline(self):
        for r in self._records():
            if r.last_packet:
                yield (
                    f"Last packet of {r.proto} {r.src}:{r.sport} -> {r.dst}:{r.dport} "
                    f"at {r.last_packet:%Y-%m-%d %H:%M:%S} UTC ({r.state})",
                    timeliner.TimeLinerType.MODIFIED,
                    r.last_packet,
                )

    def run(self):
        columns = [
            ("Record", str), ("Offset", format_hints.Hex), ("NetNS", int), ("NetNS state", str), ("Proto", str),
            ("Src", str), ("SPort", int), ("Dst", str), ("DPort", int),
            ("Reply src", str), ("Reply SPort", int), ("Reply dst", str), ("Reply DPort", int),
            ("State", str), ("Status", str), ("Last packet", datetime.datetime),
        ]  # fmt: skip
        return renderers.TreeGrid(columns, self._generator())


class Peers(plugins.PluginInterface):
    """Shows every remote address the machine talked to, and whether a socket is still open."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return _requirements("Also use records which are in no list any more (carved)") + [
            requirements.VersionRequirement(
                name="sockstat", component=sockstat.Sockstat, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
        ]

    def _open_sockets(self, history: NetHistory) -> Dict[Tuple[int, str], Set[str]]:
        """Remote addresses of the sockets that processes still hold, with the processes."""
        result: Dict[Tuple[int, str], Set[str]] = {}
        for task, _netns, _fd, family, _type, _proto, fields in sockstat.Sockstat.list_sockets(
            self.context, self.config["kernel"]
        ):
            if family not in ("AF_INET", "AF_INET6") or not isinstance(fields[1][2], str):
                continue
            common = fields[0].sk.member("__sk_common")
            address = ipaddress.ip_address(fields[1][2].strip("[]").split("%")[0])
            address = getattr(address, "ipv4_mapped", None) or address
            if address.is_unspecified:
                # On kernel 7.3 an IPv6 socket talking IPv4 has its peer only here
                address = ipaddress.IPv4Address(_be32_bytes(self.context, common.skc_daddr))
                if address.is_loopback:  # LOOPBACK4_IPV6, a mark for a real IPv6 peer
                    continue
            if not address.is_unspecified:
                net = history._net(common.skc_net)[2]
                name = f"{int(task.tgid)}/{task.comm.cast('string', max_length=16, errors='replace')}"
                result.setdefault((net, str(address)), set()).add(name)
        return result

    def _generator(self):
        history = NetHistory(self.context, self.config["kernel"])
        metrics, flows = history.collect(carve=self.config.get("carve", False))
        sockets = self._open_sockets(history)
        local = self._local_addresses(history)
        peers: Dict[Tuple[int, str], dict] = {}

        # The key is the address of the struct net: the number of a removed namespace is
        # given to a later one.
        def add(net, address, evidence, when, detail):
            entry = peers.setdefault((net, address), {"evidence": set(), "when": None, "detail": set()})
            entry["evidence"].add(evidence)
            if detail:
                entry["detail"].add(detail)
            if when and (entry["when"] is None or when > entry["when"]):
                entry["when"] = when

        for r in metrics:
            add(r.net, r.remote, f"tcp_metrics:{r.state}", r.last_used, f"local {r.local}")
            if r.netns_state == "gone":  # the interfaces are gone as well
                local.setdefault(r.net, set()).add(r.local)
        for r in flows:
            # Both ends matter: a forwarding host sees peers on either side.
            what = f"{r.proto} {r.src}:{r.sport}>{r.dst}:{r.dport}"
            if (r.reply_src, r.reply_sport) != (r.dst, r.dport):
                what += f" to {r.reply_src}:{r.reply_sport}"
            for address in {r.src, r.dst, r.reply_src, r.reply_dst}:
                add(r.net, address, f"conntrack:{r.state}", r.last_packet, what)
        for net, address in sockets:
            add(net, address, "socket", None, None)

        def order(item):
            (net, address), entry = item
            return net, entry["when"] is None, entry["when"] or 0, address

        absent = renderers.NotApplicableValue()
        for (net, address), entry in sorted(peers.items(), key=order):
            if address in local.get(net, ()) or ipaddress.ip_address(address).is_loopback:
                continue
            number = history.namespaces.get(net, history.dead_namespaces.get(net))
            state = "live" if net in history.namespaces else "gone" if number else "unknown"
            owners = sockets.get((net, address))
            yield 0, (
                format_hints.Hex(net),
                _or_missing(number),
                state,
                address,
                _or_missing(entry["when"]),
                "yes" if owners else "no",
                ",".join(sorted(owners)) if owners else absent,
                ",".join(sorted(entry["evidence"])),
                "; ".join(sorted(entry["detail"])) or absent,
            )

    def _local_addresses(self, history: NetHistory) -> Dict[int, Set[str]]:
        """The machine's own addresses, per namespace."""
        result: Dict[int, Set[str]] = {}
        table = history.kernel.symbol_table_name
        for net in history.namespaces:
            own = result.setdefault(net, set())
            try:
                devices = list(history._object("net", net).dev_base_head.to_list(table + "!net_device", "dev_list"))
            except READ_ERRORS:
                continue
            for device in devices:
                for getter in ("ip_ptr", "ip6_ptr"):
                    try:
                        pointer = device.member(getter)
                        if pointer:
                            own.update(str(a.get_address()) for a in pointer.dereference().get_addresses())
                    except (AttributeError, *READ_ERRORS):
                        continue
        return result

    def run(self):
        columns = [
            ("Net", format_hints.Hex), ("NetNS", int), ("NetNS state", str), ("Remote", str), ("Last seen", datetime.datetime),
            ("Open socket", str), ("Process", str), ("Evidence", str), ("Details", str),
        ]  # fmt: skip
        return renderers.TreeGrid(columns, self._generator())
