# The sample

`build.sh KDIR KVER [demo|stress]` starts a kernel in QEMU with a small RAM disk (`init`, `netdemo.c`) and saves memory
images. It expects under `~/vol`: `KDIR/img` (an unpacked Debian kernel package), `user/root` (unpacked busybox-static,
iproute2, conntrack and nftables packages with their libraries) and `qemu/root` (unpacked QEMU packages). Nothing is
installed and no root rights are needed. All traffic stays inside the virtual machine.

`demo` gives `before.elf` and `after.elf`: before and after `conntrack -F` and `ip tcp_metrics flush`.
`serial.log` holds what the machine itself reported.
