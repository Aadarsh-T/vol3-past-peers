#!/bin/bash
# build.sh KDIR KVER [demo|stress]: initramfs + boot under QEMU + memory dumps
set -e
HERE=$(cd "$(dirname "$0")" && pwd); W=~/vol; K=$W/$1; V=$2; R=$K/root-${3:-demo}; MODE=${3:-demo}; OUT=$W/out/$1; [ $MODE = demo ] || OUT=$OUT-$MODE; OUT=$OUT${MEM:+-$MEM}
rm -rf $R; mkdir -p $R/{bin,lib64,mods,usr/lib/x86_64-linux-gnu} $OUT
ln -s usr/lib $R/lib
U=$W/user/root
cp $U/bin/busybox $R/bin/ 2>/dev/null || cp $U/usr/bin/busybox $R/bin/
ln -s busybox $R/bin/sh
gcc -O2 -static -o $R/bin/netdemo $HERE/netdemo.c
export LD_LIBRARY_PATH=$U/usr/lib/x86_64-linux-gnu:$U/lib/x86_64-linux-gnu
for b in ip conntrack nft; do
  f=$(find $U -type f -name $b -path '*bin*' | head -1); cp $f $R/bin/$([ $b = ip ] && echo ip2 || echo $b)
  ldd $f | grep -oE '/[^ ]+' | while read l; do cp -Ln $l $R/usr/lib/x86_64-linux-gnu/ 2>/dev/null || true; done
done
cp -L /lib64/ld-linux-x86-64.so.2 $R/lib64/
M=$(find $K/img -type d -path "*modules/$V" | head -1); : > $R/modules.order
D=$(dirname $(dirname $(dirname $M))); [ -f $M/modules.dep ] || /sbin/depmod -b $D $V 2>/dev/null || /sbin/depmod -b $D/usr $V
for m in veth nf_conntrack nf_conntrack_netlink nf_nat nf_tables nft_ct nft_nat nft_masq nft_chain_nat nft_compat; do
  /sbin/modprobe -d $D -S $V --show-depends $m 2>/dev/null | awk '$1=="insmod"{print $2}' | while read f; do
    n=$(basename $f | sed 's/\.xz$//'); [ -f $R/mods/$n ] && continue
    case $f in *.xz) xz -dc $f > $R/mods/$n;; *) cp $f $R/mods/;; esac; echo $n >> $R/modules.order; done; done
cat $R/modules.order | tr '\n' ' '; echo
install -m755 $HERE/init $R/init
(cd $R && find . | cpio -o -H newc --quiet | gzip -1) > $K/initrd-$MODE.gz
Q=$W/qemu/root; export LD_LIBRARY_PATH=$Q/usr/lib/x86_64-linux-gnu:$Q/lib/x86_64-linux-gnu
export QEMU_MODULE_DIR=$Q/usr/lib/x86_64-linux-gnu/qemu
rm -f $OUT/mon.sock $OUT/serial.log $OUT/*.elf
ACC=tcg; [ -w /dev/kvm ] && ACC=kvm; echo "accel $ACC"
$Q/usr/bin/qemu-system-x86_64 -L $Q/usr/share/qemu -L $Q/usr/share/seabios -accel $ACC -cpu max,la57=off -m ${MEM:-256} -smp 2 -display none -no-reboot -nic none \
  -kernel $(find $K/img -name 'vmlinuz*' -type f | head -1) -initrd $K/initrd-$MODE.gz -append "console=ttyS0 quiet panic=5 mode=$MODE" \
  -serial file:$OUT/serial.log \
  -monitor unix:$OUT/mon.sock,server,nowait > $OUT/qemu.log 2>&1 &
P=$!
python3 - $OUT $P $MODE <<'PY'
import socket,sys,time,os
o,p=sys.argv[1],int(sys.argv[2]); log=o+'/serial.log'
def wait(tag,t):
    e=time.time()+t
    while time.time()<e:
        t_=open(log,errors='replace').read() if os.path.exists(log) else ''
        if '@@ FAIL' in t_: os.kill(p,9); sys.exit(t_[-1500:])
        if tag in t_: return
        try: os.kill(p,0)
        except ProcessLookupError: sys.exit('qemu exited: '+open(o+'/qemu.log').read()[-1500:])
        time.sleep(.3)
    print(open(log,errors='replace').read()[-3000:] if os.path.exists(log) else open(o+'/qemu.log').read()); os.kill(p,9); sys.exit('timeout '+tag)
def dump(f):
    m=socket.socket(socket.AF_UNIX); m.connect(o+'/mon.sock'); m.settimeout(60)
    def prompt():
        b=b''
        while not b.endswith(b'(qemu) '): b+=m.recv(4096)
        return b
    prompt(); m.sendall(f'dump-guest-memory {o}/{f}\n'.encode()); r=prompt(); m.close(); print(f,os.path.getsize(f'{o}/{f}'),r.decode(errors='replace')[-60:])
steps={'demo':(('@@ DUMP1','before'),('@@ DUMP2','after')),'stress':[('@@ STEP '+x,x) for x in ('full','wiped','idle','reuse100','memory110M','reuse700')]}[sys.argv[3]]
for tag,name in steps: wait(tag,75); dump(name+'.elf')
PY
kill $P 2>/dev/null; true
