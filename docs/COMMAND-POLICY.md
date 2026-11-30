# Command policy

The policy is intentionally **targeted**, not a general “deny anything sharp” list.
Normal administration stays available. The immutable floor is limited to operations
that wipe disks, destroy protected system state, or break boot/firmware in a way that
is not realistically reversible.

The policy is enforced twice:

1. **Server precheck** — quick rejection before a command reaches a node.
2. **Node agent** — authoritative check with symlink/glob resolution and trusted
   executable verification.

If the two disagree, the node wins. The code is `tethergate/policy.py` and ships in the
agent bundle.

## Execution model

- `shlex.split(command, posix=True)` produces an argv vector.
- `subprocess.Popen` runs the vector directly. **No shell is used.**
- `stdin` is `/dev/null`; stdout/stderr are capped at 1 MiB each.
- The working directory is a fresh 0700 temporary directory.
- The environment is minimal; host secrets are not inherited.
- Each command runs in a new session; timeout kills the entire process group.
- Maximum command length is 16 KiB; maximum timeout is 300 s.

Because there is no shell, `;`, `|`, `>`, `&&`, `$()`, backticks, and variables are not
interpreted. Multi-step work uses multiple tool calls.

## Immutable hard floor

### Protected-tree mutation

These trees are read-only to file-mutating commands (`rm`, `mv`, `cp` destination,
`install`, `ln`, `tee`, `truncate`, `touch`, `mkdir`, `chmod`, `chown`, `chattr`,
`setfacl`, `patch`, archive/download destinations):

```text
/bin  /boot  /dev  /etc  /home  /lib  /lib32  /lib64  /media  /mnt
/opt/tethergate-agent  /proc  /root  /sbin  /srv  /sys  /usr
/var/lib  /var/log
```

A target that is an ancestor of a protected tree is also protected. For example
`/var` is protected because `/var/lib` is, and `/opt` is protected because
`/opt/tethergate-agent` is. `rm -rf /` is denied. `rm -rf /tmp/work` and
`rm -rf /var/tmp/work` are allowed.

Paths are normalized. On the node, symlinks and globs are resolved before the check,
so `ln -s /etc /tmp/x` followed by `rm -rf /tmp/x` is denied. Globs that could match a
protected tree (`/etc/*`, `/*`) are denied.

`--no-preserve-root`, fork-bomb patterns, and redirects to raw block devices are always
denied.

### Disk, boot, and firmware destruction

Always denied:

- `mkfs*`, `mke2fs`, `mkswap`, `wipefs`, `wipe`, `blkdiscard`, `fdisk`, `sfdisk`,
  `cfdisk`, `gdisk`, `sgdisk`, `parted`, `partprobe`, `cryptsetup`, `mdadm`, `btrfs`,
  `zpool`, `zfs`, LVM remove/reduce commands.
- `grub-install`, `grub-mkconfig`, `update-grub`, `update-initramfs`, `dracut`,
  `kernel-install`, `efibootmgr`, `bootctl`, `flashrom`, `fwupdmgr`, `fwupdtool`,
  `kexec`.
- `insmod`, `rmmod`, `modprobe`.
- `xfs_repair`, `resize2fs`, `tune2fs`, `debugfs`.
- `dd of=` to `/dev/*` or a protected path; `of=` to `/tmp` is allowed.
- `badblocks` write modes (`-w`, `-n`); read-only scans are allowed.
- `fsck`/`e2fsck` without read-only `-n`.
- `nvme format`, `sanitize`, namespace delete/detach, write-zeroes.
- `update-alternatives` mutations (`--install`, `--set`, `--remove`, etc.) because they
  can repoint a trusted binary name; read-only queries are allowed.

## Execution-bypass list

These are denied because allowing them would turn the hard floor into a suggestion.
They can hide arbitrary code inside a shell, interpreter, wrapper, build script, or
remote/container runtime:

- Shells/interpreters: `sh`, `bash`, `dash`, `zsh`, `busybox`, `python*`, `perl`,
  `ruby`, `node`, `php`, `lua`, `awk`, `sed`, `java`, `sqlite3`, database CLIs.
- Wrappers/debuggers: `env`, `xargs`, `parallel`, `watch`, `timeout`, `nohup`,
  `setsid`, `nice`, `time`, `flock`, `script`, `screen`, `tmux`, `strace`, `gdb`,
  `perf`, `logsave`.
- Build/code execution: `make`, `cmake`, `ninja`, `meson`, `gcc`, `clang`, `go`,
  `cargo`, `rustc`, `git`, `npm`, `pip`, `uv`, `systemd-run`, `at`, `batch`,
  `crontab`, `run-parts`, `start-stop-daemon`.
- Context/privilege: `sudo`, `su`, `doas`, `pkexec`, `chroot`, `unshare`, `nsenter`,
  `setpriv`, `capsh`, `bwrap`, `firejail`, `systemd-nspawn`.
- Remote/lateral: `ssh`, `scp`, `sftp`, `telnet`, `nc`, `socat`, `ftp`, `tftp`.
- Containers: `docker`, `docker-compose`, `podman`, `nerdctl`, `ctr`, `crictl`,
  `kubectl`, `lxc`, `lxd`, `virsh`, `runc`, `crun`.
- Editors with shell escapes: `vi`, `vim`, `nano`, `emacs`, `ed`, `visudo`.
- Archive extraction with arbitrary member paths: `unzip`, `7z`, `cpio`, `pax`.
  `tar` extraction is allowed, but `--to-command`, checkpoint exec, external
  compressor, and remote options are denied.

This is the main trade-off: a node administrator who needs one of these can use SSH or
the local console, but the model cannot use it to bypass the hard floor.

## Normal administration that remains allowed

- `systemctl` start/stop/restart/disable for normal units, plus `poweroff`, `reboot`,
  `halt`, `suspend`, and `hibernate`.
- Critical units (`tethergate-agent`, `ssh`/`sshd`, `tailscaled`, network managers,
  `systemd-journald`) may not be stopped, disabled, restarted, or killed through the
  agent.
- `apt`/`dpkg`/`snap`/`flatpak`/`pacman`/`yum`/`dnf`/`zypper`/`apk`, including
  removal/purge and local package installs.
- `tar` extraction (destination checked), `gzip`/`bzip2`/`xz`/`zstd`/`lz4`, `zip`,
  `fallocate` to non-protected paths.
- `wget -e` with non-protected output; `wget --config` is denied. `curl -K/--config`
  is denied; output destinations are checked.
- `setcap`, `fuser`, `mount`, `umount`, `sysctl`, `iptables`, `nft`, `ufw`, `logrotate`
  with the system config, `fsck -n`, read-only `badblocks`, `update-alternatives`
  queries.
- `userdel -r`, `usermod`, `groupdel`, `passwd` for non-root accounts.
- `find` without `-exec`/`-ok`; `find -delete` is allowed only when its start path is
  not protected. `-fprint*`/`-fls` destinations are checked.

## Argument-aware checks

| Command | Rule |
|---------|------|
| `rm`, `rmdir`, `unlink`, `shred` | Any protected target denied; `--no-preserve-root` always denied |
| `mv` | Any protected source or destination denied |
| `cp`, `install`, `ln`, `rsync` | Protected destination denied; rsync remote/`-e` denied |
| `chmod`, `chown`, `chgrp`, `chattr`, `setfacl` | Any protected path denied |
| `dd` | `of=` protected or `/dev/*` denied; `if=` reads allowed |
| `find` | `-exec`/`-ok` denied; `-delete` path-checked; `-fprint*`/`-fls` path-checked |
| `tar` | Protected archive/`-C` target denied; exec/external compressor options denied; extraction allowed |
| `gzip`, `bzip2`, `xz`, `zstd`, `lz4` | Protected paths denied; normal files allowed |
| `zip` | Protected archive/temp path denied |
| `fallocate` | Protected destination denied |
| `curl` | `-K/--config` denied; protected output denied |
| `wget` | `--config` denied; protected `-O`/`-P`/`-e output_document` denied |
| `systemctl` | Critical-unit stop/disable/restart/kill and kexec/isolate/mask/edit denied; power state allowed |
| `kill` | Target `0`, `1`, `-1` denied; negative process-group IDs allowed |
| `logrotate` | Only `/etc/logrotate.conf` and `/etc/logrotate.d/*` |
| `fsck`/`e2fsck` | Only read-only `-n` |
| `badblocks` | Write modes denied; read-only scans allowed |
| `update-alternatives` | Read-only queries allowed; mutations denied |
| `nvme` | Destructive subcommands denied |
| `passwd`, `userdel`, `groupdel`, `usermod`, `chage` | Root account operations denied |

## Examples

Allowed:

```text
uname -a
systemctl status nginx
systemctl restart nginx
apt purge old-package
dpkg -i /tmp/package.deb
tar -xzf /tmp/backup.tar.gz
gzip /tmp/report.txt
zip -r /tmp/logs.zip /var/log
fallocate -l 1G /tmp/scratch
wget -e robots=off -O /tmp/page https://example.com
userdel -r olduser
iptables -L
mount /dev/sdb1 /mnt
kill -9 -1234
```

Denied:

```text
rm -rf /
rm -rf /etc
mv /etc /tmp/x
chmod -R 777 /
dd if=/dev/zero of=/dev/sda
mkfs.ext4 /dev/sda1
wipefs -a /dev/sda
grub-install /dev/sda
kexec -e
modprobe evil
bash -c 'id'
python3 -c 'print(1)'
sed -i s/x/y/ /etc/passwd
find / -delete
docker run -v /:/host alpine rm -rf /host
ssh root@example.com
systemctl stop tethergate-agent
update-alternatives --install /usr/bin/x x /bin/rm 100
gzip /etc/passwd
:(){ :|:& };:
```

The copy-rename bypass is blocked by executable trust, not by the name:

```text
cp /bin/true /tmp/evil     # allowed
chmod 755 /tmp/evil        # allowed
/tmp/evil                  # denied: outside trusted system directories
```

## Limits

- **Not a sandbox.** The agent is root. A compromised root account or local root can
  ignore the agent entirely.
- **Allowed tools can still cause harm.** Package scripts run as root; service and
  firewall changes can disrupt access; read commands can exfiltrate data. The hard
  floor targets irreversible disk/system destruction, not every misuse.
- **TOCTOU.** Paths are checked before execution; a local attacker could race a
  symlink. This matters only if the node is already compromised.
- **No stdin/TTY.** Interactive tools and shell pipelines are not supported.
- **Output truncation.** Only the first 1 MiB of each stream is returned.
- **Hard floor is code.** Changing `policy.py` and redeploying the agent is a root
  action. There is no remote policy-editing API.
