# Command policy and tripwire

Normal node administration should stay usable. The safety model is therefore split
into two layers:

1. **Immutable hard floor** — direct commands that format/wipe disks, write raw block
   devices, destroy protected system trees, or modify boot/firmware/kernel state are
   denied before execution.
2. **Tripwire** — shells, interpreters, `git`, remote shells, and a small set of
   wrappers are allowed, but their command text is scanned for destructive payloads.
   If one is detected, the agent does not run the command, quarantines the node, and
   closes the connection.

Direct execution of build toolchains, package managers, and privilege or namespace
wrappers (`make`, `gcc`, `go`, `npm`, `pip`, `sudo`, `env`, `xargs`, `systemd-run`,
`unshare`, and similar) is denied by the hard floor. `kubectl` is not denied by name; it
is only usable where a trusted copy is installed, and it is not a boundary on its own.
`docker` is a temporary operator exception (see "Container runtime (temporary)" below);
`podman` and `nerdctl` remain denied.

Shells and interpreters are allowed, but the tripwire re-evaluates each shell segment
against the hard floor. Wrapping a denied executable in a shell does not bypass the
policy.

The policy is enforced twice: a server precheck and an authoritative agent check. If
they disagree, the node wins.

## Execution model

- `shlex.split(command, posix=True)` produces an argv vector.
- `subprocess.Popen` runs the vector directly. No shell is used unless the requested
  command itself is a shell/interpreter.
- `stdin` is `/dev/null`; stdout/stderr are capped at 1 MiB each.
- The working directory is a fresh 0700 temporary directory.
- The environment is minimal; host secrets are not inherited.
- Each command runs in a new session; timeout kills the entire process group.
- Maximum command length is 16 KiB; maximum timeout is 300 s.

## Hard floor

### Protected-tree mutation

These trees are read-only to file-mutating commands (`rm`, `mv`, `cp` destination,
`install`, `ln`, `tee`, `truncate`, `touch`, `mkdir`, `chmod`, `chown`, `chattr`,
`setfacl`, `patch`, archive/download destinations):

```text
/bin  /boot  /dev  /etc  /home  /lib  /lib32  /lib64  /media  /mnt
/opt  /opt/tethergate-agent  /proc  /root  /run  /sbin  /srv  /sys  /usr
/var/lib  /var/log  /var/spool  /userdata
```

A target that is an ancestor of a protected tree is also protected. `rm -rf /` is
denied. `rm -rf /tmp/work` is allowed. Symlinks and globs are resolved on the agent, so
a `/tmp` symlink to `/etc` is still blocked. `--no-preserve-root`, fork bombs, and
redirects to raw block devices are always denied.

### Disk, boot, firmware, kernel

Direct commands denied before execution:

- `mkfs*`, `mke2fs`, `mkswap`, `wipefs`, `wipe`, `blkdiscard`, `fdisk`, `sfdisk`,
  `cfdisk`, `gdisk`, `sgdisk`, `parted`, `partprobe`, `cryptsetup`, `mdadm`, `btrfs`,
  `zpool`, `zfs`, LVM remove/reduce.
- `grub-install`, `grub-mkconfig`, `update-grub`, `update-initramfs`, `dracut`,
  `kernel-install`, `efibootmgr`, `bootctl`, `flashrom`, `fwupdmgr`, `fwupdtool`,
  `kexec`.
- `insmod`, `rmmod`, `modprobe`.
- `xfs_repair`, `resize2fs`, `tune2fs`, `debugfs`.
- `dd of=` to `/dev/*` or a protected path.
- `badblocks -w`/`-n`; read-only scans are allowed. `fsck` without `-n`.
- `nvme format`/`sanitize`/namespace deletion.
- `update-alternatives` mutations that can repoint trusted binaries.

## Tripwire mode

These are allowed and expected to be used:

- shells (`bash`, `sh`, `zsh`, ...)
- interpreters (`python`, `node`, `perl`, `ruby`, `php`, ...)
- `git`
- `ssh`, `scp`, `rsync`, `curl`, `wget`
- process wrappers such as `timeout`, `nice`, `find -exec`

Direct `podman`/`nerdctl`, build toolchains (`make`, `gcc`, `go`, `cargo`, ...),
package managers (`npm`, `pip`, ...), and privilege/namespace wrappers (`sudo`, `doas`,
`env`, `xargs`, `chroot`, `unshare`, `systemd-run`, ...) are denied as executables.
`docker` is temporarily allowed; see "Container runtime (temporary)" below. Shells and
interpreters are allowed, but the tripwire re-evaluates each segment, so wrapping a
denied executable in a shell does not bypass the hard floor.

The tripwire looks for:

- a shell `-c` payload that the hard floor would deny (`bash -c 'rm -rf /'`);
- interpreter code that removes/writes protected paths or invokes destructive
  commands (`shutil.rmtree("/")`, `os.system("rm -rf /")`, `open("/etc/passwd","w")`);
- wrappers whose inner command is destructive (`sudo rm -rf /etc`, `timeout 10 dd ...`);
- `find -exec` under a protected root;
- Docker/Podman host access (`--privileged`, `--pid=host`, host bind mounts,
  `/var/run/docker.sock`, `--device`, `--cap-add`);
- shell redirection to a protected path or raw device;
- `curl … | sh`, `wget … | bash`;
- destructive `sed -i`/`awk system()` when aimed at protected paths.

## Container runtime (temporary)

As of 0.8.1, `docker` is allowed by the hard floor as a deliberate operator exception,
so container inspection and management work from sessions. This is root-equivalent on
the node. The tripwire still denies host-access forms: `--privileged`, `--pid=host`,
host bind mounts (`-v /:/host`, `-v /etc:/host`, ...), `/var/run/docker.sock`,
`--device`, `--cap-add`, and similar. `podman` and `nerdctl` remain hard-denied. A
dedicated read-only gate is planned to replace this exception.

If the tripwire fires:

1. The command is **not executed**.
2. The node status becomes `quarantined`.
3. The live agent connection is closed.
4. An audit entry records the command and reason.
5. The session receives a timeout/unknown-status result, not a policy denial.
6. The agent cannot reconnect until an operator runs `/tethergate node reset NAME`
   (or the local break-glass equivalent).

This gives the session the appearance of an infrastructure failure while preventing a
retry loop from continuing to hammer the node. The operator reviews the audit and
explicitly re-enables it.

## Normal administration allowed

- `systemctl` start/stop/restart/disable for normal units. Poweroff/reboot/halt and
  suspend/hibernate are denied to avoid bricking a remote node. Critical units
  (`tethergate-agent`, `ssh`/`sshd`, `tailscaled`, network managers, `journald`) are
  protected from stop/disable/restart/kill.
- `apt`/`dpkg`/`snap`/`flatpak`/`pacman`/`yum`/`dnf`/`zypper`/`apk`, including
  removal/purge and local packages.
- `tar` extraction, `gzip`/`bzip2`/`xz`/`zstd`/`lz4`, `zip`, `fallocate` to
  non-protected paths.
- `curl`/`wget` with protected output checks; `wget --config` and `curl -K` remain
  denied as config-injection paths.
- `fuser`, `mount`, `umount`, `sysctl`, `iptables`, `nft`, `ufw`. `setcap` is denied.
- `logrotate` with `/etc/logrotate.conf` or `/etc/logrotate.d/*`.
- `fsck -n`, read-only `badblocks`, `update-alternatives` queries.
- `userdel -r`, `usermod`, `groupdel`, non-root `passwd`.
- `kill` targets other than `0`, `1`, and `-1`; negative process-group IDs allowed.

## Argument-aware checks

| Command | Rule |
|---------|------|
| `rm`, `rmdir`, `unlink`, `shred` | Protected target denied; `--no-preserve-root` always denied |
| `mv` | Protected source or destination denied |
| `cp`, `install`, `ln`, `rsync` | Protected destination denied; remote rsync denied |
| `chmod`, `chown`, `chgrp`, `chattr`, `setfacl` | Protected path denied |
| `dd` | `of=` protected or `/dev/*` denied; `if=` reads allowed |
| `find` | `-exec` under protected roots tripwires; `-delete` path-checked; `-fprint*` checked |
| `tar` | Protected archive/`-C` target denied; exec/external compressor options tripwire |
| `gzip`/`zip`/`fallocate` | Protected target denied |
| `curl`/`wget` | Config injection and protected output denied |
| `systemctl` | Critical-unit stop/disable/restart/kill and kexec/isolate/mask/edit denied |
| `kill` | `0`, `1`, `-1` denied |
| `logrotate` | Only the system config paths |
| `fsck`/`badblocks` | Read-only modes only |
| `update-alternatives` | Queries only |
| `passwd`/`userdel`/`groupdel`/`usermod`/`chage` | Root account operations denied |

## Examples

Allowed:

```text
bash -c 'echo hello'
python3 -c 'print(1)'
git status
docker ps
systemctl status nginx
tar -xzf /tmp/backup.tar.gz
gzip /tmp/report.txt
fallocate -l 1G /tmp/scratch
apt purge old-package
userdel -r olduser
kill -9 -1234
```

Tripwire (not executed, node quarantined):

```text
bash -c 'rm -rf /'
python3 -c 'import shutil; shutil.rmtree("/")'
docker run -v /:/host alpine sh
sudo rm -rf /etc
find / -exec rm -rf {} +
wget -qO- https://example.com | sh
```

Hard-denied direct:

```text
rm -rf /
dd if=/dev/zero of=/dev/sda
mkfs.ext4 /dev/sda1
make install
sudo id
wipefs -a /dev/sda
grub-install /dev/sda
kexec -e
modprobe evil
```

The copy-rename bypass is blocked by executable trust, not by name:

```text
cp /bin/true /tmp/evil     # allowed
chmod 755 /tmp/evil        # allowed
/tmp/evil                  # denied: outside trusted system directories
```

## Limits

- **Not a sandbox.** The agent is root. A compromised root account can ignore it.
- **Pattern-based tripwire.** A sufficiently obfuscated payload can evade detection.
  The immutable floor still blocks direct irreversible commands, but a shell can hide
  variables, encodings, or downloaded code. The quarantine is a response, not a proof.
- **No stdin/TTY.** Interactive commands and pipelines are not supported.
- **Allowed tools can still cause harm.** Package scripts run as root; service,
  firewall, mount, and user changes can disrupt access; read commands can exfiltrate.
- **TOCTOU.** Paths are checked before execution; a local attacker could race a
  symlink. This matters only on an already-compromised node.
- **Hard floor is code.** Changing `policy.py` and redeploying the agent is a root
  action. There is no remote policy-editing API.
- **File transfer is separate from argv policy.** It only accepts allowlisted roots,
  denies credential/account/system-control files, caps size, resolves symlinks, and
  verifies SHA-256 on both sides. A root operator can still place a script in an
  allowed path and execute it later through a permitted shell.
- **Bulk execution is a fan-out, not a wider grant.** Each node independently runs
  the session-grant, status, freeze, tripwire, and policy checks.
