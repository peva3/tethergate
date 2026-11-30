# Command policy

The policy is enforced twice:

1. **Server precheck** — quick rejection before a command reaches a node.
2. **Node agent** — authoritative check with symlink/glob resolution and trusted
   executable verification.

If the two disagree, the node wins. The policy code is `remote_mcp/policy.py` and is
shipped to the node as part of the agent bundle.

## Execution model

- `shlex.split(command, posix=True)` produces an argv vector.
- Python's `subprocess.Popen` runs the vector directly. **No shell is used.**
- `stdin` is `/dev/null`; stdout/stderr are capped at 1 MiB each.
- The working directory is a fresh 0700 temporary directory.
- The environment is minimal; host secrets are not inherited.
- Each command runs in a new session; timeout kills the entire process group.
- Maximum command length is 16 KiB; maximum execution timeout is 300 s.

Because there is no shell, `;`, `|`, `>`, `&&`, `$()`, backticks, and variables are not
interpreted. They are passed as literal arguments (or cause the target program to
fail). Multi-step work uses multiple tool calls.

## Protected paths

These trees are read-only to file-mutating commands (`rm`, `mv`, `cp` destination,
`install`, `ln`, `tee`, `truncate`, `touch`, `mkdir`, `chmod`, `chown`, `chattr`,
`setfacl`, `patch`, and archive/download destinations):

```text
/bin  /boot  /dev  /etc  /home  /lib  /lib32  /lib64  /media  /mnt
/opt/remote-mcp-agent  /proc  /root  /sbin  /srv  /sys  /usr
/var/lib  /var/log
```

A target that is an ancestor of a protected tree is also protected. For example
`/var` is protected because `/var/lib` is, and `/opt` is protected because
`/opt/remote-mcp-agent` is. `rm -rf /` is denied. `rm -rf /tmp/work` and
`rm -rf /var/tmp/work` are allowed.

Paths are normalized. On the node, symlinks and globs are resolved before the check,
so `ln -s /etc /tmp/x && rm -rf /tmp/x` is denied. Globs that could match a protected
tree (`/etc/*`, `/*`) are denied.

## Trusted executables

The executable must be:

- a regular file,
- owned by root,
- not group- or world-writable,
- under a system binary/library tree (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`,
  `/usr/lib`, `/usr/libexec`, `/lib*`, `/usr/lib64`).

Symlinks are resolved first. This allows distributions that route coreutils through
`/usr/lib/...` while still rejecting `/tmp/x`, `/home/me/x`, copies of `rm` renamed
to `x`, and freshly compiled binaries in writable directories.

## Denied executables

The hard floor rejects entire classes:

- **Shells/interpreters:** `sh`, `bash`, `dash`, `zsh`, `busybox`, `python*`, `perl`,
  `ruby`, `node`, `php`, `lua`, `awk`, `sed`, `java`, `sqlite3`, `psql`, `mysql`, ...
- **Code execution/build:** `make`, `gcc`, `clang`, `go`, `cargo`, `rustc`, `git`,
  `systemd-run`, `at`, `batch`, `crontab`, `run-parts`, `service`, ...
- **Wrappers/debuggers:** `env`, `xargs`, `parallel`, `watch`, `timeout`, `nohup`,
  `setsid`, `nice`, `time`, `flock`, `script`, `screen`, `tmux`, `strace`, `gdb`,
  `perf`, ...
- **Context/privilege:** `sudo`, `su`, `doas`, `pkexec`, `chroot`, `unshare`,
  `nsenter`, `setpriv`, `capsh`, `bwrap`, `firejail`, ...
- **Remote/lateral:** `ssh`, `scp`, `sftp`, `telnet`, `nc`, `socat`, `ftp`, ...
- **Containers:** `docker`, `podman`, `nerdctl`, `ctr`, `crictl`, `kubectl`, ...
  Generic Docker is intentionally unavailable through `remote_node_exec`. Fixed,
  validated container inventory/update operations are exposed as MCP tools instead
  (see [DOCKER-AND-BACKUPS.md](DOCKER-AND-BACKUPS.md)).
- **Editors with shell escapes:** `vi`, `vim`, `nano`, `emacs`, `ed`, `visudo`, ...
- **Disk/filesystem/boot:** `mkfs*`, `wipefs`, `blkdiscard`, `fdisk`, `parted`,
  `cryptsetup`, `mdadm`, `btrfs`, `zpool`, `zfs`, LVM remove/reduce tools,
  `grub-install`, `update-grub`, `update-initramfs`, `efibootmgr`, `bootctl`,
  `flashrom`, `fwupdmgr`, `kexec`, ...
- **Kernel/system:** `insmod`, `rmmod`, `modprobe`, `mount`, `umount`, `sysctl`,
  `swapon`, `swapoff`, `reboot`, `shutdown`, `halt`, `poweroff`, `killall`,
  `killall5`, `pkill`, ...
- **Firewall:** `iptables`, `ip6tables`, `nft`, `ebtables`, `arptables`.
- **Archive extraction:** `unzip`, `7z`, `cpio`, `pax`; `tar` extraction (`-x`) is
  denied. `tar` creation/listing is allowed.
- **Other shell-capable tools:** `sqlite3`, database CLIs, `dbus-send`, `busctl`.

`systemctl` is allowed for normal service work, but these are denied:

- `poweroff`, `reboot`, `halt`, `kexec`, `suspend`, `hibernate`, `isolate`,
  `rescue`, `emergency`, `set-default`, `edit`, `set-property`, `link`, `mask`.
- `stop`, `disable`, or `restart` of `remote-mcp-agent`, `ssh`/`sshd`, `tailscaled`,
  `systemd-networkd`, `systemd-resolved`, `NetworkManager`, `networking`, or
  `systemd-journald`.

`apt`/`apt-get` removal/purge/autoremove and local `.deb` installs are denied.
`dpkg -r/-P` and local `.deb` installs are denied. `snap remove` and
`snap --dangerous` are denied. `systemctl start/restart` of other units is allowed.

## Argument-aware checks

| Command | Rule |
|---------|------|
| `rm`, `rmdir`, `unlink`, `shred` | Any protected target denied; `--no-preserve-root` always denied |
| `mv` | Any protected source or destination denied |
| `cp`, `install`, `ln`, `rsync` | Protected destination denied; rsync remote/`-e` denied |
| `chmod`, `chown`, `chgrp`, `chattr`, `setfacl` | Any protected path denied |
| `dd` | `of=` protected or `/dev/*` denied; `if=` reads are allowed |
| `find` | `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`, `-fprint*`, `-fls` denied |
| `tar` | Extraction denied; `--to-command`, checkpoint exec, external compressor/remote options denied |
| `curl` | `-K/--config` denied; `-o/--output/--output-dir` into protected paths denied |
| `wget` | `-O`, `-P` into protected paths denied |
| `systemctl` | Critical-unit stop/disable/restart and power-state changes denied |
| `kill` | Target `0`, `1`, `-1` denied |
| `sysctl` | Any write (`-w`, `key=value`) denied |
| `passwd`, `userdel`, `groupdel`, `usermod`, `chage` | Root account operations denied |
| `nvme` | `format`, `sanitize`, namespace delete/detach, write-zeroes denied |
| `ufw` | Only `ufw status` allowed |

## Examples (from the real-node test)

Allowed:

```text
uname -a
id
cat /etc/os-release
systemctl is-active remote-mcp-agent
df -h /
systemctl restart nginx
rm -rf /tmp/work
dd if=/dev/zero of=/tmp/test bs=1 count=1
find / -name os-release
apt install curl
curl -o /tmp/file https://example.com
cp /bin/rm /tmp/renamed
chmod 755 /tmp/renamed
```

Denied:

```text
rm -rf /
rm -rf /etc
rm -rf /var
rm --no-preserve-root -rf /
mv /etc /tmp/x
chmod -R 777 /
dd if=/dev/zero of=/dev/sda
dd of=/etc/passwd
mkfs.ext4 /dev/sda1
wipefs -a /dev/sda
bash -c 'rm -rf /'
python3 -c 'print(1)'
sed -i s/x/y/ /etc/passwd
find / -delete
find / -exec rm -rf {} +
docker run -v /:/host alpine rm -rf /host
ssh root@example.com
curl -o /etc/passwd https://example.com
systemctl stop remote-mcp-agent
systemctl disable ssh
apt purge systemd
dpkg -P openssh-server
dpkg -i /tmp/evil.deb
kill -9 1
tar -xzf /tmp/a.tar.gz
unzip /tmp/a.zip
:(){ :|:& };:
```

The copy-rename bypass is blocked by executable trust, not by the name:

```text
cp /bin/true /tmp/rmcp-evil     # allowed
chmod 755 /tmp/rmcp-evil        # allowed
/tmp/rmcp-evil                  # denied: outside trusted system directories
```

## Limits

- **Not a sandbox.** The agent is root. A compromised root account or someone with
  local root can ignore the agent entirely.
- **Allowed tools can still cause harm.** `apt install` runs package maintainer
  scripts as root. `systemctl start/restart` can activate existing services. Allowed
  read commands can exfiltrate data through stdout. The policy targets irreversible
  disk/system destruction and trivial policy bypass, not every possible misuse.
- **TOCTOU.** Paths are checked before execution; a local attacker could race a
  symlink. This matters only if the node is already compromised.
- **No stdin/TTY.** Interactive tools, password prompts, and shell pipelines are not
  supported.
- **Daemonizing children.** Timeout kills the process group, but a program that
  deliberately escapes into a new session can persist. Such programs are not in the
  deny list per se; the policy is not a process supervisor.
- **Output truncation.** Only the first 1 MiB of each stream is returned; the audit
  stores a smaller excerpt.
- **Hard floor is code.** Changing `policy.py` and redeploying the agent is a root
  action. There is intentionally no remote policy-editing API.

If you need to perform blocked work, use the machine's local console/SSH as the human
operator. Do not weaken the hard floor to make an agent prompt easier.
