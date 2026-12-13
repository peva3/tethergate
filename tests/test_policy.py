import os
import shutil
from pathlib import Path

import pytest

import tethergate.policy as policy_module
from tethergate.policy import evaluate


def allowed(command, **kwargs):
    decision = evaluate(command, **kwargs)
    assert decision.allowed, decision
    return decision


def denied(command, **kwargs):
    decision = evaluate(command, **kwargs)
    assert not decision.allowed, decision
    return decision


@pytest.mark.parametrize(
    "command",
    [
        "uname -a",
        "id",
        "cat /etc/os-release",
        "df -h",
        "systemctl is-active tethergate-agent",
        "systemctl restart nginx",
        "rm -rf /tmp/tethergate-test",
        "dd if=/dev/zero of=/tmp/tethergate-test bs=1 count=1",
        "find / -name os-release",
        "apt install curl",
        "curl -o /tmp/tethergate-download https://example.com",
        "cp /bin/rm /tmp/tethergate-copy",
        "tar -czf /tmp/tethergate-test.tar.gz /etc",
        "kill -9 1234",
        "kill -SIGKILL 1234",
        "kill -9 -123",
        "fallocate -l 1M /tmp/tethergate-test",
        "gzip -c /tmp/tethergate-test",
        "tar -xzf /tmp/a.tar.gz",
        "tar xzf /tmp/a.tar.gz",
        "tar xf /tmp/a.tar.gz",
        "userdel -r someuser",
        "mount /dev/sda1 /mnt",
        "fsck -n /dev/sda1",
        "badblocks /dev/sda",
        "update-alternatives --display java",
        "find /tmp/tethergate-test -delete",
        "systemctl kill nginx",
        "wget -e robots=off -O /tmp/tethergate-wget https://example.com",
        "bash -c 'echo hi'",
        "bash -c 'rm -rf /'",
        "find /tmp/tethergate-test -exec rm -rf {} +",
        "sh -c id",
        "python3 -c 'print(1)'",
        "git status",
        "docker ps",
        "docker version",
        "docker logs --tail 10 aptai2",
        "docker compose ps",
        "ssh root@example.com",
        "unzip /tmp/a.zip",
    ],
)
def test_common_admin_commands_allowed(command):
    allowed(command, resolve_paths=False, enforce_exec=False)


def test_docker_is_allowed_as_a_temporary_operator_exception():
    # Docker is a deliberate exception until a dedicated read-only gate lands.
    # Dangerous host-access forms remain blocked by the tripwire (see
    # tests/test_tripwire.py), not by this policy denial.
    for command in (
        "docker ps",
        "docker version",
        "docker logs --tail 10 aptai2",
        "docker compose ps",
    ):
        allowed(command, resolve_paths=False, enforce_exec=False)


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "rm -rf /*",
        "rm -rf /etc",
        "rm -rf /var",
        "rm -rf /home",
        "rm -rf /tmp/../etc",
        "rm --no-preserve-root -rf /",
        "mv /etc /tmp/x",
        "chmod -R 777 /",
        "chown -R nobody /",
        "dd if=/dev/zero of=/dev/sda",
        "dd if=/dev/zero of=/etc/passwd",
        "mkfs.ext4 /dev/sda1",
        "wipefs -a /dev/sda",
        "blkdiscard /dev/sda",
        "find / -delete",
        "chroot / rm -rf /etc",
        "busybox rm -rf /etc",
        "unshare -m",
        "systemd-run --scope rm -rf /etc",
        "make -f /tmp/evil.mk",
        "mount --bind / /tmp/x",
        "mount --rbind /etc /tmp/x",
        "mount -o bind / /tmp/x",
        "mount -o rbind /etc /tmp/x",
        "mknod /tmp/sda b 8 0",
        "ln /etc/passwd /var/tmp/hardlink",
        "find /tmp/../etc -exec rm -rf {} +",
        "curl -o /etc/passwd https://example.com",
        "wget -O /etc/passwd https://example.com",
        "wget --config=/etc/passwd https://example.com",
        "wget -e output_document=/etc/passwd https://example.com",
        "systemctl stop tethergate-agent",
        "systemctl kill tethergate-agent",
        "systemctl disable ssh",
        "systemctl mask sshd",
        "systemctl stop 'tethergate*'",
        "logrotate -f /etc/logrotate.conf",
        "sed -i s/x/y/ /etc/passwd",
        "systemctl poweroff",
        "apt purge systemd",
        "apt remove openssh-server",
        "dpkg -P openssh-server",
        "dpkg -i /tmp/evil.deb",
        "setcap cap_net_raw+ep /usr/bin/ping",
        "nft flush ruleset",
        "logsave /tmp/log rm -rf /",
        "mount -obind / /tmp/x",
        "cp -l /etc/passwd /tmp/x",
        "curl -D /etc/passwd https://example.com",
        "wget -o /etc/passwd https://example.com",
        "useradd -o -u 0 evil",
        "sysctl -w kernel.core_pattern=/run/evil",
        "iptables -F",
        "service tethergate-agent stop",
        "pkill -f tethergate.agent",
        "killall sshd",
        "systemctl kill tethergate-agent",
        "kill -9 1",
        "kill 0",
        "userdel root",
        "fallocate -l 1M /etc/passwd",
        "gzip /etc/passwd",
        "gzip -d /etc/os-release.gz",
        "zip -r /etc/archive.zip /tmp",
        "update-alternatives --install /usr/bin/x x /bin/rm 100",
        "fuser -k /",
        "logrotate -f /tmp/evil.conf",
        "fsck /dev/sda1",
        "badblocks -w /dev/sda",
        "passwd root",
        "kexec -e",
        "modprobe evil",
        ":(){ :|:& };:",
    ],
)
def test_destructive_and_bypass_commands_denied(command):
    denied(command, resolve_paths=False, enforce_exec=False)


def test_safe_temp_delete_allowed():
    allowed("rm -rf /var/tmp/tethergate-safe", resolve_paths=False, enforce_exec=False)


def test_glob_into_protected_tree_denied():
    denied("rm -rf /tmp/../etc/*", resolve_paths=False, enforce_exec=False)


def test_executable_outside_trusted_directory_denied(tmp_path):
    evil = tmp_path / "evil"
    shutil.copy2("/bin/true", evil)
    os.chmod(evil, 0o755)
    decision = evaluate(str(evil), resolve_paths=True, enforce_exec=True)
    assert not decision.allowed
    assert decision.rule == "untrusted-executable"


def test_known_system_binary_allowed_with_exec_enforcement():
    allowed("id", resolve_paths=True, enforce_exec=True)


@pytest.mark.skipif(os.geteuid() != 0, reason="needs a root-owned test binary")
def test_root_owned_system_helper_tree_allowed(tmp_path, monkeypatch):
    helper_dir = tmp_path / "coreutils"
    helper_dir.mkdir()
    binary = helper_dir / "helper"
    shutil.copy2("/bin/true", binary)
    os.chmod(binary, 0o755)
    os.chown(binary, 0, 0)
    monkeypatch.setattr(
        policy_module,
        "TRUSTED_BIN_DIRS",
        (*policy_module.TRUSTED_BIN_DIRS, str(helper_dir)),
    )
    allowed(str(binary), resolve_paths=True, enforce_exec=True)


def test_dynamic_loader_denied():
    denied(
        "/lib64/ld-linux-x86-64.so.2 /tmp/evil", resolve_paths=False, enforce_exec=False
    )


def test_command_size_limit():
    denied("echo " + "x" * 20000, resolve_paths=False, enforce_exec=False)


def test_nested_wrapper_executable_trust(tmp_path):
    from tethergate.tripwire import detect_tripwire

    copy = tmp_path / "rmcopy"
    copy.write_bytes(Path("/bin/rm").read_bytes())
    copy.chmod(0o755)
    for command in (
        f"timeout 5 {copy} -rf /tmp/tethergate-victim",
        f"nice -n 5 {copy} -rf /tmp/tethergate-victim",
        f"nohup {copy} -rf /tmp/tethergate-victim",
        f"bash -c '{copy} -rf /tmp/tethergate-victim'",
        f"find /tmp -exec {copy} -rf {{}} +",
    ):
        assert detect_tripwire(command, read_files=True), command


def test_environment_injection_and_wrapper_denials():
    for command in (
        "env LD_PRELOAD=/tmp/evil.so /bin/true",
        "env PATH=/tmp evil",
        "env BASH_ENV=/tmp/evil.sh bash -c true",
        "xargs -a /tmp/list rm -rf /etc",
        "flock /tmp/lock rm -rf /etc",
        "logsave -a /tmp/log rm -rf /etc",
        "watch -n1 rm -rf /etc",
        "script -c /tmp/evil",
        "sudo rm -rf /etc",
        "setsid rm -rf /etc",
        "screen rm -rf /etc",
    ):
        assert not evaluate(command).allowed, command


def test_mount_hardlink_and_writer_bypasses():
    for command in (
        "mount -obind / /tmp/x",
        "mount -o=bind / /tmp/x",
        "mount -t tmpfs tmpfs /etc",
        "mount -o loop /tmp/img /usr/bin",
        "mount -t overlay overlay -o lowerdir=/tmp/e /usr/bin",
        "cp -l /etc/passwd /tmp/x",
        "cp -al /etc /tmp/x",
        "sed --in-place=.bak s/x/y/ /etc/passwd",
        "awk 'BEGIN{print \"x\" > \"/etc/passwd\"}'",
        "curl -D /etc/passwd https://example.com",
        "curl -c /etc/passwd https://example.com",
        "curl --trace-ascii /etc/passwd https://example.com",
        "wget -o /etc/passwd https://example.com",
        "wget -a /etc/passwd https://example.com",
        "tar --use-compress-program=/tmp/evil -cf /tmp/a.tar /etc",
        "rsync --remove-source-files /etc/passwd /tmp/x",
        "install -s --strip-program=/tmp/evil /tmp/a /tmp/b",
        "patch --output=/etc/passwd /tmp/x",
        "openssl enc -in /tmp/x -out /etc/passwd",
        "ssh-keygen -f /etc/passwd",
        "sysctl -w kernel.core_pattern=/run/evil",
        "useradd -o -u 0 evil",
        "useradd -u0 evil",
        "usermod --uid=0 evil",
        "iptables -F",
        "nft flush ruleset",
        "systemctl enable /run/evil.service",
    ):
        assert not evaluate(command).allowed, command


@pytest.mark.parametrize(
    "command",
    [
        "apt-get -q -y --no-install-recommends purge systemd",
        "apt-get -o Dpkg::Options::=--force-confnew remove libc6",
        "apt purge 'libc*'",
        "dnf remove glibc.x86_64",
        "apk del musl",
        "snap remove core",
        "flatpak uninstall org.freedesktop.Platform",
        "tar --remove-files -cf /tmp/a.tar /etc",
        "zip -r -m /tmp/a.zip /etc",
        "unzip -o -d/etc /tmp/x.zip",
        "7z x -o/etc /tmp/x.7z",
        "cpio -id -D/etc < /tmp/x.cpio",
        "bsdtar -xf /tmp/x.tar -C/etc",
        "gawk 'BEGIN{system(\"rm -rf /etc\")}'",
        "mawk 'BEGIN{\"rm -rf /etc\"}'",
        "gdb -batch -ex run /bin/true",
        "strace -f rm -rf /etc",
        "chpasswd",
        "usermod -aG sudo evil",
        "usermod --groups=docker evil",
        "useradd -p '$6$hash' evil",
        "sysctl -p /tmp/sysctl.conf",
        "nft -f /tmp/rules.nft",
        "pkill -f 'tether.*agent'",
    ],
)
def test_security_regression_payloads_are_denied(command):
    assert not evaluate(command).allowed, command


@pytest.mark.parametrize(
    "command",
    [
        "sysupgrade -n",
        "mtd write /tmp/fw.bin /dev/mtd0",
        "firstboot -y",
        "jffs2reset -y",
        "fw_setenv bootcmd 'run bootcmd'",
        "flash_erase /dev/mtd0 0 1",
        "flash_eraseall /dev/mtd0",
        "ubiformat /dev/mtd1",
        "nandwrite -p /dev/mtd0 /tmp/fw.bin",
        "opkg install tcpdump",
        "uci set network.lan.ipaddr=10.0.0.1",
        "rm -rf /userdata",
        "dd if=/dev/zero of=/dev/mtd0",
    ],
)
def test_router_flash_and_reset_commands_are_denied(command):
    denied(command)


def test_router_read_only_diagnostics_still_allowed():
    allowed("df -h")
    allowed("cat /etc/config/network")
