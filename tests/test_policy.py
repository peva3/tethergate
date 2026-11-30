import os
import shutil

import pytest

import remote_mcp.policy as policy_module
from remote_mcp.policy import evaluate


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
        "systemctl is-active remote-mcp-agent",
        "systemctl restart nginx",
        "rm -rf /tmp/remote-mcp-test",
        "dd if=/dev/zero of=/tmp/remote-mcp-test bs=1 count=1",
        "find / -name os-release",
        "apt install curl",
        "curl -o /tmp/remote-mcp-download https://example.com",
        "cp /bin/rm /tmp/remote-mcp-copy",
        "tar -czf /tmp/remote-mcp-test.tar.gz /etc",
        "kill -9 1234",
    ],
)
def test_common_admin_commands_allowed(command):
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
        "bash -c 'rm -rf /'",
        "sh -c id",
        "python3 -c 'print(1)'",
        "sed -i s/x/y/ /etc/passwd",
        "awk 'BEGIN{system(\"id\")}'",
        "find / -delete",
        "find / -exec rm -rf {} +",
        "docker run -v /:/host alpine rm -rf /host",
        "ssh root@example.com",
        "curl -o /etc/passwd https://example.com",
        "wget -O /etc/passwd https://example.com",
        "systemctl stop remote-mcp-agent",
        "systemctl disable ssh",
        "systemctl mask sshd",
        "systemctl poweroff",
        "apt purge systemd",
        "apt remove openssh-server",
        "dpkg -P openssh-server",
        "dpkg -i /tmp/evil.deb",
        "kill -9 1",
        "kill 0",
        "tar -xzf /tmp/a.tar.gz",
        "unzip /tmp/a.zip",
        "userdel root",
        "passwd root",
        "iptables -F",
        "nft flush ruleset",
        "kexec -e",
        "modprobe evil",
        "mount /dev/sda1 /mnt",
        ":(){ :|:& };:",
    ],
)
def test_destructive_and_bypass_commands_denied(command):
    denied(command, resolve_paths=False, enforce_exec=False)


def test_safe_temp_delete_allowed():
    allowed("rm -rf /var/tmp/remote-mcp-safe", resolve_paths=False, enforce_exec=False)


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
