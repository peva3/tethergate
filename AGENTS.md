# Agent and AI contributor guidance

This repository is used by humans and AI coding agents. The rules below apply to
both. Human review remains required for security-sensitive changes.

## Ground rules

- Read the existing design before changing it. Tethergate is a security boundary,
  not a generic remote-shell wrapper.
- Keep the node agent lightweight and standard-library-only where practical.
- Nodes connect outbound over mutual TLS. Do not add inbound node services.
- Never allow wildcard, public, or accidental internet-facing bind addresses.
- Preserve the immutable command safety floor. Destructive and irreversible
  commands must remain blocked even when a model, grant, or MCP caller asks for
  them.
- Admin mutations belong on the control socket. MCP tools must not be able to
  grant access, enroll nodes, or change lifecycle state.
- Never log secrets, enrollment tokens, private keys, bearer capabilities, or
  command output that may contain credentials.
- Preserve the audit chain and record both allowed and refused security-relevant
  actions.

## Before submitting

- Add or update tests for behavior changes.
- Run the Python and Node test suites, lint, and compilation checks described in
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Update [CHANGELOG.md](CHANGELOG.md) and the relevant document under `docs/` for
  user-visible or security-relevant changes.
- Do not commit `.env` files, keys, certificates, databases, backups, generated
  credentials, or local runtime state.
- Do not add GitHub Actions, dependabot, release automation, or other repository
  automation without explicit maintainer approval.

## Security reports

Do not put vulnerability details in a public issue, pull request, or model prompt.
Follow [SECURITY.md](SECURITY.md).
