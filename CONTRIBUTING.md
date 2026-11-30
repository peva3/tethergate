# Contributing

Thanks for helping improve Tethergate. This project handles remote root command
execution, so changes are reviewed with a security-first bias.

## Development setup

Requirements:

- Python 3.10 or newer
- Node.js 20 or newer for the OpenCode plugin
- Docker with Compose for the server integration workflow

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
python3 -m pytest -q
ruff check tethergate tests
python3 -m compileall -q tethergate
```

The plugin tests run from `opencode-plugin/`:

```bash
npm install
npm test
```

## Design constraints

- Keep the node agent lightweight and standard-library-only where possible.
- Nodes connect outbound over mutual TLS. Do not add inbound node services.
- Never allow wildcard or public bind addresses; private LAN, loopback, and Tailscale
  addresses only.
- Keep the command safety floor immutable. Destructive and irreversible commands must
  remain blocked even if the model, a session grant, or MCP asks for them.
- Admin mutations belong on the control socket. MCP tools must not be able to change
  access, enrollment, or node lifecycle.
- Do not log secrets, tokens, private keys, or full command output containing secrets.
- Preserve the audit chain. New audit paths must record both successful and refused
  actions.

## Pull requests

- Keep changes focused and include tests for behavior changes.
- Update `CHANGELOG.md` for user-visible changes.
- Update the relevant document under `docs/` when behavior, configuration, or the
  security model changes.
- Run the full test and lint suite before opening a pull request.
- Describe security impact explicitly, including any new trust boundary.

## Reporting security issues

Do not open a public issue with exploit details. Follow the process in
[SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the MIT
License in [LICENSE](LICENSE).
