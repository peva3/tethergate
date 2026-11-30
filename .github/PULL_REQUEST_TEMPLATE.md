<!--
Remove secrets, private keys, enrollment tokens, internal addresses, and any
sensitive command output before opening this pull request.
-->

## What changed

<!-- A short summary of the change and the problem it solves. -->

## Why

<!-- The motivation, linked issue, or security finding. -->

## Security impact

<!--
Describe any new trust boundary, configuration, network listener, credential,
or command-policy change. Write "none" if the change is not security-sensitive.
-->

## Verification

- [ ] Python tests pass (`python3 -m pytest -q`)
- [ ] Plugin tests pass (`cd opencode-plugin && npm test`)
- [ ] Ruff and compile checks pass
- [ ] Documentation and `CHANGELOG.md` updated when needed
- [ ] No secrets, keys, tokens, internal addresses, or local state committed
