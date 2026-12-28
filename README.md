# vqm0.lol distribution

Public installer + auto-updater manifest for vqm0.

```bash
curl -fsSL https://raw.githubusercontent.com/vqm0-lol/vesper-dist/main/install.sh | bash
```

- `bootstrap.json` — current release/developer bundle manifest (sha256 + size).
- `install.sh` — universal Linux installer.
- Release assets `vesper-bootstrap-<version>-{release,developer}.tar.gz` — signed runtime bundles.
- Whitelist hashes live in `vqm0-lol/vesper-whitelist/whitelist.sha256`.

No account database or machine identifiers are stored in this repository.
