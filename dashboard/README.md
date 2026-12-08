# Dashboard

Install the package and run these commands from the repository root:

```bash
cehgate-dashboard import examples/scan-v2.json --sbom examples/sample.cdx.json
cehgate-dashboard import examples/waived-v2.json
cehgate-dashboard serve
```

Open http://127.0.0.1:8765. The overview lists repository/branch pairs. Select one to see severity counts, individual locations and decisions, waiver approvals/expiry, chronological trend bars and per-run SBOM downloads. Refresh after importing new scans. Set --db PATH before the subcommand to change the SQLite location. Use one consistent target per repository/branch so completed snapshots are comparable. An ERROR run appears in history and preserves the previous completed findings. Waivers shown on findings describe the decision at scan time.

CLI import is local. Issue a separate credential for each repository with cehgate-dashboard issue-token OWNER/REPO. The server checks token ownership on every upload. See docs/day3.md for secret setup and revocation. Identical deliveries are idempotent. Conflicting reuse of a run ID is rejected. An SBOM must be attached at first import. The server accepts up to 16 MiB per POST.

The server binds to loopback. Reads, including SBOM downloads, are available to local users. For remote teammates or CI use a private authenticated TLS reverse proxy and restrict access to both the UI and API. No hosted dashboard is provisioned by the ZIP.

For report schema 3 send the exact source SBOM as sbom_b64, or use --sbom FILE on import. A referenced BOM must accompany the report, and the digest must match. Downloads preserve the original bytes. V2 JSON imports remain supported.
