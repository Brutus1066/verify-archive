# Changelog

## 0.1.0 - 2026-12-09

First release.

- Checks a zip without writing anything: every header against the index, every byte accounted for, every entry unpacked in memory and compared with its checksum.
- Finds hidden and conflicting contents, paths and links that lead outside the folder, and names that behave badly on Windows.
- `--list`, `--json`, `--max-size`, `--max-time`.
