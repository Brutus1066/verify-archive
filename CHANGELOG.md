# Changelog

## 1.0.1 - 2026-12-25

Fixed:

- `verify-archive *.zip` works on Windows, where the terminal leaves the wildcard to the program.

## 1.0.0 - 2026-12-24

**Update if you rely on 0.1.0.** It answered NOTHING WRONG FOUND for zips built with some of the tricks below.

New:

- Reads tar, tar.gz, tar.bz2, tar.xz and tar.zst, and single compressed files. It finds two names or sizes for one file, files behind the end, settings that only some programs understand, and headers that make some programs stop early.
- `--unpack FOLDER` unpacks what was checked, into a new or empty folder.
- Several archives at once.
- Zip files that use bzip2, Zstandard or xz inside.
- Builds for macOS and for ARM, and installers.

Now found in a zip:

- A second name that is only in the file's own header, or of which there are several.
- Files behind the index, and parts of another zip in comments and extra fields.
- A false mark for the end inside a stored file.
- Links that lead outside only on Linux, because of a backslash or because another link differs only in case.
- Names that macOS or Windows take for one: `ß` and `ss`, accents written in two ways, a dot at the end.
- Compressed data that other programs refuse. It is now read as strictly as zlib does.

Changed:

- **Exit code 2 means CAN'T TELL or an error.** CAN'T TELL was 4 before.
- Links that stay inside the folder are a note. Before, one such link made the answer LOOK FIRST.
- Links that go round in a loop are LOOK FIRST. Before, they were UNSAFE.
- An Android package is no longer LOOK FIRST because of its signature.

## 0.1.0 - 2026-12-09

First release.

- Checks a zip without writing anything: every header against the index, every byte accounted for, every entry unpacked in memory and compared with its checksum.
- Finds hidden and conflicting contents, paths and links that lead outside the folder, and names that behave badly on Windows.
- `--list`, `--json`, `--max-size`, `--max-time`.
