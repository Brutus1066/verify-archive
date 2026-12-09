# verify-archive

Say whether a zip is safe to unpack, including files hidden from normal tools.

![A clean zip, and one that holds a file its index does not list](https://raw.githubusercontent.com/Brutus1066/verify-archive/main/docs/verify-archive.png)

A zip has an index at the end, and a header in front of every file. Most programs read only the index. A zip can be built so that the two disagree, or so that a file is there but not listed, and then different tools see different contents. verify-archive reads every header, accounts for every byte, and unpacks everything in memory to check it. It writes nothing.

## Install

Download a file for Windows or Linux from [Releases](https://github.com/Brutus1066/verify-archive/releases), or build it with Rust 1.89 or newer:

```sh
cargo install verify-archive --locked
```

## Usage

```sh
verify-archive download.zip
```

```
NOTHING WRONG FOUND  download.zip
    zip, 4 files; 9.3 MB unpacked from 4.2 MB.
    Every entry was unpacked in memory and matches its checksum. Nothing is hidden and
    nothing would land outside the folder. This does not look for malware.
```

| Option | |
|---|---|
| `--list` | Also list every entry |
| `--json` | Machine-readable output |
| `--max-size SIZE` | Most bytes to unpack in memory, like `500M` or `64G`. Default 16G. |
| `--max-time MINUTES` | Most minutes to spend. Default 10. |

## The answers

| Answer | Exit code |
|---|---|
| **NOTHING WRONG FOUND**: everything was read, checksums match, no finding | 0 |
| **UNSAFE TO UNPACK**: it would write outside the folder, or hides or contradicts its contents | 1 |
| **DAMAGED**: broken or cut off | 1 |
| **LOOK FIRST**: allowed, but read the notes first | 3 |
| **CAN'T TELL**: encrypted, unsupported, or a limit was reached | 4 |

Errors, such as a file that does not exist, exit with 2. It never answers "safe".

### Unsafe

| | |
|---|---|
| Paths | `..`, absolute, drive and network paths, with `/` or `\` |
| Colons | On Windows a colon in a name writes a hidden stream or to another drive |
| Links | Links that lead outside the folder, also through other links, and files written through a link |
| Hidden files | Entries the index does not list, or a second index |
| Contradictions | An entry's header and the index disagree on name, size, checksum or method; a second name that some tools use instead; two end records; a wrong entry count |
| Bomb tricks | Overlapping entries, entries that unpack to more than they say, data after the compressed stream |

### Look first

Names that differ only in case, or appear twice. Names Windows reserves (`CON`, `nul`) or changes (a trailing dot or space). Invisible or direction-changing characters. `photo.jpg.exe`. Links that stay inside. Files that run as their owner (setuid), devices. Data before or after the zip, which is normal for self-extracting programs.

## What it does not do

- It does not look for malware. A clean answer says nothing about what the files do.
- Zip only. For tar, 7z and RAR it answers CAN'T TELL.
- It reads stored and deflate. Entries in other methods (bzip2, LZMA, Zstandard) and encrypted entries give CAN'T TELL.
- It does not open archives inside the zip. It names them.
- A zip that is honest about being huge is not flagged. `--max-size` stops it with CAN'T TELL.
- It does not unpack. Unpacking and tar support are planned.

It uses no network and no account.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. By [Kindware](https://kindware.dev).
