# verify-archive

Is this zip or tar safe to unpack? See what would land outside the folder, what is damaged, and what is hidden from normal tools. Then unpack it safely, with the same program.

![A tar that is unpacked, a tar that shows different files in different programs, and a zip that writes outside its folder](https://raw.githubusercontent.com/Brutus1066/verify-archive/main/docs/verify-archive.png)

A zip says twice what is in it: in an index at the end, and in a header before every file. A tar can give two names and two sizes for one file. Most programs read one place and never compare. So an archive can be built that shows harmless files to a scanner and other files to the program that unpacks it. verify-archive reads every header, compares them, accounts for every byte, and unpacks everything in memory to check it.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/verify-archive/main/install.ps1 | iex
```

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/verify-archive/main/install.sh | sh
```

Both check the download's SHA-256. Or take a file from [Releases](https://github.com/Brutus1066/verify-archive/releases), or use `cargo install verify-archive --locked` with Rust 1.89 or newer.

## Usage

```sh
verify-archive download.zip
verify-archive release.tar.gz --unpack release
```

It reads `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz` and `.tar.zst`, and single compressed files such as `notes.txt.gz`. It goes by the content and not by the name, so `.jar`, `.whl`, `.docx`, `.nupkg`, `.apk`, `.crate` and `.tgz` work too.

| Option | |
|---|---|
| `--unpack FOLDER` | Unpack into a new or empty folder, unless the answer is UNSAFE, DAMAGED or CAN'T TELL |
| `--list` | Also list every entry |
| `--json` | Output for scripts |
| `--max-size SIZE` | Most bytes to unpack in memory, like `500M` or `64G`. Default 16G. |
| `--max-time MINUTES` | Most minutes to spend on one archive. Default 10. |

## The answers

| Answer | Exit code |
|---|---|
| **NOTHING WRONG FOUND**: everything was read, and nothing contradicts anything | 0 |
| **UNSAFE TO UNPACK**: it would write outside the folder, or hides or contradicts its contents | 1 |
| **DAMAGED**: broken or cut off | 1 |
| **CAN'T TELL**: encrypted, unsupported, a limit was reached, or an error | 2 |
| **LOOK FIRST**: allowed, but read the notes first | 3 |

It never answers "safe", because it does not look for malware.

### Unsafe

| | |
|---|---|
| Paths | `..`, absolute, drive and network paths, with `/` or `\`. In a zip also a colon, which on Windows writes a hidden stream. |
| Links | Links that lead outside, also through other links or only on one system. Files written through a link, or in the place of one. |
| Hidden files | Files the index of a zip does not list, a second index, files behind the end of a tar, a tar that is also a zip |
| Two answers to one question | Two names, sizes, checksums or methods for one file. That covers the tar flaws CVE-2025-62518 and CVE-2026-33055. |
| Broken numbers | A tar header that makes some programs skip a file, or stop there without a word |
| Bomb tricks | Overlapping files, files that unpack to more than they say, data after the compressed data |

Links count as the same name when Windows or macOS would see one: `Dir` and `dir`, `straße` and `STRASSE`, `é` written in two ways, `dir.` and `dir`.

### Look first

Names that appear twice or differ only in case. Names Windows reserves (`CON`, `nul`) or changes (a dot or space at the end). Invisible letters. `invoice.pdf.exe`. Files that run as their owner (setuid), devices. Data before or after a zip, which is normal for a self-extracting program.

## Unpacking

- Only into a folder that is new or empty. No file is ever replaced.
- The archive is read and checked a second time while it is written. If it changed in between, it stops.
- Links are made last, so nothing can be written through them. Devices are left out, and nothing becomes setuid.
- On Windows, files keep the mark that they came from the internet.
- What could not be written is listed, and the exit code is then 3. Windows makes links only for administrators or in developer mode, and cannot have some names that Linux can.

## How it was tested

- Random changes to small real archives, 750,000 of them. Where verify-archive had no doubt, Python showed the same files, kinds and sizes, and bsdtar (the tar of Windows and macOS) as many of them. [`tests/compare.py`](tests/compare.py) does this again with other changes whenever the code changes, and asks GNU tar as well.
- 4,171 archives and compressed files found on one computer: Rust, npm, Java and .NET packages, editor extensions and downloads. 19 were not clean, and for a reason: absolute paths, a file that is there twice, Python's own broken test files.
- Two tars of system folders with 10,872 files, unpacked here and by GNU tar: same contents, rights, dates and links.
- One archive by hand for each trick that is published in [My ZIP isn't your ZIP](https://www.usenix.org/conference/usenixsecurity25/presentation/you) and can be seen in the file, and for the tar flaws in the advisories of Rust's and Node's tar.

## What it does not do

- It does not look for malware. A clean answer says nothing about what the files do.
- 7z and RAR give CAN'T TELL. So do encrypted files, sparse files in a tar, and in a zip the rare methods Deflate64, LZMA and PPMd.
- It does not open archives inside the archive. It names them.
- A plain tar has checksums only for its headers, so damage inside a file does not show. It says so.
- An archive that is honest about being huge is not flagged. `--max-size` stops it with CAN'T TELL.
- A copy of a Linux system folder is UNSAFE when it has links to places like `/etc`. That is meant: unpacked elsewhere, they lead out of the folder.

It uses no network and no account.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. By [Kindware](https://kindware.dev).
