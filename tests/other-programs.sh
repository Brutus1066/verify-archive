#!/usr/bin/env bash
# Archives made by other programs raise no alarm, and unpack to the same files.
# Usage: tests/other-programs.sh path/to/verify-archive
set -euo pipefail
program=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

long=$(printf 'long%.0s' {1..45})
mkdir -p tree/dir/empty "tree/$long"
echo hello > tree/readme.txt
echo deep > "tree/$long/file.txt"
echo accent > "tree/ä ß.txt"
head -c 300000 /dev/urandom > tree/dir/random.bin
head -c 300000 /dev/zero > tree/dir/zeros.bin
printf '#!/bin/sh\n' > tree/dir/run.sh
chmod 755 tree/dir/run.sh

checked=0
# check NAME: the answer is 0 and the files are the same.
check() {
  "$program" "$1" --unpack "out-$1" > "$1.txt" || { cat "$1.txt"; echo "FAILED: $1"; exit 1; }
  diff -r --no-dereference "${2:-tree}" "out-$1/tree"
  checked=$((checked + 1))
}

zip -qr info-zip.zip tree && check info-zip.zip
zip -qr - tree > streamed.zip && check streamed.zip
zip -qr0 stored.zip tree && check stored.zip
7z a -bso0 7zip.zip tree && check 7zip.zip
bsdtar --format zip -cf bsdtar.zip tree && check bsdtar.zip
jar --create --file java.jar --no-manifest tree && check java.jar
python3 -m zipfile -c python.zip tree && check python.zip
git init -q repo && cp -r tree repo && rmdir repo/tree/dir/empty
git -C repo add . && git -C repo -c user.name=t -c user.email=t@example.com commit -qm t
git -C repo archive -o ../git.zip HEAD && check git.zip repo/tree
git -C repo archive -o ../git.tar.gz HEAD && check git.tar.gz repo/tree

# Links are for tar; the zips above follow them or not as they like.
ln -s ../readme.txt tree/dir/link
ln tree/readme.txt tree/second
for format in gnu pax; do
  tar --format=$format -cf $format.tar tree && check $format.tar
done
tar -czf gnu.tar.gz tree && check gnu.tar.gz
tar -cJf gnu.tar.xz tree && check gnu.tar.xz
tar -cjf gnu.tar.bz2 tree && check gnu.tar.bz2
tar --zstd -cf gnu.tar.zst tree && check gnu.tar.zst
bsdtar -czf bsdtar.tgz tree && check bsdtar.tgz
busybox tar -czf busybox.tar.gz tree && check busybox.tar.gz
python3 -m tarfile -c python.tar.gz tree && check python.tar.gz
7z a -bso0 -snl 7zip.tar tree && check 7zip.tar
echo "$checked archives, no alarm, same files"
