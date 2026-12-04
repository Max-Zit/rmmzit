#!/bin/sh
# Makes the RMMZit appliance installer: the official Debian netinst ISO
# with an unattended installation (preseed.cfg) that installs Debian,
# PostgreSQL and the given RMMZit server package.
#
#   ./build-iso.sh rmmzit-server_X_amd64.deb [debian-netinst.iso]
#
# OUT=file chooses the output, IMAGE=1 makes the variant build-images.sh
# installs into a VM (it powers off at the end instead of restarting).
# Needs xorriso, isolinux, cpio, gzip and wget (Debian / Proxmox host).
set -eu

pkg=$(readlink -f "${1:?usage: build-iso.sh rmmzit-server_X_amd64.deb [debian-netinst.iso]}")
ver=$(basename "$pkg" | sed -n 's/^rmmzit-server_\([0-9.]*\)_.*/\1/p')
[ -n "$ver" ] || { echo "not a rmmzit-server package: $pkg" >&2; exit 1; }
src=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$PWD/rmmzit-appliance-$ver.iso}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# fetch_netinst downloads the current Debian netinst ISO once (cached) and
# checks it against Debian's signed SHA256SUMS.
# Debian CD signing key (https://www.debian.org/CD/verify).
DEBIAN_CD_KEY=DF9B9C49EAA9298432589D76DA87E80D6294BE9B
fetch_netinst() {
    cache=/var/cache/rmmzit-appliance/debian-netinst.iso
    if [ ! -f "$cache" ]; then
        mkdir -p "$(dirname "$cache")"
        mirror=https://cdimage.debian.org/debian-cd/current/amd64/iso-cd
        wget -q -O "$tmp/sums" "$mirror/SHA256SUMS"
        # The checksums count only with the signature of the Debian CD
        # signing key (pinned by its fingerprint).
        wget -q -O "$tmp/sums.sign" "$mirror/SHA256SUMS.sign"
        export GNUPGHOME="$tmp/gnupg"
        mkdir -m 700 "$GNUPGHOME"
        gpg -q --keyserver hkps://keyring.debian.org --recv-keys "$DEBIAN_CD_KEY" ||
            { echo "cannot fetch the Debian CD signing key" >&2; exit 1; }
        gpg -q --export "$DEBIAN_CD_KEY" > "$tmp/cd-key.gpg"
        gpgv --keyring "$tmp/cd-key.gpg" "$tmp/sums.sign" "$tmp/sums" 2>/dev/null ||
            { echo "SHA256SUMS is not signed by the Debian CD signing key" >&2; exit 1; }
        name=$(awk '$2 ~ /netinst\.iso$/ && $2 !~ /edu|mac/ { print $2; exit }' "$tmp/sums")
        wget -q -O "$cache.part" "$mirror/$name"
        (cd "$(dirname "$cache")" && awk -v n="$name" -v f="$(basename "$cache").part" '$2 == n { print $1 "  " f }' "$tmp/sums" | sha256sum -c - >/dev/null)
        mv "$cache.part" "$cache"
    fi
    echo "$cache"
}

netinst=${2:-$(fetch_netinst)}
xorriso -osirrox on -indev "$netinst" -extract / "$tmp/cd" >/dev/null 2>&1
chmod -R u+w "$tmp/cd"

# Our files on the CD; the preseed copies them into the new system.
mkdir "$tmp/cd/rmmzit"
cp "$pkg" "$src/install.sh" "$src/rmmzit-firstboot" "$src/rmmzit-firstboot.service" "$src/SOURCE-CODE.txt" "$tmp/cd/rmmzit/"
cp "$src/SOURCE-CODE.txt" "$tmp/cd/"
cp "$src/preseed.cfg" "$tmp/preseed.cfg"
if [ "${IMAGE:-0}" = 1 ]; then
    touch "$tmp/cd/rmmzit/IMAGE"
    sed -i 's#^d-i debian-installer/exit/poweroff boolean false#d-i debian-installer/exit/poweroff boolean true#' "$tmp/preseed.cfg"
fi

# The preseed goes into the installer's initrd, so no question is asked.
mkdir "$tmp/initrd"
(cd "$tmp/initrd" && gzip -dc "$tmp/cd/install.amd/initrd.gz" | cpio -id --quiet)
cp "$tmp/preseed.cfg" "$tmp/initrd/preseed.cfg"
(cd "$tmp/initrd" && find . | cpio -o -H newc --quiet | gzip -9) > "$tmp/cd/install.amd/initrd.gz"

# Boot menus for BIOS (isolinux) and UEFI (grub): the installation starts
# by itself after 5 seconds.
title="RMMZit appliance $ver (erases the first disk)"
printf 'path\ninclude menu.cfg\ndefault vesamenu.c32\nprompt 0\ntimeout 50\n' > "$tmp/cd/isolinux/isolinux.cfg"
cat > "$tmp/cd/isolinux/menu.cfg" <<EOF
menu hshift 4
menu width 70
menu title RMMZit appliance installer
include stdmenu.cfg
default rmmzit
label rmmzit
	menu label ^Install $title
	menu default
	kernel /install.amd/vmlinuz
	append auto=true priority=critical vga=788 initrd=/install.amd/initrd.gz --- quiet
EOF
cat > "$tmp/cd/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0
insmod all_video
menuentry "Install $title" {
	linux /install.amd/vmlinuz auto=true priority=critical --- quiet
	initrd /install.amd/initrd.gz
}
EOF

(cd "$tmp/cd" && find . -type f ! -name md5sum.txt ! -path './isolinux/*' -print0 | xargs -0 md5sum > md5sum.txt)
xorriso -as mkisofs -r -V "RMMZit $ver" -o "$out" -J -joliet-long -cache-inodes \
    -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin \
    -b isolinux/isolinux.bin -c isolinux/boot.cat -boot-load-size 4 -boot-info-table -no-emul-boot \
    -eltorito-alt-boot -e boot/grub/efi.img -no-emul-boot -isohybrid-gpt-basdat \
    "$tmp/cd" >/dev/null 2>&1
echo "built $out"
