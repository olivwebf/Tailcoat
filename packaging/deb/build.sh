#!/bin/sh
# Builds Tailcoat's Debian package from programs that are already built.
#
#   packaging/deb/build.sh VERSION ARCH PROGRAMS_DIR OUT_DIR
#
# ARCH is amd64 or arm64. PROGRAMS_DIR holds tailcoatd, tailcoat and
# tailcoat-helper built for it. Run from the top of the source tree; needs
# dpkg-deb. "make dist" runs this for each architecture.
#
# The package puts the programs in /usr/bin and the units where systemd
# looks for a package's units. It creates the tailcoat user and a config
# file if there is none. It does not start anything on a first install, and
# it does not touch Tailscale: those steps stay the owner's, as in the
# README.
set -eu

version=$1 arch=$2 programs=$3 out=$4

case $version in [0-9]*) ;; *) echo "a package's version starts with a digit: $version" >&2; exit 1 ;; esac
case $arch in amd64 | arm64) ;; *) echo "unknown architecture: $arch" >&2; exit 1 ;; esac

here=packaging/deb
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"

install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/systemd/system" \
	"$root/usr/share/doc/tailcoat/docs" "$root/usr/share/tailcoat"
install -m 0755 "$programs/tailcoatd" "$programs/tailcoat" "$programs/tailcoat-helper" "$root/usr/bin/"
for unit in tailcoatd.service tailcoat-helper.service; do
	sed 's|/usr/local/bin/|/usr/bin/|g' "packaging/$unit" > "$root/usr/lib/systemd/system/$unit"
	chmod 0644 "$root/usr/lib/systemd/system/$unit"
	if grep -q '/usr/local' "$root/usr/lib/systemd/system/$unit"; then
		echo "$unit still names /usr/local" >&2
		exit 1
	fi
done
install -m 0644 README.md CHANGELOG.md SECURITY.md AGENTS.md "$root/usr/share/doc/tailcoat/"
install -m 0644 LICENSE "$root/usr/share/doc/tailcoat/copyright"
install -m 0644 docs/*.md "$root/usr/share/doc/tailcoat/docs/"
# Not under /usr/share/doc: a system set up to leave documents out of
# packages would then have no config to start from.
install -m 0644 packaging/tailcoat.example.toml packaging/tailcoat-helper-cron.conf "$root/usr/share/tailcoat/"
install -m 0755 "$here/postinst" "$here/prerm" "$here/postrm" "$root/DEBIAN/"

size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: tailcoat
Version: $version
Architecture: $arch
Maintainer: olivwebf <olivwebf@users.noreply.github.com>
Installed-Size: $size
Depends: adduser
Recommends: tailscale
Suggests: smartmontools
Section: admin
Priority: optional
Homepage: https://github.com/olivwebf/Tailcoat
Description: monitor and manage a server over Tailscale
 Tailcoat serves a web page on this machine's Tailscale address only: what
 the server is doing, its services, containers, logs and alerts, and the
 actions its config file allows.
 .
 Installing the package starts nothing: it says which steps remain. They
 are in /usr/share/doc/tailcoat/README.md.
EOF

find "$root" -type d -exec chmod 0755 {} +
mkdir -p "$out"
# Files dated by SOURCE_DATE_EPOCH where it is set, so that the same source
# gives the same package.
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
	find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
fi
dpkg-deb --root-owner-group -Zxz --build "$root" "$out/tailcoat_${version}_${arch}.deb" > /dev/null
echo "built $out/tailcoat_${version}_${arch}.deb"
