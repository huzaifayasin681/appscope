#!/bin/sh
# Builds dist/appscope_<version>_all.deb. Needs no root.
set -eu
cd "$(dirname "$0")/.."
V=$(sed -n 's/.*"\(.*\)".*/\1/p' appscope/__init__.py)
T=$(mktemp -d); trap 'rm -r "$T"' EXIT
mkdir -p "$T/DEBIAN" "$T/usr/lib/appscope/appscope" "$T/usr/bin" "$T/usr/share/applications" "$T/usr/share/polkit-1/actions" \
  "$T/usr/share/icons/hicolor/scalable/apps" dist
cp appscope/*.py appscope/guide.txt "$T/usr/lib/appscope/appscope/"
cat > "$T/usr/bin/appscope" <<'X'
#!/bin/sh
exec /usr/bin/python3 -I -c 'import sys; sys.path.insert(0, "/usr/lib/appscope"); from appscope.gui import main; main()' "$@"
X
cat > "$T/usr/share/applications/appscope.desktop" <<'X'
[Desktop Entry]
Type=Application
Name=AppScope
Comment=See and block the hosts a mobile app uses
Exec=appscope
Icon=appscope
Categories=Network;Monitor;
X
cat > "$T/usr/share/icons/hicolor/scalable/apps/appscope.svg" <<'X'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#1b212b"/><rect x="14" y="10" width="22" height="40" rx="4" fill="none" stroke="#4c9be8" stroke-width="3"/><circle cx="40" cy="38" r="11" fill="#1b212b" stroke="#e3e8ef" stroke-width="3"/><path d="M48 46l8 8M32 30l16 16" stroke="#e0605e" stroke-width="3" stroke-linecap="round"/></svg>
X
cat > "$T/usr/share/polkit-1/actions/local.appscope.policy" <<'X'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="local.appscope.helper">
    <description>Run the AppScope hotspot and firewall</description>
    <message>AppScope needs permission to start the hotspot and block traffic</message>
    <defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>auth_admin</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/lib/appscope/appscope/helper.py</annotate>
  </action>
</policyconfig>
X
cat > "$T/DEBIAN/control" <<X
Package: appscope
Version: $V
Architecture: all
Maintainer: AppScope <root@localhost>
Depends: python3 (>= 3.12), python3-pyside6.qtwidgets, python3-pyside6.qtgui, python3-pyside6.qtcore, python3-cryptography, python3-openpyxl, nftables, iproute2, network-manager, dnsmasq-base, pkexec
Recommends: adb, iptables
Section: net
Priority: optional
Description: Find and block the hosts a mobile app uses
 Runs a Wi-Fi hotspot, shows each app's hosts by traffic and tests which ones the app needs.
X
find "$T" -type d -exec chmod 755 {} +
find "$T" -type f -exec chmod 644 {} +
chmod 755 "$T/usr/bin/appscope" "$T/usr/lib/appscope/appscope/helper.py"
dpkg-deb --root-owner-group -b "$T" "dist/appscope_${V}_all.deb"
