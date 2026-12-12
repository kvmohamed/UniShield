#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
bin_dir="$HOME/.local/bin"
menu_dir="$HOME/.local/share/applications"
desktop_dir="$HOME/Desktop"
install -d "$bin_dir" "$menu_dir" "$desktop_dir"

launcher="$bin_dir/unishield-launch"
launcher_target=$(printf '%q' "$repo_dir/scripts/launch_kali.sh")
printf '#!/usr/bin/env bash\nexec bash %s "$@"\n' "$launcher_target" > "$launcher"
chmod 755 "$launcher"

desktop="$menu_dir/unishield.desktop"
cat > "$desktop" <<EOF
[Desktop Entry]
Type=Application
Name=UniShield
Comment=Start the passive network security dashboard
Exec="$launcher"
Path=$repo_dir
Icon=$repo_dir/deploy/unishield-icon.svg
Terminal=true
Categories=Network;Security;
StartupNotify=true
EOF
chmod 755 "$desktop"
install -m 755 "$desktop" "$desktop_dir/UniShield.desktop"

printf 'Installed UniShield in the applications menu and on the desktop.\n'
printf 'Double-click UniShield. The first run may ask for sudo and an admin password.\n'
