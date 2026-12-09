#!/usr/bin/env sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_root/build/linux/x64/release/bundle/keybox"
if [ ! -x "$binary" ]; then
  binary="$project_root/build/linux/release/bundle/keybox"
fi
if [ ! -x "$binary" ]; then
  printf 'Keybox release binary not found. Build Linux release first.\n' >&2
  exit 1
fi

autostart_dir="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
mkdir -p "$autostart_dir"
desktop_file="$autostart_dir/keybox.desktop"
temporary_file=$(mktemp "$autostart_dir/.keybox.desktop.XXXXXX")
trap 'rm -f "$temporary_file"' EXIT HUP INT TERM

escaped_binary=$(printf '%s' "$binary" | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g; s/`/\\\\`/g; s/\\$/\\\\$/g')
cat >"$temporary_file" <<EOF
[Desktop Entry]
Type=Application
Name=Keybox
Comment=Local encrypted passkey and credential manager
Exec="$escaped_binary" --background
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
chmod 600 "$temporary_file"
mv -f "$temporary_file" "$desktop_file"
printf 'Installed Keybox autostart entry: %s\n' "$desktop_file"
