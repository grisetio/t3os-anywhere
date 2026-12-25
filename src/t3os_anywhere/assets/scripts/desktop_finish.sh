#!/usr/bin/env bash
set -euo pipefail
state=/var/lib/t3os
if [[ ! -f $state/done || -f $state/desktop-finish.done || ! -r /etc/t3os/settings ]]; then
  exit 0
fi
user=$(sed -n 's/^T3OS_USER=//p' /etc/t3os/settings | head -n 1)
[[ -n $user ]]
uid=$(id -u "$user")
home=$(getent passwd "$user" | cut -d: -f6)
loginctl enable-linger "$user"
tries=0
until [[ -d /run/user/$uid ]]; do
  tries=$((tries + 1))
  if ((tries >= 60)); then
    echo "user runtime directory /run/user/$uid did not appear" >&2
    exit 1
  fi
  sleep 1
done
as_user() {
  env -i -C "$home" HOME="$home" USER="$user" LOGNAME="$user" SHELL=/bin/bash \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$home/.local/bin" \
    XDG_RUNTIME_DIR="/run/user/$uid" \
    runuser -u "$user" -- bash -ls
}
if [[ ! -s $home/.config/t3os/vncpasswd ]]; then
  as_user <<'EOF'
set -euo pipefail
mkdir -p ~/.config/t3os
umask 077
if [[ ! -s ~/.config/t3os/vnc-password ]]; then
  python3 -c 'import secrets; print("".join(secrets.choice("abcdefghijkmnopqrstuvwxyz23456789") for _ in range(8)), end="")' >~/.config/t3os/vnc-password
fi
vncpasswd -f <~/.config/t3os/vnc-password >~/.config/t3os/vncpasswd
EOF
fi
as_user <<'EOF'
set -euo pipefail
live=$(t3os-space list </dev/null 2>/dev/null || true)
systemctl --user daemon-reload
systemctl --user enable --now t3os-display t3os-wm t3os-panel t3os-spaced </dev/null
export DISPLAY=:99
tries=0
until xdpyinfo >/dev/null 2>&1 </dev/null; do
  tries=$((tries + 1))
  if ((tries >= 60)); then
    echo "the agent screen on :99 did not start" >&2
    exit 1
  fi
  sleep 1
done
if [[ -z $live ]]; then
  systemctl --user restart t3os-wm t3os-panel t3os-spaced </dev/null
fi
if tailscale status --json 2>/dev/null </dev/null | grep -Eq '"BackendState": *"Running"'; then
  tailscale serve --bg --tcp 5999 tcp://localhost:5999 >/dev/null </dev/null
fi
claude=$(command -v claude || true)
if [[ -n $claude ]]; then
  "$claude" mcp remove --scope user desktop >/dev/null 2>&1 </dev/null || true
  "$claude" mcp add --scope user desktop -- /usr/bin/python3 /usr/local/lib/t3os/desktop_mcp.py >/dev/null </dev/null
fi
python3 - <<'PY'
from pathlib import Path

path = Path.home() / ".codex/config.toml"
path.parent.mkdir(exist_ok=True)
text = path.read_text() if path.exists() else ""
header = "[mcp_servers.desktop]\n"
if header not in text:
    prefix = text.rstrip("\n")
    if prefix:
        prefix += "\n\n"
    text = (
        prefix
        + header
        + 'command = "/usr/bin/python3"\n'
        + 'args = ["/usr/local/lib/t3os/desktop_mcp.py"]\n'
    )
text = text.replace(
    'command = "/opt/t3os/desktop-mcp/bin/python"',
    'command = "/usr/bin/python3"',
)
section = text.split(header, 1)[1].split("\n[", 1)[0]
if "default_tools_approval_mode" not in section:
    text = text.replace(
        header, header + 'default_tools_approval_mode = "approve"\n', 1
    )
path.write_text(text)
PY
EOF
sync
touch "$state/desktop-finish.done"
