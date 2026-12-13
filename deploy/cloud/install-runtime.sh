#!/bin/sh
set -eu

ROOT=/opt/intent-gateway
BUNDLE=$ROOT/stage/runtime-bundle.tar.gz
EXPECTED=$1

actual=$(sha256sum "$BUNDLE" | awk '{print $1}')
if [ "$actual" != "$EXPECTED" ]; then
  echo "runtime bundle digest mismatch" >&2
  exit 21
fi

mkdir -p "$ROOT/runtime" "$ROOT/state" "$ROOT/logs" /etc/docker /etc/systemd/system
current=""
if [ -f "$ROOT/runtime/bundle.sha256" ]; then
  current=$(cat "$ROOT/runtime/bundle.sha256")
fi
if [ "$current" != "$EXPECTED" ]; then
  rm -rf "$ROOT/runtime.new"
  mkdir -p "$ROOT/runtime.new"
  tar -xzf "$BUNDLE" -C "$ROOT/runtime.new"
  printf '%s\n' "$EXPECTED" > "$ROOT/runtime.new/bundle.sha256"
  rm -rf "$ROOT/runtime.old"
  if [ -d "$ROOT/runtime" ]; then mv "$ROOT/runtime" "$ROOT/runtime.old"; fi
  mv "$ROOT/runtime.new" "$ROOT/runtime"
fi

chmod 0755 "$ROOT/runtime/launch-supervisor.sh"

tar -xzf "$ROOT/runtime/docker-static.tgz" -C "$ROOT/runtime"
install -m 0755 "$ROOT/runtime"/docker/* /usr/local/bin/
cat > /etc/docker/daemon.json <<'EOF'
{
  "data-root": "/opt/intent-gateway/state/docker",
  "iptables": true,
  "log-driver": "local",
  "log-opts": {"max-size": "50m", "max-file": "4"}
}
EOF
cat > /etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Docker Engine for the intent-gateway experiment
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/dockerd --config-file=/etc/docker/daemon.json
ExecReload=/bin/kill -s HUP $MAINPID
Restart=always
RestartSec=2
LimitNOFILE=1048576
TasksMax=infinity

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now docker.service

image_marker="$ROOT/state/images-$EXPECTED.done"
if [ ! -f "$image_marker" ]; then
  docker load -i "$ROOT/runtime/oci-images.tar"
  touch "$image_marker"
fi

docker info --format '{{json .ServerVersion}}'
date -u +%FT%TZ
