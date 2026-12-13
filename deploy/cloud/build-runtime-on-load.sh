#!/bin/sh
set -eu

ROOT=/opt/intent-gateway
BUILD=$ROOT/build
BUNDLE_ROOT=$BUILD/bundle-root
DOCKER_VERSION=27.5.1
DOCKER_SHA256=4f798b3ee1e0140eab5bf30b0edc4e84f4cdb53255a429dc3bbae9524845d640
DOCKER_URL=https://mirrors.aliyun.com/docker-ce/linux/static/stable/x86_64/docker-$DOCKER_VERSION.tgz

mkdir -p "$ROOT/state/docker" /etc/docker /etc/systemd/system
if [ ! -f "$BUNDLE_ROOT/docker-static.tgz" ]; then
  curl --fail --location --retry 8 --connect-timeout 15 \
    --output "$BUNDLE_ROOT/docker-static.tgz.tmp" "$DOCKER_URL"
  echo "$DOCKER_SHA256  $BUNDLE_ROOT/docker-static.tgz.tmp" | sha256sum -c -
  mv "$BUNDLE_ROOT/docker-static.tgz.tmp" "$BUNDLE_ROOT/docker-static.tgz"
fi
echo "$DOCKER_SHA256  $BUNDLE_ROOT/docker-static.tgz" | sha256sum -c -
tar -xzf "$BUNDLE_ROOT/docker-static.tgz" -C "$BUILD"
install -m 0755 "$BUILD"/docker/* /usr/local/bin/

cat > /etc/docker/daemon.json <<'EOF'
{
  "data-root": "/opt/intent-gateway/state/docker",
  "registry-mirrors": ["https://docker.m.daocloud.io"],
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

pull_and_tag() {
  source_image=$1
  target_image=$2
  docker pull "$source_image"
  docker tag "$source_image" "$target_image"
}

pull_and_tag docker.m.daocloud.io/hyperledger/besu:24.12.2 hyperledger/besu:24.12.2
pull_and_tag docker.m.daocloud.io/library/postgres:16.4-alpine postgres:16.4-alpine
pull_and_tag docker.m.daocloud.io/library/eclipse-mosquitto:2.0.20 eclipse-mosquitto:2.0.20
docker pull docker.m.daocloud.io/library/python:3.10-slim-bookworm
docker build --pull=false --network host -f "$BUILD/Dockerfile" -t intent-gateway-cloud:local "$BUILD"
docker run --rm --entrypoint python intent-gateway-cloud:local /app/scripts/run_cloud_role.py --help >/dev/null

docker save -o "$BUNDLE_ROOT/oci-images.tar.tmp" \
  intent-gateway-cloud:local hyperledger/besu:24.12.2 \
  postgres:16.4-alpine eclipse-mosquitto:2.0.20
mv "$BUNDLE_ROOT/oci-images.tar.tmp" "$BUNDLE_ROOT/oci-images.tar"
chmod 0755 "$BUNDLE_ROOT/launch-supervisor.sh"

{
  for image in intent-gateway-cloud:local hyperledger/besu:24.12.2 postgres:16.4-alpine eclipse-mosquitto:2.0.20; do
    printf '%s|%s\n' "$image" "$(docker image inspect "$image" --format '{{.Id}}')"
  done
} > "$BUILD/image-ids.txt"

tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
  -C "$BUNDLE_ROOT" -cf - . | gzip -n -6 > "$BUILD/runtime-bundle.tar.gz.tmp"
mv "$BUILD/runtime-bundle.tar.gz.tmp" "$BUILD/runtime-bundle.tar.gz"
sha256sum "$BUILD/runtime-bundle.tar.gz" | awk '{print $1}' > "$BUILD/runtime-bundle.sha256"
date -u +%FT%TZ
