#!/bin/sh
set -eu

attempt_dir=$1
shift
mkdir -p "$attempt_dir"
launch_file="$attempt_dir/launch.txt"
digest_file="$attempt_dir/launch.sha256"
pid_file="$attempt_dir/pid"
done_file="$attempt_dir/done"
exit_file="$attempt_dir/exit.status"

launch=$(printf '%s\n' "$@")
digest=$(printf '%s' "$launch" | sha256sum | awk '{print $1}')
if [ -f "$digest_file" ] && [ "$(cat "$digest_file")" != "$digest" ]; then
  echo "attempt directory already belongs to another launch digest" >&2
  exit 31
fi
if [ -f "$done_file" ] && [ -f "$exit_file" ]; then
  cat "$exit_file"
  exit 0
fi
if [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
  echo "already-running"
  exit 0
fi
if [ -f "$pid_file" ]; then
  echo "orphaned attempt without done marker" >&2
  exit 32
fi

printf '%s\n' "$launch" > "$launch_file"
printf '%s\n' "$digest" > "$digest_file"
cat > "$attempt_dir/supervisor.sh" <<EOF
#!/bin/sh
set +e
cd /opt/intent-gateway/runtime
sh '$launch_file' >'$attempt_dir/stdout.log' 2>'$attempt_dir/stderr.log'
status=\$?
printf '%s\n' "\$status" >'$exit_file.tmp'
mv '$exit_file.tmp' '$exit_file'
touch '$done_file'
exit "\$status"
EOF
chmod 0755 "$attempt_dir/supervisor.sh"
setsid nohup "$attempt_dir/supervisor.sh" >/dev/null 2>&1 </dev/null &
printf '%s\n' "$!" > "$pid_file.tmp"
mv "$pid_file.tmp" "$pid_file"
echo "launched:$!:$digest"
