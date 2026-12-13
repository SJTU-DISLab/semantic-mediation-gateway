#!/bin/sh
set -eu

OUTPUT=/network
GENERATED=/tmp/qbft-generated

if [ -s "$OUTPUT/genesis.json" ] && [ -s "$OUTPUT/static-nodes.json" ]; then
  echo "QBFT network configuration already exists; keeping validator identities."
  exit 0
fi

rm -rf "$GENERATED"
mkdir -p "$GENERATED" "$OUTPUT"

/opt/besu/bin/besu operator generate-blockchain-config \
  --config-file=/config/qbftConfigFile.json \
  --to="$GENERATED" \
  --private-key-file-name=key

cp "$GENERATED/genesis.json" "$OUTPUT/genesis.json"
printf '[\n' > "$OUTPUT/static-nodes.json"
printf '{\n  "chainId": 1337,\n  "validators": [\n' > "$OUTPUT/validators.json"

index=1
separator=''
for key_dir in $(find "$GENERATED/keys" -mindepth 1 -maxdepth 1 -type d | sort); do
  destination="$OUTPUT/validator-$index"
  address=$(basename "$key_dir")
  public_key=$(tr -d '\r\n' < "$key_dir/key.pub")
  public_key=${public_key#0x}
  validator_ip="172.29.10.$((10 + index))"

  mkdir -p "$destination"
  cp "$key_dir/key" "$destination/key"
  cp "$key_dir/key.pub" "$destination/key.pub"

  printf '%s  "enode://%s@%s:30303"\n' "$separator" "$public_key" "$validator_ip" \
    >> "$OUTPUT/static-nodes.json"
  printf '%s    {"service":"validator-%s","ip":"%s","address":"%s","publicKey":"0x%s"}\n' \
    "$separator" "$index" "$validator_ip" "$address" "$public_key" >> "$OUTPUT/validators.json"
  separator=','
  index=$((index + 1))
done

if [ "$index" -ne 5 ]; then
  echo "Expected four validator keys, generated $((index - 1))." >&2
  exit 1
fi

printf ']\n' >> "$OUTPUT/static-nodes.json"
printf '  ]\n}\n' >> "$OUTPUT/validators.json"
chmod -R a+rX "$OUTPUT"

echo "Generated four-validator QBFT configuration:"
cat "$OUTPUT/validators.json"
