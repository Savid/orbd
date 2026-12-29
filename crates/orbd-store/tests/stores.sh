#!/usr/bin/env bash
# Starts (or, with `down`, removes) SeaweedFS and Garage in containers and prints, for each,
# the ORBD_TEST_S3 that the tests take. Their data goes with them. With `test`, runs the tests
# that take it, against both.
set -euo pipefail

SEAWEED=chrislusf/seaweedfs:4.59
GARAGE=dxflrs/garage:v2.6.0
# The bucket, and those of the tests under `real_stores` in crates/orbd/tests/backup.rs.
buckets=(orbd orbd-lost-host orbd-lost-coordinator orbd-backup-kills orbd-bad-line
    orbd-cleared)
port_s=${SEAWEED_PORT:-18333} port_g=${GARAGE_PORT:-13900}
key=GK0123456789abcdef01234567
secret=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

down() { docker rm -fv orbd-test-seaweed orbd-test-garage >/dev/null 2>&1 || true; }
down
if [ "${1:-}" = down ]; then exit; fi

# It gives each bucket seven volumes.
docker run -d --name orbd-test-seaweed -p "127.0.0.1:$port_s:8333" \
    -e AWS_ACCESS_KEY_ID="$key" -e AWS_SECRET_ACCESS_KEY="$secret" \
    "$SEAWEED" server -dir=/data -s3 -master.volumeSizeLimitMB=256 -volume.max=100 >/dev/null

docker create --name orbd-test-garage -p "127.0.0.1:$port_g:3900" "$GARAGE" >/dev/null
conf=$(mktemp -d)
trap 'rm -rf "$conf"' EXIT
cat >"$conf/garage.toml" <<TOML
metadata_dir = "/meta"
data_dir = "/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_secret = "$secret"
[s3_api]
s3_region = "garage"
api_bind_addr = "[::]:3900"
TOML
chmod 755 "$conf" && chmod 644 "$conf/garage.toml"
docker cp -q "$conf/garage.toml" orbd-test-garage:/etc/garage.toml
docker start orbd-test-garage >/dev/null
g() { docker exec orbd-test-garage /garage "$@"; }
for _ in $(seq 60); do g status >/dev/null 2>&1 && break || sleep 0.5; done
{
    g layout assign -z here -c 10G "$(g node id -q | cut -d@ -f1)"
    g layout apply --version 1
    g key import --yes "$key" "$secret"
    for b in "${buckets[@]}"; do
        g bucket create "$b"
        g bucket allow --read --write "$b" --key "$key"
    done
} >/dev/null 2>&1

for b in "${buckets[@]}"; do
    for _ in $(seq 60); do
        echo "s3.bucket.create -name $b" |
            docker exec -i orbd-test-seaweed weed shell 2>/dev/null | grep 'create bucket' >/dev/null && break
        sleep 1
    done
done
seaweed="http://127.0.0.1:$port_s,orbd,us-east-1,$key,$secret"
garage="http://127.0.0.1:$port_g,orbd,garage,$key,$secret"
if [ "${1:-}" != test ]; then
    echo "seaweed=$seaweed"
    echo "garage=$garage"
    exit
fi
cd "$(dirname "$0")/../../.."
for s in "$seaweed" "$garage"; do
    export ORBD_TEST_S3=$s
    cargo test --locked -p orbd-store --test store a_real_store
    cargo test --locked -p orbd --features failpoints --test backup real_stores
done
down
