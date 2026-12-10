#!/usr/bin/env bash
# Disposable three-node QIHSE/KEYSTONE cluster fallback.  This never touches
# Proxmox, owner units, production ports, /opt/qihse-data, or /etc/qihse.
set -euo pipefail

KEEP=0
case "${1:-}" in
    "") ;;
    --keep) KEEP=1 ;;
    -h|--help)
        cat <<'EOF'
Usage: scripts/test_keystone_three_node_container.sh [--keep]

Runs three fresh qihse-cluster-daemon containers on a private Docker bridge.
--keep retains the containers, bridge, and temporary data for diagnosis.
QIHSE_RUNTIME_DIR may point at a directory containing qihse-cluster-daemon and
libqihse.so; QIHSE_CONTAINER_IMAGE selects the compatible Linux image.
EOF
        exit 0
        ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
esac

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
RUNTIME_DIR="${QIHSE_RUNTIME_DIR:-$ROOT_DIR}"
IMAGE="${QIHSE_CONTAINER_IMAGE:-debian:13-slim}"
BASE_PORT="${QIHSE_CONTAINER_BASE_PORT:-27100}"
PASSWORD="${QIHSE_CLUSTER_PASSWORD:-ContainerSmokePass123!}"

for command_name in docker python3 mktemp ldd cp; do
    command -v "$command_name" >/dev/null 2>&1 || {
        echo "Missing prerequisite: $command_name" >&2
        exit 2
    }
done
if ! docker info >/dev/null 2>&1; then
    echo "Docker daemon is unavailable; Proxmox fallback harness cannot run." >&2
    exit 2
fi
if [[ ! -x "$RUNTIME_DIR/qihse-cluster-daemon" || ! -f "$RUNTIME_DIR/libqihse.so" ]]; then
    echo "QIHSE_RUNTIME_DIR must contain qihse-cluster-daemon and libqihse.so: $RUNTIME_DIR" >&2
    exit 2
fi
if [[ "$RUNTIME_DIR" == "/opt/qihse-data" || "$RUNTIME_DIR" == "/etc/qihse" ||
      "$RUNTIME_DIR" == /opt/qihse-data/* || "$RUNTIME_DIR" == /etc/qihse/* ]]; then
    echo "Refusing a production data/key path as QIHSE_RUNTIME_DIR." >&2
    exit 2
fi
if [[ ! "$BASE_PORT" =~ ^[0-9]+$ ]] || (( BASE_PORT < 20000 || BASE_PORT > 60000 )); then
    echo "QIHSE_CONTAINER_BASE_PORT must be an unused non-production port in 20000..60000." >&2
    exit 2
fi
if ((${#PASSWORD} < 12)); then
    echo "QIHSE_CLUSTER_PASSWORD must contain at least 12 characters." >&2
    exit 2
fi

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/qihse-keystone-3node.XXXXXX")"
NETWORK="qihse-keystone-${RUN_DIR##*.}"
PREFIX="qihse-keystone-${RUN_DIR##*.}"
CONTAINERS=()

cleanup() {
    local status=$?
    if (( KEEP )); then
        echo "--keep: retaining Docker network $NETWORK and run directory $RUN_DIR" >&2
        echo "--keep: containers: ${CONTAINERS[*]:-none}" >&2
        return "$status"
    fi
    for container in "${CONTAINERS[@]}"; do
        docker rm -f "$container" >/dev/null 2>&1 || true
    done
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    rm -rf -- "$RUN_DIR"
    return "$status"
}
trap cleanup EXIT HUP INT TERM

# The private bridge has no host port for the cluster bus.  Fixed per-container
# addresses form the static topology, the daemon's supported bootstrap path; no
# unsafe ADDSLOTS/SETSLOT operation is attempted by this harness.
docker network create --driver bridge --subnet 172.30.240.0/24 "$NETWORK" >/dev/null
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker pull "$IMAGE" >/dev/null
fi

for index in 0 1 2; do
    data_dir="$RUN_DIR/data$index"
    key_dir="$RUN_DIR/keys$index"
    mkdir -m 700 "$data_dir" "$key_dir"
done

# Debian images do not carry QIHSE's optional native dependencies.  Bundle the
# exact host-resolved shared objects into the disposable run directory; only
# this read-only bundle is mounted into containers, never host data or keys.
RUNTIME_LIB_DIR="$RUN_DIR/runtime-lib"
mkdir -m 700 "$RUNTIME_LIB_DIR"
while IFS= read -r dependency; do
    [[ -f "$dependency" ]] || continue
    cp -L -- "$dependency" "$RUNTIME_LIB_DIR/$(basename -- "$dependency")"
done < <(ldd "$RUNTIME_DIR/qihse-cluster-daemon" "$RUNTIME_DIR/libqihse.so" 2>/dev/null |
    awk '/=> \/|^\// { path = ($1 == "linux-vdso.so.1" ? "" : ($1 == "/" ? $1 : $3)); if (path ~ /^\//) print path }')
cp -L -- "$RUNTIME_DIR/libqihse.so" "$RUNTIME_LIB_DIR/libqihse.so"
if [[ ! -s "$RUNTIME_LIB_DIR/libqihse.so" ]]; then
    echo "Could not assemble the disposable runtime library bundle." >&2
    exit 1
fi

PORT0=$((BASE_PORT))
PORT1=$((BASE_PORT + 1))
PORT2=$((BASE_PORT + 2))
# Explicit, non-overlapping ownership covers all 16,384 slots.
ranges=("0-5460" "5461-10922" "10923-16383")
ports=("$PORT0" "$PORT1" "$PORT2")
node_ips=("172.30.240.10" "172.30.240.11" "172.30.240.12")
for index in 0 1 2; do
    name="${PREFIX}-${index}"
    CONTAINERS+=("$name")
    docker run -d --name "$name" --hostname "node$index" \
        --user "$(id -u):$(id -g)" \
        --network "$NETWORK" --ip "${node_ips[$index]}" --network-alias "node$index" \
        -p "127.0.0.1:${ports[$index]}:7100" \
        -v "$RUNTIME_DIR:/runtime:ro" -v "$RUNTIME_LIB_DIR:/runtime-lib:ro" \
        -v "$RUN_DIR:/run/qihse:rw" \
        -e LD_LIBRARY_PATH=/runtime:/runtime-lib \
        -e QIHSE_DATA_DIR="/run/qihse/data$index" "$IMAGE" \
        /runtime/qihse-cluster-daemon \
        --index "$index" --bind "${node_ips[$index]}" --port 7100 --bus-port "$((17100 + index))" \
        --node 0:"${node_ips[0]}":7100:17100 --node 1:"${node_ips[1]}":7100:17101 --node 2:"${node_ips[2]}":7100:17102 \
        --slot-range "${ranges[$index]}" \
        --slot-range-of 0:"${ranges[0]}" --slot-range-of 1:"${ranges[1]}" --slot-range-of 2:"${ranges[2]}" \
        --operator-password "$PASSWORD" --no-replicate --dir "/run/qihse/data$index" \
        >/dev/null
done

python3 - "$PASSWORD" "$PORT0" "$PORT1" "$PORT2" <<'PY'
import socket, sys, time

password, *ports = sys.argv[1:]

def frame(*parts):
    out = [f"*{len(parts)}\r\n".encode()]
    for part in parts:
        data = str(part).encode()
        out += [f"${len(data)}\r\n".encode(), data, b"\r\n"]
    return b"".join(out)

def reply(sock):
    buf = b""
    def read_line():
        nonlocal buf
        while b"\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk: raise RuntimeError("connection closed")
            buf += chunk
        line, buf = buf.split(b"\r\n", 1)
        return line
    line = read_line()
    if line[:1] in (b"+", b"-", b":"):
        return line[1:].decode(errors="replace")
    if line[:1] == b"$":
        length = int(line[1:])
        if length < 0: return None
        while len(buf) < length + 2: buf += sock.recv(65536)
        value, buf = buf[:length], buf[length + 2:]
        return value.decode(errors="replace")
    raise RuntimeError(f"unexpected RESP reply: {line!r}")

def command(port, *args):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=2) as sock:
        sock.settimeout(2)
        sock.sendall(frame("AUTH", "GODMODE_OP", password))
        if reply(sock) != "OK": raise RuntimeError("AUTH failed")
        sock.sendall(frame(*args))
        return reply(sock)

def check(info, port):
    values = {}
    for line in info.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            values[key] = value
    expected = {
        "cluster_state": "ok", "cluster_slots_assigned": "16384",
        "cluster_slots_ok": "16384", "cluster_slots_fail": "0",
        "cluster_known_nodes": "3", "cluster_size": "3",
    }
    bad = {key: (values.get(key), value) for key, value in expected.items()
           if values.get(key) != value}
    if bad:
        raise RuntimeError(f"port {port} failed cluster assertion: {bad}; INFO={info!r}")

last_error = None
deadline = time.monotonic() + 90
while time.monotonic() < deadline:
    try:
        for port in ports:
            if command(port, "PING") != "PONG": raise RuntimeError("PING failed")
            check(command(port, "CLUSTER", "INFO"), port)
            nodes = command(port, "CLUSTER", "NODES")
            if nodes.count("master") < 3: raise RuntimeError(f"port {port} lacks 3 masters")
        print("PASS: authenticated PONG and 3-node, 16,384-slot cluster agreement")
        sys.exit(0)
    except (OSError, RuntimeError, ValueError) as exc:
        last_error = exc
        time.sleep(1)
print(f"FAIL: cluster did not converge: {last_error}", file=sys.stderr)
sys.exit(1)
PY

echo "PASS: disposable Docker three-node cluster harness"
