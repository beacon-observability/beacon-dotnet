#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
: "${OTEL_DOTNET_AUTO_HOME:?Set OTEL_DOTNET_AUTO_HOME to a built tracer-home}"
export OTEL_DOTNET_AUTO_HOME
export OTEL_SERVICE_NAME=dbm-smoke BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT=false
export OTEL_TRACES_EXPORTER=none OTEL_LOGS_EXPORTER=none OTEL_METRICS_EXPORTER=none
export OTEL_DOTNET_AUTO_METRICS_ENABLED=false OTEL_DOTNET_AUTO_LOGS_ENABLED=false
export BEACON_SERVICE_MAPPING=postgresql=orders-db,mysql=orders-db,mariadb=orders-db

dotnet build
logs=$(mktemp -d)
export OTEL_DOTNET_AUTO_LOG_DIRECTORY="$logs"
container=
cleanup() {
    if [[ -n "$container" ]]; then
        docker rm -fv "$container" >/dev/null
        container=
    fi
}
trap 'cleanup; rm -rf -- "$logs"' EXIT

run_case() {
    BEACON_DBM_PROPAGATION_MODE="$1" OTEL_DOTNET_AUTO_TRACES_ENABLED="$2" OTEL_TRACES_SAMPLER="$3" \
        "$OTEL_DOTNET_AUTO_HOME/instrument.sh" dotnet bin/Debug/net10.0/DbmSmoke.dll "$engine" "${4:-default}"
}

for engine in postgresql mysql mariadb; do
    password=$(openssl rand -hex 16)
    if [[ "$engine" == postgresql ]]; then
        ssl=Disable
        port=5432
        user=postgres
        database=postgres
        ready=(pg_isready -h 127.0.0.1 -U postgres)
        container=$(docker run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$password" postgres:16.15)
    else
        ssl=Disabled
        port=3306
        user=root
        database=mysql
        image=mysql:8.4
        client=mysqladmin
        if [[ "$engine" == mariadb ]]; then
            image=mariadb:11.4
            client=mariadb-admin
        fi
        ready=("$client" ping -h 127.0.0.1)
        container=$(docker run -d -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD="$password" -e MYSQL_ROOT_HOST=% "$image" --general-log=1 --log-output=TABLE)
    fi
    address=$(docker port "$container" "$port/tcp")
    for attempt in {1..120}; do
        if docker exec "$container" "${ready[@]}" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    export DBM_TEST_CONNECTION="Server=127.0.0.1;Port=${address##*:};User ID=$user;Password=$password;Database=$database;Pooling=true;SSL Mode=$ssl"
    run_case disabled true always_on
    run_case service true always_on
    run_case full true always_on
    run_case full true always_off
    BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT=true run_case full true always_on
    run_case service false always_on
    run_case full false always_on
    run_case service false always_on listen
    run_case full false always_on listen
    run_case full false always_off listen
    cleanup
done

if grep -E '\[Error\]|OnAsyncMethodEnd.*Dbm\.' "$logs"/*Managed*; then
    echo "Unexpected instrumentation failure or DBM continuation warning" >&2
    exit 1
fi
