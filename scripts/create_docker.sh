#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

#Check the argument 1 (Not the app name) and sees if it is --reset, if so set RESET_VALUE to true
RESET_VALUE=false
if [ "${1:-}" = "--reset" ]; then
    RESET_VALUE=true
fi

#Debug value for checking what reset is set to
#echo "reset status set to $RESET_VALUE"

# Use sudo only if the current user cannot talk to the Docker daemon directly.
if docker info >/dev/null 2>&1; then DOCKER=(docker); else DOCKER=(sudo docker); fi
#Create our docker command, using sudo if needed, sets the following:
# -p named parameter, uses dems_hugegraph
# -f The docker-compose.yml file location to use to build the docker containers
COMPOSE=("${DOCKER[@]}" compose -p dems_hugegraph -f hugegraph/docker/docker-compose.yml)

#Query if we should delete all data in the graph, using the -v parameter, otherwise takes old dockers down,
# so we can start them up again (In case of config change)
if [ "$RESET_VALUE" = true ]; then
    read -r -p "This deletes ALL graph data (volumes). Continue? [y/N] " answer
    if [ "$answer" != "y" ]; then
        echo "aborted"
        exit 1
    fi
    echo "remove old containers and their data"
    "${COMPOSE[@]}" down -v || true
else
    echo "remove old containers (data is kept)"
    "${COMPOSE[@]}" down || true
fi

#Make sure our docker can access and update the logs folder,
echo "ensure logs folder is writable by the HugeGraph container, by giving access to user 10001"
mkdir -p logs
"${DOCKER[@]}" run --rm -v "$PWD/logs:/logs" alpine chown 10001:10001 /logs

echo "create containers (project dems_hugegraph)"
"${COMPOSE[@]}" --env-file .env up -d --wait

echo "Apply some configs"
"${COMPOSE[@]}" --env-file .env exec -T server sh -c \
  'sed -i "s/^log.slow_query_threshold=.*/log.slow_query_threshold=10/" /hugegraph-server/conf/rest-server.properties'

#Since we have to pass the file into the docker and then start the service, we first start the docker,
# pass the config and then restart the docker so the configs take effect
echo "Restart server so the config takes effect"
"${COMPOSE[@]}" --env-file .env restart server
"${COMPOSE[@]}" --env-file .env up -d --wait
