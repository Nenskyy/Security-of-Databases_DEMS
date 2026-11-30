#!/usr/bin/env bash
#Setting options to stop script if failure
#-e Stop the script if a command fails
#-u treat an unset variable as an error
#-o pipefail fail the script if anything in the pipeline fails
set -euo pipefail
#Moves into the folder where the script itself is saved
cd "$(dirname "$0")"

echo "setup environment"
./scripts/setup_environment.sh
echo "create docker"
./scripts/create_docker.sh "$@"
echo "setup DB"
./scripts/setup_db.sh
echo "Sending request to get version number back"
#This is only available on localhost, as it's for the HugeGraph server, not the Hubble UI!
curl http://localhost:8080/versions
#We print the correct address for the user, as they will access the DB via the Hubble  UI, which is behind a https proxy
echo "done. Running at: https://localhost:8443"
