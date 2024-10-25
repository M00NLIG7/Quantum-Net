#!/bin/bash

# Apply network constraints to the lo interface
tc qdisc add dev lo root netem delay 100ms loss 40% rate 1mbit

# Run the passed command
exec "$@"
