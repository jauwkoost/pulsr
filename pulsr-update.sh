#!/bin/sh
# Used by the "Update" button in Pulsr itself.
exec bash "$(dirname "$0")/bin/pulsr" update "$@"
