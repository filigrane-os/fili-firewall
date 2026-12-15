#!/bin/sh
# Run make targets in the builder image, with the sources, the crates and the build caches of the workspace. No link-time
# optimisation: the CI ships no binary (the packages are built from the tag), it only has to say the sources are good.
#   .github/builder/run.sh IMAGE TARGET...
set -eu
image=$1
shift
mkdir -p .cache/cargo .cache/target .cache/go-build .cache/go-mod
status=0
docker run --rm -v "$PWD":/src -w /src -e CARGO_HOME=/src/.cache/cargo -e CARGO_TARGET_DIR=/src/.cache/target \
    -e GOCACHE=/src/.cache/go-build -e GOMODCACHE=/src/.cache/go-mod -e QMAKE=/usr/lib/qt6/bin/qmake6 \
    -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_RELEASE_LTO=false -e CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    "$image" make "$@" || status=$?
# The container writes as root: give the files back, or the cache cannot be saved
sudo chown -R "$(id -u):$(id -g)" .cache
exit $status
