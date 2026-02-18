#!/bin/bash

# This script creates ABI dumps for Wireshark shared libraries using abidw inside a Docker container.
# Usage: ./tools/create_abi_dump.sh [version] [platform]
# Example: ./tools/create_abi_dump.sh v4.6.0 amd64
#
# See abi/Readme.md for more details.

# Check docker executable availability
docker_bin=$(command -v docker 2>/dev/null)
if [ -z "$docker_bin" ]; then
    echo "Error: Docker is not installed or not in PATH."
    exit 1
fi
# Check docker usability
if ! docker info >/dev/null 2>&1; then
    echo "Error: Docker is installed but not usable by current user."
    exit 2
fi

# Verify we are in a Wireshark source tree
if [ ! -f "CMakeLists.txt" ] || [ ! -f "tools/make-version.py" ] || [ ! -f "cmake/modules/ABICheck.cmake" ]; then
    echo "Error: This does not look like a Wireshark source tree, or you are not in root of the source directory."
    exit 3
fi

# Check for required arguments
if [ -z "$1" ] || [ -z "$2" ]; then
    echo "Error: Two arguments required"
    echo "Usage: ./tools/create_abi_dump.sh [version] [platform]"
    exit 4
fi

VERSION=${1:-undefined}
PLATFORM=${2:-amd64}
BUILD_DIR=./build-linux
SOURCE_DIR=$(pwd)
CONTAINER_SRC=/src
DEBIAN_RELEASE=bookworm # Debian 12

# --- Git / tag handling outside Docker -------------------------------------

# Ensure git is available
git_bin=$(command -v git 2>/dev/null)
if [ -z "$git_bin" ]; then
    echo "Error: git is not installed or not in PATH."
    exit 5
fi

# Ensure the tag exists
tag_exists=$(git tag -l "$VERSION")
if [ -z "$tag_exists" ]; then
    echo "Error: Tag '$VERSION' does not exist in this repository."
    exit 6
fi

# Remember current ref to restore later
ORIG_REF=$(git rev-parse --abbrev-ref HEAD 2>/dev/null)
if [ -z "$ORIG_REF" ]; then
    ORIG_REF="HEAD"
fi

TMP_BRANCH="abidump_${VERSION}"

# Create / move to temporary branch at the tag
git checkout -B "$TMP_BRANCH" "$VERSION" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "Error: Could not check out tag '$VERSION' into branch '$TMP_BRANCH'."
    exit 7
fi

# Ensure we restore the original branch and clean up tmp branch on exit
cleanup_git_state() {
    git checkout "$ORIG_REF" >/dev/null 2>&1
    git branch -D "$TMP_BRANCH" >/dev/null 2>&1
}
trap cleanup_git_state EXIT

# ---------------------------------------------------------------------------

# Create output directory on HOST if it doesn't exist
if [ ! -d ${SOURCE_DIR}/abi/${VERSION}_${PLATFORM} ] ; then
    mkdir -p ${SOURCE_DIR}/abi/${VERSION}_${PLATFORM}
fi

# Clean up old build dir only if it exists
if [ -d ${SOURCE_DIR}/${BUILD_DIR} ] ; then
    rm -rf ${SOURCE_DIR}/${BUILD_DIR}
fi
mkdir -p ${SOURCE_DIR}/${BUILD_DIR}

ABIDW_FLAGS="--no-corpus-path --no-comp-dir-path --exported-interfaces-only"

docker run --platform linux/${PLATFORM} --rm -v ${SOURCE_DIR}:${CONTAINER_SRC} debian:${DEBIAN_RELEASE} bash -c "
    set -e
    DEBIAN_FRONTEND=noninteractive ${CONTAINER_SRC}/tools/debian-setup.sh --install-optional --install-qt6-deps -y &&
    apt-get install -y abigail-tools &&
    cd ${CONTAINER_SRC}/${BUILD_DIR} &&
    cmake -DBUILD_wireshark=off -G Ninja .. &&
    cmake --build . &&
    abidw ${ABIDW_FLAGS} ${CONTAINER_SRC}/${BUILD_DIR}/run/libwireshark.so --out-file ${CONTAINER_SRC}/abi/${VERSION}_${PLATFORM}/libwireshark.abi &&
    abidw ${ABIDW_FLAGS} ${CONTAINER_SRC}/${BUILD_DIR}/run/libwiretap.so --out-file ${CONTAINER_SRC}/abi/${VERSION}_${PLATFORM}/libwiretap.abi &&
    abidw ${ABIDW_FLAGS} ${CONTAINER_SRC}/${BUILD_DIR}/run/libwsutil.so --out-file ${CONTAINER_SRC}/abi/${VERSION}_${PLATFORM}/libwsutil.abi
"