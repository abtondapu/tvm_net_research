#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Run %s with NEW_SDK_DIRECTORY\n' "$0"
}

if [[ $# == 1 && ( "$1" == -h || "$1" == --help ) ]]; then
    usage
    exit 0
fi
if [[ $# != 1 || -z "$1" || "$1" == -* ]]; then
    usage >&2
    exit 2
fi

case $(uname -s) in
    Darwin) host_options=("-DCMAKE_PREFIX_PATH=$(brew --prefix)") ;;
    Linux) host_options=('-DCMAKE_INSTALL_RPATH=$ORIGIN/../lib') ;;
    *) printf 'The SDK build requires Linux or macOS.\n' >&2; exit 2 ;;
esac

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd -P)
mkdir -p -- "$(dirname -- "$1")"
mkdir -- "$1"
sdk=$(CDPATH= cd -- "$1" && pwd -P)

checkout_pin() {
    local dir=$1 url=$2 rev=$3 current
    if [[ ! -e "$dir/.git" ]]; then
        mkdir -p "$dir"
        if [[ -n "$(ls -A "$dir")" ]]; then
            echo "Expected an empty checkout directory at $dir" >&2
            return 1
        fi
        git init -q "$dir"
        git -C "$dir" remote add origin "$url"
    fi
    current=$(git -C "$dir" rev-parse --verify -q HEAD || true)
    if [[ -z "$current" ]]; then
        git -C "$dir" fetch --no-tags --depth 1 origin "$rev"
        git -C "$dir" checkout --detach "$rev"
    elif [[ "$current" != "$rev" ]]; then
        echo "Expected $rev in $dir, found $current" >&2
        return 1
    fi
}

alkali="$root/deps/Alkali"
checkout_pin "$alkali" https://github.com/utnslab/Alkali.git ad0a34b191fefdca945419e2a7b2ea85b72dc220
git -C "$alkali" submodule init -- llvm-project
llvm_url=$(git -C "$alkali" config --get submodule.llvm-project.url)
llvm_rev=$(git -C "$alkali" rev-parse HEAD:llvm-project)
checkout_pin "$alkali/llvm-project" "$llvm_url" "$llvm_rev"
git -C "$alkali" submodule absorbgitdirs -- llvm-project

mkdir "$sdk/alkali" "$sdk/llvm"
git -C "$alkali" archive HEAD | tar -x -C "$sdk/alkali"
git -C "$alkali/llvm-project" archive HEAD | tar -x -C "$sdk/llvm"

patches=(
    wire-layout
    network-order
    table-effects
    wide-network-fields
    pipeline-graph-vertices
    table-cut-admission
    empty-events
    splitter-transfer-order
    signed-extension
    payload-signature
)
for name in "${patches[@]}"; do
    patch --batch --forward -p1 -d "$sdk/alkali" < "$root/compiler/patches/alkali-$name.patch"
done
patch --batch --forward -p1 -d "$sdk/llvm" < "$sdk/alkali/patches/translateToCpp.patch"

cmake -S "$sdk/llvm/llvm" -B "$sdk/build" -G Ninja \
    -DLLVM_ENABLE_PROJECTS=mlir -DLLVM_EXTERNAL_PROJECTS=alkali \
    -DLLVM_EXTERNAL_ALKALI_SOURCE_DIR="$sdk/alkali" \
    -DLLVM_TARGETS_TO_BUILD=Native -DMLIR_ENABLE_EXECUTION_ENGINE=ON \
    -DLLVM_ENABLE_ASSERTIONS=ON -DCMAKE_BUILD_TYPE=Release \
    -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF \
    -DLLVM_INCLUDE_BENCHMARKS=OFF -DMLIR_INCLUDE_TESTS=OFF \
    -DLLVM_PARALLEL_COMPILE_JOBS=2 -DLLVM_PARALLEL_LINK_JOBS=1 \
    -DCMAKE_DISABLE_FIND_PACKAGE_Git=TRUE "${host_options[@]}"
cmake --build "$sdk/build" --parallel 2 --target ep2c ep2c-opt mlir-translate

cmake -S "$root/compiler" -B "$sdk/tools" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    "-DMLIR_DIR=$sdk/build/lib/cmake/mlir" \
    "-DALKALI_SOURCE_DIR=$sdk/alkali" \
    "-DALKALI_BUILD_DIR=$sdk/build/tools/alkali" \
    "-DALKALI_LIBRARY=$sdk/build/lib/libMLIREP2.a"
cmake --build "$sdk/tools" --parallel 1

printf 'Built the Alkali SDK in %s\n' "$sdk"
