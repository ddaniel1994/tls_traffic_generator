#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENGINE_DIR="${ROOT_DIR}/engine"
BUILD_DIR="${ENGINE_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
BUNDLE_DIR="${DIST_DIR}/vm_bundle"

SKIP_TESTS=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Compiles tlsgen-engine in Release (-O3) mode, executes ctest unit tests,
and stages a clean self-contained VM bundle in dist/vm_bundle/.

Options:
  --skip-tests    Build and stage without running ctest
  -h, --help      Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

echo "[build] Root directory : ${ROOT_DIR}"
echo "[build] Configuring CMake (Release / -O3)..."
cmake -S "${ENGINE_DIR}" -B "${BUILD_DIR}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG"

JOBS="$(command -v nproc >/dev/null 2>&1 && nproc || echo 4)"
echo "[build] Compiling engine with ${JOBS} parallel jobs..."
cmake --build "${BUILD_DIR}" --parallel "${JOBS}"

ENGINE_BIN="${BUILD_DIR}/tlsgen-engine"
if [[ ! -x "${ENGINE_BIN}" ]]; then
  echo "[build] ERROR: Expected binary missing or not executable: ${ENGINE_BIN}" >&2
  exit 1
fi

if [[ "${SKIP_TESTS}" -eq 0 ]]; then
  echo "[build] Running CTest unit tests..."
  ctest --test-dir "${BUILD_DIR}" --output-on-failure
fi

echo "[build] Staging clean VM bundle in ${BUNDLE_DIR}..."
rm -rf "${BUNDLE_DIR}"
mkdir -p "${BUNDLE_DIR}/bin" "${BUNDLE_DIR}/agent"

install -m 0755 "${ENGINE_BIN}" "${BUNDLE_DIR}/bin/tlsgen-engine"

shopt -s nullglob
agent_py_files=("${ROOT_DIR}/agent/"*.py)
shopt -u nullglob
if [[ ${#agent_py_files[@]} -eq 0 ]]; then
  echo "[build] ERROR: No Python files found in ${ROOT_DIR}/agent/" >&2
  exit 1
fi

for f in "${agent_py_files[@]}"; do
  base="$(basename "${f}")"
  if [[ "${base}" == "tlsgen_agent.py" ]]; then
    install -m 0755 "${f}" "${BUNDLE_DIR}/agent/${base}"
  else
    install -m 0644 "${f}" "${BUNDLE_DIR}/agent/${base}"
  fi
done

echo "[build] Engine version: $("${BUNDLE_DIR}/bin/tlsgen-engine" --version)"
echo "[build] Staged bundle contents:"
find "${BUNDLE_DIR}" -maxdepth 3 -ls
echo "[build] Done."
