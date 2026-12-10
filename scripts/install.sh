#!/bin/sh
set -eu

tmp_dir=
staged=
error='installation failed'
cleanup() {
    status=$?
    trap - 0
    if [ -n "$staged" ]; then rm -f "$staged" 2>/dev/null || :; fi
    if [ -n "$tmp_dir" ]; then rm -rf "$tmp_dir" 2>/dev/null || :; fi
    if [ "$status" -ne 0 ]; then printf 'error: %s\n' "$error" >&2; fi
    exit "$status"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM
fail() { error=$*; exit 1; }

[ "$#" -eq 0 ] || fail 'use environment variables, not arguments'
( : 3>&1 ) 2>/dev/null || fail 'stdout is not writable'
install_dir=${UPKEEP_OCI_INSTALL_DIR:-}
if [ -z "$install_dir" ]; then
    [ -n "${HOME:-}" ] || fail 'HOME is required for the default install directory'
    install_dir="$HOME/.local/bin"
fi
case "$install_dir" in /*) ;; *) install_dir="$PWD/$install_dir" ;; esac
while [ "$install_dir" != / ] && [ "${install_dir%/}" != "$install_dir" ]; do install_dir=${install_dir%/}; done
version=${UPKEEP_OCI_VERSION:-}
version=${version#v}
if [ -n "${UPKEEP_OCI_VERSION:-}" ]; then
    case "$version" in ''|*[!0-9.]*) fail 'invalid UPKEEP_OCI_VERSION' ;; esac
    printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail 'invalid UPKEEP_OCI_VERSION'
fi
base=${UPKEEP_OCI_BASE_URL:-https://github.com/llbbl/upkeep-oci/releases}
case "$base" in https://*|file://*) ;; *) fail 'UPKEEP_OCI_BASE_URL must start with https:// or file://' ;; esac
base=${base%/}
if [ -n "$version" ]; then release="$base/download/v$version"; else release="$base/latest/download"; fi

system=$(uname -s 2>/dev/null) || fail 'cannot detect operating system'
case "$system" in Darwin) os=darwin ;; Linux) os=linux ;; *) fail "unsupported operating system: $system" ;; esac
machine=$(uname -m 2>/dev/null) || fail 'cannot detect machine'
case "$machine" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) fail "unsupported machine: $machine" ;; esac

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/upkeep-oci.XXXXXXXX" 2>/dev/null) || fail 'cannot create temporary directory'
download() {
    curl -q --proto '=https,file' --proto-redir '=https,file' -fsSL "$release/$1" -o "$2" 2>/dev/null || fail "cannot download $1"
}
download checksums.txt "$tmp_dir/checksums.txt"
selection=$(LC_ALL=C awk -v os="$os" -v arch="$arch" -v requested="$version" '
    $NF ~ ("^upkeep-oci_[0-9]+\\.[0-9]+\\.[0-9]+_" os "_" arch "\\.tar\\.gz$") {
        version = $NF
        sub(/^upkeep-oci_/, "", version)
        sub("_" os "_" arch "\\.tar\\.gz$", "", version)
        if (requested != "" && version != requested) next
        name = $NF
        count++
        valid = NF == 2 && length($1) == 64 && $1 !~ /[^0-9a-f]/
        sum = $1
    }
    END { if (count != 1 || !valid) exit 1; print sum, name }
' "$tmp_dir/checksums.txt" 2>/dev/null) || fail 'expected exactly one valid platform checksum'
checksum=${selection%% *}
archive=${selection#* }
version=${archive#upkeep-oci_}
version=${version%_"$os"_"$arch".tar.gz}
download "$archive" "$tmp_dir/archive.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tmp_dir/archive.tar.gz" 2>/dev/null) || fail 'cannot compute SHA-256'
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$tmp_dir/archive.tar.gz" 2>/dev/null) || fail 'cannot compute SHA-256'
else
    fail 'sha256sum or shasum is required'
fi
actual=${actual%% *}
[ "$actual" = "$checksum" ] || fail 'checksum mismatch'

# Stream the selected member into a regular file so archive paths cannot choose a destination.
tar --no-recursion -xOzf "$tmp_dir/archive.tar.gz" upkeep-oci > "$tmp_dir/upkeep-oci" 2>/dev/null || fail 'cannot extract upkeep-oci'
[ -s "$tmp_dir/upkeep-oci" ] || fail 'archive has no upkeep-oci binary'
mkdir -p "$install_dir" 2>/dev/null || fail "cannot create install directory: $install_dir"
[ ! -d "$install_dir/upkeep-oci" ] || fail 'install target is a directory'
staged=$(mktemp "$install_dir/.upkeep-oci.XXXXXXXX" 2>/dev/null) || fail 'cannot create staged binary'
cat "$tmp_dir/upkeep-oci" > "$staged" 2>/dev/null || fail 'cannot write staged binary'
chmod 755 "$staged" 2>/dev/null || fail 'cannot set installed mode'
version_line=$("$staged" version 2>/dev/null) || fail 'binary version command failed'
# -P matches how mkdir and mktemp above resolved a symlink followed by "..".
physical_install_dir=$(CDPATH='' cd -P -- "$install_dir" 2>/dev/null && pwd -P) || fail 'cannot resolve install directory'
remaining_path=${PATH:-}
on_path=false
while :; do
    path_entry=${remaining_path%%:*}
    physical_path=$(CDPATH='' cd -P -- "${path_entry:-.}" 2>/dev/null && pwd -P) || physical_path=
    if [ "$physical_path" = "$physical_install_dir" ]; then on_path=true; break; fi
    case "$remaining_path" in *:*) remaining_path=${remaining_path#*:} ;; *) break ;; esac
done
mv -f "$staged" "$install_dir/upkeep-oci" 2>/dev/null || fail 'cannot install binary'
staged=
# Reporting cannot turn a completed replacement into a failed installation.
trap '' PIPE
printf 'Installed %s/upkeep-oci (v%s)\n%s\n' "$install_dir" "$version" "$version_line" 2>/dev/null || :
if [ "$on_path" = false ]; then printf 'Add %s to PATH.\n' "$install_dir" 2>/dev/null || :; fi
