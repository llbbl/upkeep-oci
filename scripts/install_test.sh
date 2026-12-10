#!/bin/sh
# Stub variables expand when the generated programs run.
# shellcheck disable=SC2016
set -eu

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
installer=${INSTALL_TEST_SCRIPT:-$script_dir/install.sh}
test_shell=${INSTALL_TEST_SHELL:-/bin/sh}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/upkeep-oci-install-test.XXXXXXXX")
trap 'rm -rf "$tmp"' 0
trap 'exit 1' HUP INT TERM
real_curl=$(command -v curl)
real_tar=$(command -v tar)
real_mkfifo=$(command -v mkfifo)
if command -v sha256sum >/dev/null 2>&1; then
    real_sha=$(command -v sha256sum)
    sha_args=
else
    real_sha=$(command -v shasum)
    sha_args='-a 256'
fi

fail() { printf 'FAIL %s: %s\n' "$name" "$*" >&2; exit 1; }
hash() {
    if [ -n "$sha_args" ]; then "$real_sha" -a 256 "$1"; else "$real_sha" "$1"; fi
}
assert_clean() {
    for entry in "$install_dir"/* "$install_dir"/.[!.]* "$install_dir"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        [ "$entry" = "$install_dir/upkeep-oci" ] || fail "leftover $entry"
    done
    for entry in "$work"/scratch/*; do
        [ ! -e "$entry" ] || fail 'temporary directory left behind'
    done
}
invoke_installer() (
    case "$name" in
        closed-stdout) exec "$test_shell" "$installer" >&- ;;
        reader-gone)
            # The reader has exited before the installer starts, so every write to the pipe fails.
            "$real_mkfifo" "$work/pipe"
            : < "$work/pipe" &
            exec 3> "$work/pipe"
            wait
            exec "$test_shell" "$installer" >&3 ;;
        no-home-default) exec env -u HOME -u UPKEEP_OCI_INSTALL_DIR "$test_shell" "$installer" ;;
        no-home-explicit) exec env -u HOME "$test_shell" "$installer" ;;
        piped-input) exec "$test_shell" < "$installer" ;;
    esac
    exec "$test_shell" "$installer"
)

run_case() {
    name=$1
    if [ -n "${INSTALL_TEST_CASE:-}" ] && [ "$name" != "$INSTALL_TEST_CASE" ]; then return; fi
    work="$tmp/$name"
    mkdir -p "$work/tools" "$work/payload" "$work/scratch" "$work/home"
    install_dir="$work/install dir"
    mkdir -p "$install_dir"
    printf 'previous binary\n' > "$work/original"
    cp "$work/original" "$install_dir/upkeep-oci"
    system=Linux machine=x86_64 os=linux arch=amd64 requested='' expected_error=''
    case "$name" in darwin-*) system=Darwin os=darwin ;; esac
    case "$name" in *-arm64-*) machine=arm64 arch=arm64 ;; esac
    case "$name" in *-pinned-v) requested=v1.2.3 ;; *-pinned-bare) requested=1.2.3 ;; esac
    case "$name" in
        alias-amd64) machine=amd64 ;;
        alias-aarch64) machine=aarch64 arch=arm64 ;;
        checksum-mismatch) expected_error='checksum mismatch' ;;
        no-match|two-matches|two-versions|malformed-sum|uppercase-sum|short-sum|extra-field|pinned-different|unsafe-name) expected_error='exactly one valid platform checksum' ;;
        checksums-missing) expected_error='cannot download checksums.txt' ;;
        archive-missing) expected_error='cannot download upkeep-oci_' ;;
        member-missing) expected_error='cannot extract upkeep-oci' ;;
        nested-member) expected_error='cannot extract upkeep-oci' ;;
        directory-member) expected_error='archive has no upkeep-oci binary' ;;
        unsupported-system) system=FreeBSD expected_error='unsupported operating system: FreeBSD' ;;
        unsupported-machine) machine=riscv64 expected_error='unsupported machine: riscv64' ;;
        invalid-version) requested='v1.2.3;touch /tmp/no' expected_error='invalid UPKEEP_OCI_VERSION' ;;
        short-version) requested=v1.2 expected_error='invalid UPKEEP_OCI_VERSION' ;;
        long-version) requested=1.2.3.4 expected_error='invalid UPKEEP_OCI_VERSION' ;;
        multiline-version) requested=$(printf '1.2.3\n4.5.6') expected_error='invalid UPKEEP_OCI_VERSION' ;;
        invalid-base) expected_error='must start with https:// or file://' ;;
        no-checksum-tool) expected_error='sha256sum or shasum is required' ;;
        version-fails) expected_error='binary version command failed' ;;
        write-fails) expected_error='cannot write staged binary' ;;
        chmod-fails) expected_error='cannot set installed mode' ;;
        rename-fails) expected_error='cannot install binary' ;;
        closed-stdout) expected_error='stdout is not writable' ;;
        no-home-default) expected_error='HOME is required for the default install directory' ;;
        create-directory) rm -rf "$install_dir" ;;
        default-directory) rm -rf "$install_dir"; install_dir="$work/home/.local/bin" ;;
        symlink-parent-install|symlink-parent-path)
            mkdir -p "$work/real/deep"
            mv "$install_dir" "$work/real/bin"
            install_dir="$work/real/bin"
            ln -s "$work/real/deep" "$work/link" ;;
    esac
    case "$name" in pinned-different) requested=v9.9.9 ;; pinned-other-version) requested=v1.2.3 ;; esac
    release="$work/releases/latest/download"
    if [ -n "$requested" ]; then release="$work/releases/download/v${requested#v}"; fi
    case "$name" in invalid-version|multiline-version) release="$work/releases/latest/download" ;; esac
    mkdir -p "$release"
    archive="upkeep-oci_1.2.3_${os}_${arch}.tar.gz"
    printf '#!/bin/sh\n[ "$1" = version ] || exit 1\nprintf "upkeep-oci version 1.2.3\\n"\n' > "$work/payload/upkeep-oci"
    if [ "$name" = version-fails ]; then printf '#!/bin/sh\nexit 1\n' > "$work/payload/upkeep-oci"; fi
    if [ "$name" = staged-version ]; then
        printf '#!/bin/sh\ncase "$0" in */scratch/*) exit 1 ;; esac\nprintf "upkeep-oci version 1.2.3\\n"\n' > "$work/payload/upkeep-oci"
    fi
    chmod 755 "$work/payload/upkeep-oci"
    printf 'must not be extracted\n' > "$work/payload/extra"
    if [ "$name" = nested-member ] || [ "$name" = directory-member ]; then
        mv "$work/payload/upkeep-oci" "$work/stub"
        mkdir -p "$work/payload/upkeep-oci/bin"
        mv "$work/stub" "$work/payload/upkeep-oci/bin/upkeep-oci"
        if [ "$name" = nested-member ]; then member=upkeep-oci/bin/upkeep-oci; else member=upkeep-oci; fi
        "$real_tar" -czf "$release/$archive" -C "$work/payload" "$member"
    elif [ "$name" = member-missing ]; then
        "$real_tar" -czf "$release/$archive" -C "$work/payload" extra
    else
        "$real_tar" -czf "$release/$archive" -C "$work/payload" upkeep-oci extra
    fi
    sum=$(hash "$release/$archive")
    sum=${sum%% *}
    printf '%s  %s\n' "$sum" "$archive" > "$release/checksums.txt"
    case "$name" in
        checksum-mismatch) printf '%064d  %s\n' 0 "$archive" > "$release/checksums.txt" ;;
        no-match) printf '%s  other.tar.gz\n' "$sum" > "$release/checksums.txt" ;;
        two-matches) cp "$release/checksums.txt" "$work/duplicate"; cat "$work/duplicate" >> "$release/checksums.txt" ;;
        two-versions|pinned-other-version) printf '%s  upkeep-oci_4.5.6_%s_%s.tar.gz\n' "$sum" "$os" "$arch" >> "$release/checksums.txt" ;;
        malformed-sum) printf '%064d  %s\n' 0 "$archive" | tr 0 g > "$release/checksums.txt" ;;
        uppercase-sum) printf '%064d  %s\n' 0 "$archive" | tr 0 A > "$release/checksums.txt" ;;
        short-sum) printf 'abc  %s\n' "$archive" > "$release/checksums.txt" ;;
        extra-field) printf '%s  unwanted %s\n' "$sum" "$archive" > "$release/checksums.txt" ;;
        unsafe-name) printf '%s  ../%s\n' "$sum" "$archive" > "$release/checksums.txt" ;;
        archive-missing) rm "$release/$archive" ;;
        checksums-missing) rm "$release/checksums.txt" ;;
    esac
    if [ "$name" = curl-config ]; then
        printf 'url = "file://%s/payload/extra"\noutput = "%s/curl-config-leak"\n' "$work" "$work" > "$work/home/.curlrc"
    fi
    # GNU tar runs gzip from PATH; bsdtar has it built in.
    for tool in mkdir mktemp rm grep awk chmod cat mv env gzip; do
        ln -s "$(command -v "$tool")" "$work/tools/$tool"
    done
    printf '#!/bin/sh\ncase "$1" in -s) printf "%%s\\n" "$TEST_SYSTEM" ;; -m) printf "%%s\\n" "$TEST_MACHINE" ;; *) exit 1 ;; esac\n' > "$work/tools/uname"
    printf '#!/bin/sh\nprintf "%%s\\n" "$@" >> "$TEST_WORK/downloads"\nexec "$TEST_CURL" "$@"\n' > "$work/tools/curl"
    printf '#!/bin/sh\nprintf "%%s\\n" "$@" >> "$TEST_WORK/extractions"\nexec "$TEST_TAR" "$@"\n' > "$work/tools/tar"
    if [ "$name" != no-checksum-tool ]; then
        if [ "$name" = shasum-only ]; then
            printf '#!/bin/sh\n[ "$1" = -a ] && [ "$2" = 256 ] || exit 1\nshift 2\nif [ -n "$TEST_SHA_ARGS" ]; then exec "$TEST_SHA" -a 256 "$@"; else exec "$TEST_SHA" "$@"; fi\n' > "$work/tools/shasum"
        else
            printf '#!/bin/sh\nif [ -n "$TEST_SHA_ARGS" ]; then exec "$TEST_SHA" -a 256 "$@"; else exec "$TEST_SHA" "$@"; fi\n' > "$work/tools/sha256sum"
        fi
    fi
    case "$name" in
        write-fails) rm "$work/tools/cat"; printf '#!/bin/sh\nexit 1\n' > "$work/tools/cat" ;;
        chmod-fails)
            rm "$work/tools/chmod"
            printf '#!/bin/sh\ncase "$2" in */.upkeep-oci.*) exit 1 ;; esac\nexec "%s" "$@"\n' "$(command -v chmod)" > "$work/tools/chmod"
            ;;
        rename-fails) rm "$work/tools/mv"; printf '#!/bin/sh\nexit 1\n' > "$work/tools/mv" ;;
    esac
    for tool in "$work/tools/"*; do
        if [ ! -L "$tool" ]; then chmod +x "$tool"; fi
    done
    base="file://$work/releases"
    if [ "$name" = invalid-base ]; then base="http://example.invalid/releases"; fi
    configured_dir=$install_dir
    if [ "$name" = default-directory ]; then configured_dir=; fi
    status=0
    test_path="$work/tools"
    case "$name" in directory-on-path|trailing-install-slash|trailing-path-slash) test_path="$test_path:$install_dir" ;; esac
    if [ "$name" = trailing-install-slash ]; then configured_dir="$install_dir/"; fi
    if [ "$name" = trailing-path-slash ]; then test_path="$test_path/"; fi
    reported_dir=$install_dir
    case "$name" in
        symlink-parent-install) configured_dir="$work/link/../bin" reported_dir="$work/link/../bin" test_path="$test_path:$install_dir" ;;
        symlink-parent-path) test_path="$test_path:$work/link/../bin" ;;
    esac
    TEST_SYSTEM=$system TEST_MACHINE=$machine TEST_WORK=$work TEST_CURL=$real_curl \
        TEST_TAR=$real_tar TEST_SHA=$real_sha TEST_SHA_ARGS=$sha_args \
        HOME="$work/home" TMPDIR="$work/scratch" PATH="$test_path" \
        UPKEEP_OCI_BASE_URL=$base UPKEEP_OCI_VERSION=$requested UPKEEP_OCI_INSTALL_DIR=$configured_dir \
        invoke_installer > "$work/stdout" 2> "$work/stderr" || status=$?
    if [ -n "$expected_error" ]; then
        [ "$status" -ne 0 ] || fail 'unexpected success'
        grep -F "$expected_error" "$work/stderr" >/dev/null || fail "wrong error: $(cat "$work/stderr")"
        [ "$(wc -l < "$work/stderr" | tr -d ' ')" = 1 ] || fail 'expected one stderr message'
        [ ! -s "$work/stdout" ] || fail 'failure wrote stdout'
        cmp "$work/original" "$install_dir/upkeep-oci" || fail 'existing binary changed'
        case "$name" in
            invalid-version|short-version|long-version|multiline-version|invalid-base|unsupported-system|unsupported-machine|closed-stdout|no-home-default)
                [ ! -e "$work/downloads" ] || fail 'download before validation' ;;
        esac
        case "$name" in
            checksum-mismatch|no-match|two-matches|two-versions|malformed-sum|uppercase-sum|short-sum|extra-field|pinned-different|unsafe-name|checksums-missing|archive-missing|no-checksum-tool)
                [ ! -e "$work/extractions" ] || fail 'extracted before verification' ;;
        esac
    else
        [ "$status" -eq 0 ] || fail "unexpected failure: $(cat "$work/stderr")"
        [ ! -s "$work/stderr" ] || fail 'success wrote stderr'
        cmp "$work/payload/upkeep-oci" "$install_dir/upkeep-oci" || fail 'wrong installed bytes'
        [ -x "$install_dir/upkeep-oci" ] || fail 'binary is not executable'
        [ -n "$(find "$install_dir/upkeep-oci" -prune -perm 755 -print)" ] || fail 'installed mode is not 755'
        [ "$("$install_dir/upkeep-oci" version)" = 'upkeep-oci version 1.2.3' ] || fail 'wrong binary version'
        if [ "$name" = reader-gone ]; then
            [ ! -s "$work/stdout" ] || fail "output reached a file"
        else
            grep -F "Installed $reported_dir/upkeep-oci (v1.2.3)" "$work/stdout" >/dev/null || fail 'missing installed path/version'
            grep -Fx 'upkeep-oci version 1.2.3' "$work/stdout" >/dev/null || fail 'missing version line'
            case "$name" in directory-on-path|trailing-install-slash|trailing-path-slash|symlink-parent-install|symlink-parent-path) expect_hint=false ;; *) expect_hint=true ;; esac
            if [ "$expect_hint" = false ]; then
                if grep -F 'to PATH.' "$work/stdout" >/dev/null; then fail 'unnecessary PATH hint'; fi
            else
                grep -F "Add $reported_dir to PATH." "$work/stdout" >/dev/null || fail 'missing PATH hint'
            fi
        fi
        [ "$(sed -n '7p' "$work/downloads")" = "file://$release/checksums.txt" ] || fail 'checksums not downloaded first'
        [ "$(sed -n '16p' "$work/downloads")" = "file://$release/$archive" ] || fail 'wrong archive URL'
        [ "$(sed -n '1,6p' "$work/downloads")" = "$(printf '%s\n' -q --proto '=https,file' --proto-redir '=https,file' -fsSL)" ] || fail 'unsafe curl options'
        [ "$(sed -n '1p' "$work/extractions")" = --no-recursion ] && [ "$(sed -n '2p' "$work/extractions")" = -xOzf ] && [ "$(sed -n '4p' "$work/extractions")" = upkeep-oci ] || fail 'wrong extracted member'
    fi
    [ ! -e "$work/curl-config-leak" ] || fail 'curl config wrote outside work directories'
    assert_clean
    printf 'PASS %s\n' "$name"
}

for platform in darwin-amd64 darwin-arm64 linux-amd64 linux-arm64; do
    for mode in latest pinned-v pinned-bare; do run_case "$platform-$mode"; done
done
for name in alias-amd64 alias-aarch64 checksum-mismatch no-match two-matches two-versions malformed-sum \
    uppercase-sum short-sum extra-field pinned-different pinned-other-version unsafe-name checksums-missing archive-missing member-missing \
    unsupported-system unsupported-machine invalid-version multiline-version invalid-base \
    no-checksum-tool shasum-only version-fails write-fails chmod-fails rename-fails \
    create-directory default-directory directory-on-path curl-config nested-member directory-member \
    short-version long-version closed-stdout no-home-default no-home-explicit staged-version \
    trailing-install-slash trailing-path-slash piped-input \
    symlink-parent-install symlink-parent-path reader-gone; do run_case "$name"; done
