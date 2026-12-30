#!/usr/bin/env bash
# Offline behavioral harness for the real PR checkout steps (#732).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYSTEM_GIT="$(command -v git)"
TMP_ROOT="$(mktemp -d)"
FAKE_TOKEN='FixtureToken_0123456789abcdef0123456789'
CANONICAL_ORIGIN='http://gitea:3000/massimo/ai-agent.git'
PASS_COUNT=0

CALLER_HOOK_MARKER="$TMP_ROOT/caller-hook.marker"
CALLER_HOOKS="$TMP_ROOT/caller-hooks"
CALLER_TEMPLATE="$TMP_ROOT/caller-template"
CALLER_GLOBAL_CONFIG="$TMP_ROOT/caller-global.gitconfig"
CALLER_SYSTEM_CONFIG="$TMP_ROOT/caller-system.gitconfig"
SAFE_GIT_TEMPLATE="$TMP_ROOT/safe-git-template"
DEFAULT_GLOBAL_GIT="$TMP_ROOT/default-global-git"
GETENT_LOG="$TMP_ROOT/getent.log"

mkdir -p "$CALLER_HOOKS" "$CALLER_TEMPLATE/hooks" "$SAFE_GIT_TEMPLATE"
cat >"$CALLER_HOOKS/post-commit" <<'HOOK'
#!/bin/sh
: >"$HARNESS_EXTERNAL_HOOK_MARKER"
HOOK
cp "$CALLER_HOOKS/post-commit" "$CALLER_TEMPLATE/hooks/post-commit"
cat >"$CALLER_HOOKS/post-checkout" <<'HOOK'
#!/bin/sh
: >"$HARNESS_EXTERNAL_HOOK_MARKER"
HOOK
cp "$CALLER_HOOKS/post-checkout" "$CALLER_TEMPLATE/hooks/post-checkout"
chmod 700 "$CALLER_HOOKS/post-commit" "$CALLER_HOOKS/post-checkout"
chmod 700 "$CALLER_TEMPLATE/hooks/post-commit" "$CALLER_TEMPLATE/hooks/post-checkout"
cat >"$CALLER_GLOBAL_CONFIG" <<EOF
[core]
    hooksPath = $CALLER_HOOKS
EOF
cat >"$CALLER_SYSTEM_CONFIG" <<EOF
[init]
    templateDir = $CALLER_TEMPLATE
EOF

# Simulate hostile caller settings, then remove every inherited Git override.
# HOME and the caller's real configuration remain untouched.
export HARNESS_EXTERNAL_HOOK_MARKER="$CALLER_HOOK_MARKER"
export GIT_CONFIG_GLOBAL="$CALLER_GLOBAL_CONFIG"
export GIT_CONFIG_SYSTEM="$CALLER_SYSTEM_CONFIG"
export GIT_TEMPLATE_DIR="$CALLER_TEMPLATE"
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=core.hooksPath
export GIT_CONFIG_VALUE_0="$CALLER_HOOKS"
while IFS= read -r git_variable; do
    unset "$git_variable"
done < <(compgen -A variable GIT_)
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_TEMPLATE_DIR="$SAFE_GIT_TEMPLATE"
export HARNESS_SAFE_GIT_TEMPLATE="$SAFE_GIT_TEMPLATE"
export HARNESS_DEFAULT_GLOBAL_CONFIG="$CALLER_GLOBAL_CONFIG"
export SYSTEM_GIT

# Model Git's default global lookup without changing HOME or a real config.
cat >"$DEFAULT_GLOBAL_GIT" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [ -z "${GIT_CONFIG_GLOBAL+x}" ]; then
    export GIT_CONFIG_GLOBAL="$HARNESS_DEFAULT_GLOBAL_CONFIG"
fi
exec "$SYSTEM_GIT" "$@"
STUB
chmod 700 "$DEFAULT_GLOBAL_GIT"
REAL_GIT="$DEFAULT_GLOBAL_GIT"

fixture_git() (
    local git_variable
    while IFS= read -r git_variable; do
        unset "$git_variable"
    done < <(compgen -A variable GIT_)
    export GIT_CONFIG_GLOBAL=/dev/null
    export GIT_CONFIG_SYSTEM=/dev/null
    export GIT_CONFIG_NOSYSTEM=1
    export GIT_TEMPLATE_DIR="$HARNESS_SAFE_GIT_TEMPLATE"
    "$REAL_GIT" "$@"
)

cleanup() {
    chmod -R u+rwX "$TMP_ROOT" 2>/dev/null || true
    rm -rf -- "$TMP_ROOT"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    echo "PASS: $*"
}

extract_step() {
    local workflow="$1"
    local step_name="$2"
    local output="$3"
    python3 - "$workflow" "$step_name" "$output" <<'PY'
import pathlib
import sys
import yaml

workflow, wanted, output = sys.argv[1:]
data = yaml.safe_load(pathlib.Path(workflow).read_text())
matches = []
for job in data.get("jobs", {}).values():
    for step in job.get("steps", []):
        if step.get("name") == wanted:
            matches.append(step)
if len(matches) != 1:
    raise SystemExit(f"expected one {wanted!r} step, found {len(matches)}")
step = matches[0]
pathlib.Path(output).write_text(step.get("run", ""))
env_keys = sorted((step.get("env") or {}).keys())
pathlib.Path(output + ".env-keys").write_text("\n".join(env_keys) + "\n")
PY
    chmod 700 "$output"
}

assert_no_persisted_token() {
    local root="$1"
    local encoded base64_token
    encoded="$(python3 -c 'import sys; print("".join("%%%02X" % b for b in sys.argv[1].encode()))' "$FAKE_TOKEN")"
    base64_token="$(printf '%s' "$FAKE_TOKEN" | base64 -w0)"

    if grep -R -a -F -- "$FAKE_TOKEN" "$root" >/dev/null 2>&1; then
        fail "raw fixture token persisted under $root"
    fi
    if grep -R -a -F -- "$encoded" "$root" >/dev/null 2>&1; then
        fail "encoded fixture token persisted under $root"
    fi
    if grep -R -a -F -- "$base64_token" "$root" >/dev/null 2>&1; then
        fail "base64 fixture token persisted under $root"
    fi
}

SOURCE_REPO="$TMP_ROOT/source"
REMOTE_REPO="$TMP_ROOT/remote.git"
mkdir -p "$SOURCE_REPO"
fixture_git -C "$SOURCE_REPO" init -q -b main
for n in 1 2 3; do
    printf 'main-%s\n' "$n" >"$SOURCE_REPO/main.txt"
    fixture_git -C "$SOURCE_REPO" add main.txt
    fixture_git -C "$SOURCE_REPO" \
        -c user.name=fixture -c user.email=fixture@example.invalid \
        commit -q -m "main $n"
done
MAIN_SHA="$(fixture_git -C "$SOURCE_REPO" rev-parse HEAD)"
fixture_git -C "$SOURCE_REPO" switch -q -c feature/fixture
for n in 1 2; do
    printf 'feature-%s\n' "$n" >"$SOURCE_REPO/feature.txt"
    fixture_git -C "$SOURCE_REPO" add feature.txt
    fixture_git -C "$SOURCE_REPO" \
        -c user.name=fixture -c user.email=fixture@example.invalid \
        commit -q -m "feature $n"
done
TARGET_SHA="$(fixture_git -C "$SOURCE_REPO" rev-parse HEAD)"
# Advanced ref: its tip is newer than the event SHA, which stays an ancestor.
fixture_git -C "$SOURCE_REPO" switch -q -c feature/advanced
printf 'advanced\n' >"$SOURCE_REPO/advanced.txt"
fixture_git -C "$SOURCE_REPO" add advanced.txt
fixture_git -C "$SOURCE_REPO" \
    -c user.name=fixture -c user.email=fixture@example.invalid \
    commit -q -m "advanced"
ADVANCED_TIP="$(fixture_git -C "$SOURCE_REPO" rev-parse HEAD)"
fixture_git clone -q --bare "$SOURCE_REPO" "$REMOTE_REPO"

[ ! -e "$CALLER_HOOK_MARKER" ] || fail "fixture Git executed an inherited hook"

STUB_DIR="$TMP_ROOT/stub-bin"
mkdir -p "$STUB_DIR"
cat >"$STUB_DIR/git" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail

args=("$@")
fetch_index=-1

delegate_real_git() (
    local git_variable
    while IFS= read -r git_variable; do
        unset "$git_variable"
    done < <(compgen -A variable GIT_)
    export GIT_CONFIG_GLOBAL=/dev/null
    export GIT_CONFIG_SYSTEM=/dev/null
    export GIT_CONFIG_NOSYSTEM=1
    export GIT_TEMPLATE_DIR="$HARNESS_SAFE_GIT_TEMPLATE"
    "$REAL_GIT" "$@"
)

for i in "${!args[@]}"; do
    if [ "${args[$i]}" = fetch ]; then
        fetch_index=$i
        break
    fi
done

if [ "$fetch_index" -ge 0 ]; then
    [ -n "${CI_FETCH_TOKEN:-}" ] || { echo 'stub: missing fetch token' >&2; exit 91; }
    [ "${GIT_TERMINAL_PROMPT:-}" = 0 ] || { echo 'stub: prompt not disabled' >&2; exit 92; }
    [ "${GIT_CONFIG_GLOBAL:-}" = /dev/null ] || { echo 'stub: global config enabled' >&2; exit 93; }
    [ "${GIT_CONFIG_SYSTEM:-}" = /dev/null ] || { echo 'stub: system config enabled' >&2; exit 94; }
    [ -n "${GIT_ASKPASS:-}" ] && [ -f "$GIT_ASKPASS" ] || { echo 'stub: askpass missing' >&2; exit 95; }
    [ "$(stat -c '%a' "$GIT_ASKPASS")" = 700 ] || { echo 'stub: askpass mode' >&2; exit 96; }
    [ "$(stat -c '%a' "$(dirname "$GIT_ASKPASS")")" = 700 ] || { echo 'stub: auth dir mode' >&2; exit 97; }
    case "$GIT_ASKPASS/" in
        "$CHECKOUT_WORK/"*) echo 'stub: askpass inside checkout' >&2; exit 98 ;;
    esac
    if grep -F -- "$CI_FETCH_TOKEN" "$GIT_ASKPASS" >/dev/null; then
        echo 'stub: token embedded in askpass' >&2
        exit 99
    fi
    [ "$("$GIT_ASKPASS" 'Username for canonical origin')" = oauth2 ] || exit 100
    [ "$("$GIT_ASKPASS" 'Password for canonical origin')" = "$CI_FETCH_TOKEN" ] || exit 101

    helper_disabled=false
    extra_header_cleared=false
    redirects_disabled=false
    for i in "${!args[@]}"; do
        if [ "${args[$i]}" = -c ] && [ $((i + 1)) -lt "${#args[@]}" ]; then
            case "${args[$((i + 1))]}" in
                credential.helper=) helper_disabled=true ;;
                http.extraHeader=) extra_header_cleared=true ;;
                http.followRedirects=false) redirects_disabled=true ;;
            esac
        fi
        case "${args[$i]}" in
            *"$CI_FETCH_TOKEN"*) echo 'stub: token present in git argv' >&2; exit 102 ;;
        esac
    done
    $helper_disabled && $extra_header_cleared && $redirects_disabled || {
        echo 'stub: fetch guards incomplete' >&2
        exit 103
    }

    {
        printf 'fetch'
        printf ' %q' "${args[@]}"
        printf '\n'
    } >>"$FETCH_LOG"

    if [ "${FETCH_MODE:-ok}" = fail ]; then
        exit 86
    fi
    if [ "${FETCH_MODE:-ok}" = block ]; then
        : >"$FETCH_READY"
        trap 'exit 143' TERM HUP INT
        while :; do read -r -t 1 _ || true; done
    fi

    for i in "${!args[@]}"; do
        if [ "${args[$i]}" = origin ]; then
            args[$i]="$FIXTURE_REMOTE"
            break
        fi
    done
    unset CI_FETCH_TOKEN GIT_ASKPASS GIT_TERMINAL_PROMPT
    delegate_real_git "${args[@]}"
    exit $?
fi

if [ "${INJECT_MISMATCH:-false}" = true ] && [ " ${args[*]} " = ' init . ' ]; then
    delegate_real_git "${args[@]}"
    cat >"$CHECKOUT_WORK/.git/hooks/post-checkout" <<HOOK
#!/bin/sh
git update-ref HEAD '$MISMATCH_SHA'
HOOK
    chmod 700 "$CHECKOUT_WORK/.git/hooks/post-checkout"
    exit 0
fi

case " ${args[*]} " in
    *' checkout '*|*' log '*)
        [ -z "${GITEA_TOKEN:-}" ] || { echo 'stub: GITEA_TOKEN survived fetch window' >&2; exit 104; }
        [ -z "${CI_FETCH_TOKEN:-}" ] || { echo 'stub: CI_FETCH_TOKEN survived fetch window' >&2; exit 105; }
        [ -z "${GIT_ASKPASS:-}" ] || { echo 'stub: GIT_ASKPASS survived fetch window' >&2; exit 106; }
        if find "$RUNNER_TEMP" -maxdepth 1 -name 'ci-checkout-auth.*' -print -quit | grep -q .; then
            echo 'stub: auth helper survived into checkout/code window' >&2
            exit 107
        fi
        : >"$CLEAN_MARK"
        ;;
esac

delegate_real_git "${args[@]}"
STUB
chmod 700 "$STUB_DIR/git"

cat >"$STUB_DIR/getent" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 2 ] && [ "$1" = hosts ] && [ "$2" = gitea ] || exit 64
printf '%s\n' '192.0.2.1 gitea'
printf '%s\n' 'hosts gitea' >>"$GETENT_LOG"
STUB
chmod 700 "$STUB_DIR/getent"

run_diagnostics() {
    local variant="$1"
    local script="$2"
    local env_keys="$script.env-keys"
    local output="$TMP_ROOT/$variant-diagnostics.log"

    if grep -Fx 'GITEA_TOKEN' "$env_keys" >/dev/null; then
        fail "$variant diagnostics still receives GITEA_TOKEN"
    fi
    if grep -E 'GITEA_TOKEN|token_len' "$script" >/dev/null; then
        fail "$variant diagnostics still references checkout credential"
    fi
    (
        unset GITEA_TOKEN
        export PATH="$STUB_DIR:$PATH"
        export GETENT_LOG
        export GITHUB_SHA="$TARGET_SHA"
        export GITHUB_HEAD_REF='feature/fixture'
        export GITHUB_BASE_REF='main'
        export GITHUB_EVENT_PATH='/fixture/event.json'
        bash "$script"
    ) >"$output" 2>&1
    assert_no_persisted_token "$output"
    pass "$variant diagnostics credential-free"
}

run_case() {
    local variant="$1"
    local script="$2"
    local name="$3"
    local token_mode="$4"
    local target_sha="$5"
    local head_ref="$6"
    local fetch_mode="$7"
    local expected="$8"
    local inject_mismatch="${9:-false}"
    local case_dir="$TMP_ROOT/cases/$variant-$name"
    local work="$case_dir/work"
    local runner_temp="$case_dir/runner-temp"
    local fetch_log="$case_dir/fetch.log"
    local clean_mark="$case_dir/clean.mark"
    local output="$case_dir/output.log"
    local rc

    mkdir -p "$work" "$runner_temp"
    : >"$fetch_log"

    if [ "$name" = preexisting-git ]; then
        fixture_git -C "$work" init -q
    fi

    set +e
    (
        cd "$work"
        export PATH="$STUB_DIR:$PATH"
        export REAL_GIT FIXTURE_REMOTE="$REMOTE_REPO" CHECKOUT_WORK="$work"
        export INJECT_MISMATCH="$inject_mismatch" MISMATCH_SHA="$MAIN_SHA"
        export FETCH_LOG="$fetch_log" CLEAN_MARK="$clean_mark"
        export RUNNER_TEMP="$runner_temp" FETCH_MODE="$fetch_mode"
        export CI_TARGET_SHA="$target_sha" CI_REF_NAME="$head_ref"
        if [ "${CASE_STYLE:-pr}" = pr ]; then
            export CI_HEAD_REF="$head_ref"
        else
            unset CI_HEAD_REF
        fi
        case "$token_mode" in
            absent) unset GITEA_TOKEN ;;
            empty) export GITEA_TOKEN='' ;;
            malformed) export GITEA_TOKEN='bad token' ;;
            valid) export GITEA_TOKEN="$FAKE_TOKEN" ;;
            *) exit 125 ;;
        esac
        bash "$script"
    ) >"$output" 2>&1
    rc=$?
    set -e

    if [ "$expected" = success ] && [ "$rc" -ne 0 ]; then
        sed -n '1,160p' "$output" >&2
        fail "$variant/$name expected success, rc=$rc"
    fi
    if [ "$expected" = failure ] && [ "$rc" -eq 0 ]; then
        fail "$variant/$name expected failure"
    fi

    if find "$runner_temp" -maxdepth 1 -name 'ci-checkout-auth.*' -print -quit | grep -q .; then
        fail "$variant/$name left auth helper behind"
    fi
    assert_no_persisted_token "$case_dir"

    case "$name" in
        missing-token|empty-token|malformed-token|missing-sha|malformed-sha-alphabet|malformed-sha-short|malformed-sha-upper|invalid-ref|preexisting-git|empty-ref-required)
            [ ! -s "$fetch_log" ] || fail "$variant/$name performed a fetch"
            ;;
        success)
            [ "$(fixture_git -C "$work" rev-parse HEAD)" = "$TARGET_SHA" ] || fail "$variant/$name wrong HEAD"
            [ "$(fixture_git -C "$work" remote get-url origin)" = "$CANONICAL_ORIGIN" ] || fail "$variant/$name dirty origin"
            [ "$(fixture_git -C "$work" rev-list --count HEAD)" -eq 5 ] || fail "$variant/$name shallow history"
            [ -e "$clean_mark" ] || fail "$variant/$name did not prove pre-checkout cleanup"
            ! fixture_git -C "$work" config --local --get-regexp 'credential|http\..*extraheader' >/dev/null 2>&1 || fail "$variant/$name persisted auth config"
            expected_fetches=2
            case " ${DISPATCH_WORKFLOWS:-} " in *" $variant "*) expected_fetches=1 ;; esac
            [ "$(wc -l <"$fetch_log")" -eq "$expected_fetches" ] || fail "$variant/$name unexpected fetch count"
            ;;
        main-success)
            [ "$(fixture_git -C "$work" rev-parse HEAD)" = "$MAIN_SHA" ] || fail "$variant/$name wrong HEAD"
            [ "$(fixture_git -C "$work" rev-list --count HEAD)" -eq 3 ] || fail "$variant/$name shallow history"
            [ "$(fixture_git -C "$work" remote get-url origin)" = "$CANONICAL_ORIGIN" ] || fail "$variant/$name dirty origin"
            [ -e "$clean_mark" ] || fail "$variant/$name did not prove pre-checkout cleanup"
            ;;
        advanced-ref-event-sha)
            [ "$(fixture_git -C "$work" rev-parse HEAD)" = "$TARGET_SHA" ] || fail "$variant/$name checked out ref tip instead of event SHA"
            [ "$(fixture_git -C "$work" rev-parse refs/remotes/origin/feature/advanced)" = "$ADVANCED_TIP" ] || fail "$variant/$name advanced ref not fetched"
            [ "$TARGET_SHA" != "$ADVANCED_TIP" ] || fail "$variant/$name fixture does not advance the ref"
            [ "$(fixture_git -C "$work" rev-list --count HEAD)" -eq 5 ] || fail "$variant/$name shallow history"
            expected_fetches=2
            case " ${DISPATCH_WORKFLOWS:-} " in *" $variant "*) expected_fetches=1 ;; esac
            [ "$(wc -l <"$fetch_log")" -eq "$expected_fetches" ] || fail "$variant/$name unexpected fetch count"
            ;;
        advanced-ref-absent-sha|missing-ref-fatal)
            ! fixture_git -C "$work" rev-parse -q --verify HEAD >/dev/null 2>&1 || fail "$variant/$name checked out a fallback commit"
            ;;
        empty-ref-default)
            [ "$(fixture_git -C "$work" rev-parse HEAD)" = "$TARGET_SHA" ] || fail "$variant/$name wrong HEAD"
            [ "$(wc -l <"$fetch_log")" -eq 2 ] || fail "$variant/$name fallback not bounded"
            ! grep -F 'refs/heads/*' "$fetch_log" >/dev/null || fail "$variant/$name fetched all branches"
            ;;
        exact-sha-fallback)
            [ "$(fixture_git -C "$work" rev-parse HEAD)" = "$TARGET_SHA" ] || fail "$variant/$name wrong HEAD"
            [ "$(wc -l <"$fetch_log")" -eq 2 ] || fail "$variant/$name fallback not bounded"
            ! grep -F 'refs/heads/*' "$fetch_log" >/dev/null || fail "$variant/$name fetched all branches"
            ;;
    esac
    pass "$variant/$name"
}

run_signal_case() {
    local variant="$1"
    local script="$2"
    local case_dir="$TMP_ROOT/cases/$variant-signal"
    local work="$case_dir/work"
    local runner_temp="$case_dir/runner-temp"
    local fetch_log="$case_dir/fetch.log"
    local clean_mark="$case_dir/clean.mark"
    local ready="$case_dir/fetch.ready"
    local output="$case_dir/output.log"
    local pid rc=0

    mkdir -p "$work" "$runner_temp"
    : >"$fetch_log"
    (
        cd "$work"
        export PATH="$STUB_DIR:$PATH"
        export REAL_GIT FIXTURE_REMOTE="$REMOTE_REPO" CHECKOUT_WORK="$work"
        export FETCH_LOG="$fetch_log" FETCH_READY="$ready" CLEAN_MARK="$clean_mark"
        export RUNNER_TEMP="$runner_temp" FETCH_MODE=block
        export CI_TARGET_SHA="$TARGET_SHA" CI_REF_NAME='feature/fixture'
        export GITEA_TOKEN="$FAKE_TOKEN"
        if [ "${CASE_STYLE:-pr}" = pr ]; then
            export CI_HEAD_REF='feature/fixture'
        else
            unset CI_HEAD_REF
        fi
        exec setsid bash "$script"
    ) >"$output" 2>&1 &
    pid=$!

    for _ in $(seq 1 100); do
        [ -e "$ready" ] && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
    done
    [ -e "$ready" ] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fail "$variant/signal did not enter fetch"; }
    kill -TERM -- "-$pid"
    wait "$pid" || rc=$?
    [ "$rc" -ne 0 ] || fail "$variant/signal unexpectedly succeeded"
    for _ in $(seq 1 100); do
        if ! find "$runner_temp" -maxdepth 1 -name 'ci-checkout-auth.*' -print -quit | grep -q .; then break; fi
        sleep 0.05
    done
    if find "$runner_temp" -maxdepth 1 -name 'ci-checkout-auth.*' -print -quit | grep -q .; then
        fail "$variant/signal left auth helper behind"
    fi
    assert_no_persisted_token "$case_dir"
    pass "$variant/signal-cleanup"
}

for workflow in pr-blocking-validation; do
    workflow_file="$ROOT_DIR/.gitea/workflows/$workflow.yml"
    checkout_script="$TMP_ROOT/$workflow-checkout.sh"
    diagnostics_script="$TMP_ROOT/$workflow-diagnostics.sh"
    extract_step "$workflow_file" 'Checkout repository' "$checkout_script"
    extract_step "$workflow_file" 'Checkout diagnostics' "$diagnostics_script"

    run_diagnostics "$workflow" "$diagnostics_script"
    run_case "$workflow" "$checkout_script" missing-token absent "$TARGET_SHA" feature/fixture ok failure
    run_case "$workflow" "$checkout_script" empty-token empty "$TARGET_SHA" feature/fixture ok failure
    run_case "$workflow" "$checkout_script" malformed-token malformed "$TARGET_SHA" feature/fixture ok failure
    run_case "$workflow" "$checkout_script" missing-sha valid '' feature/fixture ok failure
    run_case "$workflow" "$checkout_script" invalid-ref valid "$TARGET_SHA" 'bad ref' ok failure
    run_case "$workflow" "$checkout_script" preexisting-git valid "$TARGET_SHA" feature/fixture ok failure
    run_case "$workflow" "$checkout_script" success valid "$TARGET_SHA" feature/fixture ok success
    run_case "$workflow" "$checkout_script" missing-pr-ref valid "$TARGET_SHA" '' ok failure
    run_case "$workflow" "$checkout_script" obsolete-pr-head valid "$TARGET_SHA" feature/advanced ok failure
    run_case "$workflow" "$checkout_script" unavailable-sha valid ffffffffffffffffffffffffffffffffffffffff main ok failure
    run_case "$workflow" "$checkout_script" fetch-failure valid "$TARGET_SHA" feature/fixture fail failure
    run_case "$workflow" "$checkout_script" head-mismatch valid "$TARGET_SHA" feature/fixture ok failure true
    run_signal_case "$workflow" "$checkout_script"
done

[ ! -e "$CALLER_HOOK_MARKER" ] || fail "fixture Git executed an inherited hook after checkout cleanup"
pass 'fixture Git ignores inherited config, overrides, and templates'
[ "$(wc -l <"$GETENT_LOG")" -eq 1 ] || fail "diagnostics resolver stub invocation count mismatch"
[ "$(sort -u "$GETENT_LOG")" = 'hosts gitea' ] || fail "diagnostics resolver stub arguments mismatch"
pass 'diagnostics use only the controlled resolver stub'

python3 - "$ROOT_DIR/.gitea/workflows/pr-blocking-validation.yml" <<'PY'
import pathlib
import sys
import yaml

data = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text())
steps = [s for j in data["jobs"].values() for s in j.get("steps", [])]
matches = [s for s in steps if s.get("name") == "Run CI checkout credential tests"]
if len(matches) != 1:
    raise SystemExit("blocking workflow must contain exactly one checkout harness step")
step = matches[0]
if step.get("continue-on-error") is True or "|| true" in step.get("run", ""):
    raise SystemExit("checkout harness step is not blocking")
if "bash scripts/test-ci-checkout-credentials.sh" not in step.get("run", ""):
    raise SystemExit("checkout harness entrypoint mismatch")
PY
pass 'blocking harness step is fail-closed'

echo "OK: $PASS_COUNT standalone CI checkout credential regressions passed"
