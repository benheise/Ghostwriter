#!/usr/bin/env bash
# Build the fork's patch set for an upstream Ghostwriter release.
#
# Usage: fork/make-patches.sh [--combined-only] <upstream-tag> [output-dir]
#
# Applies the fork's own commits (those on HEAD that are not merges and not in the upstream tag) to a
# clean copy of the tag, one at a time, then writes one numbered patch per commit, a combined patch, and
# SHA256SUMS. Changes to fork/ and README.md stay out of the patches. Fails if a commit no longer
# applies, so a broken patch is caught here rather than by users.
#
# CHANGELOG.md is left out of the per-commit patches, because every upstream release adds a section
# where the fork's entries sit and the old hunks stop applying. The fork's changelog entries go in one
# last numbered patch instead, taken from the difference between the tag and HEAD.
#
# --combined-only skips the numbered patches and writes only the combined patch, taken straight from
# the difference between the tag and HEAD. Use it when HEAD has merged the tag but a fork commit no
# longer cherry-picks cleanly onto it; the merge's conflict resolutions are then part of the patch.
#
# The set is built and checked in a temporary directory and only then moved into place, so a failed
# run leaves the output directory as it was. The default output directory is fork/patches/<tag>.
# Another directory must be empty or absent. Runs from any directory inside the repository.
set -euo pipefail

usage="usage: fork/make-patches.sh [--combined-only] <upstream-tag> [output-dir]"
combined_only=false
if [ "${1:-}" = "--combined-only" ]; then
    combined_only=true
    shift
fi
tag="${1:?$usage}"
case "$tag" in */* | .* | "") echo "Not a tag name: $tag" >&2; exit 1 ;; esac
invoked_from="$PWD"
root="$(git rev-parse --show-toplevel)"
out="${2:-$root/fork/patches/$tag}"
case "$out" in /*) ;; *) out="$invoked_from/$out" ;; esac
# Pathspecs and relative paths below are relative to the repository root
cd "$root"
base="$(git rev-parse --verify --quiet "$tag^{commit}")" || { echo "Unknown tag: $tag" >&2; exit 1; }

# Only a version's own directory under fork/patches is replaced; anything else must be empty
patches="$root/fork/patches"
case "$out" in
    "$patches"/?*)
        case "${out#"$patches"/}" in */* | .*) echo "Write patch sets directly under fork/patches: $out" >&2; exit 1 ;; esac
        ;;
    *)
        if [ -e "$out" ] && { [ ! -d "$out" ] || [ -n "$(ls -A "$out")" ]; }; then
            echo "$out exists and is not an empty directory; choose another output directory" >&2
            exit 1
        fi
        ;;
esac

excludes=(":(exclude)fork" ":(exclude)README.md")
changelog="CHANGELOG.md"
per_commit=("${excludes[@]}" ":(exclude)$changelog")
# --full-index: abbreviated blob IDs vary in length from clone to clone, which would change the
# patches (and their checksums) without changing what they do
diff_options=(--binary --full-index)

commits=()
while IFS= read -r commit; do
    # Skip commits that only touch fork/, README.md or the changelog
    if [ -n "$(git diff-tree --no-commit-id --name-only -r "$commit" -- . "${per_commit[@]}")" ]; then
        commits+=("$commit")
    fi
done < <(git rev-list --reverse --no-merges "$base..HEAD")
[ "${#commits[@]}" -gt 0 ] || { echo "No fork commits on top of $tag" >&2; exit 1; }

work="$(mktemp -d)"
check="$(mktemp -d)"
stage="$(mktemp -d)"
cleanup() {
    for dir in "$work" "$check"; do
        git -C "$root" worktree remove --force "$dir" >/dev/null 2>&1 || rm -rf "$dir"
    done
    rm -rf "$stage"
}
trap cleanup EXIT
version="${tag#v}"
combined="$stage/ghostwriter-$version-benheise.patch"
head_changes() { git diff "${diff_options[@]}" "$base" HEAD -- . "${excludes[@]}"; }

if [ "$combined_only" = true ]; then
    git merge-base --is-ancestor "$base" HEAD || { echo "HEAD does not contain $tag; merge it first" >&2; exit 1; }
    head_changes > "$combined"
    expected="$(head_changes | sha256sum)"
    rmdir "$check"
    git worktree add --quiet --detach "$check" "$base"
    git -C "$check" apply --index "$combined"
    actual="$(git -C "$check" diff --cached "${diff_options[@]}" "$base" -- . "${excludes[@]}" | sha256sum)"
    [ "$expected" = "$actual" ] || { echo "The combined patch did not reproduce HEAD's changes" >&2; exit 1; }
    cat > "$stage/README.txt" <<NOTE
Only the combined patch is available for $tag: a fork commit no longer applied cleanly on its own.
Apply it to a clean $tag checkout with: git apply --check $(basename "$combined") && git apply $(basename "$combined")
NOTE
else
    rmdir "$work"
    git worktree add --quiet --detach "$work" "$base"

    # Apply each commit without its fork/, README.md and changelog changes (the first two may build
    # on fork-only commits), then commit it with the original message, author, and date
    for commit in "${commits[@]}"; do
        if ! git diff "${diff_options[@]}" "$commit^" "$commit" -- . "${per_commit[@]}" |
            git -C "$work" apply --index --3way --whitespace=nowarn - >/dev/null 2>&1; then
            echo "Commit $(git log -1 --format='%h %s' "$commit") does not apply cleanly to $tag" >&2
            echo "If HEAD has merged $tag, rerun with --combined-only" >&2
            exit 1
        fi
        git -C "$work" commit --quiet --allow-empty --no-verify -C "$commit"
    done

    # The fork's changelog entries as they stand on HEAD, in a last patch with the newest fork
    # commit's author and date so the set stays reproducible
    if git merge-base --is-ancestor "$base" HEAD && ! git diff --quiet "$base" HEAD -- "$changelog"; then
        git diff "${diff_options[@]}" "$base" HEAD -- "$changelog" | git -C "$work" apply --index -
        git -C "$work" commit --quiet --no-verify -C "${commits[-1]}"
        git -C "$work" commit --quiet --no-verify --amend -m "Added the fork's changes to the changelog"
    fi

    git -C "$work" format-patch --quiet "${diff_options[@]}" --no-signature --zero-commit -o "$stage" "$base..HEAD" -- . "${excludes[@]}"
    git -C "$work" diff "${diff_options[@]}" "$base" HEAD -- . "${excludes[@]}" > "$combined"

    # Prove the set applies to a clean copy of the tag, one by one and combined
    rmdir "$check"
    git worktree add --quiet --detach "$check" "$base"
    git -C "$check" apply --check "$combined"
    for patch in "$stage"/0*.patch; do
        git -C "$check" apply --index "$patch"
    done
    expected="$(git -C "$work" diff "${diff_options[@]}" "$base" HEAD -- . "${excludes[@]}" | sha256sum)"
    actual="$(git -C "$check" diff --cached "${diff_options[@]}" "$base" -- . "${excludes[@]}" | sha256sum)"
    if [ "$expected" != "$actual" ]; then
        echo "Applying the numbered patches did not reproduce the fork's changes" >&2
        exit 1
    fi
    # Once HEAD has merged the tag, the patched tag must be HEAD itself (apart from fork/ and README.md)
    if git merge-base --is-ancestor "$base" HEAD && [ "$actual" != "$(head_changes | sha256sum)" ]; then
        echo "The numbered patches apply to $tag but do not reproduce HEAD" >&2
        echo "A merge changed fork code; rerun with --combined-only" >&2
        exit 1
    fi
fi

(cd "$stage" && sha256sum -- *.patch > SHA256SUMS && sha256sum --quiet -c SHA256SUMS)

# Everything checked out: put the new set in place of the old one
mkdir -p "$(dirname "$out")"
rm -rf "$out"
mkdir "$out"
cp -- "$stage"/* "$out"/
echo "Wrote $(ls "$out" | wc -l) files to $out:"
ls -1 "$out"
