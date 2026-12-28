# Releasing

A release needs a signing key. `.github/workflows/release.yml` publishes the container image only for a signed, annotated `v*` tag that GitHub shows as verified and that points to a commit on `main`. A release made on GitHub's website creates an unsigned tag, so the workflow refuses it.

A published image can't be taken back from the people who already pulled it. Only the maintainer releases.

## Once: set up the key (5 min)

1. Create a key for signing and give it a passphrase:
   ```bash
   ssh-keygen -t ed25519 -C "release signing" -f ~/.ssh/release_signing
   ```
2. Tell Git to sign tags with it (Git 2.34 or later). Run this in your clone of this repository:
   ```bash
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/release_signing.pub
   ```
3. On GitHub, open Settings, SSH and GPG keys, New SSH key. Choose the type **Signing Key** and paste the content of `release_signing.pub`. A key added as an authentication key doesn't count. The file without `.pub` is the secret half: it stays on your computer.
4. Check that `git config user.email` is an address GitHub has verified for your account.

## Once: try it without releasing (2 min)

Only tags that start with `v` start the release workflow, so another name is safe:

```bash
git tag -s signing-test -m "signing test"
git push origin signing-test
gh api repos/ReDzinDev/community-watcher/git/tags/$(git rev-parse signing-test) --jq .verification.reason
git push origin --delete signing-test
git tag -d signing-test
```

It must print `valid`. `unknown_key` means that step 3 is missing, `no_user` or `unverified_email` that step 4 is.

## Release

1. The [live test](live-test.md) passed on the commit you release, and CI is green on it.
2. `version` in `pyproject.toml` is the new version, and `CHANGELOG.md` has a section for it. Both are on `main`.
3. Sign the tag and push it, here for 0.1.0:
   ```bash
   git fetch origin
   git tag -s v0.1.0 -m "v0.1.0" <commit>
   git push origin v0.1.0
   ```
4. Watch it: `gh run watch` or the Actions tab. If "Verify signed release tag" fails, nothing was published. Delete the tag as above, fix the cause and tag again.
5. Check the image:
   ```bash
   docker pull ghcr.io/redzindev/community-watcher:0.1.0
   gh attestation verify oci://ghcr.io/redzindev/community-watcher:0.1.0 --owner ReDzinDev
   ```
   If other people can't pull it, the package is still private. On its page, open Package settings and change the visibility to public. This can't be undone.
