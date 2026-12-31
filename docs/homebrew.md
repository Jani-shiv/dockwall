# Homebrew tap release steps

`Formula/dockwall.rb` in this repo is the source of truth; the tap
(`Jani-shiv/homebrew-tap`, used as `brew tap Jani-shiv/tap`) carries a
copy. The formula builds from the PyPI sdist, so it can only be
finalised after the release is on PyPI.

After publishing a release (GitHub release -> PyPI workflow green):

1. Get the sdist sha256 from PyPI:
   `https://pypi.org/pypi/dockwall/<version>/json` -> the `.tar.gz`
   entry under `urls` -> `digests.sha256`.
   (Or download the sdist and run `shasum -a 256 dockwall-<version>.tar.gz`.)
2. In `Formula/dockwall.rb`: bump the version in `url`, replace the
   `sha256` (removing the TODO placeholder comment).
3. Copy the formula into the tap repo as `Formula/dockwall.rb` and push.
4. Verify on a clean machine:
   `brew tap Jani-shiv/tap && brew install dockwall && dockwall --version`
   and `brew test dockwall`.
