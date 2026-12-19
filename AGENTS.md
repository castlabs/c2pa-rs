# AGENTS.md

## ORIproof Product PR links

castlabs tracks some work in this repository in a private Product
repository. For PRs related to ORIproof roadmap work, read and follow the
[Product-maintained PR linking instructions](https://github.com/castlabs/stardustproof-oriproof-product/blob/main/docs/component-pr-links.md)
before preparing the PR description.

The guide is private. If you cannot open it, for example as an external
contributor, do not add Product references; describe the PR as usual and a
castlabs maintainer will link it from the Product side if needed. Because
this repository is public, castlabs maintainers should use the guide's
Product-side form whenever a Product reference should not appear here.

## Automated review

For PRs reviewed by cl-percy, read and follow the
[Product-maintained review guide](https://github.com/castlabs/stardustproof-oriproof-product/blob/main/docs/automated-review.md).
The guide is private. If you cannot open it, for example as an external
contributor, answer the review's findings in their threads as usual.

## Branches

`main` is an exact mirror of contentauth/c2pa-rs `main`; update it only by
fast-forwarding to upstream. `stardustproof/main` is the default branch:
upstream's code plus castlabs' own files and changes (this file,
`CLAUDE.md`, `REVIEW.md`, `.github/percival.yml`, the dependency-update
workflow and its mapping). Merge `main` into `stardustproof/main` with a
merge commit (never a squash) after each mirror update, and at least monthly
or when CI on `stardustproof/main` fails for reasons upstream has fixed (a
new Rust release or advisory). Keep conflict resolutions reviewable: resolve
them in the merge commit and describe each one in the PR.
