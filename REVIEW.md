# Review guidance

## Don't flag
- Findings in `.github/workflows/dependency-update.yml`, unless they are
  specific to this repository (its test mapping in
  `.github/dependency-update-tests.json`, its branch rules, or its secrets)
  or the pull request makes the file differ from its source. The file is a
  shared copy, identical in every repository that uses it; it is reviewed in
  its source repository, where findings on it belong.
- Upstream code that arrives unchanged through a merge-up from `main`, the
  mirror of contentauth/c2pa-rs `main`. Such a pull request merges `main` into
  `stardustproof/main`. That code is reviewed and fixed upstream, and a fix
  reaches this branch with the next merge-up, so findings on it belong
  upstream. Still review castlabs' own files (files upstream does not have,
  such as this one, `AGENTS.md`, `CLAUDE.md`, `.github/percival.yml` and the
  dependency-update workflow and its mapping), any change the fork makes to
  upstream's files, and how merge conflicts were resolved.
