# Review guidance

## Don't flag
- Findings in `.github/workflows/dependency-update.yml`, unless they are
  specific to this repository (its test mapping in
  `.github/dependency-update-tests.json`, its branch rules, or its secrets)
  or the pull request makes the file differ from its source. The file is a
  shared copy, identical in every repository that uses it; it is reviewed in
  its source repository, where findings on it belong.
