# Review guidance

## Don't flag
- Findings in `.github/workflows/dependency-update.yml`, unless they are
  specific to this repository (its test mapping in
  `.github/dependency-update-tests.json`, its branch rules, or its secrets).
  The file is a shared copy, identical in every repository that uses it; it
  is reviewed at its source in castlabs/stardustproof-nitrotpm-agent, where
  findings on it belong.
