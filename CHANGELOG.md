#  CHANGELOG

## [1.1.0] - 2025-09-15

###  Added
- New script: `sso-policies-inline-sts.py` to extract inline policies via STS sessions.
- Added `docs/extended-usage.md` with extended documentation.
- Included diagram and screenshots under `docs/pictures/` to illustrate report outputs.
- Documentation on CI/CD integration with GitLab (environment variables and roles).
- Added section for required IAM policies and trust relationships.

###  Changed
- `sso-permission-set-report.py`: improved JSON output naming convention.
- `sso-account-permission-assignment-report.py`: refactored to add consistent date-based filenames.

---

## [1.0.0] - 2023-11-30

###  Initial Release
- Scripts:
  - `sso-permission-set-report.py`
  - `sso-account-permission-assignment-report.py`
- Generated CSV and JSON reports for SSO Permission Sets and Assignments.
- Basic README setup instructions.
