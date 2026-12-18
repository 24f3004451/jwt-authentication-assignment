# Daily Revenue — Assignment Submission

This repository contains the JSON submission for the Daily Revenue assessment.

## Files
- `report.json` — required machine-readable submission. It contains the assignment ID and all twelve date-code revenue values as whole-dollar integers.
- `extract.txt` — extraction notes and reproducible instructions for another agent.

## Validation
- The `assignment` field matches the ID displayed on the assessment chart.
- The `values` object contains D01 through D12 exactly once.
- All revenue values are whole-dollar integers, not strings or rounded chart-axis estimates.
- No sign-in links, JWTs, or student email addresses are included.

## Submission link
After committing these files to a **public** GitHub repository, open `report.json`, press `Y` to obtain the permalink for the current file version, and confirm that the URL contains the full commit SHA rather than a branch name.
