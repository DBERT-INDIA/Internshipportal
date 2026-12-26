# Contributing to DBERT-INDIA/Internshipportal

DBERT maintains a public, auditable engineering proof loop across GitHub, [dbert.in/outcomes](https://dbert.in/outcomes), and [lms.dbert.in](https://lms.dbert.in).

## Required Workflow
1. **Open or reference an official Issue** using `.github/ISSUE_TEMPLATE/contribution.yml`.
2. **Fork & branch** from the default branch with a focused scope (no `node_modules/`, `.venv/`, secrets, or large raw datasets).
3. **Open a Pull Request** completing all 4 required sections in `.github/PULL_REQUEST_TEMPLATE.md`:
   - `Problem`
   - `Architecture & Files Changed`
   - `Test Evidence`
   - `Live Platform Context` (`https://dbert.in` / `https://lms.dbert.in`)
4. **Link the Issue** (`Refs #N` or `Closes #N`). Incomplete PRs are capped at `79/100` (`NEEDS_REVIEW`) until updated.
5. **Merge & Public Backtrail:** Approved PRs (`80+/100`, conflict-free) are squash-merged and automatically recorded in `CHANGELOG.md`, `CONTRIBUTORS.md`, `https://dbert.in/outcomes`, and `https://dbert.in/llms-full.txt`.
