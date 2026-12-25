# AGENTS.md

- Drive builds, checks, formatting, and tests via `Justfile`.
- Keep test entrypoints concise by default, preserve exit status and full diagnostics on failure, and provide `--verbose`.
- Make one atomic commit per task, staging only task-owned hunks; report overlap that blocks isolation.
- Put transient build specs in gitignored `.work/<task>/` and historical rationale in commit messages.
- Keep `t3os-anywhere` faithful to `t3os`: agents own a writable Ubuntu 26.04 machine with no extra container layer or permission wall.
