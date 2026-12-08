# Claude Code Rules

## Agent / workflow spawning
Never spawn subagents, workflows, or background tasks unless the user explicitly asks for multi-agent orchestration (e.g. "use a workflow", "run agents in parallel"). Fix code directly in the main session.

## What "fix" means
When asked to fix something, apply the fix. Do not spiral into open-ended debugging, root-cause investigations, or refactoring sweeps unless the user explicitly asks for that. If the fix is unclear, ask one focused question — do not go exploring.
