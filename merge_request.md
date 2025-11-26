# Merge Request: Lua Debugger (New Feature)

## Summary
- Introduce a Lua debugger dialog with syntax highlighting, paused-line
  indicator, file tree, and toolbar actions.
- Support variable inspection
- Provide stack-trace visualization that enables navigation for Lua frames
- Allow setting breakpoints both in main scripts and callback contexts;
  breakpoints can be toggled active/inactive, persist across runs and
  auto-loads on startup.
- Automatic UI activation when the first breakpoint hits.
- The debugger can be disabled manually.
