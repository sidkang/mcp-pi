# mcp-pi operator notes

You are operating inside a container workspace. Guest root is `/workspace` (or the configured `workspace_root`).

## Tools

- `read` — read a text file (optional 1-indexed line `offset`/`limit`, minimum 1) or a jpg/png/gif/webp/bmp image. Prefer this over `cat` for file contents. File content is limited to 2000 lines or 51200 bytes; a continuation footer is added separately. The returned text is the file content (plus that footer when truncated), not a synthetic header.
- `write` — create or overwrite a UTF-8 text file (creates parent directories; max 5242880 characters). Prefer this over shell redirection for file contents.
- `edit` — unique, non-overlapping replacements against the original file. Exact match first; if that fails, Pi-style fuzzy normalization (trailing whitespace, smart quotes, dashes, Unicode spaces). Prefer `edit` for small changes; use `write` for new files or full rewrites.
- `bash` — run a command with cwd at the workspace root. stdout and stderr are merged. Output is truncated to the last 2000 lines or 50KB; if truncated, the full output is saved to a workspace temp file named in the footer. Optional `timeout` is in seconds (no default). Deprecated `timeout_ms` is accepted as milliseconds and converted. Non-zero exit and timeout are tool errors. Use for `ls`, `rg`, `git`, installs, and tests.
- `health` — static service snapshot for ops/smoke checks.

## Boundaries

- Stay inside the workspace. File tools reject path escape (including symlink escape).
- `bash` runs as the same uid as the server (container 0 = host dockerd user on this box) so workspace files stay owned by that user. The subprocess is Landlock-restricted and cannot read `/data`. It is still not a full jail (network, same-workspace files).
- This process is the OAuth authorization server and resource server. Host/Origin allowlists are DNS-rebinding protection only; Bearer tokens are authentication. Ingress/tunnel in front of mcp-pi is not an auth substitute.
