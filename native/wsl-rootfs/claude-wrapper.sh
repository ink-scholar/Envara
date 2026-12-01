#!/bin/sh
# Envara: `claude` in a Claude Code session of an isolated environment. It
# runs the environment's own installation (~/.local/bin/claude, installed by
# Envara) and pins sign-in to a claude.ai account. The login profile's
# config directory and the privacy settings come from the session.
real="$HOME/.local/bin/claude"
if [ ! -x "$real" ]; then
  echo "envara: Claude Code is not installed in this environment. Open a new Claude Code session to install it." >&2
  exit 127
fi
# The session's Envara browser, through the channel; the token (64 hex
# digits, checked by envctl) is this session's and is refused once it ends.
# --mcp-config takes a list of values: --settings must follow it, so that the
# user's own arguments are never read as more config files.
case ${ENVARA_BROWSER_TOKEN-} in
  ????????????????????????????????????????????????????????????????)
    exec "$real" --mcp-config \
      "{\"mcpServers\":{\"envara_browser\":{\"type\":\"stdio\",\"command\":\"/opt/envara/envara-wsl-agent\",\"args\":[\"connect\",\"/run/envara-public/browser.sock\"],\"env\":{\"ENVARA_BROWSER_TOKEN\":\"$ENVARA_BROWSER_TOKEN\"}}}}" \
      --settings '{"forceLoginMethod":"claudeai"}' "$@" ;;
esac
exec "$real" --settings '{"forceLoginMethod":"claudeai"}' "$@"
