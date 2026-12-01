# Envara: tools a user installs for themselves (Claude Code among them) live in
# ~/.local/bin; Debian's /etc/profile resets PATH without it.
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) PATH="$HOME/.local/bin:$PATH" ;;
esac
# A Claude Code session runs `claude` through Envara's wrapper, which pins the
# sign-in method; it comes first on PATH only in such sessions.
if [ -n "${ENVARA_CLAUDE_SESSION-}" ]; then
  case ":$PATH:" in
    *":/opt/envara/bin:"*) ;;
    *) PATH="/opt/envara/bin:$PATH" ;;
  esac
fi
export PATH
