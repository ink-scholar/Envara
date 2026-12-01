# Envara: tools a user installs for themselves (Claude Code among them) live in
# ~/.local/bin; Debian's /etc/profile resets PATH without it.
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) PATH="$HOME/.local/bin:$PATH" ;;
esac
export PATH
