/** Keep modified Enter distinct from submit without changing the shell or CLI. */
/** Puts text on the clipboard from a user gesture, without the clipboard
 *  permission (Envara's windows deny every permission request). */
export function copyTerminalText(text, doc = globalThis.document) {
  if (!text || !doc) return false;
  const onCopy = event => { event.clipboardData?.setData('text/plain', text); event.preventDefault(); };
  doc.addEventListener('copy', onCopy, true);
  try { return doc.execCommand('copy'); } finally { doc.removeEventListener('copy', onCopy, true); }
}

/** Windows/Linux copy and paste, as in Windows Terminal: Ctrl+Shift+C, or
 *  Ctrl+C with a selection, copies; Ctrl+C without one stays an interrupt;
 *  Ctrl+Shift+V and Shift+Insert paste through the browser's own paste, which
 *  xterm turns into input (bracketed when the program asks). Ctrl+V stays the
 *  program's (Claude Code pastes images with it). macOS keeps its menu. */
export function clipboardKeyAction(event, { isMac = false, hasSelection = false } = {}) {
  if (isMac || event.type !== 'keydown' || event.altKey || event.metaKey) return null;
  const key = typeof event.key === 'string' ? event.key.toLowerCase() : '';
  if (event.ctrlKey && key === 'c' && (event.shiftKey || hasSelection)) return hasSelection ? 'copy' : 'swallow';
  if ((event.ctrlKey && event.shiftKey && key === 'v') || (event.shiftKey && !event.ctrlKey && event.key === 'Insert')) return 'paste';
  return null;
}

export function attachTerminalKeyboard(terminal) {
  const textarea = terminal.textarea;
  const inputContainer = textarea.parentElement;
  const isMac = /^Mac/.test(globalThis.navigator?.platform ?? '');
  let composing = false, suppressEnterKeyPress = false, pendingText = null;
  const compositionStart = () => { composing = true; pendingText = null; };
  const compositionEnd = () => { composing = false; };
  const blur = () => { composing = false; suppressEnterKeyPress = false; pendingText = null; };
  const input = event => {
    if (event.target !== textarea || !pendingText || pendingText.sent || composing || event.isComposing
      || event.inputType !== 'insertText' || !event.data) return;
    // Some IMEs omit keypress. Use their committed text, never a replacement
    // guessed from a physical key. Capture before xterm to avoid double input.
    pendingText.sent = true;
    event.stopPropagation();
    terminal.input(event.data);
  };
  // Right-click with a selection copies it (Windows Terminal, PuTTY); elsewhere the menu is the system's.
  const contextMenu = event => {
    if (isMac || !terminal.hasSelection()) return;
    event.preventDefault();
    copyTerminalText(terminal.getSelection());
    terminal.clearSelection();
  };
  terminal.element?.addEventListener('contextmenu', contextMenu);
  textarea.addEventListener('compositionstart', compositionStart);
  textarea.addEventListener('compositionend', compositionEnd);
  textarea.addEventListener('blur', blur);
  inputContainer.addEventListener('input', input, true);

  terminal.attachCustomKeyEventHandler(event => {
    const enter = event.key === 'Enter' || event.code === 'Enter' || event.code === 'NumpadEnter' || event.keyCode === 13;
    if (event.type === 'keyup') {
      if (enter || event.keyCode === 229) suppressEnterKeyPress = false;
      if (event.code === pendingText?.code) pendingText = null;
      return true;
    }
    // Some IMEs send a trailing keypress after compositionend. It belongs to
    // the candidate confirmation, not a second command-submission action.
    if (event.type === 'keypress') {
      if (enter && suppressEnterKeyPress) return false;
      if (pendingText) {
        if (pendingText.sent) return false;
        // xterm's native keypress path uses charCode (the IME result), and
        // retains its normal accessibility and dead-key handling.
        if ((event.charCode || event.which || event.keyCode) && !event.ctrlKey && !event.altKey && !event.metaKey) pendingText.sent = true;
      }
      return true;
    }
    if (event.type !== 'keydown') return true;
    const clipboard = clipboardKeyAction(event, { isMac, hasSelection: terminal.hasSelection() });
    if (clipboard === 'copy') { event.preventDefault(); copyTerminalText(terminal.getSelection()); terminal.clearSelection(); return false; }
    if (clipboard === 'swallow') { event.preventDefault(); return false; }
    // Not handled by xterm and not prevented: the browser's paste reaches xterm's paste handler.
    if (clipboard === 'paste') return false;
    suppressEnterKeyPress = false;
    pendingText = null;
    // macOS Chinese input reports "\\" at keydown, then "、" at keypress/input.
    // Let the OS finish this printable key; shortcuts still belong to xterm.
    if (isMac && ['Backslash', 'IntlBackslash'].includes(event.code) && event.key?.length === 1
      && !event.ctrlKey && !event.altKey && !event.metaKey && !composing && !event.isComposing && event.keyCode !== 229) {
      pendingText = { code: event.code, sent: false };
      return false;
    }
    if (!enter) return true;
    // Let the browser commit its IME candidate. Returning false here only skips
    // xterm's key handling; preventDefault would also cancel the native commit.
    if (composing || event.isComposing || event.keyCode === 229) {
      suppressEnterKeyPress = true;
      return false;
    }
    if (!event.shiftKey || event.altKey || event.ctrlKey || event.metaKey || terminal.options.disableStdin) return true;
    event.preventDefault();
    suppressEnterKeyPress = true;
    // Match xterm's existing Alt/Option+Enter encoding, recognized by Claude
    // for multiline input. A bare LF would also execute a waiting shell line.
    terminal.input('\x1b\r');
    return false;
  });

  return () => {
    terminal.element?.removeEventListener('contextmenu', contextMenu);
    textarea.removeEventListener('compositionstart', compositionStart);
    textarea.removeEventListener('compositionend', compositionEnd);
    textarea.removeEventListener('blur', blur);
    inputContainer.removeEventListener('input', input, true);
    terminal.attachCustomKeyEventHandler(() => true);
  };
}
