// Copy, paste and link clicks in the terminal (Windows/Linux keys; macOS keeps its menu).
import test from 'node:test';
import assert from 'node:assert/strict';
import { clipboardKeyAction, copyTerminalText } from '../src/terminal-keyboard.mjs';
import { TerminalController, TERMINAL_METHODS } from '../electron/terminal-controller.mjs';

const key = (k, mods = {}) => ({ type: 'keydown', key: k, ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, ...mods });

test("Windows Terminal clipboard keys: copy with a selection, interrupt without one, Ctrl+V stays the program's", () => {
  assert.equal(clipboardKeyAction(key('c', { ctrlKey: true }), { hasSelection: true }), 'copy');
  assert.equal(clipboardKeyAction(key('c', { ctrlKey: true }), { hasSelection: false }), null);
  assert.equal(clipboardKeyAction(key('C', { ctrlKey: true, shiftKey: true }), { hasSelection: true }), 'copy');
  assert.equal(clipboardKeyAction(key('C', { ctrlKey: true, shiftKey: true }), { hasSelection: false }), 'swallow');
  assert.equal(clipboardKeyAction(key('V', { ctrlKey: true, shiftKey: true })), 'paste');
  assert.equal(clipboardKeyAction(key('Insert', { shiftKey: true })), 'paste');
  assert.equal(clipboardKeyAction(key('v', { ctrlKey: true })), null);
  assert.equal(clipboardKeyAction(key('c', { ctrlKey: true, altKey: true }), { hasSelection: true }), null);
  assert.equal(clipboardKeyAction({ ...key('c', { ctrlKey: true }), type: 'keyup' }, { hasSelection: true }), null);
  // macOS: Cmd+C / Cmd+V through the app menu, unchanged.
  assert.equal(clipboardKeyAction(key('c', { ctrlKey: true }), { isMac: true, hasSelection: true }), null);
  assert.equal(clipboardKeyAction(key('V', { ctrlKey: true, shiftKey: true }), { isMac: true }), null);
});

test('copying puts exactly the selection on the clipboard through a copy event', () => {
  const listeners = new Map(), written = [];
  const doc = { addEventListener: (type, fn) => listeners.set(type, fn), removeEventListener: type => listeners.delete(type),
    execCommand: command => { assert.equal(command, 'copy'); let prevented = false;
      listeners.get('copy')({ clipboardData: { setData: (type, value) => written.push([type, value]) }, preventDefault: () => { prevented = true; } });
      assert.ok(prevented); return true; } };
  assert.equal(copyTerminalText('https://claude.ai/oauth/authorize?code=true', doc), true);
  assert.deepEqual(written, [['text/plain', 'https://claude.ai/oauth/authorize?code=true']]);
  assert.equal(listeners.size, 0);
  assert.equal(copyTerminalText('', doc), false);
});

test('a clicked link goes to the service with only the session and the URL', async () => {
  assert.ok(TERMINAL_METHODS.has('openTerminalLink'));
  const opened = [];
  const controller = new TerminalController({ terminal: { openSessionLink: async args => { opened.push(args); return { opened: 'environment' }; } }, service: {}, pickDirectory: async () => ({ canceled: true }), attachments: {} });
  assert.deepEqual(await controller.dispatch('openTerminalLink', { sessionId: 'term_a', url: 'https://claude.ai/x' }), { opened: 'environment' });
  assert.deepEqual(opened, [{ sessionId: 'term_a', url: 'https://claude.ai/x' }]);
  await assert.rejects(controller.dispatch('openTerminalLink', { sessionId: 'term_a', url: 'https://x', profileId: 'other' }), { code: 'VALIDATION_ERROR' });
});
