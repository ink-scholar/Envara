import React, { useState } from 'react';

/* Windows: whether a routed terminal runs inside the isolated Linux
 * environment, and the explicit, confirmed actions that set it up or remove
 * it. Nothing here imports or changes anything without a second click. */
export function TerminalLinuxEnvironment({ t, state, pending, removable, onAction, onRetry }) {
  const [confirm, setConfirm] = useState(null);
  const busy = state.busy;
  if (state.status === 'loading' || state.status === 'idle') return <p className="terminal-claude-note" role="status">{t('正在检查 Linux 隔离环境…')}</p>;
  if (state.status === 'error' || state.error) return <div className="terminal-account-error" role="status"><span>{t(state.error || '无法读取 Linux 隔离环境的状态。')}</span><button className="terminal-text-button" onClick={onRetry}>{t('重试')}</button></div>;
  const act = action => { setConfirm(null); void onAction(action); };
  const actionError = state.actionError && <p className="terminal-new-session-error" role="status">{t(state.actionError)}</p>;
  if (busy) return <p className="terminal-claude-note" role="status"><strong>{t(busy === 'setup' ? '正在导入 Linux 隔离环境…' : busy === 'update' ? '正在更新 Linux 隔离环境…' : '正在移除 Linux 隔离环境…')}</strong></p>;

  if (state.installed && state.outdated) {
    if (confirm === 'update') return <div className="terminal-account-editor terminal-linux-environment" role="group" aria-label={t('更新 Linux 隔离环境')}>
      <p><strong>{t('更新 Linux 隔离环境？')}</strong></p>
      <p>{t('只替换 Envara 自己的组件，然后重新启动 Linux 隔离环境。各环境的家目录、安装的程序和登录都会保留。')}</p>
      <div className="terminal-account-actions"><button className="terminal-text-button" onClick={() => setConfirm(null)}>{t('返回')}</button><button className="terminal-text-button terminal-start-button" disabled={!!pending} onClick={() => act('update')}>{t('更新')}</button></div>
    </div>;
    return <div className="terminal-linux-environment-status">
      <p className="terminal-claude-note"><strong>{t('Linux 隔离环境需要更新')}</strong><span>{t('这个版本的 Envara 带来了新的组件。更新前，终端不会在其中启动。')}</span></p>
      <button className="terminal-text-button terminal-account-manage" disabled={!!pending} onClick={() => setConfirm('update')}>{t('更新…')}</button>
      {actionError}
    </div>;
  }

  if (state.installed) {
    if (confirm === 'remove') return <div className="terminal-account-editor terminal-linux-environment" role="group" aria-label={t('移除 Linux 隔离环境')}>
      <p><strong>{t('移除 Linux 隔离环境？')}</strong></p>
      <p>{t('所有环境在其中的家目录、安装的程序和登录都会删除。Windows 文件夹中的文件不受影响。')}</p>
      <div className="terminal-account-actions"><button className="terminal-text-button" onClick={() => setConfirm(null)}>{t('返回')}</button><button className="terminal-text-button terminal-account-delete" disabled={!!pending} onClick={() => act('remove')}>{t('移除')}</button></div>
    </div>;
    return <div className="terminal-linux-environment-status">
      <p className="terminal-claude-note"><strong>{t('在隔离的 Linux 环境中运行')}</strong><span>{t('所有连接只经过所选网络，只能看到所选工作目录。工作目录中的文件读写比 Linux 家目录慢。')}</span></p>
      {removable && <button className="terminal-text-button terminal-account-manage" disabled={!!pending} onClick={() => setConfirm('remove')}>{t('移除…')}</button>}
      {actionError}
    </div>;
  }

  const direct = <strong>{t('此终端将直接在 Windows 上运行')}</strong>;
  if (!state.wsl) return <p className="terminal-claude-note">{direct}<span>{t('只有支持代理设置的程序经过所选网络。要在隔离的 Linux 环境中运行，请先安装 WSL 2：以管理员身份运行 wsl --install，按提示重启后再回到这里。')}</span></p>;
  if (!state.bundled) return <p className="terminal-claude-note">{direct}<span>{t('只有支持代理设置的程序经过所选网络。此版本没有附带 Linux 隔离环境。')}</span></p>;
  if (confirm === 'setup') return <div className="terminal-account-editor terminal-linux-environment" role="group" aria-label={t('设置 Linux 隔离环境')}>
    <p><strong>{t('设置 Linux 隔离环境？')}</strong></p>
    <p>{t('Envara 会把约 250 MB 的 Linux 环境（WSL 2）导入到自己的数据目录。之后，选择了网络出口的终端都在其中运行：每个环境有独立的账户和家目录，所有连接只经过所选网络，只能看到所选工作目录。可以随时移除。')}</p>
    <div className="terminal-account-actions"><button className="terminal-text-button" onClick={() => setConfirm(null)}>{t('返回')}</button><button className="terminal-text-button terminal-start-button" disabled={!!pending} onClick={() => act('setup')}>{t('导入')}</button></div>
  </div>;
  return <div className="terminal-linux-environment-status">
    <p className="terminal-claude-note">{direct}<span>{t('只有支持代理设置的程序经过所选网络，其他程序可能直接联网。')}</span></p>
    <button className="terminal-text-button terminal-account-manage" disabled={!!pending} onClick={() => setConfirm('setup')}>{t('设置 Linux 隔离环境…')}</button>
    {actionError}
  </div>;
}
