async function setSystemPower(state) {
  const relayUrl = document.getElementById('adminRelayUrl').value.trim().replace(/\/$/, '');
  const key = document.getElementById('adminKey').value.trim();
  const output = document.getElementById('adminOutput');
  const btnShutdown = document.getElementById('btnSystemShutdown');
  const btnOnline = document.getElementById('btnSystemOnline');
  output.classList.remove('hidden');

  if (!key) {
    output.textContent = '⛔ Enter NEXUS_ADMIN_MASTER_KEY first.';
    return;
  }

  btnShutdown.disabled = true;
  btnOnline.disabled = true;
  output.textContent = `Sending ${state} command...`;
  try {
    const res = await fetch(`${relayUrl}/api/admin/system-power`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${key}`,
      },
      body: JSON.stringify({ state }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    output.textContent =
      data.state === 'SHUTDOWN'
        ? '⛔ System state: SHUTDOWN — Global maintenance mode active.'
        : '✓ System state: ONLINE — Network operational.';
  } catch (err) {
    output.textContent = `⛔ ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    btnShutdown.disabled = false;
    btnOnline.disabled = false;
  }
}

document.getElementById('btnSystemShutdown')?.addEventListener('click', () => setSystemPower('SHUTDOWN'));
document.getElementById('btnSystemOnline')?.addEventListener('click', () => setSystemPower('ONLINE'));

