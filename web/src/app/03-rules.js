// =======================================================
// SAVE RULES API
// =======================================================
async function saveRules(successMessage = 'Policies updated & active!') {
  if (!currentConfig) return false;

  const payload = {
    enable_riot: getSwitch('preset-riot'),
    enable_epic: getSwitch('preset-epic'),
    enable_steam: getSwitch('preset-steam'),
    enable_pubg: getSwitch('preset-pubg'),
    enable_call_of_duty: getSwitch('preset-cod'),
    enable_supercell: getSwitch('preset-supercell'),
    enable_discord: false,
    enable_ea: getSwitch('preset-ea'),
    enable_blizzard: getSwitch('preset-blizzard'),
    enable_ubisoft: getSwitch('preset-ubisoft'),
    enable_rockstar: getSwitch('preset-rockstar'),
    enable_xbox: getSwitch('preset-xbox'),
    enable_playstation: getSwitch('preset-playstation'),
    enable_roblox: getSwitch('preset-roblox'),
    enable_shooters_extra: getSwitch('preset-shooters-extra'),
    enable_anime_gacha: getSwitch('preset-anime-gacha'),
    enable_sports_racing: getSwitch('preset-sports-racing'),
    enable_coop_survival: getSwitch('preset-coop-survival'),
    enable_platforms_extra: false,
    enable_spotify: false,
    enable_soundcloud: false,
    enable_twitch: false,
    enable_kick: false,
    enable_google: false,
    enable_ai: false,
    enable_social: false,
    enable_dev403: false,
    enable_adblock: false,
    enable_familysafe: false,
    enable_downloads: false,
    custom_proxied: [],
    custom_blocked: currentConfig.rules.custom_blocked,
    custom_direct: currentConfig.rules.custom_direct,
    custom_records: {}
  };
  // Gaming-only: non-gaming categories have no UI and are always sent
  // off above, so a stale stored config can never re-enable one.

  try {
    const res = await fetch(api('/api/config/rules'), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${authToken}`
      },
      body: JSON.stringify(payload)
    });

    if (!res.ok) {
      showToast(await errorMessage(res, 'Failed to save policies'), 'error');
      // Rule lists are edited locally before the request. Re-read the server's
      // version so a rejected change is not left looking active in the UI.
      await loadConfig();
      return false;
    }
    currentConfig.rules = payload;
    showToast(successMessage, 'success');
    return true;
  } catch (e) {
    showToast('Failed to save policies', 'error');
    await loadConfig();
    return false;
  }
}
