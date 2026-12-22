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
    enable_discord: getSwitch('preset-discord'),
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
    enable_platforms_extra: getSwitch('preset-platforms-extra'),
    enable_spotify: getSwitch('preset-spotify'),
    enable_soundcloud: getSwitch('preset-spotify'),
    enable_twitch: getSwitch('preset-twitch'),
    enable_kick: getSwitch('preset-kick'),
    enable_google: getSwitch('preset-google'),
    enable_ai: getSwitch('preset-ai'),
    enable_social: getSwitch('preset-social'),
    enable_dev403: getSwitch('preset-dev403'),
    enable_adblock: getSwitch('preset-adblock'),
    enable_familysafe: getSwitch('preset-familysafe'),
    enable_downloads: getSwitch('preset-downloads'),
    custom_proxied: [],
    custom_blocked: currentConfig.rules.custom_blocked,
    custom_direct: currentConfig.rules.custom_direct,
    custom_records: {}
  };
  // Plan-locked categories are forced off so a stale stored config can
  // never re-enable one through a save of something else. The server
  // enforces the same whitelist in the matcher.
  const plan = 'combined';
  const gamingKeys = ['enable_riot','enable_epic','enable_steam','enable_pubg','enable_call_of_duty',
    'enable_supercell','enable_ea','enable_blizzard','enable_ubisoft','enable_rockstar','enable_xbox',
    'enable_playstation','enable_roblox','enable_shooters_extra','enable_anime_gacha',
    'enable_sports_racing','enable_coop_survival'];
  const socialKeys = ['enable_discord','enable_twitch','enable_kick','enable_spotify',
    'enable_soundcloud','enable_google','enable_social'];
  const alwaysLockedKeys = ['enable_platforms_extra','enable_ai','enable_dev403',
    'enable_adblock','enable_familysafe','enable_downloads'];
  alwaysLockedKeys.forEach((k) => { payload[k] = false; });
  if (plan !== 'gaming' && plan !== 'combined') gamingKeys.forEach((k) => { payload[k] = false; });
  if (plan !== 'social' && plan !== 'combined') socialKeys.forEach((k) => { payload[k] = false; });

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
