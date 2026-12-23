// Preset grouping. Keys are the server's `enable_*` rule keys (internal/core/matcher PresetRuleKeys);
// names and descriptions are translated under i18n `policies.preset.<key without "enable_">`.
// `tags` are brand names, shown verbatim in every language.

export type GroupId = 'gaming'

export interface PresetMeta {
  id: string // key without the enable_ prefix
  tags: string
}

export const GROUPS: { id: GroupId; presets: PresetMeta[] }[] = [
  {
    id: 'gaming',
    presets: [
      { id: 'riot', tags: 'Valorant · LoL · Vanguard' },
      { id: 'epic', tags: 'Store · Fortnite · EAC' },
      { id: 'steam', tags: 'Community · CS2 · Dota 2' },
      { id: 'pubg', tags: 'Krafton · Level Infinite' },
      { id: 'call_of_duty', tags: 'CODM · Warzone' },
      { id: 'supercell', tags: 'Brawl Stars · Clash Royale' },
      { id: 'ea', tags: 'EA App · Apex Legends' },
      { id: 'blizzard', tags: 'Overwatch · WoW' },
      { id: 'ubisoft', tags: 'Rainbow Six · AC' },
      { id: 'rockstar', tags: 'GTA Online · RDR2' },
      { id: 'xbox', tags: 'Xbox Live · Minecraft' },
      { id: 'playstation', tags: 'PSN · PS5 / PS4 Store' },
      { id: 'roblox', tags: 'Client · Assets CDN' },
      { id: 'shooters_extra', tags: 'Tarkov · The Finals · R6' },
      { id: 'anime_gacha', tags: 'Genshin · ZZZ · PoE 2' },
      { id: 'sports_racing', tags: 'FC 25 · SF6 · Tekken 8' },
      { id: 'coop_survival', tags: 'Palworld · Among Us · ARK' },    ],
  },
]

export const KNOWN = new Set(GROUPS.flatMap((g) => g.presets.map((p) => `enable_${p.id}`)))

// Gaming-only: non-gaming categories are not shown anywhere in the UI.
export const NON_GAMING_KEYS = new Set([
  'enable_discord', 'enable_twitch', 'enable_kick', 'enable_spotify',
  'enable_soundcloud', 'enable_google', 'enable_social',
  'enable_platforms_extra', 'enable_ai', 'enable_dev403',
  'enable_adblock', 'enable_familysafe', 'enable_downloads',
])
export const PROFILES: { id: 'gamer'; keys: string[] }[] = [
  { id: 'gamer', keys: GROUPS[0].presets.map((p) => `enable_${p.id}`) },
]
