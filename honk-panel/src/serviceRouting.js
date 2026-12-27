// Tags verified against shipped /var/lib/flit/geosite.dat (1,568 tags) and geoip.dat (260 tags); see SERVICE-SOURCES.md.
export const serviceGroups = [
  { key: 'media', label: '流媒体', drawerTitle: '流媒体与影音', modalTitle: '流媒体服务' },
  { key: 'ai', label: 'AI', drawerTitle: 'AI 智能服务', modalTitle: 'AI 智能服务' },
  { key: 'social', label: '社交', drawerTitle: '社交与即时通讯', modalTitle: '社交与即时通讯' },
  { key: 'game', label: '游戏', drawerTitle: '游戏与主机平台', modalTitle: '游戏与主机' },
  { key: 'dev', label: '开发', drawerTitle: '开发与云基础设施', modalTitle: '开发与云服务' },
  { key: 'office', label: '办公', drawerTitle: '系统与办公生态', modalTitle: '系统与办公' },
  { key: 'finance', label: '金融', drawerTitle: '金融 · 电商 · 学术', modalTitle: '金融与资讯' },
  { key: 'cn', label: '国内', drawerTitle: '国内常用应用', modalTitle: '国内常用' },
]

export const granularServices = [
  // media (20: 2 aggregates + 18 individual)
  { key: 'emby_all', name: 'Emby 聚合', shortName: 'Emby 聚合', icon: '🎞️', group: 'media', geosite: 'category-emby', aggregate: true, countHint: 83 },
  { key: 'porn_all', name: '成人聚合', shortName: '成人聚合', icon: '🔞', group: 'media', geosite: 'category-porn', aggregate: true, countHint: 6661 },
  { key: 'youtube', name: 'YouTube', shortName: 'YouTube', icon: '▶️', group: 'media', geosite: 'youtube' },
  { key: 'netflix', name: 'Netflix', shortName: 'Netflix', icon: '🍿', group: 'media', geosite: 'netflix', geoip: 'netflix' },
  { key: 'disney', name: 'Disney+', shortName: 'Disney+', icon: '🏰', group: 'media', geosite: 'disney' },
  { key: 'spotify', name: 'Spotify', shortName: 'Spotify', icon: '🎵', group: 'media', geosite: 'spotify' },
  { key: 'tiktok', name: 'TikTok', shortName: 'TikTok', icon: '🎵', group: 'media', geosite: 'tiktok' },
  { key: 'bahamut', name: '巴哈姆特动画疯', shortName: '巴哈姆特', icon: '📺', group: 'media', geosite: 'bahamut' },
  { key: 'hbo', name: 'HBO / Max', shortName: 'HBO Max', icon: '🎬', group: 'media', geosite: 'hbo' },
  { key: 'viu', name: 'Viu', shortName: 'Viu', icon: '💛', group: 'media', geosite: 'viu' },
  { key: 'tvb', name: 'myTV SUPER / TVB', shortName: 'TVB', icon: '📡', group: 'media', geosite: 'tvb' },
  { key: 'now', name: 'Now E / Now TV', shortName: 'Now TV', icon: '⚡', group: 'media', geosite: 'now' },
  { key: 'primevideo', name: 'Prime Video', shortName: 'Prime', icon: '🎞️', group: 'media', geosite: 'primevideo' },
  { key: 'twitch', name: 'Twitch', shortName: 'Twitch', icon: '🟣', group: 'media', geosite: 'twitch' },
  { key: 'hulu', name: 'Hulu', shortName: 'Hulu', icon: '🟢', group: 'media', geosite: 'hulu' },
  { key: 'abema', name: 'AbemaTV', shortName: 'Abema', icon: '📺', group: 'media', geosite: 'abema' },
  { key: 'dmm', name: 'DMM / FANZA', shortName: 'DMM', icon: '🎬', group: 'media', geosite: 'dmm' },
  { key: 'niconico', name: 'Niconico', shortName: 'Niconico', icon: '📺', group: 'media', geosite: 'niconico' },
  { key: 'pixiv', name: 'Pixiv', shortName: 'Pixiv', icon: '🎨', group: 'media', geosite: 'pixiv' },
  { key: 'plex', name: 'Plex', shortName: 'Plex', icon: '▶️', group: 'media', geosite: 'plex' },
  // ai (13: 1 aggregate + 12 individual)
  { key: 'ai_all', name: '全部海外 AI', shortName: '全部海外 AI', icon: '✦', group: 'ai', geosite: 'category-ai-!cn', aggregate: true, countHint: 228 },
  { key: 'openai', name: 'OpenAI (ChatGPT)', shortName: 'ChatGPT', icon: '🤖', group: 'ai', geosite: 'openai' },
  { key: 'claude', name: 'Claude (Anthropic)', shortName: 'Claude', icon: '🧠', group: 'ai', geosite: 'anthropic' },
  { key: 'gemini', name: 'Google Gemini', shortName: 'Gemini', icon: '✨', group: 'ai', geosite: 'google-gemini' },
  { key: 'xai', name: 'Grok (xAI)', shortName: 'Grok', icon: '✖️', group: 'ai', geosite: 'xai' },
  { key: 'perplexity', name: 'Perplexity', shortName: 'Perplexity', icon: '🧭', group: 'ai', geosite: 'perplexity' },
  { key: 'cursor', name: 'Cursor', shortName: 'Cursor', icon: '⌨️', group: 'ai', geosite: 'cursor' },
  { key: 'copilot', name: 'GitHub Copilot', shortName: 'Copilot', icon: '🤖', group: 'ai', geosite: 'github-copilot' },
  { key: 'poe', name: 'Poe', shortName: 'Poe', icon: '💬', group: 'ai', geosite: 'poe' },
  { key: 'windsurf', name: 'Windsurf', shortName: 'Windsurf', icon: '🌊', group: 'ai', geosite: 'windsurf' },
  { key: 'deepseek', name: 'DeepSeek', shortName: 'DeepSeek', icon: '🐋', group: 'ai', geosite: 'deepseek' },
  { key: 'manus', name: 'Manus', shortName: 'Manus', icon: '✋', group: 'ai', geosite: 'manus' },
  { key: 'elevenlabs', name: 'ElevenLabs', shortName: 'ElevenLabs', icon: '🎙️', group: 'ai', geosite: 'elevenlabs' },
  // social (14)
  { key: 'telegram', name: 'Telegram', shortName: 'Telegram', icon: '✈️', group: 'social', geosite: 'telegram', geoip: 'telegram' },
  { key: 'x', name: 'X (Twitter)', shortName: 'X', icon: '𝕏', group: 'social', geosite: 'x', geoip: 'twitter' },
  { key: 'discord', name: 'Discord', shortName: 'Discord', icon: '🎮', group: 'social', geosite: 'discord' },
  { key: 'whatsapp', name: 'WhatsApp', shortName: 'WhatsApp', icon: '💬', group: 'social', geosite: 'whatsapp' },
  { key: 'instagram', name: 'Instagram', shortName: 'Instagram', icon: '📷', group: 'social', geosite: 'instagram' },
  { key: 'facebook', name: 'Facebook', shortName: 'Facebook', icon: '📘', group: 'social', geosite: 'facebook', geoip: 'facebook' },
  { key: 'reddit', name: 'Reddit', shortName: 'Reddit', icon: '👽', group: 'social', geosite: 'reddit' },
  { key: 'line', name: 'LINE', shortName: 'LINE', icon: '🟢', group: 'social', geosite: 'line' },
  { key: 'threads', name: 'Threads', shortName: 'Threads', icon: '@', group: 'social', geosite: 'threads' },
  { key: 'bluesky', name: 'Bluesky', shortName: 'Bluesky', icon: '🦋', group: 'social', geosite: 'bluesky' },
  { key: 'signal', name: 'Signal', shortName: 'Signal', icon: '🔒', group: 'social', geosite: 'signal' },
  { key: 'linkedin', name: 'LinkedIn', shortName: 'LinkedIn', icon: '💼', group: 'social', geosite: 'linkedin' },
  { key: 'pinterest', name: 'Pinterest', shortName: 'Pinterest', icon: '📌', group: 'social', geosite: 'pinterest' },
  { key: 'slack', name: 'Slack', shortName: 'Slack', icon: '#', group: 'social', geosite: 'slack' },
  // game (13: 1 aggregate + 12 individual)
  { key: 'games_all', name: '全部海外游戏', shortName: '全部海外游戏', icon: '✦', group: 'game', geosite: 'category-games-!cn', aggregate: true, countHint: 887 },
  { key: 'steam', name: 'Steam', shortName: 'Steam', icon: '🎮', group: 'game', geosite: 'steam' },
  { key: 'playstation', name: 'PlayStation', shortName: 'PlayStation', icon: '🎮', group: 'game', geosite: 'playstation', extraGeosites: ['sony'] },
  { key: 'xbox', name: 'Xbox Live', shortName: 'Xbox', icon: '🎮', group: 'game', geosite: 'xbox' },
  { key: 'nintendo', name: 'Nintendo', shortName: 'Nintendo', icon: '🕹️', group: 'game', geosite: 'nintendo' },
  { key: 'epicgames', name: 'Epic Games', shortName: 'Epic', icon: '🎮', group: 'game', geosite: 'epicgames' },
  { key: 'riot', name: 'Riot Games', shortName: 'Riot', icon: '⚔️', group: 'game', geosite: 'riot' },
  { key: 'blizzard', name: 'Blizzard / 战网', shortName: '战网', icon: '❄️', group: 'game', geosite: 'blizzard' },
  { key: 'ea', name: 'EA / Origin', shortName: 'EA', icon: '🎮', group: 'game', geosite: 'ea' },
  { key: 'ubisoft', name: 'Ubisoft', shortName: 'Ubisoft', icon: '🌀', group: 'game', geosite: 'ubisoft' },
  { key: 'roblox', name: 'Roblox', shortName: 'Roblox', icon: '🧱', group: 'game', geosite: 'roblox' },
  { key: 'hoyoverse', name: 'HoYoverse 国际', shortName: '米哈游', icon: '✨', group: 'game', geosite: 'hoyoverse' },
  { key: 'supercell', name: 'Supercell', shortName: 'Supercell', icon: '🛡️', group: 'game', geosite: 'supercell' },
  // dev (13: 1 aggregate + 12 individual)
  { key: 'dev_all', name: '全部开发平台', shortName: '全部开发平台', icon: '✦', group: 'dev', geosite: 'category-dev', aggregate: true, countHint: 701 },
  { key: 'github', name: 'GitHub', shortName: 'GitHub', icon: '🐙', group: 'dev', geosite: 'github' },
  { key: 'google', name: 'Google 服务', shortName: 'Google', icon: '🔍', group: 'dev', geosite: 'google', legacyGeoip: 'google' },
  { key: 'docker', name: 'Docker', shortName: 'Docker', icon: '🐳', group: 'dev', geosite: 'docker' },
  { key: 'huggingface', name: 'Hugging Face', shortName: 'HuggingFace', icon: '🤗', group: 'dev', geosite: 'huggingface' },
  { key: 'cloudflare', name: 'Cloudflare', shortName: 'Cloudflare', icon: '☁️', group: 'dev', geosite: 'cloudflare', legacyGeoip: 'cloudflare' },
  { key: 'aws', name: 'AWS', shortName: 'AWS', icon: '☁️', group: 'dev', geosite: 'aws' },
  { key: 'azure', name: 'Microsoft Azure', shortName: 'Azure', icon: '☁️', group: 'dev', geosite: 'azure' },
  { key: 'vercel', name: 'Vercel', shortName: 'Vercel', icon: '▲', group: 'dev', geosite: 'vercel' },
  { key: 'gitlab', name: 'GitLab', shortName: 'GitLab', icon: '🦊', group: 'dev', geosite: 'gitlab' },
  { key: 'jetbrains', name: 'JetBrains', shortName: 'JetBrains', icon: '🛠️', group: 'dev', geosite: 'jetbrains' },
  { key: 'npmjs', name: 'npm', shortName: 'npm', icon: '📦', group: 'dev', geosite: 'npmjs' },
  { key: 'tailscale', name: 'Tailscale', shortName: 'Tailscale', icon: '🔗', group: 'dev', geosite: 'tailscale' },
  // office (10)
  { key: 'apple', name: 'Apple 服务', shortName: 'Apple', icon: '🍎', group: 'office', geosite: 'apple' },
  { key: 'icloud', name: 'iCloud', shortName: 'iCloud', icon: '☁️', group: 'office', geosite: 'icloud' },
  { key: 'microsoft', name: 'Microsoft 365', shortName: 'Microsoft', icon: '🪟', group: 'office', geosite: 'microsoft' },
  { key: 'onedrive', name: 'OneDrive', shortName: 'OneDrive', icon: '☁️', group: 'office', geosite: 'onedrive' },
  { key: 'notion', name: 'Notion', shortName: 'Notion', icon: '📝', group: 'office', geosite: 'notion' },
  { key: 'figma', name: 'Figma', shortName: 'Figma', icon: '🎨', group: 'office', geosite: 'figma' },
  { key: 'dropbox', name: 'Dropbox', shortName: 'Dropbox', icon: '📦', group: 'office', geosite: 'dropbox' },
  { key: 'adobe', name: 'Adobe Creative', shortName: 'Adobe', icon: '🎨', group: 'office', geosite: 'adobe' },
  { key: 'canva', name: 'Canva', shortName: 'Canva', icon: '🖌️', group: 'office', geosite: 'canva' },
  { key: 'bitwarden', name: 'Bitwarden', shortName: 'Bitwarden', icon: '🔐', group: 'office', geosite: 'bitwarden' },
  // finance (14: 2 aggregates + 12 individual)
  { key: 'crypto_all', name: '加密聚合', shortName: '加密聚合', icon: '₿', group: 'finance', geosite: 'category-cryptocurrency', aggregate: true, countHint: 247 },
  { key: 'scholar_all', name: '海外学术', shortName: '海外学术', icon: '🎓', group: 'finance', geosite: 'category-scholar-!cn', aggregate: true, countHint: 466 },
  { key: 'binance', name: 'Binance 币安', shortName: '币安', icon: '🟡', group: 'finance', geosite: 'binance' },
  { key: 'okx', name: 'OKX 欧易', shortName: 'OKX', icon: '⚫', group: 'finance', geosite: 'okx' },
  { key: 'bybit', name: 'Bybit', shortName: 'Bybit', icon: '🟡', group: 'finance', geosite: 'bybit' },
  { key: 'paypal', name: 'PayPal', shortName: 'PayPal', icon: '💳', group: 'finance', geosite: 'paypal' },
  { key: 'stripe', name: 'Stripe', shortName: 'Stripe', icon: '💳', group: 'finance', geosite: 'stripe' },
  { key: 'wise', name: 'Wise', shortName: 'Wise', icon: '💱', group: 'finance', geosite: 'wise' },
  { key: 'amazon', name: 'Amazon', shortName: 'Amazon', icon: '📦', group: 'finance', geosite: 'amazon' },
  { key: 'ebay', name: 'eBay', shortName: 'eBay', icon: '🛒', group: 'finance', geosite: 'ebay' },
  { key: 'shopee', name: 'Shopee', shortName: 'Shopee', icon: '🛍️', group: 'finance', geosite: 'shopee' },
  { key: 'airbnb', name: 'Airbnb', shortName: 'Airbnb', icon: '🏠', group: 'finance', geosite: 'airbnb' },
  { key: 'speedtest', name: 'Speedtest 测速', shortName: 'Speedtest', icon: '⏱️', group: 'finance', geosite: 'category-speedtest' },
  { key: 'bloomberg', name: 'Bloomberg', shortName: 'Bloomberg', icon: '📈', group: 'finance', geosite: 'bloomberg' },
  // cn (16: 1 aggregate + 15 individual)
  { key: 'cn_all', name: '全部国内域名', shortName: '全部国内域名', icon: '🇨🇳', group: 'cn', geosite: 'cn', aggregate: true, countHint: 109489 },
  { key: 'tencent', name: '腾讯 (微信/QQ)', shortName: '腾讯/微信', icon: '💬', group: 'cn', geosite: 'tencent' },
  { key: 'alibaba', name: '阿里 (淘宝/支付宝)', shortName: '阿里/淘宝', icon: '🛒', group: 'cn', geosite: 'alibaba' },
  { key: 'douyin', name: '抖音', shortName: '抖音', icon: '🎵', group: 'cn', geosite: 'douyin' },
  { key: 'hongguo', name: '红果免费短剧', shortName: '红果短剧', icon: '🎬', group: 'cn', geosite: 'fqnovel' },
  { key: 'bilibili', name: 'B站 (Bilibili)', shortName: 'B站', icon: '📺', group: 'cn', geosite: 'bilibili' },
  { key: 'xiaohongshu', name: '小红书', shortName: '小红书', icon: '📕', group: 'cn', geosite: 'xiaohongshu' },
  { key: 'jd', name: '京东', shortName: '京东', icon: '🐶', group: 'cn', geosite: 'jd' },
  { key: 'pinduoduo', name: '拼多多', shortName: '拼多多', icon: '🛍️', group: 'cn', geosite: 'pinduoduo' },
  { key: 'meituan', name: '美团', shortName: '美团', icon: '🦘', group: 'cn', geosite: 'meituan' },
  { key: 'zhihu', name: '知乎', shortName: '知乎', icon: '📘', group: 'cn', geosite: 'zhihu' },
  { key: 'iqiyi', name: '爱奇艺', shortName: '爱奇艺', icon: '🎬', group: 'cn', geosite: 'iqiyi' },
  { key: 'netease', name: '网易 / 云音乐', shortName: '网易云', icon: '🎵', group: 'cn', geosite: 'netease' },
  { key: 'baidu', name: '百度', shortName: '百度', icon: '🐾', group: 'cn', geosite: 'baidu' },
  { key: 'kuaishou', name: '快手', shortName: '快手', icon: '📹', group: 'cn', geosite: 'kuaishou' },
  { key: 'feishu', name: '飞书', shortName: '飞书', icon: '🕊️', group: 'cn', geosite: 'feishu' },
]

export const CURATED_GEOSITE_TAGS = new Set(
  granularServices.flatMap((s) => [s.geosite, ...(s.extraGeosites || [])])
)

const AGGREGATE_GEOSITE_TAGS = new Set(
  granularServices.filter((s) => s.aggregate).flatMap((s) => [s.geosite, ...(s.extraGeosites || [])])
)

// Shipped /var/lib/flit/geosite.dat domain counts for deterministic LPM-like specificity ordering
// (subsets always have strictly smaller cardinality than supersets, e.g. youtube 178 < google 1081).
const DEFAULT_GEOSITE_COUNTS = Object.freeze({
  abema: 21, adobe: 260, airbnb: 83, alibaba: 468, amazon: 250, anthropic: 21, apple: 1673,
  aws: 80, azure: 154, bahamut: 5, baidu: 132, bilibili: 53, binance: 45, bitwarden: 5,
  blizzard: 25, bloomberg: 61, bluesky: 3, bybit: 22, canva: 6, 'category-ai-!cn': 228,
  'category-cryptocurrency': 247, 'category-dev': 701, 'category-emby': 83,
  'category-games-!cn': 887, 'category-porn': 6661, 'category-scholar-!cn': 466,
  'category-speedtest': 329, cloudflare: 76, cn: 109489, cursor: 5, deepseek: 2, discord: 28,
  disney: 225, dmm: 18, docker: 6, douyin: 71, dropbox: 25, ea: 165, ebay: 363, elevenlabs: 3,
  epicgames: 33, facebook: 397, feishu: 43, figma: 1, fqnovel: 47, github: 66, 'github-copilot': 7,
  gitlab: 5, google: 1081, 'google-gemini': 50, hbo: 65, hoyoverse: 9, huggingface: 3,
  hulu: 48, icloud: 53, instagram: 74, iqiyi: 20, jd: 255, jetbrains: 24, kuaishou: 40,
  line: 20, linkedin: 12, manus: 2, meituan: 19, microsoft: 762, netease: 55, netflix: 28,
  niconico: 10, nintendo: 124, notion: 7, now: 6, npmjs: 3, okx: 10, onedrive: 11, openai: 29,
  paypal: 245, perplexity: 5, pinduoduo: 7, pinterest: 52, pixiv: 11, playstation: 5, plex: 4,
  poe: 2, primevideo: 24, reddit: 12, riot: 54, roblox: 51, shopee: 21, signal: 8, slack: 11,
  sony: 120, spotify: 28, steam: 61, stripe: 8, supercell: 23, tailscale: 3, telegram: 21,
  tencent: 689, threads: 2, tiktok: 40, tvb: 14, twitch: 35, ubisoft: 31, vercel: 27, viu: 7,
  whatsapp: 11, windsurf: 4, wise: 2, x: 28, xai: 5, xbox: 42, xiaohongshu: 12, youtube: 178,
  zhihu: 6,
})

const DEFAULT_GEOIP_SCORES = Object.freeze({
  telegram: 21,
  netflix: 28,
  twitter: 28,
  facebook: 397,
})

function isAggregateGeositeTag(tag) {
  const t = String(tag || '').trim().toLowerCase()
  if (!t) return false
  return (
    AGGREGATE_GEOSITE_TAGS.has(t) ||
    t === 'cn' ||
    t === 'private' ||
    t.startsWith('category-') ||
    t.startsWith('geolocation-') ||
    t.startsWith('tld-')
  )
}

function buildTagCountLookup(tagCounts) {
  if (!tagCounts) return null
  if (tagCounts instanceof Map) return tagCounts
  const map = new Map()
  if (Array.isArray(tagCounts)) {
    for (const item of tagCounts) {
      const k = String(item?.tag || '').trim().toLowerCase()
      const c = Number(item?.count)
      if (k && Number.isFinite(c) && c > 0) map.set(k, c)
    }
  } else if (typeof tagCounts === 'object') {
    for (const [rawK, rawV] of Object.entries(tagCounts)) {
      const k = String(rawK || '').trim().toLowerCase()
      const c = Number(rawV)
      if (k && Number.isFinite(c) && c > 0) map.set(k, c)
    }
  }
  return map.size > 0 ? map : null
}

function lookupGeositeCardinality(tag, countMap) {
  const t = String(tag || '').trim().toLowerCase()
  if (countMap && countMap.has(t)) return countMap.get(t)
  if (Object.prototype.hasOwnProperty.call(DEFAULT_GEOSITE_COUNTS, t)) {
    return DEFAULT_GEOSITE_COUNTS[t]
  }
  return isAggregateGeositeTag(t) ? 50000 : 500
}

function deviceRuleSpecificityRank(parsed, countMap) {
  if (!parsed || isDeviceBaseParsed(parsed)) {
    return { tier: 4, score: Number.MAX_SAFE_INTEGER }
  }
  if (parsed.suffixes.length > 0) {
    const minLabels = Math.min(...parsed.suffixes.map((s) => s.split('.').length))
    const minLen = Math.min(...parsed.suffixes.map((s) => s.length))
    return { tier: 0, score: -minLabels * 1000 - minLen }
  }
  if (parsed.tags.length > 0) {
    const hasAgg = parsed.tags.some(isAggregateGeositeTag)
    const maxCount = Math.max(...parsed.tags.map((t) => lookupGeositeCardinality(t, countMap)))
    return { tier: hasAgg ? 2 : 1, score: maxCount }
  }
  if (parsed.geoips.length > 0) {
    const maxScore = Math.max(
      ...parsed.geoips.map((g) => {
        const low = String(g || '').trim().toLowerCase()
        return DEFAULT_GEOIP_SCORES[low] ?? 1000
      })
    )
    return { tier: 3, score: maxScore }
  }
  return { tier: 4, score: Number.MAX_SAFE_INTEGER }
}

export function sortDeviceRulesBySpecificity(rules, tagCounts = null) {
  if (!Array.isArray(rules) || rules.length <= 1) return Array.isArray(rules) ? [...rules] : []
  const out = [...rules]
  const countMap = buildTagCountLookup(tagCounts)
  const slotsByDevice = new Map()
  for (let i = 0; i < out.length; i += 1) {
    const parsed = parseDeviceRule(out[i]?.expr)
    const devId = deviceRuleId(parsed)
    if (!devId) continue
    let bucket = slotsByDevice.get(devId)
    if (!bucket) {
      bucket = []
      slotsByDevice.set(devId, bucket)
    }
    const { tier, score } = deviceRuleSpecificityRank(parsed, countMap)
    bucket.push({ idx: i, rule: out[i], tier, score })
  }
  for (const bucket of slotsByDevice.values()) {
    if (bucket.length <= 1) continue
    const indices = bucket.map((b) => b.idx)
    bucket.sort((a, b) => a.tier - b.tier || a.score - b.score || a.idx - b.idx)
    for (let j = 0; j < indices.length; j += 1) {
      out[indices[j]] = bucket[j].rule
    }
  }
  return out
}

export const createServiceForm = () => Object.fromEntries([
  ...granularServices.map((s) => [s.key, 'none']), ['base', 'none'],
])

const MAC_RE = /^[\da-f]{2}(?::[\da-f]{2}){5}$/i
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

export function isValidMac(value) {
  return typeof value === 'string' && MAC_RE.test(value.trim())
}

export function isValidIp(value) {
  if (typeof value !== 'string') return false
  const s = value.trim()
  if (!s) return false
  if (IPV4_RE.test(s)) return true
  // Basic IPv6 validation (contains colons, valid hex groups, at most one ::)
  if (!s.includes(':') || !/^[0-9a-f:]+$/i.test(s)) return false
  const dbl = s.split('::')
  if (dbl.length > 2) return false
  const groups = s.split(':').filter((g) => g.length > 0)
  if (dbl.length === 1 && groups.length !== 8) return false
  if (dbl.length === 2 && groups.length > 7) return false
  return groups.every((g) => g.length <= 4)
}

export function normalizeDeviceTarget(targetOrId) {
  if (typeof targetOrId !== 'string') throw new Error('无效的设备标识')
  const raw = targetOrId.trim()
  if (raw.toLowerCase().startsWith('mac:')) {
    const mac = raw.slice(4).trim().toLowerCase()
    if (!isValidMac(mac)) throw new Error('无效的 MAC 地址')
    return { kind: 'mac', value: mac, id: `mac:${mac}`, exprPrefix: `mac('${mac}')` }
  }
  if (raw.toLowerCase().startsWith('ip:')) {
    const ip = raw.slice(3).trim().toLowerCase()
    if (!isValidIp(ip)) throw new Error('无效的 IP 地址')
    return { kind: 'ip', value: ip, id: `ip:${ip}`, exprPrefix: `sip('${ip}')` }
  }
  if (isValidMac(raw)) {
    const mac = raw.toLowerCase()
    return { kind: 'mac', value: mac, id: `mac:${mac}`, exprPrefix: `mac('${mac}')` }
  }
  if (isValidIp(raw)) {
    const ip = raw.toLowerCase()
    return { kind: 'ip', value: ip, id: `ip:${ip}`, exprPrefix: `sip('${ip}')` }
  }
  throw new Error('无效的 MAC 或 IP 地址')
}

export function deviceRuleId(parsed) {
  if (!parsed) return null
  if (parsed.mac) return `mac:${parsed.mac}`
  if (parsed.ip) return `ip:${parsed.ip}`
  return null
}

const GEOSITE_TERM_RE = /^geosite:[\w@.!:-]+$/
const GEOIP_TERM_RE = /^geoip:[\w@.-]+$/
const DOMAIN_SUFFIX_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i

function normalizeSuffixDomain(raw) {
  let clean = String(raw || '').trim().toLowerCase()
  clean = clean.replace(/^suffix:/i, '').replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].replace(/^\.+|\.+$/g, '')
  if (!DOMAIN_SUFFIX_RE.test(clean)) return ''
  return clean
}

function normalizeGeositeTag(raw) {
  const clean = String(raw || '').trim().toLowerCase().replace(/^geosite:/i, '')
  if (!clean || !/^[\w@.!:-]+$/.test(clean)) return ''
  return clean
}

// Only the complete, supported grammar is editable through device controls.
// Extra predicates, negation, mixed domain+dip or mixed geosite+suffix on one line and multiple MACs/IPs remain untouched.
export function parseDeviceRule(expr) {
  if (typeof expr !== 'string') return null
  const match = expr.trim().match(
    /^(mac|sip)\(\s*(['"]?)([^'"(),\s]+)\2\s*\)(?:\s*&&\s*(domain|dip)\(([^()]+)\))?$/i
  )
  if (!match) return null
  const fn = match[1].toLowerCase()
  const rawAddr = match[3].trim().toLowerCase()
  if (fn === 'mac' && !isValidMac(rawAddr)) return null
  if (fn === 'sip' && !isValidIp(rawAddr)) return null

  const kind = match[4]?.toLowerCase()
  let tags = []
  let geoips = []
  let suffixes = []
  if (kind) {
    const terms = match[5].split(',').map((s) => s.trim())
    if (!terms.length || terms.some((s) => !s)) return null
    if (kind === 'domain') {
      if (terms.every((s) => GEOSITE_TERM_RE.test(s))) {
        tags = terms.map((s) => s.slice(8))
      } else if (terms.every((s) => /^suffix:/i.test(s) && DOMAIN_SUFFIX_RE.test(s.slice(7)))) {
        suffixes = terms.map((s) => s.slice(7).toLowerCase())
      } else {
        return null
      }
    } else if (kind === 'dip') {
      if (terms.some((s) => !GEOIP_TERM_RE.test(s))) return null
      geoips = terms.map((s) => s.slice(6))
    } else {
      return null
    }
  }

  return fn === 'mac'
    ? { mac: rawAddr, tags, geoips, suffixes }
    : { ip: rawAddr, tags, geoips, suffixes }
}

export function matchesScenario(expr, scenario) {
  if (/\b(?:mac|sip)\s*\(/i.test(expr)) return false
  const normalize = (s) => s.replace(/\s+/g, '')
  return scenario.exprs.some((e) => normalize(expr) === normalize(e))
}

export function splitDeviceRules(rules, targetOrId) {
  const target = normalizeDeviceTarget(targetOrId)
  return rules.flatMap((r) => {
    const d = parseDeviceRule(r.expr)
    if (deviceRuleId(d) !== target.id) return [{ ...r }]
    if (d.tags.length >= 2) {
      return d.tags.map((tag) => ({ ...r, expr: `${target.exprPrefix} && domain(geosite:${tag})` }))
    }
    if (d.suffixes.length >= 2) {
      return d.suffixes.map((dom) => ({ ...r, expr: `${target.exprPrefix} && domain(suffix:${dom})` }))
    }
    if (d.geoips.length >= 2) {
      return d.geoips.map((tag) => ({ ...r, expr: `${target.exprPrefix} && dip(geoip:${tag})` }))
    }
    return [{ ...r }]
  })
}

/**
 * 判断一条路由规则是否属于必须置顶的系统/双核防回环保护规则
 * （如 pname(oxidns/mosdns/nexttrace)、网关本机 dip、局域网 :53 放行至 nftables 劫持、
 * 私网直连 dip(geoip:private)、QUIC UDP 443 直连以触发 quic-reject 秒回退 HTTP/2）。
 * 新插入的设备规则绝不能排在这些置顶保护规则之前，否则会破坏 OxiDNS 防回环、局域网访问或 QUIC 优化。
 */
export function isTopProtectionRule(rule) {
  if (!rule || rule.outbound !== 'direct') return false
  const expr = String(rule.expr ?? rule.expression ?? '').trim()
  if (!expr) return false
  if (/pname\([^)]*\b(?:mosdns|oxidns|nexttrace)\b/i.test(expr)) return true
  if (rule.must && /^pname\s*\(/i.test(expr)) return true
  if (rule.must && /^dip\s*\(\s*(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\s*\)$/i.test(expr)) return true
  if (/\bdport\s*\(\s*53\s*\)/i.test(expr) && (rule.must || /\bsip\s*\(/i.test(expr))) return true
  if (rule.must && /^dip\s*\(\s*geoip:private\s*\)$/i.test(expr)) return true
  if (rule.must && /l4proto\(\s*udp\s*\)/i.test(expr) && /dport\(\s*443\s*\)/i.test(expr)) return true
  return false
}

/**
 * 保证所有系统/双核置顶保护规则始终位于设备规则和普通分流规则之前，
 * 即使历史配置出现乱序，下次保存也会自动纠偏。
 */
export function enforceProtectionRuleOrder(rules, options = {}) {
  if (!Array.isArray(rules) || rules.length <= 1) return Array.isArray(rules) ? [...rules] : []
  const top = []
  const rest = []
  for (const r of rules) {
    if (isTopProtectionRule(r)) top.push(r)
    else rest.push(r)
  }
  return [...top, ...sortDeviceRulesBySpecificity(rest, options?.tagCounts)]
}

/**
 * 判断一条路由规则是否属于切换主模式时必须保留的底层保护规则
 * （包含置顶保护规则、私网直连、节点域名 direct(must)、QUIC UDP 443 直连）。
 */
export function isPreservedProtectionRule(rule) {
  if (!rule || rule.outbound !== 'direct') return false
  if (isTopProtectionRule(rule)) return true
  const expr = String(rule.expr ?? rule.expression ?? '').trim()
  if (rule.must && /^dip\s*\(/i.test(expr)) return true
  if (rule.must && /^domain\s*\(/i.test(expr)) return true
  if (rule.must && /l4proto\(\s*udp\s*\)/i.test(expr) && /dport\(\s*443\s*\)/i.test(expr)) return true
  return false
}

function findDeviceInsertIndex(rules) {
  let idx = 0
  while (idx < rules.length && (isTopProtectionRule(rules[idx]) || parseDeviceRule(rules[idx].expr))) {
    idx += 1
  }
  return idx
}

function isDeviceBaseParsed(d) {
  return !d.tags.length && !d.geoips.length && !d.suffixes.length
}

function keepDeviceBaseLast(next, targetId) {
  const bases = next.filter((r) => {
    const d = parseDeviceRule(r.expr)
    return deviceRuleId(d) === targetId && isDeviceBaseParsed(d)
  })
  const lastService = next.findLastIndex((r) => {
    const d = parseDeviceRule(r.expr)
    return deviceRuleId(d) === targetId && !isDeviceBaseParsed(d)
  })
  if (lastService >= 0 && bases.some((r) => next.indexOf(r) < lastService)) {
    const filtered = next.filter((r) => !bases.includes(r))
    const after = filtered.findLastIndex((r) => deviceRuleId(parseDeviceRule(r.expr)) === targetId) + 1
    filtered.splice(after, 0, ...bases)
    return filtered
  }
  return next
}

export function updateDeviceService(rules, targetOrId, serviceKey, outbound) {
  const target = normalizeDeviceTarget(targetOrId)
  const svc = granularServices.find((s) => s.key === serviceKey)
  if (serviceKey !== 'base' && !svc) throw new Error('未知服务')
  const svcTags = svc ? [svc.geosite, ...(svc.extraGeosites || [])] : []
  let next = splitDeviceRules(rules, target.id)
  const isTarget = (r) => {
    const d = parseDeviceRule(r.expr)
    if (deviceRuleId(d) !== target.id) return false
    if (serviceKey === 'base') return isDeviceBaseParsed(d)
    return (
      (d.tags.length === 1 && svcTags.includes(d.tags[0])) ||
      (Boolean(svc.geoip) && d.geoips.length === 1 && d.geoips[0] === svc.geoip) ||
      (Boolean(svc.legacyGeoip) && d.geoips.length === 1 && d.geoips[0] === svc.legacyGeoip)
    )
  }
  let index = next.findIndex(isTarget)
  const previous = index >= 0 ? next[index] : undefined
  next = next.filter((r) => !isTarget(r))
  if (outbound !== 'none') {
    if (index < 0) {
      const lastDevIdx = next.findLastIndex((r) => deviceRuleId(parseDeviceRule(r.expr)) === target.id)
      index = lastDevIdx >= 0 ? lastDevIdx + 1 : findDeviceInsertIndex(next)
    }
    const must = previous?.must ?? true
    if (serviceKey === 'base') {
      next.splice(index, 0, {
        ...previous,
        expr: target.exprPrefix,
        outbound,
        must,
      })
    } else {
      const inserted = svcTags.map((tag) => ({
        ...previous,
        expr: `${target.exprPrefix} && domain(geosite:${tag})`,
        outbound,
        must,
      }))
      if (svc.geoip) {
        inserted.push({
          ...previous,
          expr: `${target.exprPrefix} && dip(geoip:${svc.geoip})`,
          outbound,
          must,
        })
      }
      next.splice(index, 0, ...inserted)
    }
  }
  next = keepDeviceBaseLast(next, target.id)
  return enforceProtectionRuleOrder(next)
}

/**
 * 提取指定设备上非 112 预设目录的自定义 geosite 标签规则与自定义域名后缀规则。
 */
export function extractDeviceCustomRules(rules, targetOrId) {
  const target = normalizeDeviceTarget(targetOrId)
  const out = []
  const seen = new Set()
  for (const r of rules || []) {
    const d = parseDeviceRule(r?.expr)
    if (deviceRuleId(d) !== target.id) continue
    for (const tag of d.tags) {
      if (CURATED_GEOSITE_TAGS.has(tag)) continue
      const id = `geosite:${tag}`
      if (seen.has(id)) continue
      seen.add(id)
      out.push({ id, type: 'geosite', value: tag, outbound: r.outbound })
    }
    for (const dom of d.suffixes) {
      const id = `suffix:${dom}`
      if (seen.has(id)) continue
      seen.add(id)
      out.push({ id, type: 'suffix', value: dom, outbound: r.outbound })
    }
  }
  return out
}

/**
 * 写入、修改或删除单设备的自定义 geosite 标签 / 域名后缀规则（自动维持 base 置底与保护规则置顶）。
 */
export function updateDeviceCustomRule(rules, targetOrId, { type, value } = {}, outbound = 'none') {
  const target = normalizeDeviceTarget(targetOrId)
  const kind = type === 'suffix' ? 'suffix' : 'geosite'
  const cleanVal = kind === 'suffix' ? normalizeSuffixDomain(value) : normalizeGeositeTag(value)
  if (!cleanVal) {
    throw new Error(kind === 'suffix' ? '无效的域名格式（如 emby.myhome.com）' : '无效的 geosite 标签名')
  }
  let next = splitDeviceRules(rules, target.id)
  const isTarget = (r) => {
    const d = parseDeviceRule(r.expr)
    if (deviceRuleId(d) !== target.id) return false
    if (kind === 'suffix') return d.suffixes.length === 1 && d.suffixes[0] === cleanVal
    return d.tags.length === 1 && d.tags[0] === cleanVal
  }
  let index = next.findIndex(isTarget)
  const previous = index >= 0 ? next[index] : undefined
  next = next.filter((r) => !isTarget(r))
  if (outbound !== 'none') {
    if (index < 0) {
      const lastDevIdx = next.findLastIndex((r) => deviceRuleId(parseDeviceRule(r.expr)) === target.id)
      index = lastDevIdx >= 0 ? lastDevIdx + 1 : findDeviceInsertIndex(next)
    }
    const must = previous?.must ?? true
    next.splice(index, 0, {
      ...previous,
      expr: `${target.exprPrefix} && domain(${kind}:${cleanVal})`,
      outbound,
      must,
    })
  }
  next = keepDeviceBaseLast(next, target.id)
  return enforceProtectionRuleOrder(next)
}

/**
 * 批量更新指定设备的多个细分平台走向（一次写入保证原子性，且 base 规则始终位于最后）。
 */
export function updateDeviceServiceBatch(rules, targetOrId, serviceKeys = [], outbound = 'none') {
  const keys = Array.from(new Set((serviceKeys || []).filter(Boolean)))
  let next = Array.isArray(rules) ? rules.map((r) => ({ ...r })) : []
  for (const key of keys) {
    next = updateDeviceService(next, targetOrId, key, outbound)
  }
  return next
}

const AUTO_DEVICE_IP_RE = /^设备\s*\(\s*(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]+)\s*\)$/i

/**
 * 判断存储的设备名称是否属于旧版自动生成的 "设备 (x.x.x.x)" 占位名。
 * 此类自动名会在 DHCP 变 IP 后造成标题与真实 IP 错位，不应覆盖最新在线 IP。
 */
export function isAutoDeviceIpLabel(label) {
  const raw = String(label || '').trim()
  if (!raw) return false
  return AUTO_DEVICE_IP_RE.test(raw)
}

/**
 * 解析设备展示名称：
 * - 用户自定义的真实备注优先（过滤旧版自动生成的 "设备 (旧IP)" 错位占位名）
 * - 无自定义备注时，优先展示当前实时 IP，其次 MAC，避免重复套娃
 */
export function resolveDeviceDisplayName({ storedName = '', ip = '', mac = '', kind = 'mac' } = {}) {
  const cleaned = String(storedName || '').trim()
  if (cleaned && !isAutoDeviceIpLabel(cleaned)) {
    return { name: cleaned, isCustom: true }
  }
  const liveIp = String(ip || '').trim()
  const liveMac = String(mac || '').trim().toLowerCase()
  if (liveIp) return { name: liveIp, isCustom: false }
  if (liveMac) return { name: liveMac, isCustom: false }
  return { name: kind === 'ip' ? '未知 IP 终端' : '未知终端', isCustom: false }
}

/**
 * 过滤下拉选项中的重复 value，防止代理池/直连在同一下拉框重复出现。
 */
export function dedupeOutboundOptions(options = []) {
  const seen = new Set()
  const out = []
  for (const opt of options || []) {
    if (!opt || opt.value == null) continue
    const key = String(opt.value)
    if (seen.has(key)) continue
    seen.add(key)
    out.push(opt)
  }
  return out
}

export const BUILTIN_OUTBOUNDS = new Set([
  'direct',
  'block',
  'reject',
  'reject(rst)',
  'reject(icmp)',
  'must_direct',
  'must_rules',
])

export function isRejectOutbound(outbound) {
  const s = String(outbound || '').trim().toLowerCase()
  return s === 'reject' || s === 'reject(rst)' || s === 'reject(icmp)'
}

export function formatRejectOutboundLabel(outbound) {
  const s = String(outbound || '').trim().toLowerCase()
  if (s === 'reject') return '快速拒绝'
  if (s === 'reject(rst)') return 'RST 拒绝'
  if (s === 'reject(icmp)') return 'ICMP 拒绝'
  return ''
}

export function parseOutboundSpec(raw) {
  const s = String(raw || '').trim()
  if (!s) return { outbound: 'direct', must: false }

  // Match reject(...)(must) or reject(...)
  const rejectTwoGroup = s.match(/^reject\s*\(\s*([^()]+?)\s*\)\s*\(\s*must\s*\)$/i)
  if (rejectTwoGroup) {
    const opt = rejectTwoGroup[1].trim().toLowerCase()
    if (opt === 'rst' || opt === 'icmp') {
      return { outbound: `reject(${opt})`, must: true }
    }
  }

  const rejectOneGroup = s.match(/^reject\s*\(\s*([^()]+?)\s*\)$/i)
  if (rejectOneGroup) {
    const parts = rejectOneGroup[1]
      .split(',')
      .map((p) => p.trim().replace(/^['"]|['"]$/g, '').toLowerCase())
      .filter(Boolean)
    let mode = ''
    let must = false
    let valid = parts.length > 0
    for (const p of parts) {
      if (p === 'must' && !must) {
        must = true
      } else if ((p === 'rst' || p === 'icmp') && !mode) {
        mode = p
      } else {
        valid = false
        break
      }
    }
    if (valid) {
      return { outbound: mode ? `reject(${mode})` : 'reject', must }
    }
  }

  if (s.toLowerCase() === 'reject') {
    return { outbound: 'reject', must: false }
  }

  const must = /\(\s*must\s*\)\s*$/i.test(s)
  const outbound = must ? s.replace(/\(\s*must\s*\)\s*$/i, '').trim() : s
  return { outbound, must }
}

export function formatDaeOutboundTarget(outbound, must = false) {
  const clean = String(outbound || '').trim()
  if (!must) return clean
  const low = clean.toLowerCase()
  if (low === 'reject(rst)' || low === 'reject(icmp)') {
    return `${low}(must)`
  }
  if (low === 'reject') {
    return 'reject(must)'
  }
  return `${clean}(must)`
}

export function parseRoutingDae(text, defaultProxy = 'Proxy') {
  if (!text) return { rules: [], fallback: defaultProxy, header: '' }
  const firstLine = text.split('\n')[0]?.trim() || ''
  const header = firstLine.startsWith('#') ? firstLine : ''
  const m = text.match(/routing\s*\{([\s\S]*?)\}/)
  if (!m) return { rules: [], fallback: defaultProxy, header }
  const rules = []
  let fallback = defaultProxy
  for (const line of m[1].split('\n')) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    let code = trimmed
    let comment = ''
    const hashIdx = trimmed.indexOf('#')
    if (hashIdx >= 0) {
      code = trimmed.slice(0, hashIdx).trim()
      comment = trimmed.slice(hashIdx).trim()
    }
    if (!code) continue
    if (code.startsWith('fallback:') || code.startsWith('default:')) {
      const fbRaw = code.slice(code.indexOf(':') + 1).trim()
      fallback = parseOutboundSpec(fbRaw).outbound || defaultProxy
      continue
    }
    const parts = code.split('->')
    if (parts.length === 2) {
      const expr = parts[0].trim()
      const { outbound, must } = parseOutboundSpec(parts[1])
      rules.push(comment ? { expr, outbound, must, comment } : { expr, outbound, must })
    }
  }
  return { rules, fallback, header }
}

export function generateRoutingDae(rules, fallback = 'Proxy', header = '') {
  const topComment = header || '# managed: routing rules'
  const lines = [topComment, 'routing {']
  for (const r of rules) {
    const targetStr = formatDaeOutboundTarget(r.outbound, Boolean(r.must))
    const commentStr = r.comment ? ` ${r.comment}` : ''
    lines.push(`    ${r.expr} -> ${targetStr}${commentStr}`)
  }
  lines.push(`    fallback: ${formatDaeOutboundTarget(fallback, false)}`)
  lines.push('}\n')
  return lines.join('\n')
}

export async function waitForSave(result, waitOperation) {
  if (result?.state === 'applied' && !result.operation_id) return result
  const id = result?.operation_id
  if (!id) throw new Error('保存响应缺少 operation ID，无法确认生效')
  const op = await waitOperation(id)
  if (op?.status !== 'succeeded') throw new Error(op?.error?.message || `保存操作未成功（${op?.status || 'unknown'}）`)
  return op
}
