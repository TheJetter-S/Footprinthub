// =============================================================================
// FootprintHub — Bundled Local Platform Icons (simple-icons + Letter Fallback)
// =============================================================================
// Renders bundled SVG icons from `simple-icons` locally with zero external
// runtime hotlinking, falling back to deterministic colored letter avatars.
// =============================================================================

import {
  siAirbnb,
  siApple,
  siAsana,
  siBinance,
  siBitbucket,
  siBluesky,
  siCloudflare,
  siCodecademy,
  siCoinbase,
  siCoursera,
  siDigitalocean,
  siDiscord,
  siDocker,
  siDropbox,
  siDuolingo,
  siEbay,
  siEdx,
  siEpicgames,
  siEtsy,
  siFacebook,
  siFigma,
  siGithub,
  siGitlab,
  siGmail,
  siGoodreads,
  siGravatar,
  siHackerrank,
  siHaveibeenpwned,
  siHubspot,
  siHuggingface,
  siIndeed,
  siInstagram,
  siJira,
  siKaggle,
  siKeybase,
  siLeetcode,
  siMastodon,
  siMedium,
  siNetflix,
  siNetlify,
  siNotion,
  siNpm,
  siPatreon,
  siPaypal,
  siPinterest,
  siPlaystation,
  siProton,
  siPypi,
  siReddit,
  siReplit,
  siRoblox,
  siRubygems,
  siRust,
  siShopify,
  siSoundcloud,
  siSpotify,
  siStackexchange,
  siStackoverflow,
  siSteam,
  siStrava,
  siStripe,
  siSubstack,
  siTelegram,
  siThreads,
  siTiktok,
  siTrello,
  siTwitch,
  siUber,
  siUbuntu,
  siUdemy,
  siVercel,
  siVimeo,
  siWordpress,
  siX,
  siYoutube,
  siZapier,
  siZoom,
  type SimpleIcon,
} from 'simple-icons'

const ICON_MAP: Record<string, SimpleIcon> = {
  github: siGithub,
  gitlab: siGitlab,
  gravatar: siGravatar,
  gravatar_reg: siGravatar,
  duolingo: siDuolingo,
  reddit: siReddit,
  stackoverflow: siStackoverflow,
  stackexchange: siStackexchange,
  keybase: siKeybase,
  medium: siMedium,
  spotify: siSpotify,
  youtube: siYoutube,
  instagram: siInstagram,
  x: siX,
  x_twitter: siX,
  twitter: siX,
  pinterest: siPinterest,
  twitch: siTwitch,
  steam: siSteam,
  discord: siDiscord,
  dropbox: siDropbox,
  zoom: siZoom,
  figma: siFigma,
  asana: siAsana,
  coursera: siCoursera,
  hackerrank: siHackerrank,
  etsy: siEtsy,
  zapier: siZapier,
  gmail: siGmail,
  proton: siProton,
  bitbucket: siBitbucket,
  replit: siReplit,
  huggingface: siHuggingface,
  kaggle: siKaggle,
  leetcode: siLeetcode,
  npm: siNpm,
  pypi: siPypi,
  docker: siDocker,
  dockerhub: siDocker,
  wordpress: siWordpress,
  patreon: siPatreon,
  substack: siSubstack,
  soundcloud: siSoundcloud,
  vimeo: siVimeo,
  notion: siNotion,
  trello: siTrello,
  jira: siJira,
  hubspot: siHubspot,
  udemy: siUdemy,
  edx: siEdx,
  codecademy: siCodecademy,
  playstation: siPlaystation,
  epicgames: siEpicgames,
  roblox: siRoblox,
  ebay: siEbay,
  shopify: siShopify,
  paypal: siPaypal,
  stripe: siStripe,
  coinbase: siCoinbase,
  binance: siBinance,
  netflix: siNetflix,
  goodreads: siGoodreads,
  strava: siStrava,
  airbnb: siAirbnb,
  uber: siUber,
  cloudflare: siCloudflare,
  vercel: siVercel,
  netlify: siNetlify,
  digitalocean: siDigitalocean,
  ubuntu: siUbuntu,
  ubuntu_keyserver: siUbuntu,
  haveibeenpwned: siHaveibeenpwned,
  xposedornot: siHaveibeenpwned,
  hibp: siHaveibeenpwned,
  hibp_passwords: siHaveibeenpwned,
  telegram: siTelegram,
  tiktok: siTiktok,
  facebook: siFacebook,
  mastodon: siMastodon,
  bluesky: siBluesky,
  threads: siThreads,
  indeed: siIndeed,
  apple: siApple,
  rust: siRust,
  crates_io: siRust,
  rubygems: siRubygems,
}

const FALLBACK_COLORS = [
  '#6366F1',
  '#10B981',
  '#F59E0B',
  '#EC4899',
  '#06B6D4',
  '#8B5CF6',
  '#EF4444',
  '#14B8A6',
]

function hashColor(name: string): string {
  let h = 0
  for (let i = 0; i < name.length; i += 1) {
    h = (h * 31 + name.charCodeAt(i)) >>> 0
  }
  return FALLBACK_COLORS[h % FALLBACK_COLORS.length]
}

export function getPlatformAccentColor(platformId?: string, platformName?: string): string {
  const key = (platformId || platformName || '').toLowerCase().replace(/[^a-z0-9_]+/g, '_')
  const icon = ICON_MAP[key] || ICON_MAP[key.replace(/_/g, '')]
  if (icon) {
    // Ensure dark brand colors remain legible on dark UI
    const hex = `#${icon.hex}`
    return icon.hex === '181717' || icon.hex === '000000' ? '#A1A1AA' : hex
  }
  return hashColor(platformName || platformId || 'platform')
}

interface PlatformIconProps {
  icon?: string
  platformId?: string
  platformName: string
  size?: number
}

export default function PlatformIcon({
  icon,
  platformId,
  platformName,
  size = 22,
}: PlatformIconProps) {
  const candidates = [
    (icon || '').toLowerCase().replace(/[^a-z0-9_]+/g, '_'),
    (platformId || '').toLowerCase().replace(/[^a-z0-9_]+/g, '_'),
    platformName.toLowerCase().replace(/[^a-z0-9_]+/g, '_'),
    platformName.toLowerCase().replace(/[^a-z0-9]+/g, ''),
  ]
  const found: SimpleIcon | undefined = candidates.map((k) => ICON_MAP[k]).find(Boolean)

  if (found) {
    const fill = found.hex === '181717' || found.hex === '000000' ? '#E4E4E7' : `#${found.hex}`
    return (
      <div
        className="rounded-lg bg-zinc-900 border border-zinc-800 flex items-center justify-center flex-shrink-0"
        style={{ width: size + 12, height: size + 12 }}
        title={found.title}
      >
        <svg
          role="img"
          viewBox="0 0 24 24"
          width={size * 0.78}
          height={size * 0.78}
          fill={fill}
          aria-label={platformName}
        >
          <path d={found.path} />
        </svg>
      </div>
    )
  }

  const bg = hashColor(platformName)
  const initials = platformName.trim().slice(0, 2).toUpperCase() || '?'
  return (
    <div
      className="rounded-lg flex items-center justify-center font-bold text-white flex-shrink-0 border border-white/10"
      style={{
        width: size + 12,
        height: size + 12,
        backgroundColor: `${bg}28`,
        color: bg,
        fontSize: Math.max(10, Math.round(size * 0.48)),
      }}
      title={platformName}
    >
      {initials}
    </div>
  )
}
