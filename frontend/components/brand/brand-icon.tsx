"use client"

import * as React from "react"
import { Box, Cog, Cable, Globe, Radio, Sparkles, Cloud, Shield, KeyRound, FileJson, Server, Terminal } from "lucide-react"

// ── @lobehub/icons — AI/LLM brands ───────────────────────────────────────────
// Tree-shakable; each import is a single SVG path.  Avatar variants need a
// peer dep; we use the bare component which paints in currentColor by
// default for Mono brands (OpenAI, Anthropic) and uses canonical brand
// colours for Color variants (LangChain, Gemini, Llama).
import LobeOpenAI from "@lobehub/icons/es/OpenAI"
import LobeAnthropic from "@lobehub/icons/es/Anthropic"
import LobeClaude from "@lobehub/icons/es/Claude"
import LobeClaudeCode from "@lobehub/icons/es/ClaudeCode"
import LobeCodex from "@lobehub/icons/es/Codex"
// AI coding agents / IDE-CLIs / app-builder brands.  Product brand
// recognition is HIGHER fidelity than provider brand for these
// (operators reading "claude-code-cli" don't want to see the generic
// Claude flower, they want the Claude Code CLI mark).
import LobeCursor from "@lobehub/icons/es/Cursor"
import LobeCline from "@lobehub/icons/es/Cline"
import LobeWindsurf from "@lobehub/icons/es/Windsurf"
import LobeOpenHands from "@lobehub/icons/es/OpenHands"
import LobeReplit from "@lobehub/icons/es/Replit"
import LobeCopilot from "@lobehub/icons/es/Copilot"
import LobeGithubCopilot from "@lobehub/icons/es/GithubCopilot"
import LobeGeminiCLI from "@lobehub/icons/es/GeminiCLI"
import LobeRooCode from "@lobehub/icons/es/RooCode"
import LobeJunie from "@lobehub/icons/es/Junie"
import LobeTrae from "@lobehub/icons/es/Trae"
import LobeLovable from "@lobehub/icons/es/Lovable"
import LobeV0 from "@lobehub/icons/es/V0"
import LobePhind from "@lobehub/icons/es/Phind"
import LobeGemini from "@lobehub/icons/es/Gemini"
import LobeMeta from "@lobehub/icons/es/Meta"
import LobeMistral from "@lobehub/icons/es/Mistral"
import LobeCohere from "@lobehub/icons/es/Cohere"
import LobeDeepSeek from "@lobehub/icons/es/DeepSeek"
import LobeQwen from "@lobehub/icons/es/Qwen"
import LobeGroq from "@lobehub/icons/es/Groq"
import LobeOllama from "@lobehub/icons/es/Ollama"
import LobeLangChain from "@lobehub/icons/es/LangChain"
import LobeLangGraph from "@lobehub/icons/es/LangGraph"
import LobeCrewAI from "@lobehub/icons/es/CrewAI"
import LobeLlamaIndex from "@lobehub/icons/es/LlamaIndex"
import LobeMicrosoft from "@lobehub/icons/es/Microsoft"
import LobeGoogle from "@lobehub/icons/es/Google"
import LobeAlibaba from "@lobehub/icons/es/Alibaba"
import LobeAws from "@lobehub/icons/es/Aws"
import LobeAzure from "@lobehub/icons/es/Azure"

// ── simple-icons via @icons-pack/react-simple-icons — SaaS brands ────────────
// Note: Slack, AWS, Azure, GCP brand marks were pulled from simple-icons
// (or were never present) so we route those through @lobehub or a Lucide
// fallback (MessageSquare for Slack).
import {
  SiSplunk, SiHashicorp, SiVault, SiOkta, SiAuth0,
  SiGithub, SiNotion, SiLinear, SiStripe,
  SiAtlassian, SiJira, SiConfluence, SiDatadog, SiSentry,
  SiPagerduty, SiMattermost, SiDiscord, SiTrello, SiTelegram,
  SiGooglecloud, SiKubernetes,
} from "@icons-pack/react-simple-icons"
import { MessageSquare } from "lucide-react"

// Phase G — unified brand-icon resolver.
//
// Replaces the per-file ad-hoc Lucide-icon picking and colored-dot
// encoding with a single centralised mapping from name/URL → real brand
// mark.  Two registries: @lobehub/icons (AI/LLM brands) and simple-icons
// (everything else SaaS).  Lucide fallbacks where neither has the brand.
//
// Why two registries: simple-icons is monochrome only — perfect for
// general SaaS where brand colour isn't load-bearing.  @lobehub/icons
// gives real brand-colour SVGs for AI/LLM providers where the colour
// IS the recognition cue (the OpenAI flower, the Anthropic A).

export type BrandIconProps = {
  /** Free-form name or URL — we'll match it against known patterns. */
  name?: string
  /** Optional URL to detect from when `name` is generic. */
  url?: string
  /** Pixel size; matches lucide-react / lobehub conventions. */
  size?: number
  className?: string
  title?: string
}

interface BrandSpec {
  Icon: React.ComponentType<{ size?: number; className?: string; color?: string; title?: string }>
  /** When true, the icon paints in canonical brand colour and `currentColor`
   *  should NOT be forced — Color-variant @lobehub icons. */
  brandColor?: boolean
}

// Match `needle` (lowercased) against the candidate string.  `*` matches
// substring, no wildcards needed for our case set.
const has = (s: string, needle: string) => s.includes(needle)

// Two-step resolution: try LLM/AI brands first (most specific), then
// SaaS providers, then Lucide fallback by category.
function resolveBrand(name: string, url: string): BrandSpec {
  const n = (name + " " + url).toLowerCase()

  // ── AI coding agents / IDE-CLIs / app-builders ────────────────────────────
  // Resolved BEFORE generic providers so "claude-code-cli" finds the
  // Claude Code mark, not the generic Claude flower; "openai-codex"
  // finds the Codex mark, not the OpenAI knot; "github-copilot" finds
  // the Copilot logo, not GitHub's Octocat; etc.
  if (has(n, "claude-code") || has(n, "claude_code") || has(n, "claudecode")) return { Icon: LobeClaudeCode, brandColor: true }
  if (has(n, "codex")) return { Icon: LobeCodex, brandColor: true }
  if (has(n, "github-copilot") || has(n, "github_copilot") || has(n, "ghcopilot")) return { Icon: LobeGithubCopilot, brandColor: true }
  if (has(n, "copilot")) return { Icon: LobeCopilot, brandColor: true }
  if (has(n, "cursor") && !has(n, "cursor:")) return { Icon: LobeCursor, brandColor: true } // exclude css cursor:
  if (has(n, "cline")) return { Icon: LobeCline, brandColor: true }
  if (has(n, "windsurf")) return { Icon: LobeWindsurf, brandColor: true }
  if (has(n, "openhands") || has(n, "open-hands") || has(n, "open_hands") || has(n, "opendevin") || has(n, "open-devin")) return { Icon: LobeOpenHands, brandColor: true }
  if (has(n, "replit")) return { Icon: LobeReplit, brandColor: true }
  if (has(n, "gemini-cli") || has(n, "gemini_cli") || has(n, "geminicli")) return { Icon: LobeGeminiCLI, brandColor: true }
  if (has(n, "roo-code") || has(n, "roo_code") || has(n, "roocode")) return { Icon: LobeRooCode, brandColor: true }
  if (has(n, "junie")) return { Icon: LobeJunie, brandColor: true }
  if (has(n, "trae")) return { Icon: LobeTrae, brandColor: true }
  if (has(n, "lovable")) return { Icon: LobeLovable, brandColor: true }
  if (has(n, "v0.dev") || has(n, "v0-dev") || (has(n, "v0") && !has(n, "v0.5") && !has(n, "v0/"))) return { Icon: LobeV0, brandColor: true }
  if (has(n, "phind")) return { Icon: LobePhind, brandColor: true }

  // ── AI / LLM model providers ──────────────────────────────────────────────
  if (has(n, "gpt") || has(n, "openai") || has(n, "o1") || has(n, "o3")) return { Icon: LobeOpenAI }
  if (has(n, "claude")) return { Icon: LobeClaude, brandColor: true }
  if (has(n, "anthropic")) return { Icon: LobeAnthropic }
  if (has(n, "gemini") || has(n, "bard")) return { Icon: LobeGemini, brandColor: true }
  if (has(n, "llama") || has(n, "meta-llama") || has(n, "metaai")) return { Icon: LobeMeta, brandColor: true }
  if (has(n, "mistral") || has(n, "codestral") || has(n, "mixtral")) return { Icon: LobeMistral, brandColor: true }
  if (has(n, "cohere") || has(n, "command-r")) return { Icon: LobeCohere, brandColor: true }
  if (has(n, "deepseek")) return { Icon: LobeDeepSeek, brandColor: true }
  if (has(n, "qwen")) return { Icon: LobeQwen, brandColor: true }
  if (has(n, "alibaba")) return { Icon: LobeAlibaba, brandColor: true }
  if (has(n, "groq")) return { Icon: LobeGroq, brandColor: true }
  if (has(n, "ollama")) return { Icon: LobeOllama, brandColor: true }

  // ── AI agent frameworks ────────────────────────────────────────────────────
  if (has(n, "langchain")) return { Icon: LobeLangChain, brandColor: true }
  if (has(n, "langgraph")) return { Icon: LobeLangGraph, brandColor: true }
  if (has(n, "crewai") || has(n, "crew-ai") || has(n, "crew_ai")) return { Icon: LobeCrewAI, brandColor: true }
  if (has(n, "llamaindex") || has(n, "llama-index") || has(n, "llama_index")) return { Icon: LobeLlamaIndex, brandColor: true }
  if (has(n, "autogen")) return { Icon: Cog }

  // ── Identity providers ─────────────────────────────────────────────────────
  if (has(n, "okta")) return { Icon: SiOkta }
  if (has(n, "auth0")) return { Icon: SiAuth0 }
  if (has(n, "zitadel")) return { Icon: KeyRound } // no published brand mark
  if (has(n, "entra") || has(n, "azuread") || has(n, "azure-ad") || has(n, "microsoft-login")) return { Icon: LobeMicrosoft, brandColor: true }
  if (has(n, "google-workspace") || has(n, "google.com/workspace")) return { Icon: LobeGoogle, brandColor: true }
  if (has(n, "keycloak")) return { Icon: KeyRound }
  if (has(n, "jumpcloud")) return { Icon: KeyRound }

  // ── SIEM / observability backends ─────────────────────────────────────────
  if (has(n, "splunk")) return { Icon: SiSplunk }
  if (has(n, "sentinel") || has(n, "microsoft-sentinel")) return { Icon: LobeMicrosoft, brandColor: true }
  if (has(n, "datadog")) return { Icon: SiDatadog }
  if (has(n, "sentry")) return { Icon: SiSentry }
  if (has(n, "pagerduty")) return { Icon: SiPagerduty }
  if (has(n, "structured_json") || has(n, "structured-json") || has(n, "json")) return { Icon: FileJson }

  // ── Vault / secrets backends ──────────────────────────────────────────────
  if (has(n, "hashicorp") || has(n, "hashi") || has(n, "vault://")) return { Icon: SiVault }
  if (has(n, "aws") || has(n, "amazonaws") || has(n, "secretsmanager") || has(n, "secrets-manager")) return { Icon: LobeAws, brandColor: true }
  if (has(n, "azure") && !has(n, "openai")) return { Icon: LobeAzure, brandColor: true }
  if (has(n, "gcp") || has(n, "google-cloud") || has(n, "googlecloud") || has(n, "secret-manager") || has(n, "secretmanager")) return { Icon: SiGooglecloud }
  if (has(n, "kubernetes") || has(n, "k8s")) return { Icon: SiKubernetes }

  // ── MCP server providers (URL-pattern detection) ─────────────────────────
  if (has(n, "github.com") || has(n, "github")) return { Icon: SiGithub }
  if (has(n, "slack.com") || has(n, "slack")) return { Icon: MessageSquare } // simple-icons no longer ships SiSlack
  if (has(n, "notion.com") || has(n, "notion.so") || has(n, "notion")) return { Icon: SiNotion }
  if (has(n, "linear.app") || has(n, "linear")) return { Icon: SiLinear }
  if (has(n, "stripe.com") || has(n, "stripe")) return { Icon: SiStripe }
  if (has(n, "atlassian.com") || has(n, "atlassian")) return { Icon: SiAtlassian }
  if (has(n, "jira")) return { Icon: SiJira }
  if (has(n, "confluence")) return { Icon: SiConfluence }
  if (has(n, "trello")) return { Icon: SiTrello }
  if (has(n, "discord")) return { Icon: SiDiscord }
  if (has(n, "telegram")) return { Icon: SiTelegram }
  if (has(n, "mattermost")) return { Icon: SiMattermost }
  if (has(n, "hashicorp")) return { Icon: SiHashicorp }

  // ── Generic protocol fallbacks ────────────────────────────────────────────
  if (has(n, "stdio") || has(n, "cli") || has(n, "terminal")) return { Icon: Terminal }
  if (has(n, "https://") || has(n, "http://") || has(n, "https") || has(n, "http")) return { Icon: Globe }
  if (has(n, "sse") || has(n, "stream")) return { Icon: Radio }
  if (has(n, "websocket") || has(n, "ws://")) return { Icon: Cable }
  if (has(n, "cloud")) return { Icon: Cloud }
  if (has(n, "shield") || has(n, "secure")) return { Icon: Shield }
  if (has(n, "custom")) return { Icon: Sparkles }

  return { Icon: Server }
}

/**
 * Render a recognizable brand mark for a free-form name / URL.
 *
 * Examples:
 *   <BrandIcon name="gpt-4-turbo" />        → OpenAI mono mark
 *   <BrandIcon name="claude-sonnet-4" />    → Claude color mark
 *   <BrandIcon name="splunk_hec" />         → Splunk brand mark
 *   <BrandIcon url="https://github.com/x" /> → GitHub mark
 *   <BrandIcon name="Custom Server" />      → generic Server mark
 */
export function BrandIcon({ name = "", url = "", size = 14, className, title }: BrandIconProps) {
  const { Icon, brandColor } = resolveBrand(name, url)
  return (
    <Icon
      size={size}
      className={className}
      // brandColor=true means we DON'T force currentColor (let canonical
      // brand colour show through).  When false (Mono lobe brands and
      // Lucide icons), currentColor lets the icon adapt to context tone.
      color={brandColor ? undefined : "currentColor"}
      title={title ?? name ?? url}
    />
  )
}
