# Frontend Overview

The Agentum dashboard is a **Next.js 16** application with React 19, TypeScript strict mode, and TanStack React Query for server state management.

---

## Tech Stack

| Layer | Technology | Version |
|---|---|---|
| Framework | Next.js (App Router) | 16.2.0 |
| UI runtime | React | 19.2.4 |
| Language | TypeScript (strict mode) | 5.x |
| Server state | TanStack React Query | 5.x |
| Forms | react-hook-form + zod | 7.x + 4.x |
| Component library | shadcn/ui + Radix UI | latest |
| CSS | Tailwind CSS 4 | 4.x |
| Tables | TanStack React Table | 8.x |
| Charts | Recharts | 2.x |
| Auth | jose (JWT) | 5.x |
| Real-time | Server-Sent Events (SSE) | native browser |
| Icons | Lucide React | latest |
| Animation | tw-animate-css | latest |

---

## BFF Pattern (Backend for Frontend)

The frontend uses a **BFF (Backend for Frontend)** architecture: the Next.js server acts as a proxy between the browser and the Rust API. The browser never communicates directly with the Rust API.

```
Browser (React)
    │
    │ /api/v1/* (same origin — no CORS)
    ▼
Next.js Route Handlers / Edge Middleware
    │
    ├─ Verify session JWT (jose)
    ├─ Build X-Agentum-Operator header (HMAC-SHA256)
    └─ Forward to Rust API :7071
    │
    ▼
Rust API :7071
```

**Why BFF?**
- The `AGENTUM_OPERATOR_SECRET` is only on the server — never in browser JavaScript
- Single-origin requests avoid CORS complexity
- Session management is server-side (httpOnly cookies)
- The Rust API requires HMAC-signed headers — this is handled transparently

---

## Authentication Flow

### Email + Password Login

```
Browser: POST /api/auth/login {email, password}
    │
    ▼
Next.js route handler (frontend/app/api/auth/login/route.ts)
    ├─ Hash password with bcrypt
    ├─ POST to Rust API: /api/v1/auth/login
    ├─ Receive JWT from Rust
    └─ Set httpOnly session cookie
    │
    ▼
Browser: redirect to /dashboard
    Subsequent requests: cookie sent automatically
```

### Zitadel SSO (OIDC)

If Zitadel is configured, the login page also shows an SSO button:
```
Browser: click "Login with SSO"
    │
    ▼
Redirect to Zitadel OIDC authorization endpoint
    │
    ▼ OAuth callback
Next.js: /api/auth/callback
    ├─ Exchange code for tokens
    ├─ Verify ID token
    └─ Set session cookie
```

### Session Expiry

When the session JWT expires:
- React Query's `api.ts` wrapper detects the 401 response
- Automatically redirects to `/login`
- Login page redirects back after successful re-authentication

---

## React Query Usage

All API data is managed through **TanStack React Query**:

```typescript
// Typical query pattern (from agents page)
const { data, isLoading, error } = useQuery({
  queryKey: ["agents", { status: filterStatus, search: searchTerm }],
  queryFn: () => fetchAgents({ status: filterStatus, search: searchTerm }),
  refetchInterval: 5000,    // Poll every 5 seconds
  staleTime: 3000,          // Consider fresh for 3 seconds
});

// Mutation pattern (kill switch)
const killAgent = useMutation({
  mutationFn: (agentId: string) => api.post(`/agents/${agentId}/kill`),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ["agents"] });
    toast.success("Agent terminated");
  },
  onError: (error) => {
    toast.error(error.message);
  },
});
```

**Key patterns:**
- `refetchInterval` for live-updating tables (agents, sessions, alerts)
- `staleTime` to prevent excessive re-fetches for relatively static data
- `invalidateQueries` after mutations to force refresh
- Optimistic updates for actions where latency matters (status changes)

---

## Component Architecture

### Server Components vs Client Components

| Type | When Used | Examples |
|---|---|---|
| Server Components (default) | Initial page render, no interactivity | Page layouts, static headers |
| Client Components (`"use client"`) | Hooks, state, browser APIs, SSE | Tables, forms, charts, dialogs |

**Pattern:** Page files are Server Components that fetch initial data; they import Client Components for interactive parts.

```typescript
// app/(dashboard)/agents/page.tsx — Server Component
export default async function AgentsPage() {
  // Server-side: just renders the client component with initial props
  return <AgentsPageClient />;
}

// app/(dashboard)/agents/AgentsPageClient.tsx — Client Component
"use client";
export function AgentsPageClient() {
  const { data } = useQuery({ queryKey: ["agents"], ... });
  return <AgentsTable data={data} />;
}
```

---

## Theming

The dashboard supports **dark mode** (default) and **light mode**:

### Dark Mode (Default)
- Background: `oklch(0.145 0.008 252)` — professional dark slate, not pitch-black
- Foreground: `oklch(0.878 0 0)` — softened white
- Cards: `oklch(0.185 0.008 252)` — slightly lighter than background
- Borders: 12% opacity

### Light Mode
- Background: `oklch(0.974 0.010 75)` — warm amber-cream
- Cards: `oklch(0.994 0.005 75)` — near-white with warm tint
- All surfaces: hue 75 (warm cream direction)

Theme is controlled by `next-themes` with `class` strategy — the `.dark` class on `<html>` switches themes. User preference persisted in localStorage.

---

## Real-time Updates

### Polling (Most Pages)
TanStack Query's `refetchInterval` polls at 5-second intervals for agents, sessions, audit, and alerts.

### Server-Sent Events (HITL + Critical Alerts)
The HITL page and alerts subscribe to SSE streams for true push updates:

```typescript
// HITL real-time subscription
useEffect(() => {
  const stream = new EventSource('/api/v1/hitl/requests/stream');

  stream.addEventListener('hitl_request', (e) => {
    const req = JSON.parse(e.data);
    // Add to pending requests list, show notification
  });

  stream.addEventListener('hitl_decided', (e) => {
    const decision = JSON.parse(e.data);
    // Remove from pending, show result
  });

  return () => stream.close();
}, []);
```

---

## Error Handling

### Global Error Boundary
`app/error.tsx` catches unhandled React errors and shows a reset button.

### API Error Pattern
The `lib/api.ts` `req<T>()` wrapper:
- Extracts error message from response body
- Caps at 200 characters for display
- Throws `Error` with the message (caught by React Query)
- Automatically redirects to `/login` on 401

```typescript
async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/v1${path}`, init);

  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('Unauthorized');
  }

  if (!res.ok) {
    const body = await res.text();
    throw new Error(body.slice(0, 200) || res.statusText);
  }

  return res.json();
}
```

---

## Directory Structure

```
frontend/
├── app/
│   ├── (dashboard)/           # Protected routes (requires auth)
│   │   ├── layout.tsx         # Dashboard shell (sidebar, header)
│   │   ├── page.tsx           # / — Overview
│   │   ├── agents/
│   │   │   ├── page.tsx       # /agents
│   │   │   └── [id]/page.tsx  # /agents/:id
│   │   ├── sessions/page.tsx
│   │   ├── audit/page.tsx
│   │   ├── alerts/page.tsx
│   │   ├── hitl/page.tsx
│   │   ├── shadow/page.tsx
│   │   ├── policies/page.tsx
│   │   ├── vault/page.tsx
│   │   ├── mcp/page.tsx
│   │   ├── mcp-servers/page.tsx
│   │   ├── orphans/page.tsx
│   │   ├── compliance/page.tsx
│   │   └── settings/
│   │       ├── users/page.tsx
│   │       └── tenants/page.tsx
│   ├── login/page.tsx
│   ├── api/                   # Route handlers (BFF proxy)
│   │   ├── auth/
│   │   │   ├── login/route.ts
│   │   │   └── logout/route.ts
│   │   └── [...proxy]/route.ts  # Wildcard proxy to Rust API
│   ├── globals.css            # OKLCh design tokens, Tailwind base
│   ├── layout.tsx             # Root layout (ThemeProvider, QueryProvider)
│   └── error.tsx              # Global error boundary
├── components/
│   ├── ui/                    # shadcn/ui base components
│   ├── agents/                # Agent-specific components
│   ├── audit/                 # Audit-specific components
│   └── ...                    # ~110 total components
├── lib/
│   ├── api.ts                 # API client (req<T> wrapper)
│   ├── types.ts               # Shared TypeScript types
│   ├── auth.ts                # Auth helpers (JWT decode, session)
│   └── utils.ts               # Utility functions (cn, etc.)
├── hooks/                     # Custom React hooks
├── package.json
├── next.config.js
└── tailwind.config.js
```
