// Thin client for the ONEAction Go API.
// Assumption (v0.4): the JWT is kept in localStorage. Before production this
// should move to an httpOnly cookie set by the API to reduce XSS impact.

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8080";
const TOKEN_KEY = "oneaction.token";

export type User = { id: string; email: string; role: "user" | "admin"; can_scan: boolean; disabled_at?: string; created_at: string };
export type Domain = {
  id: string;
  name: string;
  method: "meta" | "dns" | "file";
  verified_at?: string;
  created_at: string;
};
export type DomainDetail = {
  domain: Domain;
  token: string;
  meta: { name: string; content: string; tag: string; url: string };
  file: { filename: string; url: string; alt_url: string; content: string };
  dns: { type: string; host: string; name: string; value: string };
};
export type VerifyMethod = "meta" | "file" | "dns";
export type VerifyCheck = { method: VerifyMethod; target: string; reason: string; found?: string; status?: number };
export type VerifyResult = { verified: boolean; method?: VerifyMethod; checks: VerifyCheck[]; domain?: Domain };
export type ScanStatus = "queued" | "running" | "done" | "failed" | "refused";
export type Scan = {
  id: string;
  domain_id: string;
  domain: string;
  status: ScanStatus;
  error?: string;
  started_at?: string;
  finished_at?: string;
  created_at: string;
};
export type Technology = { vendor: string; product: string; version?: string; source: string };
export type Finding = {
  id: string;
  cve_id?: string;
  title: string;
  severity: string;
  in_cisa_kev: boolean;
  evidence: {
    cvss?: number | null;
    summary?: string;
    source?: string;
    url?: string;
    note?: string;
    // configuration checks (findings without a CVE)
    check?: string;
    category?: string;
    detail?: string;
    fix?: string;
  };
  created_at: string;
};
export type ScanDetail = { scan: Scan; technologies: Technology[]; findings: Finding[] };

export class ApiError extends Error {
  constructor(public status: number, message: string, public data?: unknown) {
    super(message);
  }
}

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null) {
  if (token) window.localStorage.setItem(TOKEN_KEY, token);
  else window.localStorage.removeItem(TOKEN_KEY);
}

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  let body = init.body;
  if (init.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(init.json);
  }
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, { ...init, headers, body });
  } catch {
    throw new ApiError(0, "Cannot reach the API. Is the backend running?");
  }
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const disabled = res.status === 403 && /account disabled/i.test(String(data?.message ?? ""));
    if ((res.status === 401 || disabled) && token) {
      setToken(null);
      if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
        window.location.href = "/login";
      }
    }
    const msg = (data && (data.message || data.error)) || `Request failed (${res.status})`;
    throw new ApiError(res.status, msg, data);
  }
  return data as T;
}

export type Plan = {
  id: string;
  name: string;
  price_usd_month: number;
  max_domains: number;
  max_scans_per_month: number;
  scheduled_scans: boolean;
  purchasable?: boolean;
};
export type BillingInfo = {
  plan: Plan;
  subscription: { plan: string; status: string; current_period_end?: string; cancel_at_period_end: boolean };
  usage: { domains: number; scans_this_month: number };
  billing_enabled: boolean;
  has_customer: boolean;
};

export type AdminUser = User & {
  plan: string;
  subscription_status: string;
  subscription_source: "stripe" | "manual";
  current_period_end?: string;
  has_stripe_subscription: boolean;
  domains: number;
  scans_this_month: number;
  env_admin: boolean;
};
export type AdminStats = {
  stats: {
    users: number;
    disabled_users: number;
    domains: number;
    verified_domains: number;
    scans_this_month: number;
    paid_by_plan: Record<string, number>;
  };
  mrr_usd: number;
  billing_enabled: boolean;
};
export type AuditEntry = {
  id: number;
  admin_email: string;
  action: string;
  target_email?: string;
  details: Record<string, unknown>;
  created_at: string;
};

// Mirrors the API's NormalizeDomain: "https://www.Site.uz/x" -> "site.uz".
export function normalizeDomain(s: string): string {
  let d = s.trim().toLowerCase().replace(/^https?:\/\//, "");
  d = d.split(/[/?#]/)[0];
  d = d.slice(d.lastIndexOf("@") + 1);
  d = d.replace(/:\d*$/, "").replace(/\.$/, "").replace(/^www\./, "");
  return d;
}
