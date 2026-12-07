"use client";

import { useCallback, useEffect, useState } from "react";
import Loading from "@/components/Loading";
import Nav from "@/components/Nav";
import { api, type AdminStats, type AdminUser, type AuditEntry, type User } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useRequireAuth } from "@/lib/useAuth";

const PLANS = ["free", "pro", "business"];

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="card stat">
      <div className="muted small">{label}</div>
      <div className="stat-value">{value}</div>
    </div>
  );
}

function Toggle({ on, disabled, label, onChange }: { on: boolean; disabled?: boolean; label: string; onChange: (v: boolean) => void }) {
  return (
    <label className="toggle" title={label}>
      <input type="checkbox" checked={on} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

function UserRow({ u, me, onChanged, onError }: { u: AdminUser; me: User; onChanged: () => void; onError: (e: unknown) => void }) {
  const { t, fmtDate } = useI18n();
  const [plan, setPlan] = useState(u.plan === "free" ? "pro" : u.plan);
  const [months, setMonths] = useState(1);
  const [busy, setBusy] = useState(false);
  const self = u.id === me.id;
  const paidActive = u.plan !== "free" && ["active", "trialing", "past_due"].includes(u.subscription_status);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    try {
      await fn();
      onChanged();
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
    }
  }
  const patch = (body: object) => run(() => api(`/api/v1/admin/users/${u.id}`, { method: "PATCH", json: body }));

  return (
    <tr className={u.disabled_at ? "row-disabled" : ""}>
      <td>
        <div>{u.email}</div>
        <div className="muted small">
          {self && <span className="badge">{t("admin.you")}</span>}
          {u.env_admin && <span className="badge keep-case">{t("admin.envAdmin")}</span>}
          {fmtDate(u.created_at)}
        </div>
      </td>
      <td>
        <select
          className="compact"
          value={u.role}
          disabled={busy || self || u.env_admin}
          onChange={(e) => patch({ role: e.target.value })}
        >
          <option value="user">{t("admin.roleUser")}</option>
          <option value="admin">{t("admin.roleAdmin")}</option>
        </select>
      </td>
      <td>
        <strong>{u.plan}</strong>{" "}
        {u.subscription_status !== "none" && <span className="badge">{u.subscription_status}</span>}
        {u.subscription_source === "manual" && u.plan !== "free" && <span className="badge">{t("admin.manual")}</span>}
        {u.current_period_end && paidActive && (
          <div className="muted small">{t("admin.until", { date: fmtDate(u.current_period_end) })}</div>
        )}
      </td>
      <td className="muted small nowrap">{t("admin.usage", { d: u.domains, s: u.scans_this_month })}</td>
      <td>
        <Toggle
          label={t("admin.access")}
          on={!u.disabled_at}
          disabled={busy || self || u.env_admin}
          onChange={(v) => {
            if (!v && !window.confirm(t("admin.confirmDisable", { email: u.email }))) return;
            patch({ disabled: !v });
          }}
        />
        <Toggle label={t("admin.scans")} on={u.can_scan} disabled={busy} onChange={(v) => patch({ can_scan: v })} />
      </td>
      <td>
        <div className="row tight">
          <select className="compact" value={plan} onChange={(e) => setPlan(e.target.value)} disabled={busy}>
            {PLANS.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <input
            className="compact num"
            type="number"
            min={0}
            max={120}
            value={months}
            title={t("admin.months")}
            onChange={(e) => setMonths(Number(e.target.value))}
            disabled={busy}
          />
          <button
            className="secondary small-btn"
            disabled={busy}
            onClick={() => run(() => api(`/api/v1/admin/users/${u.id}/plan`, { method: "POST", json: { plan, months } }))}
          >
            {t("admin.apply")}
          </button>
        </div>
        {paidActive && (
          <button
            className="link danger small"
            disabled={busy}
            onClick={() => {
              if (!window.confirm(t("admin.confirmCancel", { email: u.email }))) return;
              run(() => api(`/api/v1/admin/users/${u.id}/cancel-subscription`, { method: "POST" }));
            }}
          >
            {t("admin.cancelSub")}
          </button>
        )}
      </td>
    </tr>
  );
}

export default function AdminPage() {
  const user = useRequireAuth();
  const { t, fmtDate, errorText } = useI18n();
  const [stats, setStats] = useState<AdminStats | null>(null);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [q, setQ] = useState("");
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(async () => {
    const [s, u, a] = await Promise.all([
      api<AdminStats>("/api/v1/admin/stats"),
      api<AdminUser[]>(`/api/v1/admin/users?q=${encodeURIComponent(q)}`),
      api<AuditEntry[]>("/api/v1/admin/audit"),
    ]);
    setStats(s);
    setUsers(u);
    setAudit(a);
    setError(null);
  }, [q]);

  useEffect(() => {
    if (user?.role !== "admin") return;
    const h = setTimeout(() => load().catch(setError), 250);
    return () => clearTimeout(h);
  }, [user, load]);

  if (!user) return <Loading />;
  if (user.role !== "admin") {
    return (
      <>
        <Nav user={user} />
        <main><p className="error">{t("admin.forbidden")}</p></main>
      </>
    );
  }

  const paid = stats ? Object.values(stats.stats.paid_by_plan).reduce((a, b) => a + b, 0) : 0;

  return (
    <>
      <Nav user={user} />
      <main className="wide">
        <h1>{t("admin.title")}</h1>
        {error != null && <p className="error">{errorText(error)}</p>}

        {stats && (
          <div className="stats">
            <Stat label={t("admin.statUsers")} value={stats.stats.users} />
            <Stat label={t("admin.statDisabled")} value={stats.stats.disabled_users} />
            <Stat label={t("admin.statDomains")} value={`${stats.stats.domains} (${stats.stats.verified_domains})`} />
            <Stat label={t("admin.statScans")} value={stats.stats.scans_this_month} />
            <Stat
              label={t("admin.statPaid")}
              value={paid ? `${paid} · ${Object.entries(stats.stats.paid_by_plan).map(([k, v]) => `${k} ${v}`).join(", ")}` : 0}
            />
            <Stat label={t("admin.statMrr")} value={`$${stats.mrr_usd}`} />
          </div>
        )}

        <section className="card">
          <div className="row spread">
            <h2>{t("admin.users")}</h2>
            <input placeholder={t("admin.search")} value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("admin.colUser")}</th><th>{t("admin.colRole")}</th><th>{t("admin.colPlan")}</th>
                  <th>{t("admin.colUsage")}</th><th>{t("admin.colAccess")}</th><th>{t("admin.colActions")}</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <UserRow key={u.id} u={u} me={user} onChanged={() => load().catch(setError)} onError={setError} />
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="card">
          <h2>{t("admin.audit")}</h2>
          {audit.length === 0 ? (
            <p className="muted">{t("admin.noAudit")}</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("admin.colWhen")}</th><th>{t("admin.colAdmin")}</th><th>{t("admin.colAction")}</th>
                    <th>{t("admin.colTarget")}</th><th>{t("admin.colDetails")}</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td className="muted small nowrap">{fmtDate(a.created_at)}</td>
                      <td>{a.admin_email}</td>
                      <td><code>{a.action}</code></td>
                      <td>{a.target_email ?? "—"}</td>
                      <td className="muted small">
                        {Object.entries(a.details ?? {}).map(([k, v]) => `${k}: ${v}`).join(", ") || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </main>
    </>
  );
}
