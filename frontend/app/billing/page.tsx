"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import Loading from "@/components/Loading";
import Nav from "@/components/Nav";
import { api, type BillingInfo, type Plan } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { MessageKey } from "@/lib/messages";
import { useRequireAuth } from "@/lib/useAuth";

function Meter({ used, max, label }: { used: number; max: number; label: string }) {
  const pct = Math.min(100, Math.round((used / max) * 100));
  return (
    <div>
      <div className="muted small">{label}</div>
      <div>{used} / {max}</div>
      <div className="meter"><div style={{ width: `${pct}%` }} className={pct >= 100 ? "full" : ""} /></div>
    </div>
  );
}

function BillingContent() {
  const user = useRequireAuth();
  const params = useSearchParams();
  const { t, fmtDate, errorText } = useI18n();
  const [info, setInfo] = useState<BillingInfo | null>(null);
  const [plans, setPlans] = useState<Plan[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState("");

  useEffect(() => {
    if (!user) return;
    Promise.all([api<BillingInfo>("/api/v1/billing"), api<Plan[]>("/api/v1/billing/plans")])
      .then(([b, p]) => {
        setInfo(b);
        setPlans(p);
      })
      .catch(setError);
  }, [user]);

  async function go(path: string, body?: unknown, key = path) {
    setError(null);
    setBusy(key);
    try {
      const res = await api<{ url: string }>(path, { method: "POST", json: body ?? {} });
      window.location.href = res.url;
    } catch (e) {
      setError(e);
      setBusy("");
    }
  }

  if (!user) return <Loading />;
  const checkout = params.get("checkout");
  const current = info?.plan.id;
  const paid = current && current !== "free";
  const planName = (p: Plan) => (p.id === "free" ? t("billing.free") : p.name);
  const portal = "/api/v1/billing/portal";

  return (
    <>
      <Nav user={user} />
      <main>
        <h1>{t("billing.title")}</h1>
        {checkout === "success" && <p className="notice">{t("billing.success")}</p>}
        {checkout === "cancelled" && <p className="muted">{t("billing.cancelled")}</p>}
        {error != null && <p className="error">{errorText(error)}</p>}

        {info && (
          <section className="card">
            <div className="grid">
              <div>
                <div className="muted small">{t("billing.currentPlan")}</div>
                <strong>{planName(info.plan)}</strong>
                {info.subscription.status !== "none" && <span className="badge">{info.subscription.status}</span>}
                {info.subscription.current_period_end && paid && (
                  <div className="muted small">
                    {t(info.subscription.cancel_at_period_end ? "billing.ends" : "billing.renews", {
                      date: fmtDate(info.subscription.current_period_end),
                    })}
                  </div>
                )}
              </div>
              <Meter label={t("billing.domains")} used={info.usage.domains} max={info.plan.max_domains} />
              <Meter label={t("billing.scansMonth")} used={info.usage.scans_this_month} max={info.plan.max_scans_per_month} />
            </div>
            {info.has_customer && info.billing_enabled && (
              <div className="row">
                <button className="secondary" disabled={!!busy} onClick={() => go(portal)}>
                  {busy === portal ? t("billing.opening") : t("billing.manage")}
                </button>
              </div>
            )}
            {!info.billing_enabled && <p className="muted small">{t("billing.disabled")}</p>}
          </section>
        )}

        <div className="plans">
          {plans.map((p) => (
            <section key={p.id} className={`card plan ${p.id === current ? "current" : ""}`}>
              <h2>{planName(p)}</h2>
              <div className="price">
                {p.price_usd_month === 0 ? (
                  t("billing.free")
                ) : (
                  <>${p.price_usd_month}<span className="muted small"> {t("billing.perMonth")}</span></>
                )}
              </div>
              <ul>
                <li>{t("billing.featDomains", { n: p.max_domains })}</li>
                <li>{t("billing.featScans", { n: p.max_scans_per_month })}</li>
                <li>{t("billing.featFeeds")}</li>
                {p.scheduled_scans && <li>{t("billing.featScheduled")}</li>}
              </ul>
              {p.id === current ? (
                <button disabled>{t("billing.current")}</button>
              ) : p.id === "free" ? null : paid ? (
                <button className="secondary" disabled={!!busy || !info?.billing_enabled} onClick={() => go(portal)}>
                  {t("billing.switch")}
                </button>
              ) : (
                <button disabled={!!busy || !p.purchasable} onClick={() => go("/api/v1/billing/checkout", { plan: p.id }, p.id)}>
                  {busy === p.id ? t("billing.redirecting") : t("billing.upgrade", { plan: p.name })}
                </button>
              )}
            </section>
          ))}
        </div>
      </main>
    </>
  );
}

export default function BillingPage() {
  return (
    <Suspense fallback={<Loading />}>
      <BillingContent />
    </Suspense>
  );
}
