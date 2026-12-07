"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import Loading from "@/components/Loading";
import Nav from "@/components/Nav";
import { StatusBadge, VerifiedBadge } from "@/components/StatusBadge";
import { api, ApiError, normalizeDomain, type Domain, type DomainDetail, type Scan } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useRequireAuth } from "@/lib/useAuth";

export default function Dashboard() {
  const user = useRequireAuth();
  const router = useRouter();
  const { t, fmtDate, errorText } = useI18n();
  const [domains, setDomains] = useState<Domain[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [name, setName] = useState("");
  const [cleaned, setCleaned] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const [d, s] = await Promise.all([api<Domain[]>("/api/v1/domains"), api<Scan[]>("/api/v1/scans")]);
    setDomains(d);
    setScans(s);
  }, []);

  useEffect(() => {
    if (user) load().catch(setError);
  }, [user, load]);

  async function addDomain(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const clean = normalizeDomain(name);
      setName(clean);
      const res = await api<DomainDetail>("/api/v1/domains", { method: "POST", json: { name: clean, method: "meta" } });
      router.push(`/domains/${res.domain.id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  if (!user) return <Loading />;

  return (
    <>
      <Nav user={user} />
      <main>
        <h1>{t("dash.title")}</h1>

        <section className="card">
          <h2>{t("dash.addTitle")}</h2>
          <p className="muted small">{t("dash.addHint")}</p>
          <form onSubmit={addDomain} className="row">
            <input
              placeholder={t("dash.domainPlaceholder")}
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                setCleaned("");
              }}
              onBlur={() => {
                const clean = normalizeDomain(name);
                if (clean && clean !== name.trim()) {
                  setName(clean);
                  setCleaned(clean);
                }
              }}
            />
            <button type="submit" disabled={busy}>{t("dash.addButton")}</button>
          </form>
          {cleaned && <p className="muted small">{t("dash.cleaned", { name: cleaned })}</p>}
          {error != null && (
            <p className="error">
              {errorText(error)}{" "}
              {error instanceof ApiError && error.status === 402 && <Link href="/billing">{t("billing.seePlans")}</Link>}
            </p>
          )}
        </section>

        <section className="card">
          <h2>{t("dash.domains")}</h2>
          {domains.length === 0 ? (
            <p className="muted">{t("dash.noDomains")}</p>
          ) : (
            <table>
              <thead>
                <tr><th>{t("col.domain")}</th><th>{t("col.ownership")}</th><th>{t("col.added")}</th></tr>
              </thead>
              <tbody>
                {domains.map((d) => (
                  <tr key={d.id}>
                    <td><Link href={`/domains/${d.id}`}>{d.name}</Link></td>
                    <td><VerifiedBadge verified={!!d.verified_at} /></td>
                    <td className="muted">{fmtDate(d.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <section className="card">
          <h2>{t("dash.recentScans")}</h2>
          {scans.length === 0 ? (
            <p className="muted">{t("dash.noScans")}</p>
          ) : (
            <table>
              <thead>
                <tr><th>{t("col.domain")}</th><th>{t("col.status")}</th><th>{t("col.started")}</th><th></th></tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td>{s.domain}</td>
                    <td><StatusBadge status={s.status} /></td>
                    <td className="muted">{fmtDate(s.created_at)}</td>
                    <td><Link href={`/scans/${s.id}`}>{t("common.view")}</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </main>
    </>
  );
}
