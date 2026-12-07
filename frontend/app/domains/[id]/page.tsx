"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import Loading from "@/components/Loading";
import Nav from "@/components/Nav";
import { StatusBadge, VerifiedBadge } from "@/components/StatusBadge";
import VerifyDomain from "@/components/VerifyDomain";
import { api, ApiError, type DomainDetail, type Scan, type VerifyMethod } from "@/lib/api";
import type { MessageKey } from "@/lib/messages";
import { useI18n } from "@/lib/i18n";
import { useRequireAuth } from "@/lib/useAuth";

export default function DomainPage() {
  const user = useRequireAuth();
  const router = useRouter();
  const { t, fmtDate, errorText } = useI18n();
  const { id } = useParams<{ id: string }>();
  const [detail, setDetail] = useState<DomainDetail | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [justVerified, setJustVerified] = useState<VerifyMethod | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const [d, s] = await Promise.all([api<DomainDetail>(`/api/v1/domains/${id}`), api<Scan[]>("/api/v1/scans")]);
    setDetail(d);
    setScans(s.filter((x) => x.domain_id === id));
  }, [id]);

  useEffect(() => {
    if (user) load().catch(setError);
  }, [user, load]);

  const onVerified = useCallback(
    (m: VerifyMethod) => {
      setJustVerified(m);
      load().catch(setError);
    },
    [load],
  );

  async function startScan() {
    setError(null);
    setBusy(true);
    try {
      const scan = await api<Scan>("/api/v1/scans", { method: "POST", json: { domain_id: id } });
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  if (!user) return <Loading />;
  const errorLine = error != null && (
    <p className="error">
      {errorText(error)}{" "}
      {error instanceof ApiError && error.status === 402 && <Link href="/billing">{t("billing.seePlans")}</Link>}
    </p>
  );
  if (!detail) {
    return (
      <>
        <Nav user={user} />
        <main>{errorLine || <p className="muted">{t("common.loading")}</p>}</main>
      </>
    );
  }

  const d = detail.domain;
  const verified = !!d.verified_at;

  return (
    <>
      <Nav user={user} />
      <main>
        <p className="small"><Link href="/dashboard">{t("domain.back")}</Link></p>
        <h1>
          {d.name} <VerifiedBadge verified={verified} />
        </h1>

        {!verified ? (
          <VerifyDomain detail={detail} onVerified={onVerified} />
        ) : (
          <section className="card">
            <h2>{t("domain.scanTitle")}</h2>
            {justVerified && (
              <p className="notice">{t("domain.verifiedNow", { method: t(`v.tab.${justVerified}` as MessageKey) })}</p>
            )}
            <p className="muted">{t("domain.scanText", { date: fmtDate(d.verified_at) })}</p>
            <button onClick={startScan} disabled={busy}>
              {busy ? t("domain.starting") : t("domain.startScan")}
            </button>
          </section>
        )}
        {errorLine}

        <section className="card">
          <h2>{t("domain.history")}</h2>
          {scans.length === 0 ? (
            <p className="muted">{t("dash.noScans")}</p>
          ) : (
            <table>
              <thead>
                <tr><th>{t("col.status")}</th><th>{t("col.started")}</th><th></th></tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id}>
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
