"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import Loading from "@/components/Loading";
import Nav from "@/components/Nav";
import { SeverityBadge, StatusBadge } from "@/components/StatusBadge";
import { api, type Finding, type ScanDetail } from "@/lib/api";
import { checkText } from "@/lib/checkMessages";
import { severityRank } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { MessageKey } from "@/lib/messages";
import { useRequireAuth } from "@/lib/useAuth";

const ACTIVE = new Set(["queued", "running"]);

export default function ScanPage() {
  const user = useRequireAuth();
  const { t, lang, fmtDate, errorText } = useI18n();
  const { id } = useParams<{ id: string }>();
  const [data, setData] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!user) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const d = await api<ScanDetail>(`/api/v1/scans/${id}`);
        if (stop) return;
        setData(d);
        if (ACTIVE.has(d.scan.status)) timer = setTimeout(tick, 3000);
      } catch (e) {
        if (!stop) setError(e);
      }
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [user, id]);

  if (!user) return <Loading />;

  const all = data
    ? [...data.findings].sort(
        (a, b) =>
          Number(b.in_cisa_kev) - Number(a.in_cisa_kev) ||
          severityRank(a.severity) - severityRank(b.severity) ||
          (b.evidence.cvss ?? 0) - (a.evidence.cvss ?? 0),
      )
    : [];
  const findings = all.filter((f) => f.cve_id);
  const issues = all.filter((f) => !f.cve_id);
  const counts = all.reduce<Record<string, number>>((m, f) => {
    const k = f.severity.toLowerCase();
    m[k] = (m[k] ?? 0) + 1;
    return m;
  }, {});
  const sevLabel = (k: string) =>
    t((["critical", "high", "medium", "low", "info"].includes(k) ? `sev.${k}` : "sev.unknown") as MessageKey);

  return (
    <>
      <Nav user={user} />
      <main>
        {data && (
          <p className="small"><Link href={`/domains/${data.scan.domain_id}`}>← {data.scan.domain}</Link></p>
        )}
        <h1>{t("scan.title")} {data && <StatusBadge status={data.scan.status} />}</h1>
        {error != null && <p className="error">{errorText(error)}</p>}
        {!data ? (
          <p className="muted">{t("common.loading")}</p>
        ) : (
          <>
            <section className="card">
              <div className="grid">
                <div><div className="muted small">{t("scan.domain")}</div>{data.scan.domain}</div>
                <div><div className="muted small">{t("scan.started")}</div>{fmtDate(data.scan.started_at ?? data.scan.created_at)}</div>
                <div><div className="muted small">{t("scan.finished")}</div>{fmtDate(data.scan.finished_at)}</div>
                <div>
                  <div className="muted small">{t("scan.findings")}</div>
                  {all.length}{" "}
                  {Object.entries(counts).map(([k, v]) => (
                    <span key={k} className={`badge sev-${k}`}>{v} {sevLabel(k)}</span>
                  ))}
                </div>
              </div>
              {ACTIVE.has(data.scan.status) && <p className="muted">{t("scan.scanning")}</p>}
              {/* For finished scans the API stores an English summary here; show only real errors. */}
              {data.scan.error && data.scan.status !== "done" && <p className="error">{data.scan.error}</p>}
            </section>

            <section className="card">
              <h2>{t("scan.checksTitle")}</h2>
              <p className="muted small">{t("scan.checksIntro")}</p>
              {issues.length === 0 ? (
                <p className="muted">{ACTIVE.has(data.scan.status) ? t("scan.waiting") : t("scan.noIssues")}</p>
              ) : (
                <ul className="issues">
                  {issues.map((f) => (
                    <IssueItem key={f.id} f={f} tr={f.evidence.check ? checkText(lang, f.evidence.check) : undefined} t={t} />
                  ))}
                </ul>
              )}
              <p className="muted small">{t("scan.limits")}</p>
            </section>

            <section className="card">
              <h2>{t("scan.vulns")}</h2>
              {findings.length === 0 ? (
                <p className="muted">{ACTIVE.has(data.scan.status) ? t("scan.waiting") : t("scan.noMatches")}</p>
              ) : (
                <>
                  <p className="muted small">{t("scan.bannerNote")}</p>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>{t("col.cve")}</th><th>{t("col.severity")}</th><th>{t("col.cvss")}</th>
                          <th>{t("col.affected")}</th><th>{t("col.description")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {findings.map((f) => (
                          <tr key={f.id}>
                            <td className="nowrap">
                              {f.cve_id ? (
                                <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_id}`} target="_blank" rel="noreferrer">
                                  {f.cve_id}
                                </a>
                              ) : "—"}
                              {f.in_cisa_kev && <span className="badge kev" title={t("scan.kevTitle")}>KEV</span>}
                            </td>
                            <td><SeverityBadge severity={f.severity} /></td>
                            <td>{f.evidence.cvss ?? "—"}</td>
                            <td className="nowrap">{f.title.split(" is affected")[0]}</td>
                            {/* CVE descriptions come from NVD and are only published in English. */}
                            <td className="small" lang="en">{f.evidence.summary || "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </section>

            <section className="card">
              <h2>{t("scan.tech")}</h2>
              {data.technologies.length === 0 ? (
                <p className="muted">{t("scan.noTech")}</p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr><th>{t("col.product")}</th><th>{t("col.vendor")}</th><th>{t("col.version")}</th><th>{t("col.seenIn")}</th></tr>
                    </thead>
                    <tbody>
                      {data.technologies.map((tech) => (
                        <tr key={`${tech.vendor}/${tech.product}`}>
                          <td>{tech.product}</td>
                          <td className="muted">{tech.vendor}</td>
                          <td>{tech.version ?? <span className="muted">{t("common.unknown")}</span>}</td>
                          <td className="muted small">{tech.source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}
      </main>
    </>
  );
}

function IssueItem({ f, tr, t }: { f: Finding; tr?: { t: string; d: string; f: string }; t: (k: MessageKey) => string }) {
  const ev = f.evidence;
  return (
    <li className="issue">
      <div className="issue-head">
        <SeverityBadge severity={f.severity} />
        <span>{tr?.t ?? f.title}</span>
        {ev.cvss != null && <span className="muted small">CVSS {ev.cvss}</span>}
      </div>
      <p className="muted">{tr?.d ?? ev.summary}</p>
      {ev.detail && (
        <p className="small">
          <span className="muted">{t("scan.observed")}</span> <code>{ev.detail}</code>
        </p>
      )}
      {ev.url && (
        <p className="small">
          <span className="muted">{t("scan.where")}</span> <code>{ev.url}</code>
        </p>
      )}
      {(tr?.f ?? ev.fix) && (
        <p className="fix small">
          <strong>{t("scan.fix")}</strong> {tr?.f ?? ev.fix}
        </p>
      )}
    </li>
  );
}
