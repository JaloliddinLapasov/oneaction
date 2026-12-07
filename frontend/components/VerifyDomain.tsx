"use client";

// Step-by-step ownership verification. The owner picks the easiest method
// (meta tag, file or DNS); the API checks all three on every attempt, so
// switching tabs never loses progress. Checks run automatically every 30 s,
// and "Check now" switches to fast mode (every 5 s for 2 minutes).

import { useCallback, useEffect, useState, type ReactNode } from "react";
import CopyField from "@/components/CopyField";
import { api, ApiError, type DomainDetail, type VerifyCheck, type VerifyMethod, type VerifyResult } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { MessageKey } from "@/lib/messages";

const AUTO_EVERY = 30_000;
const AUTO_MAX = 60; // ~30 minutes of automatic checks, then wait for the button
const FAST_EVERY = 5_000;
const FAST_MAX = 24; // ~2 minutes

type Sched = { mode: "auto" | "fast" | "stopped"; left: number; nextAt: number };

const METHODS: VerifyMethod[] = ["meta", "file", "dns"];

function Step({ n, title, children }: { n: number; title: ReactNode; children?: ReactNode }) {
  return (
    <li className="step">
      <span className="step-n">{n}</span>
      <div className="step-body">
        <div className="step-title">{title}</div>
        {children}
      </div>
    </li>
  );
}

export default function VerifyDomain({ detail, onVerified }: { detail: DomainDetail; onVerified: (m: VerifyMethod) => void }) {
  const { t, errorText } = useI18n();
  const d = detail.domain;
  const [tab, setTab] = useState<VerifyMethod>(METHODS.includes(d.method) ? d.method : "meta");
  const [checks, setChecks] = useState<VerifyCheck[] | null>(null);
  const [netError, setNetError] = useState("");
  const [checking, setChecking] = useState(false);
  const [lastAt, setLastAt] = useState<number | null>(null);
  const [sched, setSched] = useState<Sched>({ mode: "auto", left: AUTO_MAX, nextAt: Date.now() + 2000 });
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const runCheck = useCallback(async () => {
    setChecking(true);
    setNetError("");
    let done = false;
    try {
      const r = await api<VerifyResult>(`/api/v1/domains/${d.id}/verify`, { method: "POST" });
      if (r.verified) {
        done = true;
        onVerified(r.method ?? "meta");
      }
    } catch (err) {
      const data = err instanceof ApiError ? (err.data as VerifyResult | undefined) : undefined;
      if (err instanceof ApiError && err.status === 422 && data?.checks) setChecks(data.checks);
      else setNetError(errorText(err));
    } finally {
      setChecking(false);
      setLastAt(Date.now());
      if (!done) {
        setSched((s) => {
          if (s.mode === "fast") {
            return s.left > 1
              ? { mode: "fast", left: s.left - 1, nextAt: Date.now() + FAST_EVERY }
              : { mode: "auto", left: AUTO_MAX, nextAt: Date.now() + AUTO_EVERY };
          }
          return s.left > 1
            ? { mode: "auto", left: s.left - 1, nextAt: Date.now() + AUTO_EVERY }
            : { mode: "stopped", left: 0, nextAt: 0 };
        });
      }
    }
  }, [d.id, onVerified, errorText]);

  useEffect(() => {
    if (checking || sched.mode === "stopped") return;
    const id = setTimeout(runCheck, Math.max(0, sched.nextAt - Date.now()));
    return () => clearTimeout(id);
  }, [sched, checking, runCheck]);

  function checkNow() {
    setSched({ mode: "fast", left: FAST_MAX, nextAt: Date.now() });
  }

  function download() {
    const blob = new Blob([detail.file.content + "\n"], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = detail.file.filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  const nextCheck = <p className="muted small">{t("v.autoStep")}</p>;
  const nextSecs = Math.max(0, Math.ceil((sched.nextAt - now) / 1000));
  const dnsPending = checks?.some((c) => c.method === "dns" && c.reason === "dns_not_found") && tab === "dns";
  const ordered = checks ? [...checks].sort((a, b) => (a.method === tab ? -1 : b.method === tab ? 1 : 0)) : null;

  return (
    <section className="card verify">
      <h2>{t("v.title")}</h2>
      <p className="muted">{t("v.intro")}</p>

      <div className="tabs" role="tablist">
        {METHODS.map((m) => (
          <button key={m} role="tab" aria-selected={tab === m} className={tab === m ? "on" : ""} onClick={() => setTab(m)}>
            {t(`v.tab.${m}` as MessageKey)}
            {m === "meta" && <span className="badge ok keep-case">{t("v.recommended")}</span>}
          </button>
        ))}
      </div>

      {tab === "meta" && (
        <ol className="steps">
          <Step n={1} title={t("v.meta.s1")}>
            <CopyField label={t("v.meta.tag")} value={detail.meta.tag} />
          </Step>
          <Step n={2} title={t("v.meta.s2")}>
            <details className="hint">
              <summary>{t("v.meta.nextTitle")}</summary>
              <CopyField label="app/layout.tsx" value={`export const metadata = { other: { "${detail.meta.name}": "${detail.meta.content}" } };`} />
              <p className="muted small">{t("v.meta.nextNote")}</p>
            </details>
          </Step>
          <Step n={3} title={t("v.done")}>{nextCheck}</Step>
        </ol>
      )}

      {tab === "file" && (
        <ol className="steps">
          <Step n={1} title={t("v.file.s1")}>
            <button type="button" onClick={download}>⬇ {t("v.file.download", { name: detail.file.filename })}</button>
          </Step>
          <Step n={2} title={t("v.file.s2")}>
            <p className="muted small">{t("v.file.s2note")}</p>
            <div className="muted small">{t("v.file.urlLabel")}</div>
            <p className="url-line">
              <code>{detail.file.url}</code>{" "}
              <a href={detail.file.url} target="_blank" rel="noreferrer noopener">{t("v.file.open")}</a>
            </p>
          </Step>
          <Step n={3} title={t("v.done")}>{nextCheck}</Step>
        </ol>
      )}

      {tab === "dns" && (
        <ol className="steps">
          <Step n={1} title={t("v.dns.s1")} />
          <Step n={2} title={t("v.dns.s2")}>
            <CopyField label={t("v.dns.type")} value={detail.dns.type} />
            <CopyField label={t("v.dns.host")} value={detail.dns.host} />
            <p className="muted small">{t("v.dns.hostHint", { full: detail.dns.name })}</p>
            <CopyField label={t("v.dns.value")} value={detail.dns.value} />
          </Step>
          <Step n={3} title={t("v.dns.s3")}>{nextCheck}</Step>
        </ol>
      )}

      <div className="verify-status" aria-live="polite">
        <div className="row spread">
          <strong>{t("v.status.title")}</strong>
          <button type="button" onClick={checkNow} disabled={checking}>
            {checking ? t("v.status.checking") : t("v.checkNow")}
          </button>
        </div>
        <p className="muted small">
          {checking
            ? t("v.status.checking")
            : sched.mode === "fast"
              ? t("v.status.fast", { s: nextSecs, n: FAST_MAX - sched.left + 1, max: FAST_MAX })
              : sched.mode === "auto"
                ? t("v.status.auto", { s: nextSecs })
                : t("v.status.stopped")}
          {lastAt && !checking && <> · {t("v.status.last", { time: new Date(lastAt).toLocaleTimeString() })}</>}
        </p>
        {netError && <p className="error">{netError}</p>}
        {ordered && (
          <ul className="check-list">
            {ordered.map((c) => (
              <li key={c.method} className={c.reason === "ok" ? "ok" : "fail"}>
                <span className="check-icon">{c.reason === "ok" ? "✓" : "✗"}</span>
                <span>
                  <strong>{t(`v.tab.${c.method}` as MessageKey)}:</strong>{" "}
                  {t(`r.${c.reason}` as MessageKey, { found: c.found ?? "", status: c.status ?? "" })}
                </span>
              </li>
            ))}
          </ul>
        )}
        {dnsPending && <p className="notice warn-notice">{t("v.waitDns")}</p>}
      </div>
    </section>
  );
}
