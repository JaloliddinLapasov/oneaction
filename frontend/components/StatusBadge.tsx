"use client";

import { useI18n } from "@/lib/i18n";
import type { MessageKey } from "@/lib/messages";

export function StatusBadge({ status }: { status: string }) {
  const { t } = useI18n();
  return <span className={`badge status-${status}`}>{t(`status.${status}` as MessageKey)}</span>;
}

export function SeverityBadge({ severity }: { severity: string }) {
  const { t } = useI18n();
  const s = severity.toLowerCase();
  const key = (["critical", "high", "medium", "low", "info"].includes(s) ? `sev.${s}` : "sev.unknown") as MessageKey;
  return <span className={`badge sev-${s}`}>{t(key)}</span>;
}

export function VerifiedBadge({ verified }: { verified: boolean }) {
  const { t } = useI18n();
  return verified ? (
    <span className="badge ok">{t("badge.verified")}</span>
  ) : (
    <span className="badge warn">{t("badge.notVerified")}</span>
  );
}
