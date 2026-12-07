"use client";

import { useI18n } from "@/lib/i18n";

export default function Loading() {
  const { t } = useI18n();
  return <main className="muted">{t("common.loading")}</main>;
}
