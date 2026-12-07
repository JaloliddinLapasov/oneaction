"use client";

import Link from "next/link";
import PublicHeader from "@/components/PublicHeader";
import { useI18n } from "@/lib/i18n";

export default function Home() {
  const { t } = useI18n();
  return (
    <>
      <PublicHeader />
      <main className="hero">
        <h1>{t("home.title")}</h1>
        <p className="muted">{t("home.text")}</p>
        <div className="row center">
          <Link className="button" href="/register">{t("home.cta")}</Link>
          <Link className="button secondary" href="/login">{t("home.login")}</Link>
        </div>
      </main>
    </>
  );
}
