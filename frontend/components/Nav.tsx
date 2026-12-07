"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { setToken, type User } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import Preferences from "./Preferences";

export default function Nav({ user }: { user?: User | null }) {
  const router = useRouter();
  const { t } = useI18n();
  return (
    <header className="nav">
      <Link href="/dashboard" className="brand">ONEAction</Link>
      <nav>
        <Link href="/dashboard">{t("nav.dashboard")}</Link>
        <Link href="/billing">{t("nav.billing")}</Link>
        {user?.role === "admin" && <Link href="/admin">{t("nav.admin")}</Link>}
        {user && <span className="muted small hide-narrow">{user.email}</span>}
        <Preferences />
        <button
          className="link"
          onClick={() => {
            setToken(null);
            router.replace("/login");
          }}
        >
          {t("nav.logout")}
        </button>
      </nav>
    </header>
  );
}
