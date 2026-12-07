"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, setToken } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import PublicHeader from "./PublicHeader";

export default function AuthForm({ mode }: { mode: "login" | "register" }) {
  const router = useRouter();
  const { t, errorText } = useI18n();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const isLogin = mode === "login";

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const res = await api<{ token: string }>(`/api/v1/auth/${mode}`, {
        method: "POST",
        json: { email, password },
      });
      setToken(res.token);
      router.replace("/dashboard");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PublicHeader />
      <main className="auth">
        <div className="card">
          <h1>{isLogin ? t("auth.loginTitle") : t("auth.registerTitle")}</h1>
          <p className="muted">{t("auth.subtitle")}</p>
          <form onSubmit={submit} className="stack">
            <label>
              {t("auth.email")}
              <input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} />
            </label>
            <label>
              {t("auth.password")}
              <input
                type="password"
                required
                minLength={isLogin ? undefined : 10}
                autoComplete={isLogin ? "current-password" : "new-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              {!isLogin && <span className="muted small">{t("auth.passwordHint")}</span>}
            </label>
            {error && <p className="error">{error}</p>}
            <button type="submit" disabled={busy}>
              {busy ? t("common.pleaseWait") : isLogin ? t("auth.loginButton") : t("auth.registerButton")}
            </button>
          </form>
          <p className="small">
            {isLogin ? (
              <>{t("auth.noAccount")} <Link href="/register">{t("auth.signUp")}</Link></>
            ) : (
              <>{t("auth.haveAccount")} <Link href="/login">{t("auth.logIn")}</Link></>
            )}
          </p>
        </div>
      </main>
    </>
  );
}
