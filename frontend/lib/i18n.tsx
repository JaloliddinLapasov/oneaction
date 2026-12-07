"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError } from "./api";
import { DEFAULT_LANG, LANGS, LOCALES, messages, type Lang, type MessageKey } from "./messages";

const STORAGE_KEY = "oneaction.lang";

type Vars = Record<string, string | number>;
type Ctx = {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (key: MessageKey, vars?: Vars) => string;
  fmtDate: (s?: string) => string;
  errorText: (e: unknown) => string;
};

const I18nContext = createContext<Ctx | null>(null);

function interpolate(s: string, vars?: Vars) {
  if (!vars) return s;
  return s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

// Maps the API's (English) error messages to translated text.
const errorMap: [RegExp, MessageKey][] = [
  [/invalid email or password/i, "err.invalidLogin"],
  [/email already registered/i, "err.emailTaken"],
  [/invalid email/i, "err.invalidEmail"],
  [/password must be/i, "err.passwordLength"],
  [/invalid domain name/i, "err.invalidDomain"],
  [/domain already added/i, "err.domainExists"],
  [/not verified/i, "err.notVerified"],
  [/payments are not configured/i, "err.paymentsOff"],
  [/account disabled/i, "err.accountDisabled"],
  [/scanning is disabled/i, "err.scanDisabled"],
  [/admin only/i, "err.adminOnly"],
];

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(DEFAULT_LANG);

  useEffect(() => {
    const saved = window.localStorage.getItem(STORAGE_KEY) as Lang | null;
    if (saved && LANGS.includes(saved)) setLangState(saved);
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setLang = useCallback((l: Lang) => {
    window.localStorage.setItem(STORAGE_KEY, l);
    setLangState(l);
  }, []);

  const value = useMemo<Ctx>(() => {
    const dict = messages[lang];
    const t = (key: MessageKey, vars?: Vars) => interpolate(dict[key] ?? messages[DEFAULT_LANG][key] ?? key, vars);
    return {
      lang,
      setLang,
      t,
      fmtDate: (s?: string) => (s ? new Date(s).toLocaleString(LOCALES[lang]) : "—"),
      errorText: (e: unknown) => {
        if (e instanceof ApiError) {
          if (e.status === 0) return t("err.network");
          if (e.status === 402) return t("err.planLimit");
          if (e.status === 429) return t("err.tooMany");
          for (const [re, key] of errorMap) if (re.test(e.message)) return t(key);
          return e.message || t("err.generic", { status: e.status });
        }
        return e instanceof Error ? e.message : String(e);
      },
    };
  }, [lang, setLang]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used inside I18nProvider");
  return ctx;
}
