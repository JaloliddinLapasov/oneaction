"use client";

import { useI18n } from "@/lib/i18n";
import { LANGS, LANG_LABELS, type Lang } from "@/lib/messages";
import { useTheme, type Theme } from "@/lib/theme";

const icons: Record<Theme, string> = { system: "🖥", light: "☀", dark: "☾" };

/** Language selector + light/dark/system theme switch. */
export default function Preferences() {
  const { lang, setLang, t } = useI18n();
  const { theme, setTheme } = useTheme();
  return (
    <div className="prefs">
      <select aria-label={t("nav.language")} value={lang} onChange={(e) => setLang(e.target.value as Lang)} className="compact">
        {LANGS.map((l) => (
          <option key={l} value={l}>{LANG_LABELS[l]}</option>
        ))}
      </select>
      <div className="segmented" role="radiogroup" aria-label={t("theme.label")}>
        {(["light", "system", "dark"] as Theme[]).map((th) => (
          <button
            key={th}
            type="button"
            role="radio"
            aria-checked={theme === th}
            title={t(`theme.${th}`)}
            className={theme === th ? "on" : ""}
            onClick={() => setTheme(th)}
          >
            {icons[th]}
          </button>
        ))}
      </div>
    </div>
  );
}
