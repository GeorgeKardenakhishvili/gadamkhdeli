"use client";
import { createContext, useCallback, useContext, useMemo, useSyncExternalStore, type ReactNode } from "react";
import { translate, type Key, type Lang } from "@/lib/i18n";

interface Ctx {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (k: Key) => string;
}

const LangContext = createContext<Ctx>({ lang: "ka", setLang: () => {}, t: (k) => translate("ka", k) });

const listeners = new Set<() => void>();
function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}
function snapshot(): Lang {
  return window.localStorage.getItem("lang") === "en" ? "en" : "ka";
}

export function LangProvider({ children }: { children: ReactNode }) {
  const lang = useSyncExternalStore(subscribe, snapshot, () => "ka" as Lang);
  const setLang = useCallback((l: Lang) => {
    window.localStorage.setItem("lang", l);
    document.documentElement.lang = l;
    listeners.forEach((f) => f());
  }, []);
  const value = useMemo<Ctx>(() => ({ lang, setLang, t: (k) => translate(lang, k) }), [lang, setLang]);
  return <LangContext.Provider value={value}>{children}</LangContext.Provider>;
}

export const useLang = () => useContext(LangContext);
