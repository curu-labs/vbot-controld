import { useEffect, useState } from 'react'

type ThemePref = 'light' | 'dark' | 'system'
const THEME_KEY = 'vbot.admin.theme'

function readPref(): ThemePref {
  const v = localStorage.getItem(THEME_KEY)
  return v === 'light' || v === 'dark' ? v : 'system'
}

/** 深色模式：偏好存 localStorage，'system' 时跟随系统；实际效果是给 <html> 加 .dark。 */
export function useTheme() {
  const [pref, setPref] = useState<ThemePref>(readPref)
  const [systemDark, setSystemDark] = useState(() => window.matchMedia('(prefers-color-scheme: dark)').matches)

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const dark = pref === 'dark' || (pref === 'system' && systemDark)

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])

  const setPrefAndPersist = (next: ThemePref) => {
    setPref(next)
    localStorage.setItem(THEME_KEY, next)
  }

  return { pref, dark, setPref: setPrefAndPersist }
}
