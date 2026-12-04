'use strict';
// The page's light or dark look. It follows the device unless someone has
// chosen one on the Settings page.
//
// This file is loaded before the page is drawn, so that a chosen look is
// there from the first frame. The choice is one of two fixed words, kept in
// this browser only. It is the one thing the page keeps between visits, and
// whatever is read back is used only if it is one of those words.
const THEME_KEY = 'tc.theme';
const THEME_BARS = { light: '#FAFAFA', dark: '#0A0A0B' };

function themeChoice() {
  let kept = null;
  try { kept = localStorage.getItem(THEME_KEY); } catch (e) { /* not kept */ }
  return kept === 'light' || kept === 'dark' ? kept : 'device';
}

function applyTheme(choice) {
  const root = document.documentElement;
  const fixed = choice === 'light' || choice === 'dark';
  if (fixed) root.setAttribute('data-theme', choice);
  else root.removeAttribute('data-theme');
  // The colour a phone gives the bar above the page.
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) {
    const own = meta.getAttribute('media').includes('dark') ? 'dark' : 'light';
    meta.setAttribute('content', THEME_BARS[fixed ? choice : own]);
  }
}

function chooseTheme(choice) {
  try {
    if (choice === 'light' || choice === 'dark') localStorage.setItem(THEME_KEY, choice);
    else localStorage.removeItem(THEME_KEY);
  } catch (e) { /* not kept: it lasts until the page is closed */ }
  applyTheme(choice);
}

applyTheme(themeChoice());
