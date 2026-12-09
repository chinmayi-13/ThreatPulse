// Keep the selected theme when moving between pages.
function getTheme() {
  try {
    return localStorage.getItem('threatpulse_color_mode') === 'dark' ? 'dark' : 'light';
  } catch (error) {
    return 'light';
  }
}

function setTheme(theme) {
  theme = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', theme);
  try {
    localStorage.setItem('threatpulse_color_mode', theme);
  } catch (error) {
    // The current page can still use the selected theme.
  }
}

document.documentElement.setAttribute('data-theme', getTheme());
