// Theme before the first paint, same setting as the C'RMM dashboard (own file: the CSP blocks inline scripts)
;(function () {
  var t = null
  try { t = localStorage.getItem('crmm_theme') } catch (e) {}
  if (t !== 'light' && t !== 'dark') t = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
  document.documentElement.setAttribute('data-theme', t)
})()
