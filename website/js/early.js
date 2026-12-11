// Runs before the page is drawn: marks that scripts run, so the stylesheet can hide what the
// scripts replace (all tab panels at once, the wrapped menu). Without scripts, nothing is hidden.
document.documentElement.classList.add("js");
