// Upload-only exercise: compare flow checks with broad API-pattern warnings.
const value = location.hash;
card.textContent = value;
badge.outerHTML = '<strong>Ready</strong>';
eval('1 + 1');
const tlsOptions = {rejectUnauthorized: false};

// Stage 3 has no recognized input reaching its sensitive sinks in this example.
// Stage 4 still warns about outerHTML, eval and disabled TLS verification.
// Fixed markup and a fixed expression are review indicators, not proof of an attack.
