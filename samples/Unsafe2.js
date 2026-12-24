// Upload-only exercise: one URL value reaches several browser output operations.
const value = location.hash;
panel.innerHTML = value;
card.outerHTML = value;
document.write(value);
eval(value);
const api_key = 'demo_only_not_a_real_key';
const tlsOptions = {rejectUnauthorized: false};
const buildAction = new Function('return 1');

// Do not execute. Browser and server-side TLS examples are mixed for static review.
// Stage 3 follows recognized input; Stage 4 also matches standalone API patterns.
