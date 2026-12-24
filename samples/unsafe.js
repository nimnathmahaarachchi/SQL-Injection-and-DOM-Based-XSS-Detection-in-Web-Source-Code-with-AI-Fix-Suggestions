const name = new URLSearchParams(location.search).get('name');
document.getElementById('result').innerHTML = name;
eval(name);
const password = 'classroom_example_only';
const tlsOptions = {rejectUnauthorized: false};
const action = new Function('return 1');

// Upload only. Stage 3: XSS, eval and hardcoded-credential candidates.
// Stage 4: innerHTML, eval, disabled TLS checks and Function-constructor indicators.
// The scanner does not run a browser or execute any JavaScript in this file.
