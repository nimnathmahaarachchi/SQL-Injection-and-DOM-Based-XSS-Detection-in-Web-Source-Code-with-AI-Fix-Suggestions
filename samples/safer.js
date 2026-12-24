const name = new URLSearchParams(location.search).get('name');
document.getElementById('result').textContent = name;
const data = JSON.parse('{"name":"student"}');
const tlsOptions = {rejectUnauthorized: true};
const action = () => 1;

// Expected: no matches from the included starter rules. textContent treats input
// as text, JSON.parse reads data, and TLS certificate checking stays enabled.
