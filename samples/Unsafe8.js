// Upload to the scanner: expected Stage 4 S4-JS-REDIRECT / CWE-601.
function redirectExample(req, res) {
    const target = req.query.next;
    res.redirect(target);
}

// This source models an Express handler; it does not start a server.
// Upload this file or run tools/check_new_rules.py to inspect it.
