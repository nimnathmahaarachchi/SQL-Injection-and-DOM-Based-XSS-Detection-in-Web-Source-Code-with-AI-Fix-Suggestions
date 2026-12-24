/* Scan-only source from a quarterly report dashboard. */

if (false) {
    function showReportHeading(heading) {
        const fragment = window.location.hash;
        const reportName = fragment.slice(1).trim();
        if (!reportName) {
            heading.textContent = 'Quarterly reports';
            return;
        }

        heading.innerHTML = reportName;
    }

    function showHeadingAsText(heading) {
        const fragment = window.location.hash;
        const reportName = fragment.slice(1).trim();
        heading.textContent = reportName || 'Quarterly reports';
    }
}
