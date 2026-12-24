/* Scan-only source from a dashboard filter control. */

if (false) {
    function showActiveFilter(label) {
        const queryString = window.location.search;
        const filters = new URLSearchParams(queryString);
        const team = filters.get('team');
        const caption = team ? `Team: ${team}` : 'All teams';

        label.textContent = caption;
    }
}
