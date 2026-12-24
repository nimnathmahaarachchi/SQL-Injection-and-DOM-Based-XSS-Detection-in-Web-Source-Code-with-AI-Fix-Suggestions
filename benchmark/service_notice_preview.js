/* Scan-only source from a service notice preview. */

if (false) {
    function previewNotice(card) {
        const field = document.getElementById('notice-title');
        const title = field.value.trim();
        if (title.length === 0) {
            card.textContent = 'No notice selected';
            return;
        }

        card.insertAdjacentHTML('beforeend', title);
    }

    function previewNoticeAsText(card) {
        const field = document.getElementById('notice-title');
        const title = field.value.trim();
        card.replaceChildren(document.createTextNode(title || 'No notice selected'));
    }
}
