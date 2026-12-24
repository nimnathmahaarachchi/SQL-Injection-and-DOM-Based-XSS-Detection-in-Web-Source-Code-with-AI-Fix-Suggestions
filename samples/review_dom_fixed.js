const label = location.hash;
card.replaceWith(document.createTextNode(label));
badge.textContent = "Ready";
