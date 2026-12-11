// Ask before destructive actions: <form data-confirm="Delete this?">
document.addEventListener("submit", (event) => {
  const message = event.target.dataset.confirm;
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

// Stay in place after a form that reloads the same page: <form data-keep-scroll>.
// Remembers where the form's finding was on screen, and the one below it, as the changed finding
// may no longer be in the list.
const SCROLL_KEY = "duckcve-scroll";

document.addEventListener("submit", (event) => {
  if (event.defaultPrevented || !("keepScroll" in event.target.dataset)) return;
  const card = event.target.closest(".finding");
  const top = card?.getBoundingClientRect().top;
  const ids = [card?.id, card?.nextElementSibling?.id].filter(Boolean);
  const place = { path: location.pathname, y: window.scrollY, top, ids };
  sessionStorage.setItem(SCROLL_KEY, JSON.stringify(place));
});

const place = JSON.parse(sessionStorage.getItem(SCROLL_KEY) ?? "null");
sessionStorage.removeItem(SCROLL_KEY);
// An error message is at the top of the page, so stay there to show it.
if (place?.path === location.pathname && !new URLSearchParams(location.search).has("error")) {
  const card = place.ids.map((id) => document.getElementById(id)).find(Boolean);
  const y = card ? window.scrollY + card.getBoundingClientRect().top - place.top : place.y;
  window.scrollTo({ top: y, behavior: "instant" });
}
