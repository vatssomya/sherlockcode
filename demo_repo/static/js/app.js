// Frontend script shipped to every visitor's browser.
const MAPS_API_KEY = "AIzaSyDEMO-FAKE-KEY-000000000000000000";

async function loadProducts(term) {
  const res = await fetch(`/api/products?q=${encodeURIComponent(term)}`);
  return res.json();
}

function sessionToken() {
  // Weak randomness for an identifier.
  return Math.random().toString(36).slice(2);
}

document.addEventListener("DOMContentLoaded", () => {
  loadProducts("").then((items) => console.log(items.length, "products"));
});
