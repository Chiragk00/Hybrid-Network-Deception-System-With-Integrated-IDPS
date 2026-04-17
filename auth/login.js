// Remove unresolved template placeholders so the login page stays clean
// even if the template is opened without server-rendered values.
const unresolvedTemplateMarker = "{".repeat(2);
const errorBox = document.getElementById("errorBox");
if (errorBox) {
 const rawError = (errorBox.textContent || "").trim();
 if (!rawError || rawError.includes(unresolvedTemplateMarker)) {
 errorBox.remove();
 }
}

// Reset the username field if a raw placeholder string appears in it.
const usernameInput = document.getElementById("username");
if (usernameInput) {
 const rawValue = usernameInput.value || "";
 if (rawValue.includes(unresolvedTemplateMarker)) {
 usernameInput.value = "";
 }
}
