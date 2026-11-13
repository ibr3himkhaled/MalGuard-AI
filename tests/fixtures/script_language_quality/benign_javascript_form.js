# Benign JavaScript - simple form validation
function validateForm(form) {
    const email = form.elements["email"].value;
    if (email.indexOf("@") === -1) {
        alert("Please enter a valid email address");
        return false;
    }
    return true;
}

document.addEventListener("DOMContentLoaded", function() {
    const form = document.getElementById("contact-form");
    form.addEventListener("submit", validateForm);
});
