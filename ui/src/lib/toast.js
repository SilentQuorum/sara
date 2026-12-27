function show(text, className, role, duration) {
  const element = document.createElement("div");
  element.className = className;
  element.setAttribute("role", role);
  element.textContent = text;
  document.body.appendChild(element);
  setTimeout(() => element.remove(), duration);
}

export const toast = (message) => show(message, "toast err", "alert", 6500);
export const toastOk = (message) => show(message, "toast", "status", 3500);
