// Intentionally insecure samples used by CI to prove every rule fires.
function render(el, userInput) {
  eval(userInput);
  el.innerHTML = userInput;
}
