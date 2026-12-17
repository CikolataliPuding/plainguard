const params = new URLSearchParams(location.search);
const formula = params.get("formula");

if (formula) {
  document.querySelector("#result").textContent = eval(formula);
}
