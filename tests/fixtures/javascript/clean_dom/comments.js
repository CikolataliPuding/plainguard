const list = document.querySelector("#comments");
const pattern = /^#(\w+)$/;

export function showComments(comments) {
  list.innerHTML = "";
  for (const comment of comments) {
    const item = document.createElement("li");
    item.textContent = comment.text;
    list.append(item);
  }
}

export function currentTag() {
  return pattern.exec(location.hash)?.[1];
}
