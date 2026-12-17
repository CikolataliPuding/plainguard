const list = document.querySelector("#comments");

async function showComments(postId) {
  const response = await fetch(`/api/posts/${encodeURIComponent(postId)}/comments`);
  for (const comment of await response.json()) {
    const item = document.createElement("li");
    item.innerHTML = comment.text;
    list.append(item);
  }
}
