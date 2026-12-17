import https from "node:https";

const agent = new https.Agent({ rejectUnauthorized: false });

export function getBalance(account: string, done: (body: string) => void) {
  const path = `/accounts/${encodeURIComponent(account)}`;
  https.get({ host: "bank.example.com", path, agent }, (res) => {
    res.on("data", (chunk) => done(String(chunk)));
  });
}
