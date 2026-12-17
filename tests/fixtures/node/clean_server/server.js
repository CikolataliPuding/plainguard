const express = require("express");
const { execFile } = require("child_process");
const crypto = require("crypto");

const app = express();
const SIZES = { small: "100", large: "800" };

app.get("/logo", (req, res) => {
  const size = Object.hasOwn(SIZES, req.query.size) ? SIZES[req.query.size] : SIZES.small;
  const name = `${crypto.randomUUID()}.png`;
  execFile("convert", ["logo.png", "-resize", size, name], (error) => {
    if (error) return res.sendStatus(500);
    res.sendFile(name, { root: __dirname });
  });
});

app.listen(3000);
