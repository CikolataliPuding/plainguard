const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/thumbnail", (req, res) => {
  exec(`convert uploads/${req.query.file} -resize 100 out.png`, (error) => {
    if (error) return res.sendStatus(500);
    res.sendFile("out.png", { root: __dirname });
  });
});

app.listen(3000);
