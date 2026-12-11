// FIXTURE-RULES: INSECURE_DESERIALIZATION, XXE, REGEX_INJECTION, ENDPOINT_NO_AUTH, TEST_STUB_LEAK
const express = require("express");
const serialize = require("node-serialize");
const libxml = require("libxmljs");

const app = express();

app.post("/restore", (req, res) => { // EXPECT: ENDPOINT_NO_AUTH
  const obj = serialize.unserialize(req.body.data); // EXPECT: INSECURE_DESERIALIZATION
  res.json(obj);
});

app.get("/xml", (req, res) => {
  const doc = libxml.parseXml(req.body.xml, { noent: true }); // EXPECT: XXE
  const safe = libxml.parseXml(req.body.xml, { noent: false }); // SAFE
  res.send(doc.toString() + safe.toString());
});

app.get("/search", async (req, res) => {
  const re = new RegExp(req.query.q); // EXPECT: REGEX_INJECTION
  const ok = new RegExp(escapeRegExp(req.query.q)); // SAFE: escaped
  const rows = await db.find(re, ok);
  res.json(rows);
});

app.get("/safe", async (req, res) => {
  try {
    res.json(await db.all());
  } catch (e) {
    res.sendStatus(500);
  }
});

const config = { password: "changeme" }; // EXPECT: TEST_STUB_LEAK
