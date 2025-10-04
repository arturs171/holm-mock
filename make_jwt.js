import fs from "fs";
import jwt from "jsonwebtoken";
const priv = fs.readFileSync("./keys/partner_private.pem","utf8");
const token = jwt.sign(
  { iss: "monsta", aud: "holm", iat: Math.floor(Date.now()/1000), exp: Math.floor(Date.now()/1000)+300 },
  priv,
  { algorithm: "RS256" }
);
console.log(token);
