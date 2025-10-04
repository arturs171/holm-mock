import fs from "fs";
import jwt from "jsonwebtoken";

const key = fs.readFileSync("./keys/partner_private.pem", "utf8");
const now = Math.floor(Date.now() / 1000);

const token = jwt.sign(
  {
    iss: "monsta",
    sub: "monsta-adapter",
    iat: now,
    exp: now + 3600,
  },
  key,
  { algorithm: "RS256" }
);

console.log("JWT:", token);
