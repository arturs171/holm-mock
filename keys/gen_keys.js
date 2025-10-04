import { generateKeyPairSync } from "crypto";
import fs from "fs";

const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs1", format: "pem" }
});

fs.writeFileSync("holm_private.pem", privateKey);
fs.writeFileSync("holm_public.pem", publicKey);

console.log("Keys generated: holm_private.pem, holm_public.pem");
