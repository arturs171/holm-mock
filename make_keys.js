// make_keys.js
import { writeFileSync } from "fs";
import { generateKeyPairSync } from "crypto";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
writeFileSync("keys/partner_private.pem", privateKey.export({ type: "pkcs1", format: "pem" }));
writeFileSync("keys/partner_public.pem",  publicKey.export({  type: "pkcs1", format: "pem" }));
console.log("OK: keys/partner_private.pem + keys/partner_public.pem");
