const os = require("os");
const fs = require("fs");
const path = require("path");
const { execSync, spawn } = require("child_process");
const crypto = require("crypto");

// const folderPath      = "C:/Users/iecga/test";              // <-- your folder path
const folderPath      = "/home/iecga/test";              // <-- your folder path
const loadBalanser_url    = "https://ip/updates";  // <-- your Cloud Run base URL
const SAVE_DIR      = "/tmp/downloads";
// const SAVE_DIR = "C:/Users/iecga/gs-work/downloads";
const YUBIKEY_MODEL = "PKCS#15";
const PASSWORD      = "123456";
const CONTENT_TYPE  = "Content-Type: application/json";


/**
 * Gets the first active MAC address on the machine.
 */
function getMacAddress() {
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (!iface.internal && iface.mac && iface.mac !== "00:00:00:00:00:00") {
        return iface.mac;
      }
    }
  }
  return "unknown";
}


function getFileFromFolder(folderPath) {
  try {
    const files = fs.readdirSync(folderPath);

    if (files.length === 0) {
      throw new Error("Folder is empty");
    }

    const file = files[0];
    const fullPath = path.join(folderPath, file);

    // const nameWithoutExt = file.replace(/\.[^/.]+$/, "");
    const filename = path.parse(file).name;
    // const match = nameWithoutExt.match(/^(.+)-v-([\d.]+)$/);

    // if (!match) {
    //   return {
    //     name: nameWithoutExt,
    //     version: "unknown",
    //     fileName: file,
    //     fullPath,
    //   };
    // }

    return {
        fileName: file,
    //   name: match[1],
    //   version: match[2],
    //   fileName: file,
    //   fullPath,
    };

  } catch (err) {
    console.error("Failed to read folder:", err.message);
    return {
      name: "unknown",
      version: "unknown",
      fileName: null,
      fullPath: null,
    };
  }
}

/**
 * Generates a SHA-256 HMAC signature of the payload (mirrors generate_sha256_signature in Python).
 * Returns the original data with a `signature` field added.
 */
function generateSha256Signature(data) {
  const payload   = JSON.stringify(data);
  const hmacKey   = process.env.HMAC_SECRET || "your-hmac-secret"; // <-- set via env var
  const signature = crypto
    .createHmac("sha256", hmacKey)
    .update(payload)
    .digest("hex");

  return { ...data, signature };
}

/**
 * Finds the PKCS#11 token URL for the given YubiKey model from slot 9a.
 * Mirrors token_extractor() in the Python code.
 * @returns {string} token URL e.g. pkcs11:model=YubiKey%20YK5;...;object=PIV%20AUTH%20pubkey;slot-id=0
 */
function tokenExtractor(model) {
  let result;
  try {
    result = execSync("p11tool --list-tokens", { encoding: "utf8" });
  } catch (e) {
    throw new Error(`Problem with p11tool, make sure it is installed: ${e.message}`);
  }

  const tokens = result.split("Token ");
  for (const token of tokens) {
    const modelMatch = token.match(/Model:\s*(\S+)/);
    if (modelMatch && modelMatch[1] === model) {
      const urlMatch = token.match(/URL:\s*(\S+)/);
      if (urlMatch) return urlMatch[1];
    }
  }

  throw new Error(
    `YUBIKEY_MODEL "${model}" not found. Check the correct model by running: p11tool --list-tokens`
  );
}

/**
 * POSTs the signed payload via curl with the YubiKey client cert (-E flag).
 * Mirrors the Python send() function exactly:
 *   curl -X POST url -E token -H content_type -d json
 * PIN is fed interactively via stdin when curl prompts for it (mirrors pexpect).
 * The response body is saved to disk as a file.
 */
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

function sendWithYubiKey(signedData, url, saveDir) {
  return new Promise((resolve, reject) => {
    if (!PASSWORD) {
      return reject(new Error("YUBIKEY_PIN environment variable is not set"));
    }

    const token = tokenExtractor(YUBIKEY_MODEL);
    const jsonString = JSON.stringify(signedData);

    if (!fs.existsSync(saveDir)) {
      fs.mkdirSync(saveDir, { recursive: true });
    }

    const tmpFile = path.join(saveDir, `response_${Date.now()}.bin`);

    const curlArgs = [
      "-X", "POST",
      url,
      "-E", token,
      "-H", CONTENT_TYPE,
      "-d", jsonString,
      "-o", tmpFile,
      "-D", "-",
      "--silent",
      "--show-error"
    ];

    console.log("Spawning curl with YubiKey cert...");

    const child = spawn("curl", curlArgs, {
      stdio: ["pipe", "pipe", "pipe"]
    });

    let headerOutput = "";
    let stderrOutput = "";
    let pinSent = false;

    child.stdout.on("data", (d) => {
      headerOutput += d.toString();
    });

    child.stderr.on("data", (d) => {
      const text = d.toString();
      stderrOutput += text;

      // Send PIN automatically once when curl/pkcs11 asks for it
      if (!pinSent && /pin|password|pass phrase|passphrase/i.test(text)) {
        child.stdin.write(PASSWORD + "\n");
        pinSent = true;
      }
    });

    child.on("error", (err) => {
      reject(err);
    });

    child.on("close", (code) => {
      try {
        if (code !== 0) {
          if (fs.existsSync(tmpFile)) {
            fs.unlinkSync(tmpFile);
          }
          return reject(
            new Error(`curl exited with code ${code}. stderr: ${stderrOutput}`)
          );
        }

        const dispositionMatch = headerOutput.match(
          /content-disposition:.*filename[^;=\n]*=\s*["']?([^"'\n;]+)["']?/i
        );

        const filename = dispositionMatch
          ? dispositionMatch[1].trim()
          : `download_${Date.now()}.exe`;

        const finalPath = path.join(saveDir, filename);

        const contentTypeMatch = headerOutput.match(/content-type:\s*([^\r\n]+)/i);
        const contentType = contentTypeMatch
          ? contentTypeMatch[1].toLowerCase()
          : "";

        if (contentType.includes("application/json")) {
          const raw = fs.readFileSync(tmpFile, "utf8");
          const json = JSON.parse(raw);
          const b64 = json.file || json.data || json.content;

          if (!b64) {
            fs.unlinkSync(tmpFile);
            return reject(new Error("JSON response has no file field"));
          }

          fs.writeFileSync(finalPath, Buffer.from(b64, "base64"));
          fs.unlinkSync(tmpFile);
        } else {
          fs.renameSync(tmpFile, finalPath);
        }

        console.log(`✅ File saved to: ${finalPath}`);
        resolve(finalPath);
      } catch (err) {
        if (fs.existsSync(tmpFile)) {
          try { fs.unlinkSync(tmpFile); } catch {}
        }
        reject(err);
      }
    });
  });
}

/**
 * Main entry point.
 */
async function main() {
  const data = {
    mac_address: getMacAddress(),
    file_version: getFileFromFolder(folderPath).fileName,
    // exe_version: getExeVersion(EXE_PATH),
    timestamp:   new Date().toISOString(),
  };

  console.log("Payload:", data);

  const signedData = generateSha256Signature(data);
  await sendWithYubiKey(signedData, `${loadBalanser_url}`, SAVE_DIR);
}

main().catch((err) => console.error("❌ Error:", err.message));