const input = document.getElementById("url");
const checkButton = document.getElementById("check");
const scanButton = document.getElementById("start-scan");
const reader = document.getElementById("reader");
const result = document.getElementById("result");
const resultIcon = document.getElementById("result-icon");
const resultTitle = document.getElementById("result-title");
const resultMessage = document.getElementById("result-message");
const resultDomain = document.getElementById("result-domain");
const resultUrl = document.getElementById("result-url");
const actions = document.getElementById("actions");
const openButton = document.getElementById("open-link");
const copyButton = document.getElementById("copy-link");
const againButton = document.getElementById("scan-again");
const galleryButton = document.getElementById("gallery-button");
const galleryInput = document.getElementById("gallery-input");

// ---------- Rule data ----------
const shortenerDomains = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy"];

// Well-known names that scammers like to imitate
const brandWords = [
  "google", "paypal", "amazon", "apple", "microsoft", "facebook",
  "instagram", "whatsapp", "netflix", "paytm", "phonepe", "gpay",
  "sbi", "hdfc", "icici"
];

// Second-level labels used in suffixes such as .co.in or .com.au
const secondLevelLabels = ["co", "com", "org", "net", "gov", "edu", "ac"];

let scanner = null;
let currentUrl = "";

// ---------- Helpers ----------
function getRegistrableParts(domain) {
  // Simple approximation of "registrable domain".
  // (A full version would use the Public Suffix List.)
  const labels = domain.split(".");
  let keep = 2;
  const last = labels[labels.length - 1];
  const secondLast = labels[labels.length - 2];
  if (labels.length >= 3 && last.length === 2 && secondLevelLabels.includes(secondLast)) {
    keep = 3;
  }
  const registrable = labels.slice(-keep);
  const subdomains = labels.slice(0, -keep);
  return { registrable, subdomains };
}

function analyzeUrl(url) {
  const domain = url.hostname.toLowerCase();
  const findings = []; // { level: "moderate" | "strong", text }

  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(domain);

  if (shortenerDomains.some((s) => domain === s || domain.endsWith(`.${s}`))) {
    findings.push({
      level: "moderate",
      text: "This address uses a URL shortener, so the final site is not visible yet."
    });
  }

  if (domain.startsWith("xn--") || domain.includes(".xn--")) {
    findings.push({
      level: "moderate",
      text: "The domain contains encoded characters that can resemble other letters."
    });
  }

  if (isIp) {
    findings.push({
      level: "strong",
      text: "The destination uses a numeric IP address instead of a regular domain name."
    });
  }

  if (url.username || url.password) {
    findings.push({
      level: "strong",
      text: "There is text before the actual domain (before the @ sign), which can make the address misleading."
    });
  }

  if (url.protocol === "http:") {
    findings.push({
      level: "moderate",
      text: "This link uses HTTP, so the connection is not encrypted."
    });
  }

  if (url.port) {
    findings.push({
      level: "moderate",
      text: `This link uses an unusual port number (${url.port}).`
    });
  }

  if (!isIp) {
    const { registrable, subdomains } = getRegistrableParts(domain);

    if (subdomains.length >= 3) {
      findings.push({
        level: "moderate",
        text: "The address has many subdomains, which can push the real domain out of sight."
      });
    }

    const subText = subdomains.join(".");
    const ownLabel = registrable[0];
    const imitated = brandWords.find(
      (brand) => subText.includes(brand) && ownLabel !== brand
    );
    if (imitated) {
      findings.push({
        level: "strong",
        text: `The name "${imitated}" appears in the address, but the real domain is ${registrable.join(".")}.`
      });
    }
  }

  return { domain, findings };
}

function summarize(findings) {
  const strong = findings.filter((f) => f.level === "strong").length;
  const moderate = findings.filter((f) => f.level === "moderate").length;

  if (findings.length === 0) return "none";
  if (strong >= 1 || moderate >= 2) return "strong";
  return "review";
}

// ---------- UI ----------
function showResult(type, icon, title, message, domain = "", fullUrl = "", canOpen = false) {
  result.className = `result ${type}`;
  resultIcon.textContent = icon;
  resultTitle.textContent = title;
  resultMessage.textContent = message;
  resultDomain.textContent = domain ? `Domain: ${domain}` : "";
  resultUrl.textContent = fullUrl ? `Full link: ${fullUrl}` : "";

  currentUrl = canOpen ? fullUrl : "";
  actions.hidden = false;
  openButton.hidden = !canOpen;
  copyButton.hidden = !canOpen;
  copyButton.textContent = "Copy link";
}

function checkLink() {
  const rawValue = input.value.trim();

  if (!rawValue) {
    showResult("error", "!", "Paste a link first", "Enter a web address or scan a QR code.");
    actions.hidden = true;
    return;
  }

  // Cap the length so huge payloads cannot slow the app down
  if (rawValue.length > 2000) {
    showResult("error", "!", "Content too long", "This QR content is too long to check safely.");
    return;
  }

  let url;

  try {
    const value = /^[a-zA-Z][a-zA-Z\d+.-]*:/.test(rawValue)
      ? rawValue
      : `https://${rawValue}`;

    url = new URL(value);
  } catch {
    showResult("error", "!", "Not a web link", "This content is not a valid web address.\n\nContent: " + rawValue.slice(0, 200));
    return;
  }

  if (url.protocol === "upi:") {
    showResult(
      "error",
      "!",
      "This is a payment (UPI) code, not a web link",
      "It cannot be opened from here. Before paying, check that the payee name shown in your payment app is the person or shop you expect."
    );
    return;
  }

  if (!["http:", "https:"].includes(url.protocol)) {
    showResult("error", "!", "Not a web link", "Only http and https web links can be checked, so no Open Link button is shown.");
    return;
  }

  const { domain, findings } = analyzeUrl(url);
  const level = summarize(findings);
  const reasons = findings.map((f) => `• ${f.text}`).join("\n");

  if (level === "strong") {
    showResult(
      "strong", "!", "Strong warning signs",
      `Opening this link is not recommended.\n\nWhy it was flagged:\n${reasons}`,
      domain, url.href, true
    );
    return;
  }

  if (level === "review") {
    showResult(
      "review", "!", "Review carefully",
      `Look at the address before you decide.\n\nWhy it was flagged:\n${reasons}`,
      domain, url.href, true
    );
    return;
  }

  showResult(
    "safe", "✓", "No obvious warning signs",
    "No basic warning clues were found. This does not verify that the link is genuine or safe.",
    domain, url.href, true
  );
}

// ---------- Button actions ----------
openButton.addEventListener("click", () => {
  if (!currentUrl) return;
  const host = new URL(currentUrl).hostname;
  const ok = window.confirm(`You are about to open:\n\n${host}\n\nOnly continue if you trust this address. Open it?`);
  if (ok) {
    window.open(currentUrl, "_blank", "noopener,noreferrer");
  }
});

copyButton.addEventListener("click", async () => {
  if (!currentUrl) return;
  try {
    await navigator.clipboard.writeText(currentUrl);
    copyButton.textContent = "Copied!";
  } catch {
    copyButton.textContent = "Copy failed";
  }
});

againButton.addEventListener("click", () => {
  input.value = "";
  actions.hidden = true;
  currentUrl = "";
  showResult("idle", "i", "Ready when you are", "Enter a link or scan a QR code to check for basic warning signs.");
  actions.hidden = true;
  startScan();
});

checkButton.addEventListener("click", checkLink);

input.addEventListener("keydown", (event) => {
  if (event.key === "Enter") checkLink();
});

// ---------- Camera scanning ----------
async function startScan() {
  if (!window.isSecureContext) {
    showResult("error", "!", "Secure connection required", "Open this page using localhost or an HTTPS address to use the camera.");
    return;
  }

  if (!navigator.mediaDevices?.getUserMedia) {
    showResult("error", "!", "Camera unavailable", "Try opening the site in your phone's main browser.");
    return;
  }

  if (!window.Html5Qrcode) {
    showResult(
      "error", "!", "Scanner library unavailable",
      "Check your internet connection, reload the page, and try again."
    );
    return;
  }

  reader.style.display = "block";

  if (!scanner) {
    scanner = new Html5Qrcode("reader");
  }

  showResult("idle", "…", "Starting camera", "Allow camera access if your browser asks.");
  actions.hidden = true;

  try {
    await scanner.start(
      { facingMode: "environment" },
      { fps: 10, qrbox: { width: 220, height: 220 } },
      async (decodedText) => {
        input.value = decodedText;

        try {
          await scanner.stop();
        } catch {
          // The camera may already have stopped.
        }

        checkLink();
      },
      () => {}
    );
  } catch (error) {
    const detail = error?.message || String(error);
    showResult(
      "error", "!", "Camera could not start",
      `Camera error: ${detail}. Close other apps using the camera, then try again.`
    );
  }
}

scanButton.addEventListener("click", startScan);

// ---------- Scan a QR code from a gallery photo ----------
galleryButton.addEventListener("click", () => {
  galleryInput.click();
});

galleryInput.addEventListener("change", async () => {
  const file = galleryInput.files && galleryInput.files[0];
  if (!file) return;

  if (!window.Html5Qrcode) {
    showResult(
      "error", "!", "Scanner library unavailable",
      "Check your internet connection, reload the page, and try again."
    );
    galleryInput.value = "";
    return;
  }

  if (!file.type.startsWith("image/")) {
    showResult("error", "!", "Not an image", "Please choose a photo or screenshot that contains a QR code.");
    galleryInput.value = "";
    return;
  }

  if (!scanner) {
    scanner = new Html5Qrcode("reader");
  }

  // The live camera and file scanning cannot run together
  try {
    await scanner.stop();
  } catch {
    // Camera was not running.
  }
  reader.style.display = "none";

  showResult("idle", "…", "Reading image", "Looking for a QR code in your photo.");
  actions.hidden = true;

  try {
    const decodedText = await scanner.scanFile(file, false);
    input.value = decodedText;
    checkLink();
  } catch {
    showResult(
      "error", "!", "No QR code found",
      "Try a clearer photo where the whole QR code is visible and not blurry."
    );
  }

  // Allow choosing the same file again later
  galleryInput.value = "";
});
