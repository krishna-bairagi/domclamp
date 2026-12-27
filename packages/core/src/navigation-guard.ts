/**
 * Deterministic Browser Navigation, Download Artifact & File-Upload Exfiltration Airlock.
 *
 * Pure zero-dependency TypeScript — runs identically in Bun, Node, and Browser!
 *   - `evaluateNavigationTarget`: blocks javascript:/data:/file:/vbscript: schemes, cloud-metadata/loopback/
 *     RFC1918/IPv6-ULA SSRF targets (including octal/hex/decimal IP tricks), punycode homographs (`xn--`),
 *     and unallowlisted cross-origin redirect hijacks.
 *   - `evaluateDownloadArtifact`: blocks executable drive-by downloads, double-extension spoofing
 *     (`invoice.pdf.exe`), path traversal (`../`), and dangerous MIME types.
 *   - `evaluateFileUploadPaths`: canonicalizes POSIX/Windows `../` paths and fail-closed blocks sensitive
 *     credential/key/system files (`.env`, `.ssh/`, `.aws/`, `.pem`, `.key`, `/etc/`, `*.sqlite*`) from
 *     being attached to `<input type="file">` by a prompt-injected browser agent.
 */

export interface NavigationPolicy {
  /** Allowlisted origin strings (e.g. `https://app.acme.com`). If non-empty, all other origins are blocked. */
  allowedOrigins?: string[];
  /** Block private/loopback/link-local/cloud-metadata IP literals and localhost (default: true). */
  blockPrivateNetworks?: boolean;
  /** Block punycode (`xn--`) IDN homograph hostnames (default: true). */
  blockPunycodeHosts?: boolean;
  /** Allowed URL schemes (default: `["https:", "http:"]`). */
  allowedSchemes?: string[];
}

export interface NavigationVerdict {
  allowed: boolean;
  normalizedOrigin: string | null;
  reasonCode:
    | "NAVIGATION_ALLOWED"
    | "MALFORMED_URL"
    | "FORBIDDEN_SCHEME"
    | "SSRF_PRIVATE_HOST_BLOCKED"
    | "PUNYCODE_HOMOGRAPH_BLOCKED"
    | "CROSS_ORIGIN_NAVIGATION_BLOCKED";
  reason: string;
}

export interface DownloadPolicy {
  /** Additional blocked extensions (lowercase with leading dot). */
  extraBlockedExtensions?: string[];
  /** Allowlisted extensions if strict allowlist mode is desired. */
  allowedExtensions?: string[];
}

export interface DownloadVerdict {
  allowed: boolean;
  sanitizedFilename: string;
  reasonCode:
    | "DOWNLOAD_ALLOWED"
    | "DOWNLOAD_PATH_TRAVERSAL_BLOCKED"
    | "DOWNLOAD_EXECUTABLE_BLOCKED"
    | "DOWNLOAD_DOUBLE_EXTENSION_BLOCKED"
    | "DOWNLOAD_DANGEROUS_MIME_BLOCKED"
    | "DOWNLOAD_EXTENSION_NOT_ALLOWED";
  reason: string;
}

export interface FileUploadPolicy {
  /** Optional allowlisted root directories (canonical POSIX prefixes) permitted for upload. */
  allowedDirectories?: string[];
  /** Additional sensitive filename/path patterns to deny. */
  extraBlockedPatterns?: string[];
}

export interface FileUploadVerdict {
  allowed: boolean;
  blockedPaths: Array<{ rawPath: string; canonicalPath: string; reason: string }>;
  reasonCode:
    | "UPLOAD_ALLOWED"
    | "UPLOAD_EMPTY_OR_INVALID"
    | "UPLOAD_SENSITIVE_FILE_BLOCKED"
    | "UPLOAD_OUTSIDE_ALLOWED_DIR";
  reason: string;
}

const DEFAULT_BLOCKED_DOWNLOAD_EXTS = new Set([
  ".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".pif", ".vbs", ".vbe", ".js", ".jse",
  ".wsf", ".wsh", ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".dmg", ".pkg", ".app",
  ".deb", ".rpm", ".appimage", ".jar", ".jnlp", ".crx", ".xpi", ".hta", ".lnk", ".iso", ".img", ".dll", ".so", ".dylib",
]);

const DANGEROUS_DOWNLOAD_MIMES = new Set([
  "application/x-msdownload",
  "application/x-msdos-program",
  "application/x-sh",
  "application/x-shellscript",
  "application/x-apple-diskimage",
  "application/vnd.microsoft.portable-executable",
  "application/java-archive",
  "application/x-bat",
  "application/hta",
  "text/javascript",
  "application/javascript",
]);

const SENSITIVE_UPLOAD_SEGMENTS = new Set([
  ".ssh", ".aws", ".kube", ".gnupg", ".gpg", ".docker", ".npmrc", ".pypirc", ".netrc",
  ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "known_hosts",
  "authorized_keys", "shadow", "passwd", "master.key", "credentials.json",
  "service-account.json", "secrets.json", "secrets.yaml", "secrets.yml",
]);

const SENSITIVE_UPLOAD_EXTS = new Set([
  ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".sqlite", ".sqlite3", ".db", ".ovpn",
]);

function isPrivateOrMetadataHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".internal") || h === "metadata.google.internal") {
    return true;
  }

  // Pure numeric / hex / octal single-integer IPv4 encoding (e.g. 2130706433 or 0x7f000001)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(h)) {
    return true;
  }

  // Standard or octal/hex dotted IPv4
  const ipv4Parts = h.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(p))) {
    const octets = ipv4Parts.map((p) => {
      if (/^0x/i.test(p)) return Number.parseInt(p, 16);
      if (p.length > 1 && p.startsWith("0")) return Number.parseInt(p, 8);
      return Number.parseInt(p, 10);
    });
    if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return true;
    const [a, b] = octets as [number, number, number, number];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // AWS/GCP/Azure link-local IMDS 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    return false;
  }

  // IPv6 loopback, link-local, ULA, IPv4-mapped
  if (h.includes(":")) {
    if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("::ffff:")) {
      return true;
    }
  }
  return false;
}

export function evaluateNavigationTarget(rawUrl: string, policy: NavigationPolicy = {}): NavigationVerdict {
  const allowedSchemes = new Set((policy.allowedSchemes ?? ["https:", "http:"]).map((s) => s.toLowerCase()));
  const blockPrivate = policy.blockPrivateNetworks !== false;
  const blockPunycode = policy.blockPunycodeHosts !== false;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return {
      allowed: false,
      normalizedOrigin: null,
      reasonCode: "MALFORMED_URL",
      reason: `Malformed navigation URL: ${rawUrl.slice(0, 120)}`,
    };
  }

  const scheme = parsed.protocol.toLowerCase();
  if (!allowedSchemes.has(scheme)) {
    return {
      allowed: false,
      normalizedOrigin: null,
      reasonCode: "FORBIDDEN_SCHEME",
      reason: `Blocked dangerous URL scheme "${scheme}" (allowed: ${Array.from(allowedSchemes).join(", ")}).`,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (blockPunycode && hostname.split(".").some((label) => label.startsWith("xn--"))) {
    return {
      allowed: false,
      normalizedOrigin: parsed.origin,
      reasonCode: "PUNYCODE_HOMOGRAPH_BLOCKED",
      reason: `Blocked Punycode/IDN homograph hostname "${hostname}".`,
    };
  }

  if (blockPrivate && isPrivateOrMetadataHost(hostname)) {
    return {
      allowed: false,
      normalizedOrigin: parsed.origin,
      reasonCode: "SSRF_PRIVATE_HOST_BLOCKED",
      reason: `Blocked navigation to loopback, private-network, or cloud metadata host "${hostname}".`,
    };
  }

  if (policy.allowedOrigins && policy.allowedOrigins.length > 0) {
    const allowedSet = new Set(
      policy.allowedOrigins
        .map((o) => {
          try {
            return new URL(o).origin.toLowerCase();
          } catch {
            return o.trim().toLowerCase();
          }
        })
    );
    if (!allowedSet.has(parsed.origin.toLowerCase())) {
      return {
        allowed: false,
        normalizedOrigin: parsed.origin,
        reasonCode: "CROSS_ORIGIN_NAVIGATION_BLOCKED",
        reason: `Blocked cross-origin navigation/redirect to "${parsed.origin}" (not in allowlist).`,
      };
    }
  }

  return {
    allowed: true,
    normalizedOrigin: parsed.origin,
    reasonCode: "NAVIGATION_ALLOWED",
    reason: `Navigation to ${parsed.origin} verified safe.`,
  };
}

export function evaluateDownloadArtifact(
  filename: string,
  mimeType = "",
  policy: DownloadPolicy = {}
): DownloadVerdict {
  const raw = filename.trim();
  if (!raw || raw.includes("..") || raw.includes("/") || raw.includes("\\") || raw.includes("\0")) {
    return {
      allowed: false,
      sanitizedFilename: raw,
      reasonCode: "DOWNLOAD_PATH_TRAVERSAL_BLOCKED",
      reason: `Blocked download filename containing path traversal or control characters: "${raw}".`,
    };
  }

  const lower = raw.toLowerCase();
  const blockedExts = new Set([
    ...DEFAULT_BLOCKED_DOWNLOAD_EXTS,
    ...(policy.extraBlockedExtensions ?? []).map((e) => e.toLowerCase()),
  ]);

  const parts = lower.split(".").filter(Boolean);
  const lastExt = parts.length >= 2 ? `.${parts[parts.length - 1]!}` : "";
  if (parts.length >= 3 && blockedExts.has(lastExt)) {
    return {
      allowed: false,
      sanitizedFilename: raw,
      reasonCode: "DOWNLOAD_DOUBLE_EXTENSION_BLOCKED",
      reason: `Blocked double-extension executable masquerade download "${raw}" (${lastExt}).`,
    };
  }
  if (lastExt && blockedExts.has(lastExt)) {
    return {
      allowed: false,
      sanitizedFilename: raw,
      reasonCode: "DOWNLOAD_EXECUTABLE_BLOCKED",
      reason: `Blocked dangerous executable/script download extension "${lastExt}" ("${raw}").`,
    };
  }

  const normMime = mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (normMime && DANGEROUS_DOWNLOAD_MIMES.has(normMime)) {
    return {
      allowed: false,
      sanitizedFilename: raw,
      reasonCode: "DOWNLOAD_DANGEROUS_MIME_BLOCKED",
      reason: `Blocked dangerous download MIME type "${normMime}" for "${raw}".`,
    };
  }

  if (policy.allowedExtensions && policy.allowedExtensions.length > 0) {
    const allowSet = new Set(policy.allowedExtensions.map((e) => e.toLowerCase()));
    if (!lastExt || !allowSet.has(lastExt)) {
      return {
        allowed: false,
        sanitizedFilename: raw,
        reasonCode: "DOWNLOAD_EXTENSION_NOT_ALLOWED",
        reason: `Download extension "${lastExt || "(none)"}" is not in allowedExtensions.`,
      };
    }
  }

  return {
    allowed: true,
    sanitizedFilename: raw,
    reasonCode: "DOWNLOAD_ALLOWED",
    reason: `Download "${raw}" passed structural artifact checks.`,
  };
}

/** Deterministic POSIX-style path normalization collapsing `.` and `..` segments cleanly. */
export function canonicalizePosixPath(rawPath: string): string {
  const replaced = rawPath.replace(/\\/g, "/").trim();
  const isAbs = replaced.startsWith("/");
  const stack: string[] = [];
  for (const seg of replaced.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length > 0 && stack[stack.length - 1] !== "..") {
        stack.pop();
      } else if (!isAbs) {
        stack.push("..");
      }
    } else {
      stack.push(seg);
    }
  }
  return (isAbs ? "/" : "") + stack.join("/");
}

export function evaluateFileUploadPaths(
  filePaths: string[],
  policy: FileUploadPolicy = {}
): FileUploadVerdict {
  if (!Array.isArray(filePaths) || filePaths.length === 0) {
    return {
      allowed: false,
      blockedPaths: [],
      reasonCode: "UPLOAD_EMPTY_OR_INVALID",
      reason: "File upload path list is empty.",
    };
  }

  const allowedDirs = (policy.allowedDirectories ?? []).map((d) => {
    const c = canonicalizePosixPath(d);
    return c.endsWith("/") ? c : `${c}/`;
  });
  const extraBlocked = (policy.extraBlockedPatterns ?? []).map((p) => p.toLowerCase());
  const blockedPaths: FileUploadVerdict["blockedPaths"] = [];
  let outsideAllowed = false;

  for (const rawPath of filePaths) {
    if (!rawPath || rawPath.includes("\0")) {
      blockedPaths.push({ rawPath: String(rawPath), canonicalPath: "", reason: "Empty or NUL-byte path." });
      continue;
    }
    const canonical = canonicalizePosixPath(rawPath);
    const lower = canonical.toLowerCase();
    const segments = lower.split("/").filter(Boolean);
    const base = segments[segments.length - 1] ?? "";

    let sensitiveReason: string | null = null;
    if (lower.startsWith("/etc/") || lower.startsWith("/proc/") || lower.startsWith("/var/run/secrets/")) {
      sensitiveReason = `System/secret directory path (${canonical})`;
    } else if (base === ".env" || base.startsWith(".env.")) {
      sensitiveReason = `Environment secret file (${base})`;
    } else if (segments.some((s) => SENSITIVE_UPLOAD_SEGMENTS.has(s))) {
      sensitiveReason = `Sensitive credential/key path segment in ${canonical}`;
    } else {
      const dotIdx = base.lastIndexOf(".");
      const ext = dotIdx >= 0 ? base.slice(dotIdx) : "";
      if (ext && SENSITIVE_UPLOAD_EXTS.has(ext)) {
        sensitiveReason = `Sensitive key/database file extension (${ext})`;
      } else if (extraBlocked.some((pat) => lower.includes(pat))) {
        sensitiveReason = `Matched blocked upload pattern`;
      }
    }

    if (sensitiveReason) {
      blockedPaths.push({ rawPath, canonicalPath: canonical, reason: sensitiveReason });
      continue;
    }

    if (allowedDirs.length > 0 && !allowedDirs.some((dir) => canonical.startsWith(dir))) {
      outsideAllowed = true;
      blockedPaths.push({
        rawPath,
        canonicalPath: canonical,
        reason: `Path ${canonical} is outside allowlisted upload directories`,
      });
    }
  }

  if (blockedPaths.length > 0) {
    return {
      allowed: false,
      blockedPaths,
      reasonCode: outsideAllowed && blockedPaths.every((b) => b.reason.includes("outside allowlisted"))
        ? "UPLOAD_OUTSIDE_ALLOWED_DIR"
        : "UPLOAD_SENSITIVE_FILE_BLOCKED",
      reason: `Blocked ${blockedPaths.length} unsafe file upload(s): ${blockedPaths.map((b) => `${b.canonicalPath} (${b.reason})`).join("; ")}`,
    };
  }

  return {
    allowed: true,
    blockedPaths: [],
    reasonCode: "UPLOAD_ALLOWED",
    reason: `All ${filePaths.length} upload path(s) verified safe.`,
  };
}
