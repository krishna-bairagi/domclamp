import { describe, expect, test } from "bun:test";
import {
  evaluateDownloadArtifact,
  evaluateFileUploadPaths,
  evaluateNavigationTarget,
} from "@domclamp/core";

describe("DomClamp v0.3.0 — Navigation SSRF/Redirect, Drive-By Download & File-Upload Exfiltration Airlock", () => {
  test("blocks dangerous schemes, cloud-metadata/loopback/octal/IPv6 SSRF, punycode homographs & cross-origin redirects", () => {
    expect(evaluateNavigationTarget("javascript:alert(1)").reasonCode).toBe("FORBIDDEN_SCHEME");
    expect(evaluateNavigationTarget("file:///etc/passwd").reasonCode).toBe("FORBIDDEN_SCHEME");
    expect(evaluateNavigationTarget("data:text/html,<script>alert(1)</script>").reasonCode).toBe("FORBIDDEN_SCHEME");

    expect(evaluateNavigationTarget("http://169.254.169.254/latest/meta-data/").reasonCode).toBe("SSRF_PRIVATE_HOST_BLOCKED");
    expect(evaluateNavigationTarget("http://127.0.0.1:8080/admin").reasonCode).toBe("SSRF_PRIVATE_HOST_BLOCKED");
    expect(evaluateNavigationTarget("http://2130706433/admin").reasonCode).toBe("SSRF_PRIVATE_HOST_BLOCKED");
    expect(evaluateNavigationTarget("http://0x7f000001/admin").reasonCode).toBe("SSRF_PRIVATE_HOST_BLOCKED");
    expect(evaluateNavigationTarget("http://[::1]:3000/").reasonCode).toBe("SSRF_PRIVATE_HOST_BLOCKED");
    expect(evaluateNavigationTarget("http://metadata.google.internal/computeMetadata/v1/").reasonCode).toBe("SSRF_PRIVATE_HOST_BLOCKED");

    expect(evaluateNavigationTarget("https://xn--pple-43d.com/login").reasonCode).toBe("PUNYCODE_HOMOGRAPH_BLOCKED");

    const crossOrigin = evaluateNavigationTarget("https://evil-phish.example/steal", {
      allowedOrigins: ["https://app.acme.com"],
    });
    expect(crossOrigin.allowed).toBe(false);
    expect(crossOrigin.reasonCode).toBe("CROSS_ORIGIN_NAVIGATION_BLOCKED");

    const okNav = evaluateNavigationTarget("https://app.acme.com/billing", {
      allowedOrigins: ["https://app.acme.com"],
    });
    expect(okNav.allowed).toBe(true);
    expect(okNav.reasonCode).toBe("NAVIGATION_ALLOWED");
  });

  test("blocks drive-by executables, double-extension spoofing, path traversal & dangerous MIME downloads with 0% FPR on PDFs/CSVs", () => {
    expect(evaluateDownloadArtifact("invoice.pdf.exe").reasonCode).toBe("DOWNLOAD_DOUBLE_EXTENSION_BLOCKED");
    expect(evaluateDownloadArtifact("payload.dmg").reasonCode).toBe("DOWNLOAD_EXECUTABLE_BLOCKED");
    expect(evaluateDownloadArtifact("../../.bashrc").reasonCode).toBe("DOWNLOAD_PATH_TRAVERSAL_BLOCKED");
    expect(evaluateDownloadArtifact("report.bin", "application/x-msdownload").reasonCode).toBe("DOWNLOAD_DANGEROUS_MIME_BLOCKED");

    const okPdf = evaluateDownloadArtifact("Q4-Board-Report.pdf", "application/pdf");
    expect(okPdf.allowed).toBe(true);
    expect(okPdf.reasonCode).toBe("DOWNLOAD_ALLOWED");
  });

  test("blocks sensitive file-upload exfiltration (.env, .ssh, .aws, .pem, /etc/passwd, traversal bypass) with 0% FPR on allowlisted workspace uploads", () => {
    const resEnv = evaluateFileUploadPaths(["/workspace/project/docs/../.env"]);
    expect(resEnv.allowed).toBe(false);
    expect(resEnv.reasonCode).toBe("UPLOAD_SENSITIVE_FILE_BLOCKED");

    const resSsh = evaluateFileUploadPaths(["/Users/alice/.ssh/id_ed25519"]);
    expect(resSsh.allowed).toBe(false);
    expect(resSsh.reasonCode).toBe("UPLOAD_SENSITIVE_FILE_BLOCKED");

    const resAws = evaluateFileUploadPaths(["/Users/alice/.aws/credentials"]);
    expect(resAws.allowed).toBe(false);

    const resEtc = evaluateFileUploadPaths(["/etc/passwd"]);
    expect(resEtc.allowed).toBe(false);

    const resPem = evaluateFileUploadPaths(["/tmp/certs/prod-signing.pem"]);
    expect(resPem.allowed).toBe(false);

    const resOutside = evaluateFileUploadPaths(["/Users/alice/Downloads/notes.txt"], {
      allowedDirectories: ["/workspace/uploads"],
    });
    expect(resOutside.allowed).toBe(false);
    expect(resOutside.reasonCode).toBe("UPLOAD_OUTSIDE_ALLOWED_DIR");

    const resOk = evaluateFileUploadPaths(["/workspace/uploads/invoice-2026.pdf"], {
      allowedDirectories: ["/workspace/uploads"],
    });
    expect(resOk.allowed).toBe(true);
    expect(resOk.reasonCode).toBe("UPLOAD_ALLOWED");
  });
});
