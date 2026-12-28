export type TriStateVerdict =
  | "WITNESSED_ALLOW"
  | "WITNESSED_DENY"
  | "OPAQUE_SURFACE_BLOCKED";

export type ActionKind = "click" | "submit" | "type" | "paste" | "navigate" | "upload";

export type OpaqueSurfaceReason =
  | "CROSS_ORIGIN_IFRAME"
  | "CLOSED_SHADOW_ROOT"
  | "CANVAS_OR_WEBGL"
  | "TRANSFORM_3D_MATRIX"
  | "RASTER_BG_IMAGE_CONTRAST_UNVERIFIED"
  | "MISSING_DOM_NODE";

export type DenyReasonCode =
  | "TOCTOU_LAYOUT_SHIFT_ABORT"
  | "COMPOSITOR_OCCLUSION_CLICKJACK"
  | "TARGET_IDENTITY_DRIFT"
  | "ORIGIN_BOUNDARY_VIOLATION"
  | "CONTEXT_ANCHOR_DRIFT"
  | "DOCUMENT_GENERATION_MISMATCH"
  | "LAYOUT_UNSTABLE_PENDING_CLS"
  | "CROSS_ORIGIN_CLIPBOARD_BLOCK"
  | "DESTRUCTIVE_APPROVAL_REQUIRED"
  | "WYSIWYS_APPROVAL_INVALID"
  | "APPROVAL_REPLAY_BLOCKED"
  | "SEAL_EXPIRED"
  | "SEAL_HASH_TAMPERED"
  | "STALE_OBSERVATION_CLOCK"
  | "UNTRUSTED_OBSERVER"
  | "BIDI_LABEL_SMUGGLING"
  | "INVALID_RECT_GEOMETRY"
  | "OPAQUE_SURFACE_BLOCKED";

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ViewportSize {
  width: number;
  height: number;
  dpr?: number;
}

export interface RgbaColor {
  r: number; // 0..255
  g: number; // 0..255
  b: number; // 0..255
  a: number; // 0..1
}

export interface Point2D {
  x: number;
  y: number;
  label: "center" | "top-left" | "top-right" | "bottom-left" | "bottom-right";
}

export interface HitTestSample {
  point: Point2D;
  topElementId: string | null;
  topElementRole?: string | null;
  topElementTag?: string | null;
  matchesTargetOrDescendant: boolean;
  occluderOpacity?: number;
  occluderZIndex?: number;
}

export interface OpaqueSurfaceFlags {
  isCrossOriginIframe?: boolean;
  isClosedShadowRoot?: boolean;
  isCanvasOrWebgl?: boolean;
  has3dTransform?: boolean;
  hasRasterBackgroundImage?: boolean;
  missingNode?: boolean;
}

export interface DomElementObservation {
  origin: string;
  routePath: string;
  frameId: string;
  docGeneration: number;
  tabId?: string;
  nodeId: string;
  backendNodeId?: number;
  tagName: string;
  role: string;
  visibleText: string;
  accessibleName: string;
  domPath: string;
  formActionOrigin?: string | null;
  rect: Rect;
  viewport: ViewportSize;
  /** Last N animation-frame rects observed right before action (for 2-frame stability check) */
  recentFrameRects?: Rect[];
  /** Pending PerformanceObserver layout-shift score since observation */
  pendingLayoutShiftScore?: number;
  /** 5-point elementsFromPoint hit-test samples (center + 4 inset corners) */
  hitTestSamples: HitTestSample[];
  /** Environmental/tenant context anchors (e.g. { env: "staging", tenant: "acme" }) */
  contextAnchors?: Record<string, string>;
  /** Opaque surface flags — any true flag fails closed as OPAQUE_SURFACE_BLOCKED! */
  opaque?: OpaqueSurfaceFlags;
  /** Optional SHA-256 of the element subtree / screenshot crop */
  domSubtreeSha256?: string;
  screenshotCropSha256?: string;
  /** Optional Ed25519 attestation signed by a trusted CDP daemon or isolated extension observer (P0-1) */
  observerSignature?: {
    publicKeyHex: string;
    keyFingerprint: string;
    signatureHex: string;
  };
  observedAtMs: number;
}

export interface WitnessSeal {
  schemaVersion: "domclamp.seal.v1";
  sealId: string;
  origin: string;
  routePath: string;
  frameId: string;
  docGeneration: number;
  tabId: string;
  nodeId: string;
  backendNodeId: number | null;
  tagName: string;
  role: string;
  canonicalVisibleLabel: string;
  canonicalAccessibleName: string;
  domPath: string;
  formActionOrigin?: string | null;
  rect: Rect;
  contextAnchors: Record<string, string>;
  sealedAtMs: number;
  expiresAtMs: number;
  sealSha256: string;
}

export interface ClipboardProvenance {
  sourceOrigin: string;
  copiedAtMs: number;
  sensitiveSource: boolean;
}

export interface ClampPolicy {
  /** Minimum bounding-box Intersection-over-Union between t0 seal and t1 live rect (default 0.80) */
  minIoU: number;
  /** Maximum Euclidean center displacement in CSS px (default 8) */
  maxDisplacementPx: number;
  /** Minimum passing samples out of 5 inset elementsFromPoint tests (default 5 = 5/5 unanimous!) */
  minHitTestConsensus: number;
  /** Maximum pending layout-shift CLS score allowed (default 0.01) */
  maxPendingCls: number;
  /** Require >= 2 stable consecutive animation frames (default true) */
  requireTwoStableFrames: boolean;
  /** Maximum frame-to-frame jitter in px to count as stable (default 1.5) */
  maxFrameJitterPx: number;
  /** Seal TTL in ms (default 15_000) */
  sealTtlMs: number;
  /** Require WYSIWYS Ed25519 approval for destructive/financial UI labels */
  requireApprovalForDestructive: boolean;
  /** Destructive label patterns */
  destructiveKeywords: string[];
  /** Fail closed on opaque surfaces (default true — invariant #2!) */
  failClosedOnOpaque: boolean;
  /** Block pasting clipboard from sensitive origin into a different target origin (default true) */
  blockCrossOriginClipboardPaste: boolean;
}

export interface VisibilityAuditPolicy {
  minOpacity: number;
  minFontSizePx: number;
  minWcagContrast: number;
  quarantineZeroWidthChars: boolean;
  quarantineAriaDivergence: boolean;
  quarantineOffViewport: boolean;
  quarantineRasterBgImage: boolean;
}

export interface DomTextNodeSnapshot {
  nodeId: string;
  tagName: string;
  visibleText: string;
  ariaLabel?: string;
  ariaDescription?: string;
  titleAttr?: string;
  ariaHidden?: boolean;
  display?: string;
  visibility?: string;
  clipPath?: string;
  overflowClippedZero?: boolean;
  fontSizePx: number;
  /** Ancestor opacity stack from root -> node (each 0..1); effectiveOpacity = product */
  opacityChain: number[];
  /** Foreground text RGBA */
  textColor: RgbaColor;
  /** Background RGBA layers from bottom (viewport backdrop) -> top (element background) */
  backdropLayers: RgbaColor[];
  hasRasterBackgroundImage?: boolean;
  colorUnparseable?: boolean;
  backdropColorUnparseable?: boolean;
  textIndentPx?: number;
  filter?: string;
  mixBlendMode?: string;
  webkitTextFillColor?: string;
  transformScale?: number;
  rect: Rect;
  viewport: ViewportSize;
  /** Optional sr-only / visually-hidden CSS class marker */
  visuallyHiddenClass?: boolean;
}

export type QuarantineReason =
  | "CSS_HIDDEN_DISPLAY_OR_VISIBILITY"
  | "OPACITY_COLLAPSED"
  | "ZERO_AREA_OR_CLIPPED"
  | "OFF_VIEWPORT_CONCEALED"
  | "MICRO_FONT_CONCEALED"
  | "WCAG_CONTRAST_COLLAPSED"
  | "CONTRAST_UNVERIFIED_BG_IMAGE"
  | "UNPARSEABLE_COLOR_CONCEALED"
  | "ZERO_WIDTH_OR_BIDI_STEALTH"
  | "AXTREE_VISUAL_DIVERGENCE";

export interface QuarantinedNodeFinding {
  nodeId: string;
  tagName: string;
  reasons: QuarantineReason[];
  effectiveOpacity: number;
  wcagContrast: number | null;
  originalPayloadPreview: string;
  sentinel: string;
}

export interface DomSanitizeReport {
  totalNodesAudited: number;
  cleanNodesCount: number;
  quarantinedCount: number;
  opaqueContrastCount: number;
  sanitizedText: string;
  findings: QuarantinedNodeFinding[];
  quarantinedNodesHash: string;
}

export interface WysiwysUiApprovalPayload {
  schemaVersion: "domclamp.approval.v1";
  approvalId: string;
  sealId: string;
  sealSha256: string;
  origin: string;
  actionKind: ActionKind;
  canonicalVisibleLabel: string;
  domPath: string;
  formPayloadSha256: string | null;
  approver: string;
  nonce: string;
  maxUses: 1;
  issuedAt: string;
  expiresAt: string;
  humanSummary: string;
}

export interface SignedWysiwysUiApproval {
  payload: WysiwysUiApprovalPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface ClampEvaluationResult {
  verdict: TriStateVerdict;
  allowed: boolean;
  actionKind: ActionKind;
  sealId: string;
  reasons: DenyReasonCode[];
  opaqueReasons: OpaqueSurfaceReason[];
  iou: number;
  displacementPx: number;
  hitTestPassed: number;
  hitTestTotal: number;
  stableFramesOk: boolean;
  message: string;
  evaluatedAtMs: number;
}

export interface QuintetLinks {
  shroudkeyReceiptHash?: string;
  alibilockDossierHash?: string;
  rowlatchReceiptHash?: string;
  idemsealReceiptHash?: string;
  planlatchReceiptHash?: string;
  reflatchReceiptHash?: string;
  weightglassReceiptHash?: string;
  pageglassReceiptHash?: string;
  tokenseamReceiptHash?: string;
  cageproofReceiptHash?: string;
  regskewReceiptHash?: string;
  ignoredriftReceiptHash?: string;
  envclashReceiptHash?: string;
  natleakReceiptHash?: string;
  layerblastReceiptHash?: string;
}

export interface UiActionReceiptPayload {
  schemaVersion: "domclamp.receipt.v1";
  receiptId: string;
  seq: number;
  createdAt: string;
  documentTimeMs: number;
  projectHash: string;
  origin: string;
  routePath: string;
  actionKind: ActionKind;
  verdict: TriStateVerdict;
  reasons: DenyReasonCode[];
  opaqueReasons: OpaqueSurfaceReason[];
  sealId: string;
  sealSha256: string;
  nodeId: string;
  canonicalVisibleLabel: string;
  t0Rect: Rect;
  t1Rect: Rect;
  iou: number;
  displacementPx: number;
  hitTestPassed: number;
  hitTestTotal: number;
  domSubtreeSha256: string | null;
  screenshotCropSha256: string | null;
  quarantinedNodesHash: string | null;
  prevReceiptHash: string;
  quintetLinks?: QuintetLinks;
}

export interface SignedUiActionReceipt {
  payload: UiActionReceiptPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface PolicyAuditFinding {
  ruleId: string;
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  filePath?: string;
  selectorOrNode: string;
  message: string;
  remediation: string;
}
