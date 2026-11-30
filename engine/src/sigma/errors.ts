export class SigmaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SigmaError";
  }
}

/** A valid Sigma construct this evaluator does not implement. Never matched silently. */
export class SigmaUnsupported extends SigmaError {
  readonly feature: string;
  constructor(feature: string, message?: string) {
    super(message ?? `unsupported Sigma feature: ${feature}`);
    this.name = "SigmaUnsupported";
    this.feature = feature;
  }
}

/** The document is not a valid Sigma rule (missing parts, undefined identifiers, bad types). */
export class SigmaInvalid extends SigmaError {
  constructor(message: string) {
    super(message);
    this.name = "SigmaInvalid";
  }
}
