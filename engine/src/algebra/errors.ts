/**
 * A question the algebra cannot answer exactly. Never a guess: the verdict becomes "undecided"
 * and carries this reason (the parser's no-silent-support rule, applied to decisions).
 */
export class AlgebraUndecided extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AlgebraUndecided";
    this.code = code;
  }
}
