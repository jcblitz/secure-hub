export class CliError extends Error {
  exitCode: number;
  constructor(message: string, exitCode = 1) {
    super(message);
    this.name = "CliError";
    this.exitCode = exitCode;
  }
}

export class UsageError extends CliError {
  constructor(message: string) {
    super(message, 2);
  }
}

export class ConnectionError extends CliError {
  constructor(message: string) {
    super(message, 3);
  }
}

export class AuthError extends CliError {
  constructor(message: string) {
    super(message, 3);
  }
}
