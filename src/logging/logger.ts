import { redactValue } from "./redact.js";

export type LogLevel = "debug" | "info" | "warn" | "error";

const LEVEL_ORDER: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

export type Logger = {
  debug: (msg: string, fields?: Record<string, unknown>) => void;
  info: (msg: string, fields?: Record<string, unknown>) => void;
  warn: (msg: string, fields?: Record<string, unknown>) => void;
  error: (msg: string, fields?: Record<string, unknown>) => void;
  child: (fields: Record<string, unknown>) => Logger;
};

function write(
  minLevel: LogLevel,
  level: LogLevel,
  msg: string,
  base: Record<string, unknown>,
  fields?: Record<string, unknown>,
): void {
  if (LEVEL_ORDER[level] < LEVEL_ORDER[minLevel]) {
    return;
  }
  const payload = redactValue({
    level,
    msg,
    time: new Date().toISOString(),
    ...base,
    ...(fields ?? {}),
  });
  const line = JSON.stringify(payload);
  if (level === "error") {
    console.error(line);
    return;
  }
  if (level === "warn") {
    console.warn(line);
    return;
  }
  console.info(line);
}

export function createLogger(
  minLevel: LogLevel = "info",
  base: Record<string, unknown> = {},
): Logger {
  return {
    debug: (msg, fields) => write(minLevel, "debug", msg, base, fields),
    info: (msg, fields) => write(minLevel, "info", msg, base, fields),
    warn: (msg, fields) => write(minLevel, "warn", msg, base, fields),
    error: (msg, fields) => write(minLevel, "error", msg, base, fields),
    child: (fields) =>
      createLogger(minLevel, {
        ...base,
        ...(redactValue(fields) as Record<string, unknown>),
      }),
  };
}
